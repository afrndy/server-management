# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# PHP runtime: php-fpm with the extensions the app uses.
#   pdo_mysql  database        pcntl   queue:work --timeout
#   gmp/bcmath faster phpseclib  intl  Laravel number/locale helpers
#   opcache    bytecode cache
# ---------------------------------------------------------------------------
FROM php:8.3-fpm-alpine AS php-base

RUN apk add --no-cache gmp icu-libs \
    && apk add --no-cache --virtual .build-deps $PHPIZE_DEPS gmp-dev icu-dev \
    && docker-php-ext-install -j"$(nproc)" bcmath gmp intl opcache pcntl pdo_mysql \
    && apk del .build-deps \
    && cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"

COPY docker/php/app.ini "$PHP_INI_DIR/conf.d/zz-app.ini"

WORKDIR /var/www/html

# ---------------------------------------------------------------------------
# Composer dependencies, production only (no Boost, Pail, Pint, PHPUnit).
# ---------------------------------------------------------------------------
FROM php-base AS vendor

RUN apk add --no-cache git unzip
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --no-progress --prefer-dist --no-scripts --no-autoloader

# ---------------------------------------------------------------------------
# Application image: php-fpm for the web, and the queue worker / scheduler.
# ---------------------------------------------------------------------------
FROM php-base AS app

COPY --from=vendor /var/www/html/vendor ./vendor
COPY . .
COPY --from=vendor /usr/bin/composer /usr/bin/composer

RUN composer dump-autoload --no-dev --optimize --no-interaction \
    && php artisan package:discover --ansi \
    && rm /usr/bin/composer \
    && sed -i 's/\r$//' docker/entrypoint.sh \
    && chmod +x docker/entrypoint.sh \
    && chown -R www-data:www-data storage bootstrap/cache

USER www-data

ENTRYPOINT ["docker/entrypoint.sh"]
CMD ["php-fpm"]

# ---------------------------------------------------------------------------
# Web front: Caddy serves public/ and hands PHP requests to the app container.
# With a domain name it gets and renews a Let's Encrypt certificate itself.
# ---------------------------------------------------------------------------
FROM caddy:2-alpine AS web

COPY docker/caddy/Caddyfile /etc/caddy/Caddyfile
COPY --from=app /var/www/html/public /var/www/html/public
