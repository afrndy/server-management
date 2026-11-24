#!/bin/sh
# Runs before every app container command (php-fpm, queue worker, scheduler, migrate).
set -e

if [ -z "$APP_KEY" ]; then
    echo "APP_KEY is empty. Generate one with:" >&2
    echo "  docker compose run --rm --no-deps --entrypoint php app artisan key:generate --show" >&2
    echo "and put the printed value in .env as APP_KEY=..." >&2
    exit 1
fi

# Configuration comes from the container environment (.env via compose), so it is
# cached here at start-up rather than baked into the image at build time.
php artisan optimize --quiet

exec "$@"
