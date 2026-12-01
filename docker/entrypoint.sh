#!/bin/sh
# Runs before every app container command (php-fpm, queue worker, scheduler, migrate).
set -e

# APP_KEY from .env wins. When it is empty, a key is generated once and kept in the
# storage volume, so every container (and every restart) uses the same key.
KEY_FILE="storage/app/.app-key"

if [ -z "$APP_KEY" ]; then
    if [ ! -s "$KEY_FILE" ]; then
        (
            umask 077
            mkdir -p "$(dirname "$KEY_FILE")"
            tmp="$KEY_FILE.$$"
            php -r 'echo "base64:".base64_encode(random_bytes(32));' > "$tmp"
            # ln refuses to overwrite, so if two containers race the first key wins.
            ln "$tmp" "$KEY_FILE" 2>/dev/null || true
            rm -f "$tmp"
        )
        echo "APP_KEY was empty: generated one in $KEY_FILE (storage volume). Back it up." >&2
    fi
    APP_KEY=$(cat "$KEY_FILE")
    export APP_KEY
fi

# Configuration comes from the container environment (.env via compose), so it is
# cached here at start-up rather than baked into the image at build time.
php artisan optimize --quiet

exec "$@"
