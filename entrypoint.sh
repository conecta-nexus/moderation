#!/usr/bin/env bash
set -e

echo "[moderation-entrypoint] Applying Django database migrations..."
attempt=1
until python manage.py migrate --noinput; do
    if [ "$attempt" -ge 3 ]; then
        echo "[moderation-entrypoint] ERROR: Django migrations failed after $attempt attempts." >&2
        exit 1
    fi
    echo "[moderation-entrypoint] Migration attempt $attempt failed; retrying in 2s..." >&2
    attempt=$((attempt + 1))
    sleep 2
done
echo "[moderation-entrypoint] Database migrations applied successfully."

exec "$@"
