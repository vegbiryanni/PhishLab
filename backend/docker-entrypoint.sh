#!/bin/sh
set -eu

# Run schema migrations (and bootstrap the initial administrator if enabled)
# only for the API container. The Celery worker shares the same image and must
# not race with the API on migrations.
if [ "${PHISHLAB_RUN_MIGRATIONS:-0}" = "1" ]; then
    echo "Applying database migrations..."
    python -m app.cli init-db
fi

exec "$@"
