#!/bin/sh
set -e

# ── ywsj-kms entrypoint ──
# Starts vlmcsd, log watcher thread (inside gunicorn worker), and gunicorn.
# Must run as root initially to fix /data permissions, then drops to appuser.

DATA_DIR="/data"
APPUSER="appuser"
APPUID=1000

# Ensure data directory exists and is owned by appuser
mkdir -p "$DATA_DIR"
chown -R "$APPUID:$APPUID" "$DATA_DIR" 2>/dev/null || true

# Initialize database (creates tables + admin user if needed)
python3 -c "from app import init_db; init_db()"

# Start vlmcsd as appuser (it needs to bind port 1688 — privileged on host network)
# In container with bridge network, port 1688 binding doesn't need root.
su-exec "$APPUSER" vlmcsd -v -l "$DATA_DIR/kms.log" -t 30 -d 2>/dev/null &
echo "vlmcsd started, logging to $DATA_DIR/kms.log"

# Raise fd limit: container default 1024 gets exhausted by connection churn and wedges the worker
ulimit -n 65536 2>/dev/null || true

# Start gunicorn (log watcher thread starts inside the app on import)
# max-requests recycles the worker periodically so leaked sockets/state can't accumulate for days
exec su-exec "$APPUSER" gunicorn \
    --bind "0.0.0.0:${WEB_PORT:-8080}" \
    --workers 1 \
    --threads 4 \
    --timeout 30 \
    --graceful-timeout 10 \
    --max-requests 800 \
    --max-requests-jitter 200 \
    --access-logfile - \
    --error-logfile - \
    app:app
