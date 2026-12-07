#!/usr/bin/env bash
# Install npu-sentry as systemd *user* services, running from this checkout. No root needed.
# Re-run after pulling new code: it restarts the services.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dest="$HOME/.config/systemd/user"
mkdir -p "$dest"
for f in "$here"/systemd/*.service "$here"/systemd/*.timer; do
  sed "s|@REPO@|$here|g" "$f" > "$dest/$(basename "$f")"
done
systemctl --user daemon-reload
systemctl --user enable flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
systemctl --user restart flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
systemctl --user --no-pager status flm-sentry npu-sentry-collect npu-sentry-triage.timer \
  | grep -E '●|Active' || true
echo "Running from: $here"
