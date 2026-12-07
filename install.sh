#!/usr/bin/env bash
# Install npu-sentry as systemd *user* services. No root needed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dest="$HOME/.config/systemd/user"
mkdir -p "$dest"
install -m 644 "$here"/systemd/*.service "$here"/systemd/*.timer "$dest"/
systemctl --user daemon-reload
systemctl --user enable --now flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
systemctl --user --no-pager status flm-sentry npu-sentry-collect npu-sentry-triage.timer | grep -E '●|Active' || true
