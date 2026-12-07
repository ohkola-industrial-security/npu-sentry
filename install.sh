#!/usr/bin/env bash
# Build and install the Arch package from this checkout, then enable the user services.
set -euo pipefail
cd "$(dirname "$0")"
makepkg --syncdeps --install --force
systemctl --user daemon-reload
systemctl --user enable flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
systemctl --user restart flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
systemctl --user --no-pager status flm-sentry npu-sentry-collect npu-sentry-triage.timer \
  | grep -E '●|Active' || true
