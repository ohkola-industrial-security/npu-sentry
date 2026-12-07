#!/usr/bin/env bash
# Build and install the Arch package from this checkout, then enable the packaged user services.
# Safe to re-run after updating the checkout.
set -euo pipefail
cd "$(dirname "$0")"

units=(flm-sentry.service npu-sentry-collect.service npu-sentry-triage.service npu-sentry-triage.timer)
userdir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

# Full unit files in ~/.config/systemd/user (from the old checkout-based installer) shadow the
# packaged units in /usr/lib/systemd/user. Move them aside; drop-ins (*.d/) are kept.
legacy=()
for u in "${units[@]}"; do
  [ -f "$userdir/$u" ] && [ ! -L "$userdir/$u" ] && legacy+=("$u")
done
if [ ${#legacy[@]} -gt 0 ]; then
  backup="$HOME/.local/state/npu-sentry-legacy-units/$(date +%Y%m%d-%H%M%S)"
  echo "Moving old checkout-based units to $backup: ${legacy[*]}"
  systemctl --user disable --now "${legacy[@]}" 2>/dev/null || true
  mkdir -p "$backup"
  for u in "${legacy[@]}"; do mv "$userdir/$u" "$backup/"; done
  systemctl --user daemon-reload
fi

makepkg --syncdeps --install --force --cleanbuild
rm -rf src pkg

systemctl --user daemon-reload
for u in "${units[@]}"; do
  frag="$(systemctl --user show -P FragmentPath "$u")"
  case "$frag" in
    /usr/lib/systemd/user/*) ;;
    *) echo "ERROR: $u is loaded from '$frag', not the package" >&2; exit 1 ;;
  esac
done
systemctl --user enable flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
systemctl --user restart flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
systemctl --user --no-pager status flm-sentry npu-sentry-collect npu-sentry-triage.timer \
  | grep -E '●|Active' || true
if models="$(flm list --filter installed 2>/dev/null)" && [ -n "$models" ]; then
  grep -q 'qwen3-it:4b' <<<"$models" \
    || echo "NOTE: qwen3-it:4b not found in the FLM cache; run: flm pull qwen3-it:4b"
fi
