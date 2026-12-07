#!/usr/bin/env bash
# One-time privileged setup for npu-sentry (Arch Linux). Run as your normal user;
# each root step is shown and run with sudo.
#
#  1. osquery: install, generate config from the rules, run osqueryd as root,
#     give you read access to its results log (ACL).
#  2. auditd: install npu-sentry's rules, make audit.log readable by a group you are in,
#     enable auditd + audit-rules (loads /etc/audit/rules.d at boot).
#  3. memlock: unlimited locked memory for the NPU runtime.
#
# Re-run after changing rules. Set AUDIT_GROUP to choose the audit log group (default: wheel).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# Prefer the installed (root-owned) package as the source of anything that will run as root.
if [ -x /usr/bin/npu-sentry ] && [ -d /usr/share/npu-sentry/rules/osquery ]; then
  src=/usr/share/npu-sentry
  osquery_config() { /usr/bin/npu-sentry osquery-config; }
else
  src="$here"
  echo "WARNING: npu-sentry package not installed; using rules from $here (writable by you)."
  osquery_config() { (cd "$here" && python3 -m npu_sentry osquery-config); }
fi
group="${AUDIT_GROUP:-wheel}"
user="$(id -un)"

run() { printf '\n+ %s\n' "$*"; "$@"; }

id -nG "$user" | tr ' ' '\n' | grep -qx "$group" \
  || { echo "you are not in group '$group'; set AUDIT_GROUP"; exit 1; }

echo "== osquery"
run sudo pacman -S --needed --noconfirm osquery
tmp="$(mktemp)"
osquery_config > "$tmp"
echo "osquery config: $(grep -c '"query"' "$tmp") scheduled queries from $src"
[ -f /etc/osquery/osquery.conf ] && [ ! -f /etc/osquery/osquery.conf.npu-sentry-orig ] \
  && run sudo cp /etc/osquery/osquery.conf /etc/osquery/osquery.conf.npu-sentry-orig
run sudo install -m 644 "$tmp" /etc/osquery/osquery.conf
rm -f "$tmp"
run sudo install -d -m 750 /var/log/osquery
run sudo setfacl -m "u:$user:rx" /var/log/osquery
run sudo setfacl -d -m "u:$user:r" /var/log/osquery
for f in /var/log/osquery/osqueryd.results.log /var/log/osquery/osqueryd.snapshots.log; do
  [ -f "$f" ] && run sudo setfacl -m "u:$user:r" "$f"
done
run sudo systemctl enable osqueryd
missing="$(ldd /usr/bin/osqueryd 2>/dev/null | awk '/not found/ {print $1}' | sort -u | tr '\n' ' ')"
if [ -n "$missing" ]; then
  echo "WARNING: osqueryd cannot run: missing $missing"
  echo "  This usually means a partial upgrade (package lists newer than the installed system)."
  echo "  Run a full 'sudo pacman -Syu', then re-run this script. Continuing with auditd."
  osquery_ok=0
elif ! run sudo systemctl restart osqueryd; then
  echo "WARNING: osqueryd failed to start (see: journalctl -u osqueryd -b). Continuing with auditd."
  osquery_ok=0
else
  osquery_ok=1
fi

echo "== auditd"
if ! ls /etc/audit/rules.d/*.rules >/dev/null 2>&1 || \
   ! grep -qs -- '^-D' /etc/audit/rules.d/*.rules; then
  run sudo install -m 640 /usr/share/audit-rules/10-base-config.rules /etc/audit/rules.d/
fi
run sudo install -m 640 "$src/audit/60-npu-sentry.rules" /etc/audit/rules.d/
[ -f /etc/audit/auditd.conf.npu-sentry-orig ] \
  || run sudo cp /etc/audit/auditd.conf /etc/audit/auditd.conf.npu-sentry-orig
run sudo sed -i "s/^log_group = .*/log_group = $group/" /etc/audit/auditd.conf
run sudo systemctl enable auditd audit-rules
# auditd.service has RefuseManualStop=yes, so `systemctl restart` is refused: start it if
# stopped, otherwise ask the running daemon to re-read auditd.conf (log_group).
if systemctl is-active -q auditd; then
  run sudo auditctl --signal reload
else
  run sudo systemctl start auditd
fi
run sudo augenrules --load
[ -d /var/log/audit ] && run sudo chgrp -R "$group" /var/log/audit && run sudo chmod 750 /var/log/audit

echo "== memlock (NPU)"
run sudo install -d /etc/security/limits.d
printf '*    soft    memlock    unlimited\n*    hard    memlock    unlimited\n' \
  | run sudo tee /etc/security/limits.d/99-amdxdna.conf >/dev/null

echo
echo "== checks"
sudo auditctl -l | grep -c npus_ | xargs echo "npu-sentry audit rules loaded:"
sleep 3
for f in /var/log/audit/audit.log /var/log/osquery/osqueryd.results.log; do
  if [ -r "$f" ]; then echo "readable: $f"; else echo "NOT readable (yet): $f"; fi
done
[ "$osquery_ok" = 1 ] || echo "osqueryd: NOT running (see warning above)"
echo "Done. Reboot (or fully log out) so the user services get unlimited memlock."
