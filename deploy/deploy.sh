#!/usr/bin/env bash
# First install, and any change to the systemd units or update.sh. Pushing to main handles the rest. Only touches zato's own users, units and folders.
# Usage: deploy/deploy.sh [root@host]
set -euo pipefail
cd "$(dirname "$0")/.."
target="${1:-$(cat .deploy-target 2>/dev/null || true)}"
[ -n "$target" ] || { echo "usage: deploy/deploy.sh root@host (or put it in .deploy-target)" >&2; exit 1; }
key="${ZATO_SSH_KEY:-$HOME/.ssh/hetzner_ed25519}"
opts=(-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -i "$key")

[ -f lists/ip-spam6.txt ] || ./fetch.sh
ORT_LIB="$(nix build --no-link --print-out-paths nixpkgs#onnxruntime)/lib/libonnxruntime.so" GOTOOLCHAIN=auto go test ./...
release=$(nix build -f deploy/package.nix --no-link --print-out-paths)

NIX_SSHOPTS="${opts[*]}" nix copy --substitute-on-destination --no-check-sigs --to "ssh://$target?remote-program=/usr/local/bin/nix-store" "$release"
ssh "${opts[@]}" "$target" 'install -d /usr/local/lib/zato && cat > /usr/local/lib/zato/update.sh.new && chmod 755 /usr/local/lib/zato/update.sh.new && mv /usr/local/lib/zato/update.sh.new /usr/local/lib/zato/update.sh' < deploy/update.sh
for u in zato-update.service zato-update.timer; do
  ssh "${opts[@]}" "$target" "cat > /etc/systemd/system/$u" < "deploy/$u"
done
ssh "${opts[@]}" "$target" bash -s -- "$release" <<'REMOTE'
set -euo pipefail
release=$1
mkdir -p /opt/zato
/usr/local/bin/nix-store --realise "$release" --add-root /opt/zato/release >/dev/null
systemd-sysusers "$release/share/sysusers.conf"
install -d -m 0700 -o zato -g zato /var/lib/zato
install -d -m 0700 /etc/zato
install -d -m 0700 -o zato-deploy -g zato-deploy /var/lib/zato-deploy
echo 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > /usr/local/lib/zato/known_hosts
[ -f /var/lib/zato-deploy/key ] || runuser -u zato-deploy -- ssh-keygen -q -t ed25519 -N '' -C zato-deploy -f /var/lib/zato-deploy/key
echo "read-only deploy key: $(cat /var/lib/zato-deploy/key.pub)"
for u in "$release"/share/units/*; do
  install -m 0644 "$u" "/etc/systemd/system/$(basename "$u")"
done
systemctl daemon-reload
[ -s /var/lib/zato-lists/lists/ip-spam6.txt ] || systemctl start zato-lists.service
systemctl enable --now zato-lists.timer zato-update.timer
systemctl enable zato-scan.service
systemctl restart zato-scan.service
if [ ! -s /var/lib/zato/admin.hash ]; then
  echo "Set the admin password (see README), then run this again."
  exit 0
fi
systemctl enable zato.service
systemctl restart zato.service
for _ in $(seq 20); do
  curl -fsS -o /dev/null http://127.0.0.1:3003/rules 2>/dev/null && ok=1 && break
  sleep 1
done
[ "${ok:-}" = 1 ] || { journalctl -u zato -u zato-scan -n 30 --no-pager; exit 1; }
if [ -s /etc/zato/tunnel-token ]; then
  systemctl enable zato-tunnel.service
  systemctl restart zato-tunnel.service
  echo "board and tunnel are running"
else
  echo "board is running; add /etc/zato/tunnel-token and run this again to go live"
fi
REMOTE
