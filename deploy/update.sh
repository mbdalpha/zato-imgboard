#!/usr/bin/env bash
# Installs the latest tested version. Runs as root from zato-update.timer, from
# /usr/local/lib/zato, so a push can't change this script or the systemd units.
# Everything that touches the repo runs as the unprivileged zato-deploy user.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
home=/var/lib/zato-deploy
nix=/nix/var/nix/profiles/default/bin
cd "$home"
as() { runuser -u zato-deploy -- env -i HOME="$home" PATH="$nix:/usr/bin:/bin" GIT_TERMINAL_PROMPT=0 \
  GIT_SSH_COMMAND="ssh -F /dev/null -i $home/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/usr/local/lib/zato/known_hosts" "$@"; }

[ -d repo ] || as git clone -q --bare git@github.com:mbdalpha/zato.git repo
as git -C repo fetch -q origin '+refs/heads/deploy:refs/heads/deploy' || { echo "nothing to fetch yet"; exit 0; }
sha=$(as git -C repo rev-parse refs/heads/deploy)
[[ $sha =~ ^[0-9a-f]{40}$ ]]
tried=/usr/local/lib/zato/last-tried
[ "$(cat "$tried" 2>/dev/null)" != "$sha" ] || exit 0
echo "$sha" > "$tried" # a broken commit is tried once, not every two minutes

echo "building $sha"
as rm -rf src
as mkdir src
as git -C repo archive -o "$home/src.tar" "$sha"
as tar xf src.tar -C src
release=$(as timeout 1500 nix-build --no-out-link --cores 2 --max-jobs 1 src/deploy/package.nix 2> >(tail -n 20 >&2))
[[ $release =~ ^/nix/store/[a-z0-9]{32}-zato-release$ ]] || { echo "unexpected build result"; exit 1; }
for u in "$release"/share/units/*; do
  cmp -s "$u" "/etc/systemd/system/$(basename "$u")" || echo "note: $(basename "$u") differs from the installed one; run deploy/deploy.sh by hand to change it"
done

previous=$(readlink -f /opt/zato/release)
activate() {
  "$nix/nix-store" --realise "$1" --add-root /opt/zato/release >/dev/null
  systemctl restart zato-scan.service
  [ -s /var/lib/zato/admin.hash ] || return 0
  systemctl restart zato.service
  for _ in $(seq 20); do
    sleep 1
    if curl -fsS -m 3 -o /dev/null http://127.0.0.1:3003/rules && [ -S /run/zato/scan.sock ]; then return 0; fi
  done 2>/dev/null
  return 1
}
if activate "$release"; then
  echo "installed $sha"
else
  echo "$sha did not start, going back"
  activate "$previous" || echo "the previous version did not start either"
  exit 1
fi
