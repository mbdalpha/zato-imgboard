# zato

Single-board imageboard for zato.love. Server-rendered Go and SQLite, no JavaScript.

    ./run.sh      # asks for an admin password the first time
    ./fetch.sh    # refresh the blocklists (then restart)

Board: http://127.0.0.1:3003. Admin: http://127.0.0.1:3004, which is never exposed publicly. On a server, reach it with
`ssh -L 3004:127.0.0.1:3004 host`.

Tests: `ORT_LIB=$(nix build --no-link --print-out-paths nixpkgs#onnxruntime)/lib/libonnxruntime.so go test ./...`

## What happens to a post

| Post | Result |
|---|---|
| matches `config/refuse.txt`, or links to a blocked site | refused |
| image scoring 70% or more for porn or gore | refused, never written to disk |
| image from a Tor, VPN, datacentre or known spam address | refused |
| image matching one an admin blocked | refused, also if resized, recompressed, rotated or mirrored |
| text that is very short, repeated or gibberish | refused (`effort.go`) |
| other image | waits for approval, until 3 images from that address and browser have been approved (still held if the model scores it 20% or more) |
| other text and links | live, locked after 3 reports from different networks until reviewed (10 an hour at most) |

A locked post is hidden from everyone, images included, and is never cleaned up or changed. Staff can lock any post, which
also bans the poster and blocks the image.

Edit `config/*.txt` to tune the lists. `ZATO_REFUSE_PERCENT` changes the image threshold, `ZATO_MAX_DISK_MB` the storage cap (5000).

The image model does not detect child abuse material. Images from trusted posters
skip approval. Blocking an image or banning its poster removes that trust. Set `ZATO_APPROVE=1` to hold links and LDNOOBW words too.

The board keeps 100 threads of up to 250 replies. A new thread past that deletes the least recently bumped one.

## Deploying behind Cloudflare Tunnel

1. Add zato.love to Cloudflare and change the nameservers at Porkbun.
2. Run `deploy/deploy.sh root@SERVER`, and add the key it prints as a read-only deploy key on GitHub. The first run stops before starting the board, because there is no admin password yet.
3. Set the password on the server, then run `deploy/deploy.sh` again:

       ssh -t root@SERVER runuser -u zato -- env ZATO_DATA=/var/lib/zato /opt/zato/release/bin/zato set-password

4. Check it privately: `ssh -L 3004:127.0.0.1:3004 root@SERVER`, then open http://127.0.0.1:3004.
5. Put the tunnel token in `/etc/zato/tunnel-token` (mode 600), give the tunnel the public hostname
   `zato.love` -> `http://127.0.0.1:3003`, and run `deploy/deploy.sh` once more to go live.
6. In Cloudflare: Browser Cache TTL "Respect Existing Headers", and a rate limit on `/post`, `/captcha/` and `/staff/login`.
7. Never also serve the board through Caddy or an open port: visitors could then fake `CF-Connecting-IP`.
8. Post from two networks and check that they get different bans.

Then turn on two-factor login, and restart the board:

    ssh -t root@SERVER runuser -u zato -- env ZATO_DATA=/var/lib/zato /opt/zato/release/bin/zato set-2fa
    ssh root@SERVER systemctl restart zato

Lost the phone? Run the same two commands again.

### Automatic deploys

Pushing to `main` runs the tests on GitHub. If they pass, that commit becomes the `deploy` branch. The server checks that
branch every two minutes with a read-only key, builds it, and goes back to the previous version if the new one won't start.
GitHub has no access to the server. Changes to the systemd units or `deploy/update.sh` still need `deploy/deploy.sh`.

    ssh root@SERVER journalctl -u zato-update -n 30     # what happened

Blocklists refresh daily at about 05:00 UTC, which restarts the board. To take it offline: `systemctl stop zato-tunnel`.
Back up `/var/lib/zato`.

On the server, the key below is `/var/lib/zato/secret.key`.

`data/secret.key` generates every tripcode and IP hash. Back it up privately: if it is lost, all tripcodes change,
and if it leaks, they can be cracked.

## Third-party data

- Image model: OwenElliott/image-safety-classifier-s (MIT)
- Domain lists: hagezi/dns-blocklists (GPL-3.0)
- Word list: LDNOOBW (CC BY 4.0)
- Address lists: Tor Project, X4BNet/lists_vpn, StopForumSpam
