#!/usr/bin/env bash
# Downloads the image model (pinned by hash) and the current blocklists.
set -euo pipefail
cd "${ZATO_ROOT:-$(dirname "$0")}" # the server sets ZATO_ROOT and gets its model from the package
mkdir -p model lists
sum=fef443ed68ae25ed693b6fef9e456071692ed3963cff4168acb39c3de6f017e7
if [ -z "${ZATO_ROOT:-}" ] && ! echo "$sum  model/model.onnx" | sha256sum -c --status 2>/dev/null; then
  curl -fsSL -m 120 -o model/model.onnx.tmp https://huggingface.co/OwenElliott/image-safety-classifier-s/resolve/68667681a0a99593d9d1abcc70d83b6a400e6406/onnx/image-safety-classifier-s.onnx
  echo "$sum  model/model.onnx.tmp" | sha256sum -c --quiet
  mv model/model.onnx.tmp model/model.onnx
fi
get() { # name min-lines url
  curl -fsSL -m 120 -o "lists/$1.tmp" "$3"
  [ "$(wc -l < "lists/$1.tmp")" -ge "$2" ] || { echo "$1 looks truncated, keeping the old one" >&2; return 1; }
  mv "lists/$1.tmp" "lists/$1"
}
h=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard
get threats.txt 50000 "$h/tif.medium-onlydomains.txt"
get nsfw.txt 50000 "$h/nsfw-onlydomains.txt"
get shorteners.txt 1000 "$h/urlshortener-onlydomains.txt"
get words.txt 100 https://raw.githubusercontent.com/LDNOOBW/List-of-Dirty-Naughty-Obscene-and-Otherwise-Bad-Words/master/en
# Addresses that may not post images. StopForumSpam limits downloads, so reuse recent copies.
fresh() { [ -n "$(find "lists/$1" -mmin -720 2>/dev/null)" ]; }
fresh ip-tor.txt || get ip-tor.txt 200 https://check.torproject.org/torbulkexitlist
x=https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output
fresh ip-vpn.txt || get ip-vpn.txt 1000 $x/vpn/ipv4.txt
fresh ip-datacenter.txt || get ip-datacenter.txt 5000 $x/datacenter/ipv4.txt
getgz() {
  curl -fsSL -m 120 "$3" | gunzip > "lists/$1.tmp"
  [ "$(wc -l < "lists/$1.tmp")" -ge "$2" ] || { echo "$1 looks truncated, keeping the old one" >&2; return 1; }
  mv "lists/$1.tmp" "lists/$1"
}
fresh ip-spam4.txt || getgz ip-spam4.txt 1000 https://www.stopforumspam.com/downloads/listed_ip_7.gz
fresh ip-spam6.txt || getgz ip-spam6.txt 100 https://www.stopforumspam.com/downloads/listed_ip_7_ipv6.gz
echo "model and blocklists ready"
