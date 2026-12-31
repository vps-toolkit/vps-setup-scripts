#!/usr/bin/env bash
# Peakveil Lab • AmneziaWG 2.0. Requires a direct root SSH session on a dedicated VPS.
# The upstream installer is downloaded on the VPS and verified before execution.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
fail() { printf '%s\n' "$2" >&2; exit "$1"; }
(( $# == 0 )) || fail 2 'Run over SSH without arguments.'
(( EUID == 0 )) || fail 3 'Root required.'
for cmd in python3 systemctl flock ip iptables dpkg apt-get sha256sum; do
    command -v "$cmd" >/dev/null || fail 4 "Missing dependency: $cmd"
done
[[ -d /run/systemd/system ]] || fail 4 'A running systemd is required.'
read -r peer peer_port endpoint port extra <<< "${SSH_CONNECTION-}"
[[ -n $endpoint && -z $extra ]] || fail 2 'Direct SSH over public IPv4 required.'
python3 -I - "$endpoint" "$port" <<'VALIDATE'
import ipaddress, json, platform, shlex, subprocess, sys
from pathlib import Path
if platform.machine() not in ("x86_64", "aarch64"):
    sys.exit("Unsupported architecture.")
release = {}
for line in Path("/etc/os-release").read_text().splitlines():
    key, _, value = line.partition("=")
    if key in ("ID", "VERSION_ID"):
        release[key] = shlex.split(value)[0]
if release.get("ID") != "ubuntu" and not (release.get("ID") == "debian" and release.get("VERSION_ID") in ("12", "13")):
    sys.exit("Ubuntu or Debian 12/13 required.")
try:
    ip = ipaddress.IPv4Address(sys.argv[1])
    if not 0 < int(sys.argv[2]) < 65536:
        raise ValueError()
except ValueError:
    sys.exit("Invalid SSH address or port.")
if not ip.is_global or ip.is_multicast or ip.is_reserved:
    sys.exit("A directly assigned public IPv4 is required.")
interfaces = json.loads(subprocess.check_output(["ip", "-j", "-4", "address", "show"]))
if not any(addr.get("local") == str(ip) for link in interfaces for addr in link.get("addr_info", [])):
    sys.exit("Endpoint is not a local interface address.")
VALIDATE

[[ ! -L /run/peakveil-scripts.lock ]] || fail 5 'Unsafe lock.'
exec 8>>/run/peakveil-scripts.lock
flock -xn 8 || fail 5 'Another installation is running.'

state=/root/.peakveil-awg-pending
profile=/root/awg/clients/my_laptop.conf
if [[ -f $profile && ! -L $profile && -s $profile ]] && systemctl is-active --quiet awg-quick@awg0; then
    grep -Eq "^Endpoint[[:space:]]*=[[:space:]]*${endpoint//./\\.}:51820[[:space:]]*$" "$profile" ||
        fail 6 'Existing profile uses a different endpoint. Check it manually.'
    echo 'Already installed. Use Find profiles on the server.'
    exit 0
fi
if ip link show dev awg0 >/dev/null 2>&1 || systemctl is-active --quiet awg-quick@awg0 ||
   [[ -e /etc/amnezia/amneziawg/awg0.conf || -L /etc/amnezia/amneziawg/awg0.conf || -e $profile || -L $profile ]]; then
    fail 6 'Existing installation detected. Refusing to overwrite it.'
fi
boot=$(< /proc/sys/kernel/random/boot_id)
[[ -n $boot ]] || fail 4 'Unavailable boot ID.'
if [[ -e $state || -L $state ]]; then
    [[ -f $state && ! -L $state && $(stat -c '%u %a' "$state") == '0 600' ]] || fail 6 'Invalid state file.'
    read -r previous old_endpoint step < "$state"
    [[ $old_endpoint == "$endpoint" && ( $step == 2 || $step == 3 ) &&
       -f /root/awg/setup_state && ! -L /root/awg/setup_state && $(< /root/awg/setup_state) == "$step" ]] ||
        fail 6 'State changed. Review the existing installation.'
    [[ $previous != "$boot" ]] || fail 75 'Reboot the VPS before continuing.'
elif [[ -e /root/awg || -L /root/awg || -e /etc/amneziawg-installer.dir || -L /etc/amneziawg-installer.dir ]]; then
    fail 6 'Existing files detected. Review the server before installing.'
fi

echo 'Verifying bivlked/amneziawg-installer 6.8.0'
work=$(mktemp -d /root/.peakveil-setup.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
url=https://raw.githubusercontent.com/bivlked/amneziawg-installer/2a60c63157128deb9e9674ddc83b07087a8559a7/install_amneziawg.sh
sum=0f417938346894ac7fa586babc4afa2cc857af2c3a4f8d4cbcb9b74f80202972
python3 -I - "$url" "$work/install_amneziawg.sh" <<'DOWNLOAD'
import sys, urllib.request
class Strict(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None
with urllib.request.build_opener(Strict).open(sys.argv[1], timeout=60) as response:
    if response.status != 200 or response.url != sys.argv[1]:
        raise SystemExit(1)
    data = response.read((2 << 20) + 1)
    if not 0 < len(data) <= (2 << 20):
        raise SystemExit(1)
    with open(sys.argv[2], "xb") as out:
        out.write(data)
DOWNLOAD
printf '%s  %s\n' "$sum" "$work/install_amneziawg.sh" | sha256sum --check --status ||
    fail 9 'Installer checksum mismatch. No upstream code was executed.'
echo 'Installing AmneziaWG. The upstream log stays on the server.'
rc=0
cd /root
env -i HOME=/root PATH="$PATH" LANG=C.UTF-8 TERM=dumb DEBIAN_FRONTEND=noninteractive \
    /bin/bash "$work/install_amneziawg.sh" --yes --no-reboot --no-prebuilt --no-tweaks --no-color \
    --protocol=2.0 "--endpoint=$endpoint" --port=51820 --allow-ipv6 --route-all --clients-subdir --isolation=on \
    </dev/null >/dev/null 2>&1 || rc=$?
if (( rc == 75 )); then
    step=$(< /root/awg/setup_state)
    [[ $step == 2 || $step == 3 ]] || fail 6 'Unexpected installer state.'
    printf '%s %s %s\n' "$boot" "$endpoint" "$step" > "$work/pending"
    chmod 600 "$work/pending"
    mv -Tf -- "$work/pending" "$state"
    fail 75 'Reboot the VPS, then run this same script again.'
fi
(( rc == 0 )) || fail "$rc" 'Installer failed. Inspect /root/awg/install_amneziawg.log privately.'
[[ -s $profile && ! -L $profile ]] && systemctl is-active --quiet awg-quick@awg0 ||
    fail 6 'Service or profile missing. Check the VPS before retrying.'
rm -f -- "$state"
echo 'AmneziaWG installed. Verify the firewall and find the profile on your VPS.'
