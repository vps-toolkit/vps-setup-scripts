#!/usr/bin/env bash
# Peakveil Lab • WireGuard UDP + WSS + Xray VLESS. Run over SSH on a dedicated Linux VPS.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
exec 2>/dev/null

# Resolve the local address of this SSH session. No IP lookup service.
automatic=0
if (( $# == 0 )); then
    automatic=1
    read -r peer peer_port server server_port extra <<< "${SSH_CONNECTION-}"
    [[ -n $server && -n $server_port && -z $extra ]] || { echo "ERROR: SSH session required"; exit 2; }
    case $(uname -m) in
        aarch64) arch=arm64; expected=c2bd7a6e098d72c6577fab844b907c9706fd65742248ca75a2cf87fa6c21d819 ;;
        x86_64) arch=amd64; expected=f3462f34f7beba8ef12a3332e2ad1246156885d94c442d550420f3cac3359126 ;;
        *) echo "ERROR: unsupported architecture"; exit 4 ;;
    esac
    (( EUID == 0 )) || { echo 'ERROR: root required'; exit 3; }
    [[ ! -L /run/peakveil-scripts.lock ]] || exit 5
    exec 8>>/run/peakveil-scripts.lock
    flock -xn 8 || { echo 'Another installation is running'; exit 5; }
    set -- install "$server" "$expected" "$server_port"
elif [[ $1 != check ]]; then
    echo "Usage: run without arguments over SSH, or check PUBLIC_IPV4"
    exit 2
fi
# End of entry point
mode=${1-}
endpoint=${2-}
digest=${3-}
ssh_port=${4-}
failure=4
success=0
work=
previous_forward=
firewall_started=0
systemd_started=0
started_units=()
owned_files=()
owned_dirs=()
ufw_rules=()
legacy_wireguard=wg-quick@pvlab.service
direct_wireguard=pvlab-wireguard.service
profiles=(wg wss vless)
config=/etc/peakveil-lab
lib=/usr/local/lib/peakveil-lab
clients=/root/peakveil/clients
wg_config=/etc/wireguard/pvlab.conf
forward_config=/etc/sysctl.d/90-peakveil-lab.conf
lock=/run/peakveil-lab-install.lock

finish() {
    trap - EXIT HUP INT TERM
    set +eu
    if (( ! success )); then
        if (( systemd_started )); then
            local unit
            for unit in "${started_units[@]}"; do
                systemctl stop "$unit" >/dev/null
                systemctl disable "$unit" >/dev/null
            done
        fi
        local port
        for port in "${ufw_rules[@]}"; do
            ufw --force delete allow in on "$uplink" to "$endpoint" port "${port%/*}" proto "${port#*/}" >/dev/null
        done
        if (( firewall_started )); then
            "$lib/firewall" down "$uplink"
        fi
        local path
        for path in "${owned_files[@]}"; do rm -f -- "$path"; done
        for path in "${owned_dirs[@]}"; do rmdir -- "$path"; done
        if (( systemd_started )); then systemctl daemon-reload >/dev/null; fi
        if [[ $previous_forward == 0 ]] && [[ $(< /proc/sys/net/ipv4/ip_forward) == 1 ]]; then
            sysctl -qw net.ipv4.ip_forward=0
        fi
        printf 'ERROR:%s\n' "$failure"
    fi
    if [[ -n $work ]]; then rm -rf -- "$work"; fi
    if (( success )) || [[ $mode == check ]]; then exit 0; fi
    exit "$failure"
}

trap finish EXIT
trap 'exit 1' HUP INT TERM
reject() { failure=$1; exit "$1"; }
complete() { success=1; printf '%s\n' "$1"; exit 0; }
present() { [[ -e $1 || -L $1 ]]; }

[[ $mode == check && $# == 2 || $mode == install && $# == 4 && $digest =~ ^[0-9a-f]{64}$ ]] || reject 2
if [[ $mode == install ]]; then
    [[ $ssh_port =~ ^[1-9][0-9]{0,4}$ ]] && (( ssh_port <= 65535 )) || reject 2
fi
(( EUID == 0 )) || reject 3
for program in python3 systemctl ip ss flock dpkg apt-get uname; do
    command -v "$program" >/dev/null || reject 4
done
python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' || reject 17

python3 -I - "$endpoint" <<'PY' || reject 2
import ipaddress
import sys
address = ipaddress.IPv4Address(sys.argv[1])
extra = ("192.0.0.0/24", "192.88.99.0/24")
if (not address.is_global or address.is_multicast or address.is_reserved
        or any(address in ipaddress.IPv4Network(item) for item in extra)):
    sys.exit(1)
PY

release=$(python3 -I - <<'PY'
from pathlib import Path
import re
import shlex
import sys

source = Path("/etc/os-release")
if not source.exists():
    source = Path("/usr/lib/os-release")
fields = {}
for line in source.read_text().splitlines():
    key, sep, value = line.partition("=")
    if sep and key in ("ID", "VERSION_ID"):
        tokens = shlex.split(value)
        if key in fields or len(tokens) != 1:
            sys.exit(1)
        fields[key] = tokens[0]
release = fields.get("ID"), fields.get("VERSION_ID")
distribution, version = release
if release not in {("debian", "12"), ("debian", "13")} and not (
    distribution == "ubuntu" and version is not None and re.fullmatch(r"[0-9]{2}\.(?:0[1-9]|1[0-2])", version)
):
    sys.exit(1)
print(" ".join(release))
PY
) || reject 4
read -r distribution release_version <<< "$release"
wireguard_unit=$legacy_wireguard
if [[ $distribution == ubuntu ]] && (( 10#${release_version%%.*} >= 26 )); then
    wireguard_unit=$direct_wireguard
fi
units=("$wireguard_unit" pvlab-xray.service pvlab-relay.service)

case $(uname -m) in
    x86_64)
        xray_asset=Xray-linux-64.zip
        xray_sha=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e
        ;;
    aarch64)
        xray_asset=Xray-linux-arm64-v8a.zip
        xray_sha=8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6
        ;;
    *) reject 4 ;;
esac
systemd_version=$(systemctl show --property=Version --value) || reject 4
[[ -d /run/systemd/system ]] || reject 4
# The oldest tested system manager with per-service LoadCredential is 249.
systemd_version=${systemd_version%%[!0-9]*}
[[ $systemd_version =~ ^[0-9]{1,6}$ ]] && (( 10#$systemd_version >= 249 )) || reject 16

failure=5
if [[ $mode == install ]]; then
    # /run is writable only by root. Open without truncation and keep the lock
    # file in place, so every installer contends for the same inode.
    [[ ! -L $lock ]]
    exec 9>>"$lock"
    flock -xn 9
elif present "$lock"; then
    [[ -f $lock && ! -L $lock ]]
    exec 9<"$lock"
    flock -sn 9
fi

protected_dir() {
    local metadata
    [[ -d $1 && ! -L $1 ]] || return 1
    metadata=$(stat -c '%u %a' -- "$1") || return 1
    [[ ${metadata% *} == 0 ]] && (( (8#${metadata#* } & 0022) == 0 ))
}

failure=6
for parent in /root /root/peakveil "$clients" /etc /etc/systemd/system /etc/sysctl.d /etc/wireguard /usr/local /usr/local/lib; do
    if present "$parent"; then protected_dir "$parent"; fi
done

installed=1
for profile in "${profiles[@]}"; do
    path=$clients/$profile.conf
    if [[ ! -f $path || -L $path || $(stat -c '%u %a %s' -- "$path") != '0 600 '* ]]; then
        installed=0
        continue
    fi
    size=$(stat -c %s -- "$path")
    port=443
    [[ $profile != vless ]] || port=80
    if (( size == 0 || size > 16384 )) || ! grep -Fxq "Endpoint = $endpoint:$port" "$path"; then installed=0; fi
done
if (( installed )) && systemctl is-active --quiet pvlab-relay.service &&
    systemctl is-active --quiet pvlab-xray.service; then
    if systemctl is-active --quiet "$legacy_wireguard"; then
        if systemctl is-active --quiet "$direct_wireguard"; then reject 6; fi
        complete INSTALLED
    fi
    if systemctl is-active --quiet "$direct_wireguard"; then complete INSTALLED; fi
fi

for path in "$config" "$lib" "$wg_config" "$forward_config" "${profiles[@]/%/.conf}"; do
    case $path in
        /*) ;;
        *) path=$clients/$path ;;
    esac
    if present "$path"; then reject 6; fi
done

for unit in "$legacy_wireguard" "$direct_wireguard" pvlab-xray.service pvlab-relay.service; do
    for unit_dir in /etc/systemd/system /run/systemd/system; do
        if present "$unit_dir/$unit" ||
            present "$unit_dir/$unit.d" ||
            present "$unit_dir/multi-user.target.wants/$unit"; then
            reject 6
        fi
    done
    if systemctl is-active --quiet "$unit" || systemctl is-enabled --quiet "$unit"; then
        reject 6
    fi
    load=$(systemctl show --property=LoadState --value "$unit" || :)
    [[ $load == not-found || $unit == wg-quick@pvlab.service && $load == loaded ]] || reject 6
    if [[ $load == loaded ]]; then
        fragment=$(systemctl show --property=FragmentPath --value "$unit")
        dropins=$(systemctl show --property=DropInPaths --value "$unit")
        [[ $fragment == /usr/lib/systemd/system/wg-quick@.service ||
            $fragment == /lib/systemd/system/wg-quick@.service ]]
        [[ -z $dropins ]]
    fi
done
if ip link show dev pvlab >/dev/null; then reject 6; fi

failure=7
tcp_ports=$(ss -H -ltn '( sport = :80 or sport = :443 or sport = :31833 )')
udp_ports=$(ss -H -aun 'sport = :443')
[[ -z $tcp_ports && -z $udp_ports ]] || reject 7

failure=8
uplink=$(python3 -I - "$endpoint" <<'PY'
import ipaddress
import json
import re
import subprocess
import sys

def ip(*args):
    return json.loads(subprocess.check_output(["ip", "-j", "-4", *args]))

subnet = ipaddress.IPv4Network("10.73.74.0/24")
for route in ip("route", "show", "table", "all"):
    dest = route.get("dst", "default")
    if dest != "default":
        network = ipaddress.IPv4Network(dest, strict=False)
        if network.prefixlen and network.overlaps(subnet):
            sys.exit(1)
addresses = [address for link in ip("address", "show") for address in link.get("addr_info", [])]
for address in addresses:
    network = ipaddress.IPv4Network(f"{address['local']}/{address['prefixlen']}", strict=False)
    if network.overlaps(subnet):
        sys.exit(1)
# The relay binds to the supplied IP. Linux can also explicitly allow binding a nonlocal IP.
if all(address["local"] != sys.argv[1] for address in addresses):
    with open("/proc/sys/net/ipv4/ip_nonlocal_bind") as setting:
        if setting.read().strip() != "1":
            sys.exit(1)
# Use the actual IPv4 output interface, and insist on a usable default route.
defaults = ip("route", "show", "default")
if not defaults:
    sys.exit(1)
device = ip("route", "get", "1.1.1.1")[0]["dev"]
if not any(route.get("dev") == device for route in defaults):
    sys.exit(1)
if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", device) or device in ("lo", "pvlab"):
    sys.exit(1)
print(device)
PY
)
if [[ $mode == check ]]; then complete READY; fi

failure=9
work=$(mktemp -d /run/peakveil-lab.XXXXXXXX)
# Log only stage names and line numbers. Values and command output never enter the journal.
journal=
if [[ ${BASH_SOURCE[0]} =~ ^/run/peakveil-scenario-[0-9a-f-]{36}/data/script$ ]]; then
    journal=${BASH_SOURCE[0]%/*}/journal
    (set -o noclobber; : > "$journal")
fi
event() {
    if [[ -n $journal ]]; then printf '%s\n' "$1" >> "$journal"; fi
}
record() {
    event "+${BASH_LINENO[0]}"
    "$@" || return $?
    event "=${BASH_LINENO[0]}"
}
stage_path=/run/pvlab-$digest.stage
if present "$stage_path"; then [[ -f $stage_path && ! -L $stage_path && -O $stage_path ]]; fi
stage() {
    event "$1"
    if (( automatic )); then printf 'Stage: %s\n' "$1"; fi
    printf '%s\n' "$1" > "$work/stage"
    mv -Tf -- "$work/stage" "$stage_path"
}

archive="/run/pvlab-$digest.tgz"
if (( automatic )); then
    archive="$work/relay.tgz"
    printf 'Verifying relay package for %s\n' "$arch"
    url="https://raw.githubusercontent.com/RomanAVolodin/peakveil-vps-scripts/96e63e38fca64aa31079c93d30fa78cf639463fd/dist/relay-$arch.tgz"
    python3 -I - "$url" "$archive" <<'DOWNLOAD'
import sys, urllib.request
class Strict(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None
with urllib.request.build_opener(Strict).open(sys.argv[1], timeout=60) as response:
    if response.status != 200 or response.url != sys.argv[1]:
        raise SystemExit(1)
    data = response.read((8 << 20) + 1)
    if not 0 < len(data) <= (8 << 20):
        raise SystemExit(1)
    with open(sys.argv[2], "xb") as out:
        out.write(data)
DOWNLOAD
fi
python3 -I - "$archive" "$digest" "$work" <<'PY'
import hashlib
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile

path, digest, output = sys.argv[1:]
limits = {"relay-linux": 64 << 20, "pvlab-relay.service.in": 65536,
          "pvlab-xray.service": 65536, "xray.json.in": 65536}
with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
    info = os.fstat(source.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        sys.exit(1)
    if not 0 < info.st_size <= 64 << 20:
        sys.exit(1)
    checksum = hashlib.sha256()
    for block in iter(lambda: source.read(1024 * 1024), b""):
        checksum.update(block)
    if checksum.hexdigest() != digest:
        sys.exit(1)
    source.seek(0)
    with tarfile.open(fileobj=source, mode="r|gz") as archive:
        remaining = dict(limits)
        for member in archive:
            limit = remaining.pop(member.name, 0)
            if not member.isreg() or not 0 < member.size <= limit:
                sys.exit(1)
            with archive.extractfile(member) as content, (Path(output) / member.name).open("xb") as target:
                shutil.copyfileobj(content, target)
        if remaining:
            sys.exit(1)
PY

failure=10
stage packages
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
record apt-get -q -y -o Acquire::Retries=3 -o DPkg::Lock::Timeout=60 update >/dev/null
record apt-get -q -y -o Acquire::Retries=3 -o DPkg::Lock::Timeout=60 --no-install-recommends --no-upgrade --no-remove install wireguard-tools ca-certificates curl unzip openssl iptables >/dev/null

failure=11
stage download
record curl --disable --fail --silent --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 --output "$work/xray.zip"     "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/$xray_asset"
printf '%s  %s\n' "$xray_sha" "$work/xray.zip" | sha256sum --check --status
record unzip -p "$work/xray.zip" xray > "$work/xray"
sed "s/192\.0\.2\.1/$endpoint/g" "$work/pvlab-relay.service.in" > "$work/pvlab-relay.service"
if [[ $wireguard_unit == "$direct_wireguard" ]]; then
    for service in pvlab-relay.service pvlab-xray.service; do
        sed "s/wg-quick@pvlab\.service/$direct_wireguard/g" "$work/$service" > "$work/$service.tmp"
        mv -- "$work/$service.tmp" "$work/$service"
    done
fi

# systemd 249 provides LoadCredential but cannot expand %d in WorkingDirectory.
# Its system units use a private credentials directory named after the full unit.
if (( 10#$systemd_version == 249 )); then
    for service in pvlab-relay.service pvlab-xray.service; do
        sed 's|%d|/run/credentials/%n|g' "$work/$service" > "$work/$service.tmp"
        mv -- "$work/$service.tmp" "$work/$service"
    done
fi

failure=12
stage keys
record openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 3650 -subj '/CN=Peakveil Lab CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$work/ca.key" -out "$work/ca.crt"
for role in server client; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes         -subj "/CN=Peakveil Lab $role" -keyout "$work/$role.key" -out "$work/$role.csr"
    {
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%sAuth\n' "$role"
        if [[ $role == server ]]; then printf 'subjectAltName=IP:%s\n' "$endpoint"; fi
    } > "$work/$role.ext"
    openssl x509 -req -in "$work/$role.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key"         -CAcreateserial -days 825 -sha256 -extfile "$work/$role.ext" -out "$work/$role.crt"
done
vless_id=$(python3 -c 'from uuid import uuid4; print(uuid4())')
printf '%s\n' "$vless_id" > "$work/vless.id"
sed "s/LAB_UUID/$vless_id/g" "$work/xray.json.in" > "$work/xray.json"

for role in server "${profiles[@]}"; do
    record wg genkey > "$work/$role.wg"
    record wg pubkey < "$work/$role.wg" > "$work/$role.pub"
done

{
    printf '[Interface]\nPrivateKey = %s\nListenPort = 443\n' "$(< "$work/server.wg")"
    if [[ $wireguard_unit == "$legacy_wireguard" ]]; then
        printf 'Address = 10.73.74.1/24\nPostUp = %s/firewall up %s\nPreDown = %s/firewall down %s\n' "$lib" "$uplink" "$lib" "$uplink"
    fi
    for index in "${!profiles[@]}"; do
        printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.73.74.%s/32\n' \
            "$(< "$work/${profiles[index]}.pub")" "$(( index + 2 ))"
    done
} > "$work/pvlab.conf"

ca_der=$(openssl x509 -in "$work/ca.crt" -outform DER | openssl base64 -A)
client_der=$(openssl x509 -in "$work/client.crt" -outform DER | openssl base64 -A)
key_der=$(openssl pkcs8 -topk8 -nocrypt -in "$work/client.key" -outform DER | openssl base64 -A)
for index in "${!profiles[@]}"; do
    profile=${profiles[index]}
    port=443
    [[ $profile != vless ]] || port=80
    {
        printf '[Interface]\nPrivateKey = %s\nAddress = 10.73.74.%s/32\nDNS = 1.1.1.1\nMTU = 1280\n' \
            "$(< "$work/$profile.wg")" "$(( index + 2 ))"
        if [[ $profile != wg ]]; then
            printf 'PeakveilTransport = %s\n' "$profile"
            printf 'PeakveilCA = %s\nPeakveilCert = %s\nPeakveilKey = %s\n' "$ca_der" "$client_der" "$key_der"
        fi
        if [[ $profile == vless ]]; then printf 'PeakveilUUID = %s\n' "$vless_id"; fi
        printf '\n[Peer]\nPublicKey = %s\nEndpoint = %s:%s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n' \
            "$(< "$work/server.pub")" "$endpoint" "$port"
    } > "$work/$profile.conf"
done

failure=13
stage network
for chain in 'filter PVLAB_INPUT' 'filter PVLAB_FORWARD' 'nat PVLAB_SNAT'; do
    read -r table name <<< "$chain"
    if iptables -w 5 -t "$table" -S "$name" >/dev/null; then reject 6; fi
done

make_dir() {
    if ! present "$1"; then
        if [[ $1 == /usr/local/lib ]]; then mkdir -m 755 -- "$1"; else mkdir -- "$1"; fi
        owned_dirs=("$1" "${owned_dirs[@]}")
    else
        protected_dir "$1"
    fi
}
publish() {
    local source=$1 target=$2 permissions=$3
    # Reserve the pathname with O_EXCL before recording rollback ownership.
    (set -o noclobber; : > "$target")
    owned_files+=("$target")
    cat -- "$source" > "$target"
    chmod "$permissions" -- "$target"
}

for parent in /usr/local/lib "$lib" "$config" /etc/wireguard; do make_dir "$parent"; done
publish "$work/relay-linux" "$lib/relay-linux" 700
publish "$work/xray" "$lib/xray" 700
# DynamicUser services must be able to traverse and execute the binary directory.
chmod 755 "$lib" "$lib/relay-linux" "$lib/xray"
for file in ca.crt server.crt server.key client.crt vless.id xray.json; do
    publish "$work/$file" "$config/$file" 600
done
"$lib/xray" run -test -config "$config/xray.json" >/dev/null || reject 11

sed -e "s/@ENDPOINT@/$endpoint/g" -e "s/@SSH_PORT@/$ssh_port/g" > "$work/firewall" <<'FIREWALL'
#!/usr/bin/env bash
set -euo pipefail
operation=$1
uplink=$2
subnet=10.73.74.0/24
ipt() { iptables -w 5 "$@"; }
remove_rules() {
    ipt -D INPUT -i pvlab -j PVLAB_INPUT || :
    ipt -D FORWARD -i pvlab -j PVLAB_FORWARD || :
    ipt -D FORWARD -o pvlab -j PVLAB_FORWARD || :
    ipt -t nat -D POSTROUTING -s "$subnet" -o "$uplink" -j PVLAB_SNAT || :
    ipt -F PVLAB_INPUT && ipt -X PVLAB_INPUT || :
    ipt -F PVLAB_FORWARD && ipt -X PVLAB_FORWARD || :
    ipt -t nat -F PVLAB_SNAT && ipt -t nat -X PVLAB_SNAT || :
}
if [[ $operation == down ]]; then
    remove_rules 2>/dev/null
    exit 0
fi
[[ $operation == up ]]
# Create all dedicated chains before attaching them to existing firewall chains.
ipt -N PVLAB_INPUT
have_forward=0
have_nat=0
rollback() {
    trap - EXIT
    set +e
    ipt -D INPUT -i pvlab -j PVLAB_INPUT
    ipt -F PVLAB_INPUT
    ipt -X PVLAB_INPUT
    if (( have_forward )); then
        ipt -D FORWARD -i pvlab -j PVLAB_FORWARD
        ipt -D FORWARD -o pvlab -j PVLAB_FORWARD
        ipt -F PVLAB_FORWARD
        ipt -X PVLAB_FORWARD
    fi
    if (( have_nat )); then
        ipt -t nat -D POSTROUTING -s "$subnet" -o "$uplink" -j PVLAB_SNAT
        ipt -t nat -F PVLAB_SNAT
        ipt -t nat -X PVLAB_SNAT
    fi
}
trap 'rollback 2>/dev/null' EXIT
ipt -N PVLAB_FORWARD
have_forward=1
ipt -t nat -N PVLAB_SNAT
have_nat=1
ipt -A PVLAB_INPUT -i pvlab -s 10.73.74.2/32 -d @ENDPOINT@/32 -p tcp --dport @SSH_PORT@ -j ACCEPT
ipt -A PVLAB_INPUT -i pvlab -s 10.73.74.3/32 -d @ENDPOINT@/32 -p tcp --dport @SSH_PORT@ -j ACCEPT
ipt -A PVLAB_INPUT -i pvlab -s 10.73.74.4/32 -d @ENDPOINT@/32 -p tcp --dport @SSH_PORT@ -j ACCEPT
ipt -A PVLAB_INPUT -j DROP
# Exclude link-local, private, shared, loopback and special-use destinations.
for network in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 168.63.129.16/32 224.0.0.0/3; do
    ipt -A PVLAB_FORWARD -i pvlab -d "$network" -j DROP
done
ipt -A PVLAB_FORWARD -i pvlab -s "$subnet" -o "$uplink" -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
ipt -A PVLAB_FORWARD -i "$uplink" -o pvlab -d "$subnet" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ipt -A PVLAB_FORWARD -j DROP
ipt -t nat -A PVLAB_SNAT -j MASQUERADE
ipt -I INPUT -i pvlab -j PVLAB_INPUT
ipt -I FORWARD -i pvlab -j PVLAB_FORWARD
ipt -I FORWARD -o pvlab -j PVLAB_FORWARD
ipt -t nat -I POSTROUTING -s "$subnet" -o "$uplink" -j PVLAB_SNAT
trap - EXIT
FIREWALL
publish "$work/firewall" "$lib/firewall" 700
publish "$work/pvlab.conf" "$wg_config" 600

if [[ $(< /proc/sys/net/ipv4/ip_forward) == 0 ]]; then
    previous_forward=0
    printf 'net.ipv4.ip_forward = 1\n' > "$work/forward.conf"
    publish "$work/forward.conf" "$forward_config" 644
    record sysctl -qw net.ipv4.ip_forward=1
fi

if command -v ufw >/dev/null; then
    ufw_status=$(ufw status)
    if [[ $ufw_status == 'Status: active'* ]]; then
        for port in 443/udp 443/tcp 80/tcp; do
            result=$(ufw allow in on "$uplink" to "$endpoint" port "${port%/*}" proto "${port#*/}")
            if [[ $result == 'Rule added' ]]; then
                ufw_rules+=("$port")
            elif [[ $result != 'Skipping adding existing rule' ]]; then
                reject 13
            fi
        done
    fi
fi

failure=14
stage services
if [[ $wireguard_unit == "$direct_wireguard" ]]; then
    # Ubuntu 26.04 confines ip started by wg-quick, denying a privileged WireGuard port.
    cat > "$work/wireguard" <<'WIREGUARD'
#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
uplink=$2
runtime=/run/pvlab-wireguard
index_file=/sys/class/net/pvlab/ifindex
firewall=/usr/local/lib/peakveil-lab/firewall
interface_index=
created=0
firewall_owned=0
cleanup() {
    local current_index
    if (( created )) && [[ -e $index_file ]]; then
        read -r current_index < "$index_file" || return 1
        if [[ -z $interface_index || $current_index == "$interface_index" ]]; then
            ip link delete dev pvlab || return 1
        fi
    fi
    if (( firewall_owned )); then "$firewall" down "$uplink" || return 1; fi
    rm -f -- "$runtime/ifindex" "$runtime/firewall"
}
case $1 in
    up)
        trap cleanup EXIT
        trap 'exit 1' HUP INT TERM
        ip link add dev pvlab type wireguard
        created=1
        read -r interface_index < "$index_file"
        printf '%s\n' "$interface_index" > "$runtime/ifindex"
        wg setconf pvlab /etc/wireguard/pvlab.conf
        ip -4 address add 10.73.74.1/24 dev pvlab
        "$firewall" up "$uplink"
        firewall_owned=1
        : > "$runtime/firewall"
        ip link set mtu 1420 up dev pvlab
        trap - EXIT HUP INT TERM
        ;;
    down)
        if [[ -f $runtime/ifindex ]]; then
            read -r interface_index < "$runtime/ifindex"
            [[ $interface_index =~ ^[1-9][0-9]*$ ]]
            created=1
        fi
        if [[ -f $runtime/firewall ]]; then firewall_owned=1; fi
        cleanup
        ;;
    *) exit 1 ;;
esac
WIREGUARD
    cat > "$work/$direct_wireguard" <<UNIT
[Unit]
Description=Peakveil Lab WireGuard
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
RuntimeDirectory=pvlab-wireguard
RuntimeDirectoryMode=0700
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
ExecStart=$lib/wireguard up $uplink
ExecStop=$lib/wireguard down $uplink

[Install]
WantedBy=multi-user.target
UNIT
    publish "$work/wireguard" "$lib/wireguard" 700
    publish "$work/$direct_wireguard" "/etc/systemd/system/$direct_wireguard" 644
fi
publish "$work/pvlab-xray.service" /etc/systemd/system/pvlab-xray.service 644
publish "$work/pvlab-relay.service" /etc/systemd/system/pvlab-relay.service 644
systemd_started=1
record systemctl daemon-reload >/dev/null
# The hook rolls back its own failed start. A completed start is also
# rolled back explicitly in case wg-quick cannot run PreDown.
for unit in "${units[@]}"; do
    started_units=("$unit" "${started_units[@]}")
    case "$unit" in
        wg-quick@pvlab.service)
            record systemctl enable --now wg-quick@pvlab.service >/dev/null
            firewall_started=1 ;;
        pvlab-wireguard.service)
            record systemctl enable --now pvlab-wireguard.service >/dev/null ;;
        pvlab-xray.service)
            record systemctl enable --now pvlab-xray.service >/dev/null ;;
        pvlab-relay.service)
            record systemctl enable --now pvlab-relay.service >/dev/null ;;
        *) reject 14 ;;
    esac
done
for unit in "${units[@]}"; do systemctl is-active --quiet "$unit"; done
# Type=simple can report running before the process has opened its socket.
listeners_ready() {
    local wss vless xray
    wss=$(ss -H -ltn 'sport = :443') || return 1
    vless=$(ss -H -ltn 'sport = :80') || return 1
    xray=$(ss -H -ltn 'sport = :31833') || return 1
    [[ $wss == *" $endpoint:443 "* && $vless == *" $endpoint:80 "* && $xray == *' 127.0.0.1:31833 '* ]]
}
for attempt in {1..20}; do
    if listeners_ready; then break; fi
    sleep 0.25
done
listeners_ready

failure=15
stage profiles
make_dir /root/peakveil
make_dir "$clients"
for profile in "${profiles[@]}"; do
    publish "$work/$profile.conf" "$clients/$profile.conf" 600
done
stage done
complete INSTALLED
