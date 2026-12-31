# VPS setup scripts

Public, experimental server installers maintained by Peakveil Lab. You can review and run the Bash files without a Peakveil account or app. Both installers act directly on the selected Linux server as root. No Mac or mobile client, server credentials, private keys or user profiles are part of this repository.

## Choose a setup

| Script | Result | Ports |
|---|---|---|
| [AmneziaWG 2.0](install-amneziawg.sh) | One client profile under `/root/awg/clients/my_laptop.conf` | UDP 51820 |
| [WireGuard suite](install-wireguard-suite.sh) | Three profiles under `/root/peakveil/clients/` for WireGuard UDP, WireGuard over WSS, and WireGuard over Xray VLESS | UDP 443, TCP 443 and TCP 80, plus local TCP 31833 |

The three WireGuard transports share one backend. WSS and VLESS use the included Linux relay with mutual TLS and require a compatible client. They cannot be selected as standalone server roles in this version.

## Before running

Use a dedicated test VPS with a directly assigned public IPv4, a backup and access to a recovery console. Review the chosen script, its accompanying `*.sh.manifest.json` file and the pinned dependencies. Installation can change packages, kernel modules, routing, services and firewall rules, interrupt connections and require recovery. Check your hosting firewall separately. Do not send anyone generated profiles or logs containing credentials.

The target is Debian 12/13 or Ubuntu on x86_64 or arm64, with systemd, Python 3, CA certificates and package repositories. The suite needs systemd 249+, Python 3.8+, kernel WireGuard support, free ports and an unused 10.73.74.0/24 subnet. The AmneziaWG installer additionally checks OS and kernel compatibility. Some versions or virtualization environments will be rejected.

In Peakveil Mac Lab, open **Scripts**, add the Peakveil Lab source and select a script. Check its commit, contents, target and permissions before approving execution. After completion use **Find profiles on the server** in the setup assistant. Verify connectivity separately.

For direct use, transfer the single reviewed Bash file to a private, root-owned directory on the VPS. In a direct root SSH session over public IPv4, run **one** of the commands below from that directory. The scripts use the server address and SSH port from SSH_CONNECTION. Do not pipe unknown remote content into Bash.

```bash
bash install-amneziawg.sh
```

```bash
bash install-wireguard-suite.sh
```

**AmneziaWG** fetches [bivlked 6.8.0](https://github.com/bivlked/amneziawg-installer/tree/2a60c63157128deb9e9674ddc83b07087a8559a7) and verifies the installer SHA-256. It passes --no-reboot. Exit 75 requests a VPS reboot. If using the terminal, reboot when safe, reconnect and run the same file again. Up to two reboots may be needed. A pending marker binds the next step to the same endpoint and requires a different boot ID. If the run is interrupted, inspect the server before retrying. No forced reinstall.

**WireGuard suite** checks conflicts first. It verifies the architecture-specific relay archive and Xray release with pinned SHA-256 values before using them. It changes IPv4 forwarding and configures NAT, iptables and, where applicable, UFW. Running `bash install-wireguard-suite.sh check PUBLIC_IPV4` with the actual address prints READY, INSTALLED or ERROR followed by a code. Inspect that text in check mode. A completed command alone does not establish tunnel health.

The scripts depend on upstream package repositories and may download additional components. Reviewing a single file does not establish the safety of every dependency. Keep the SSH session open. An interruption may leave partial changes, and installed packages may remain after a failure.

## Relay and checks

The release archives in [dist](dist) are built from [relay](relay). Keep the [third-party notices](dist/Relay-Go-Notices.txt) with the archives. The upstream AmneziaWG installer and Xray are fetched separately and have their own licensing terms.

Build with Go 1.27.1 and Python 3.11 or newer. From the repository root run `bash build-relay.sh`. Updated archives need a new pinned commit and checksums before use. Run `(cd relay && go test ./...)` and `python3 -m unittest discover -s tests` for local checks. The installer tests use fixtures. They do not prove that the entire installation works on a particular VPS.
