"""Offline preflight and archive tests. All paths and Linux commands use fixtures."""

import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest


SETUP = Path(__file__).resolve().parents[1] / "install-wireguard-suite.sh"
ASSETS = ("relay-linux", "pvlab-relay.service.in", "pvlab-xray.service", "xray.json.in")
ENDPOINT = "8.8.4.4"
MOCK = """#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ['MOCK_ROOT'])
active_dir = root / 'active'
index_file = root / 'sys/class/net/pvlab/ifindex'
full_install = os.environ.get('FULL_INSTALL') == 'yes'
if full_install:
    with (root / 'commands.log').open('a') as log:
        print(json.dumps([name, *args]), file=log)
if name == 'systemctl':
    if args[0] in ('is-active', 'is-enabled'):
        if os.environ.get('ACTIVE') == 'yes':
            active = ('pvlab-xray.service', 'pvlab-relay.service',
                      os.environ.get('ACTIVE_WIREGUARD', 'wg-quick@pvlab.service'))
            sys.exit(args[0] != 'is-active' or args[-1] not in active)
        sys.exit(not (active_dir / args[-1]).exists())
    if full_install and args[0] in ('enable', 'stop', 'disable'):
        unit = args[-1]
        active = active_dir / unit
        if args[0] == 'enable':
            if unit == 'pvlab-wireguard.service':
                (root / 'run/pvlab-wireguard').mkdir(exist_ok=True)
                if os.environ.get('FOREIGN_LINK') == 'yes':
                    index_file.parent.mkdir(parents=True, exist_ok=True)
                    index_file.write_text('900\\n')
                subprocess.run([root / 'usr/local/lib/peakveil-lab/wireguard', 'up', 'eth0'], check=True)
            if unit == 'pvlab-relay.service' and os.environ.get('FAIL_STEP') == 'relay':
                sys.exit(1)
            active.touch()
        elif args[0] == 'stop' and active.exists():
            if unit == 'pvlab-wireguard.service':
                subprocess.run([root / 'usr/local/lib/peakveil-lab/wireguard', 'down', 'eth0'], check=True)
            active.unlink()
    if '--property=LoadState' in args:
        print('not-found')
    elif '--property=Version' in args:
        if os.environ.get('NO_SYSTEMD') == 'yes':
            sys.exit(1)
        print(os.environ.get('SYSTEMD_VERSION', '252'))
elif name == 'ss':
    port = args[-1].replace('sport = :', '', 1)
    if full_install and (active_dir / 'pvlab-relay.service').exists():
        address = '127.0.0.1' if port == '31833' else '8.8.4.4'
        print(f' LISTEN {address}:{port} ')
    else:
        print(os.environ.get('PORTS', ''), end='')
elif name == 'ip':
    if args[0] == 'link':
        match = args[:2]
        if match == ['link', 'show']:
            sys.exit(not index_file.exists())
        if match == ['link', 'add']:
            index_file.parent.mkdir(parents=True, exist_ok=True)
            with index_file.open('x') as index:
                index.write('123\\n')
        elif match == ['link', 'delete']:
            index_file.unlink()
        elif match == ['link', 'set']:
            sys.exit(os.environ.get('FAIL_STEP') == 'up')
        else:
            sys.exit(1)
    elif args == ['-4', 'address', 'add', '10.73.74.1/24', 'dev', 'pvlab']:
        sys.exit(0)
    elif args[2:] == ['route', 'show', 'table', 'all']:
        print(os.environ.get('ROUTES', '[]'))
    elif args[2:] == ['address', 'show']:
        print(json.dumps([{'addr_info': [{'local': '8.8.4.4', 'prefixlen': 32}]}]))
    elif args[2:] == ['route', 'show', 'default']:
        print(json.dumps([{'dst': 'default', 'dev': 'eth0'}]))
    elif args[2:] == ['route', 'get', '1.1.1.1']:
        print(json.dumps([{'dev': 'eth0'}]))
    else:
        sys.exit(1)
elif name == 'stat':
    path = Path(args[-1])
    info = path.stat()
    print('0', oct(info.st_mode & 0o777)[2:], end='')
    if 's' in args[1]:
        print('', info.st_size)
    else:
        print()
elif name == 'uname':
    print(os.environ.get('ARCH', 'x86_64'))
elif name == 'flock':
    sys.exit(os.environ.get('LOCKED') == 'yes')
elif name == 'apt-get':
    with Path(os.environ['APT_LOG']).open('a') as log:
        print(json.dumps(args), file=log)
    sys.exit(not full_install and 'install' in args)
elif name == 'curl':
    Path(args[args.index('--output') + 1]).touch()
elif name == 'unzip':
    print('#!/bin/sh\\nexit 0')
elif name == 'openssl':
    if '-out' in args:
        Path(args[args.index('-out') + 1]).write_text('mock')
    if '-keyout' in args:
        Path(args[args.index('-keyout') + 1]).write_text('mock')
    if '-out' not in args and args[0] != 'req':
        print('mock')
elif name == 'wg':
    if args[0] == 'setconf':
        sys.exit(os.environ.get('FAIL_STEP') == 'setconf')
    print('mock')
elif name == 'iptables':
    chain_dir = root / 'chains'
    if '-A' in args and os.environ.get('FAIL_STEP') == 'rules':
        sys.exit(1)
    for action in ('-S', '-N', '-X'):
        if action in args:
            chain = chain_dir / args[args.index(action) + 1]
            if action == '-S':
                sys.exit(not chain.exists())
            if action == '-N':
                with chain.open('x'):
                    pass
            if action == '-X':
                chain.unlink()
"""


class InstallerTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        commands = self.root / "bin"
        commands.mkdir()
        for name in ("systemctl", "ip", "ss", "uname", "apt-get", "dpkg", "flock", "stat",
                     "curl", "sha256sum", "unzip", "openssl", "wg", "iptables"):
            command = commands / name
            command.write_text(MOCK)
            command.chmod(0o700)
        (commands / "python3").symlink_to(sys.executable)

        for name in ("etc/systemd/system", "etc/sysctl.d", "run/systemd/system", "root", "usr/local",
                     "active", "chains", "proc/sys/net/ipv4"):
            (self.root / name).mkdir(parents=True)
        (self.root / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
        (self.root / "proc/sys/net/ipv4/ip_forward").write_text("1\n")

        # Use the actual installer logic against a private fixture root, with
        # simulated Linux commands and the current uid for archive ownership.
        script = SETUP.read_text()
        # Exercise the inner interface with generated fixture archives only.
        script = script.replace('elif [[ $1 != check ]]; then', 'elif false; then')
        script = script.replace("python3 -I - ", "python3 - ")
        script = script.replace("import sys, urllib.request", "raise SystemExit(1)\nimport sys, urllib.request")
        for path in ("/etc/", "/run/", "/root", "/usr/local", "/sys/class/net/", "/proc/sys/"):
            script = script.replace(path, f"{self.root}{path}")
        script = script.replace(" /etc ", f" {self.root}/etc ")
        script = script.replace("mv -Tf --", "mv -f --")
        script = script.replace('chmod "$permissions" --', 'chmod "$permissions"')
        # macOS still ships Bash 3, which treats empty arrays as unset under -u.
        for array in ("owned_dirs", "started_units"):
            script = script.replace(f'"${{{array}[@]}}"', '${' + array + '[@]+"${' + array + '[@]}"}')
        script = script.replace(
            "export PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            f'export PATH="{commands}:/usr/bin:/bin"',
        ).replace("(( EUID == 0 ))", "true").replace("info.st_uid != 0", "info.st_uid != os.getuid()")
        self.script = self.root / "setup.sh"
        self.script.write_text(script)
        self.apt_log = self.root / "apt.called"

    def run_setup(self, *args, **environment):
        return subprocess.run(
            ["bash", self.script, *args],
            env={**os.environ, "MOCK_ROOT": str(self.root), "APT_LOG": str(self.apt_log), **environment},
            capture_output=True,
            text=True,
            check=False,
        )

    def run_install(self, digest, ssh_port="2222", **environment):
        return self.run_setup("install", ENDPOINT, digest, ssh_port, **environment)

    def assert_result(self, result, mark, code=0):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (code, mark + "\n", ""))

    def make_archive(self, names=ASSETS, symlink=False, corrupt_hash=False, templates=False):
        result = io.BytesIO()
        with tarfile.open(fileobj=result, mode="w:gz") as archive:
            for name in names:
                member = tarfile.TarInfo(name)
                if name == "relay-linux" and symlink:
                    member.type = tarfile.SYMTYPE
                    member.linkname = "/etc/passwd"
                    archive.addfile(member)
                else:
                    data = (SETUP.parent / "relay" / name).read_bytes() if templates and name != "relay-linux" else b"x"
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
        archive_bytes = result.getvalue()
        digest = hashlib.sha256(archive_bytes).hexdigest()
        if corrupt_hash:
            digest = "f" * 64
        (self.root / "run" / f"pvlab-{digest}.tgz").write_bytes(archive_bytes)
        return digest

    def test_check_reports_ready_without_writing(self):
        before = sorted(self.root.rglob("*"))
        self.assert_result(self.run_setup("check", ENDPOINT), "READY")
        self.assertEqual(sorted(self.root.rglob("*")), before)

    def test_preflight_refuses_invalid_ip_system_network_and_ports(self):
        self.assert_result(self.run_setup("check", "10.0.0.1"), "ERROR:2")
        self.assert_result(self.run_setup("check", ENDPOINT, PORTS="LISTEN"), "ERROR:7")
        routes = '[{"dst":"10.73.0.0/16","dev":"eth1"}]'
        self.assert_result(self.run_setup("check", ENDPOINT, ROUTES=routes), "ERROR:8")
        (self.root / "etc/os-release").write_text("ID=debian\nVERSION_ID=11\n")
        self.assert_result(self.run_setup("check", ENDPOINT), "ERROR:4")

    def test_recognized_releases(self):
        releases = (("debiaN", "12", False), ("debian", "12", True), ("debian", "13", True),
                    ("debian", "11", False), ("debian", "14", False), ("ubuntu", "24.04", True),
                    ("ubuntu", "26.04", True), ("ubuntu", "22.04", True), ("ubuntu", "26.04.1", False),
                    ("ubuntu", "26.10", True), ("ubuntu", "26.13", False), ("ubuntu", "rolling", False),
                    ("linuxmint", "24.04", False), ("ubuntu", "", False))
        for distribution, release, supported in releases:
            with self.subTest(distribution=distribution, release=release):
                (self.root / "etc/os-release").write_text(f'ID={distribution}\nVERSION_ID="{release}"\n')
                self.assert_result(self.run_setup("check", ENDPOINT), "READY" if supported else "ERROR:4")

    def test_preflight_requires_credentials_and_supported_python(self):
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\n')
        self.assert_result(self.run_setup("check", ENDPOINT, SYSTEMD_VERSION="249 (249.11-0ubuntu3.17)"), "READY")
        for version in ("248", "unknown", ""):
            with self.subTest(version=version):
                self.assert_result(self.run_setup("check", ENDPOINT, SYSTEMD_VERSION=version), "ERROR:16")
                self.assert_result(self.run_install("0" * 64, SYSTEMD_VERSION=version), "ERROR:16", 16)
        python = self.root / "bin/python3"
        python.unlink()
        python.write_text(f'#!/bin/sh\nif [ "$1" = -I ]; then exit 1; fi\nexec {shlex.quote(sys.executable)} "$@"\n')
        python.chmod(0o700)
        self.assert_result(self.run_setup("check", ENDPOINT), "ERROR:17")
        self.assert_result(self.run_install("0" * 64), "ERROR:17", 17)
        self.assertFalse(self.apt_log.exists())

    def test_preflight_still_requires_architecture_and_running_systemd(self):
        self.assert_result(self.run_setup("check", ENDPOINT, ARCH="aarch64"), "READY")
        self.assert_result(self.run_setup("check", ENDPOINT, ARCH="riscv64"), "ERROR:4")
        self.assert_result(self.run_setup("check", ENDPOINT, NO_SYSTEMD="yes"), "ERROR:4")
        (self.root / "run/systemd/system").rmdir()
        self.assert_result(self.run_setup("check", ENDPOINT), "ERROR:4")

    def test_preflight_still_rejects_missing_dependencies(self):
        commands = self.root / "bin"
        self.script.write_text(self.script.read_text().replace(f"{commands}:/usr/bin:/bin", str(commands)))
        for name in ("python3", "ip", "flock", "apt-get"):
            with self.subTest(command=name):
                path = commands / name
                disabled = commands / f"disabled-{name}"
                path.rename(disabled)
                self.assert_result(self.run_setup("check", ENDPOINT), "ERROR:4")
                disabled.rename(path)

    def test_busy_installer_refuses_a_second_run(self):
        lock = self.root / "run/peakveil-lab-install.lock"
        lock.touch()
        self.assert_result(self.run_setup("check", ENDPOINT, LOCKED="yes"), "ERROR:5")
        self.assert_result(self.run_install("0" * 64, LOCKED="yes"), "ERROR:5", 5)
        self.assertFalse(self.apt_log.exists())

    def test_occupied_path_and_installed_profiles(self):
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
        clients = self.root / "root/peakveil/clients"
        clients.mkdir(parents=True)
        for profile in ("wg", "wss", "vless"):
            port = 80 if profile == "vless" else 443
            path = clients / f"{profile}.conf"
            path.write_text(f"Endpoint = {ENDPOINT}:{port}\n")
            path.chmod(0o600)
        self.assert_result(self.run_setup("check", ENDPOINT), "ERROR:6")
        self.assert_result(self.run_setup("check", ENDPOINT, ACTIVE="yes", PORTS="LISTEN"), "INSTALLED")
        self.assert_result(self.run_setup("check", ENDPOINT, ACTIVE="yes", PORTS="LISTEN",
                                          ACTIVE_WIREGUARD="pvlab-wireguard.service"), "INSTALLED")

    def test_checks_conflicts_for_both_wireguard_backends(self):
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
        (self.root / "etc/wireguard").mkdir()
        for name in ("etc/systemd/system/pvlab-wireguard.service", "etc/systemd/system/wg-quick@pvlab.service",
                     "run/systemd/system/pvlab-wireguard.service.d", "etc/wireguard/pvlab.conf"):
            with self.subTest(path=name):
                path = self.root / name
                path.symlink_to("/unavailable")
                self.assert_result(self.run_install("0" * 64), "ERROR:6", 6)
                self.assertTrue(path.is_symlink())
                path.unlink()
        self.assertFalse(self.apt_log.exists())

    def test_install_requires_a_canonical_ssh_port_before_writing(self):
        digest = "0" * 64
        self.assert_result(self.run_setup("install", ENDPOINT, digest), "ERROR:2", 2)
        for port in ("", "0", "022", "+22", "-22", "65536", "99999999999", "22 443", "22\n443", "22;true"):
            with self.subTest(port=port):
                self.assert_result(self.run_install(digest, port), "ERROR:2", 2)
        self.assertFalse((self.root / "run/peakveil-lab-install.lock").exists())
        self.assertFalse(self.apt_log.exists())

    def test_new_ubuntu_uses_direct_wireguard_with_scoped_ssh_rules(self):
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="28.04"\n')
        digest = self.make_archive(templates=True)
        self.assert_result(self.run_install(digest, FULL_INSTALL="yes", SSH_CONNECTION=""), "INSTALLED")
        units = self.root / "etc/systemd/system"
        direct = (units / "pvlab-wireguard.service").read_text()
        self.assertIn("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW", direct)
        self.assertIn("NoNewPrivileges=yes", direct)
        for name in ("pvlab-relay.service", "pvlab-xray.service"):
            contents = (units / name).read_text()
            self.assertIn("pvlab-wireguard.service", contents)
            self.assertIn("LoadCredential=", contents)
            self.assertNotIn("wg-quick@pvlab.service", contents)
        config = (self.root / "etc/wireguard/pvlab.conf").read_text()
        self.assertIn("ListenPort = 443", config)
        self.assertNotIn("PostUp", config)
        calls = self.recorded_commands()
        index = calls.index(["ip", "link", "add", "dev", "pvlab", "type", "wireguard"])
        configured = calls.index(["wg", "setconf", "pvlab", str(self.root / "etc/wireguard/pvlab.conf")])
        rules = calls.index(["iptables", "-w", "5", "-I", "INPUT", "-i", "pvlab", "-j", "PVLAB_INPUT"])
        up = calls.index(["ip", "link", "set", "mtu", "1420", "up", "dev", "pvlab"])
        self.assertTrue(index < configured < rules < up)
        input_rules = [call for call in calls if call[:5] == ["iptables", "-w", "5", "-A", "PVLAB_INPUT"]]
        self.assertEqual(input_rules, [
            ["iptables", "-w", "5", "-A", "PVLAB_INPUT", "-i", "pvlab", "-s", f"10.73.74.{peer}/32",
             "-d", f"{ENDPOINT}/32", "-p", "tcp", "--dport", "2222", "-j", "ACCEPT"]
            for peer in (2, 3, 4)
        ] + [["iptables", "-w", "5", "-A", "PVLAB_INPUT", "-j", "DROP"]])
        self.assertLess(calls.index(input_rules[-1]), rules)

    def recorded_commands(self):
        return [json.loads(line) for line in (self.root / "commands.log").read_text().splitlines()]

    def test_direct_service_rolls_back_after_setup_or_service_failures(self):
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
        digest = self.make_archive(templates=True)
        for failure in ("setconf", "rules", "up", "relay"):
            with self.subTest(failure=failure):
                (self.root / "commands.log").write_text("")
                self.assert_result(self.run_install(digest, FULL_INSTALL="yes", FAIL_STEP=failure),
                                   "ERROR:14", 14)
                self.assertFalse((self.root / "sys/class/net/pvlab/ifindex").exists())
                self.assertEqual(list((self.root / "chains").iterdir()), [])
                self.assertEqual(list((self.root / "active").iterdir()), [])
                self.assertEqual(list((self.root / "etc/systemd/system").iterdir()), [])
                self.assertFalse((self.root / "etc/wireguard/pvlab.conf").exists())
                self.assertFalse((self.root / "usr/local/lib/peakveil-lab").exists())
                if failure in ("up", "relay"):
                    calls = self.recorded_commands()
                    deleted = calls.index(["ip", "link", "delete", "dev", "pvlab"])
                    rules = calls.index(["iptables", "-w", "5", "-D", "INPUT", "-i", "pvlab", "-j", "PVLAB_INPUT"])
                    self.assertLess(deleted, rules)

    def test_direct_service_leaves_a_concurrently_created_interface_alone(self):
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
        digest = self.make_archive(templates=True)
        self.assert_result(self.run_install(digest, FULL_INSTALL="yes", FOREIGN_LINK="yes"),
                           "ERROR:14", 14)
        self.assertEqual((self.root / "sys/class/net/pvlab/ifindex").read_text(), "900\n")
        self.assertEqual(list((self.root / "chains").iterdir()), [])

    def test_early_ubuntu_keeps_wg_quick(self):
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\n')
        self.assert_result(self.run_install(self.make_archive(templates=True),
                                          FULL_INSTALL="yes", SYSTEMD_VERSION="249.11-0ubuntu3.23"), "INSTALLED")
        units = self.root / "etc/systemd/system"
        for name in ("pvlab-relay.service", "pvlab-xray.service"):
            contents = (units / name).read_text()
            self.assertIn("/run/credentials/%n", contents)
            self.assertIn("LoadCredential=", contents)
            self.assertNotIn("%d", contents)
        self.assertFalse((units / "pvlab-wireguard.service").exists())
        self.assertIn("wg-quick@pvlab.service", (units / "pvlab-relay.service").read_text())
        self.assertIn("PostUp", (self.root / "etc/wireguard/pvlab.conf").read_text())

    def test_invalid_archive_never_runs_apt(self):
        cases = (
            dict(corrupt_hash=True),
            dict(symlink=True),
            dict(names=ASSETS[:-1]),
            dict(names=(*ASSETS, "../surprise")),
            dict(names=(*ASSETS, "relay-linux")),
        )
        for options in cases:
            with self.subTest(**options):
                digest = self.make_archive(**options)
                self.assert_result(self.run_install(digest), "ERROR:9", 9)
                self.assertFalse(self.apt_log.exists())
                self.assertFalse(list((self.root / "run").glob("peakveil-lab.*")))

    def test_valid_archive_reaches_packages_and_records_stage(self):
        digest = self.make_archive()
        self.assert_result(self.run_install(digest), "ERROR:10", 10)
        update, install = map(json.loads, self.apt_log.read_text().splitlines())
        self.assertIn("update", update)
        self.assertIn("install", install)
        self.assertIn("--no-upgrade", install)
        self.assertEqual((self.root / "run" / f"pvlab-{digest}.stage").read_text(), "packages\n")


if __name__ == "__main__":
    unittest.main()
