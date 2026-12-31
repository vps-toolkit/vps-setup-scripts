"""Offline-only catalog checks. Never invokes a real installer or accesses the network."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Catalog(unittest.TestCase):
    def test_artifacts(self):
        for name in ("install-wireguard-suite.sh", "install-amneziawg.sh"):
            body = (ROOT / name).read_text()
            subprocess.run(["bash", "-n", str(ROOT / name)], check=True)
            meta = json.loads((ROOT / (name + ".manifest.json")).read_text())
            self.assertEqual(meta["schema"], 1)
            self.assertEqual(meta["parameters"], [])
            self.assertIs(meta["requiresRoot"], True)
            self.assertTrue(all(len(item.encode()) <= 500 for item in meta["changes"]))
            self.assertLessEqual(len(meta["changes"]), 12)
            if name == "install-wireguard-suite.sh":
                for arch in ["amd64", "arm64"]:
                    digest = hashlib.sha256((ROOT / "dist" / f"relay-{arch}.tgz").read_bytes()).hexdigest()
                    self.assertIn(f"arch={arch}; expected={digest}", body)
            else:
                self.assertIn("--no-reboot", body)
                self.assertEqual(meta["rebootRequiredExitCode"], 75)
            for block in re.findall(r"<<'(?:VALIDATE|DOWNLOAD|PY)'\n(.*?)\n(?:VALIDATE|DOWNLOAD|PY)\n", body, re.S):
                compile(block, name, "exec")

    def test_automated_session(self):
        # Stop just before the inner script. Verify local endpoint and actual SSH port.
        body = (ROOT / "install-wireguard-suite.sh").read_text().split("# End of entry point")[0]
        body = body.split("    (( EUID")[0] + '    printf "%s %s %s" "$server" "$server_port" "$arch"\nfi\n'
        for arch, goarch in [("aarch64", "arm64"), ("x86_64", "amd64")]:
            result = subprocess.run(["bash", "-c", body.replace("$(uname -m)", arch)],
                                    env={"SSH_CONNECTION": "192.0.2.10 47111 203.0.113.10 2222"},
                                    capture_output=True, check=True, text=True)
            self.assertEqual(result.stdout, "203.0.113.10 2222 " + goarch)

    def test_awg_gate(self):
        # Replace the environment, downloaded file and external commands with private fixtures.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "root").mkdir()
            (root / "run").mkdir()
            (root / "boot").write_text("first")
            source = (ROOT / "install-amneziawg.sh").read_text()
            source = source.replace("/root", tmp + "/root").replace("/run/", tmp + "/run/")
            source = source.replace("/proc/sys/kernel/random/boot_id", tmp + "/boot")
            source = source[:source.index("(( EUID")] + source[source.index("[[ ! -L"):]
            source = source[:source.index("python3 -I -")] + source[source.index("printf '%s  %s"):]
            source = source[:source.index("env -i HOME=")] + """
mkdir -p ROOTDIR/root/awg
echo 2 >ROOTDIR/root/awg/setup_state
echo ran >>ROOTDIR/runs
rc=75
""" .replace("ROOTDIR", tmp) + source[source.index("if (( rc == 75"):]
            source = source.replace("mv -Tf --", "mv -f --")
            source = source.replace("set -Eeuo pipefail", """set -Eeuo pipefail
endpoint=203.0.113.10
ip() { return 1; }
systemctl() { return 1; }
stat() { echo '0 600'; }
flock() { return 0; }
sha256sum() { return "$FAKE_CHECK"; }
""")
            def attempt(check):
                return subprocess.run(["bash", "-c", source], env={"FAKE_CHECK": str(check)},
                                      capture_output=True, text=True).returncode
            self.assertEqual(attempt(1), 9)
            self.assertFalse((root / "runs").exists())
            self.assertEqual(attempt(0), 75)
            self.assertEqual(attempt(0), 75)
            self.assertEqual((root / "runs").read_text(), "ran\n")
            (root / "boot").write_text("second")
            self.assertEqual(attempt(0), 75)
            self.assertEqual((root / "runs").read_text(), "ran\nran\n")
