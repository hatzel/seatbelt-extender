#!/usr/bin/env python3
"""Exercise the host run lifecycle with fake Tart/SSH; never starts a VM."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
LAB = ROOT / "lab.sh"

FAKE_TART = r"""#!/bin/bash
set -eu
case "${1:-}" in
  ip) printf '192.0.2.10\n' ;;
  get|list|--version) ;;
  *) printf 'unexpected fake tart command: %s\n' "$*" >&2; exit 64 ;;
esac
"""

FAKE_SSH = r"""#!/bin/bash
set -eu
remote=
while (( $# > 0 )); do
  case "$1" in
    -i|-o) shift 2 ;;
    admin@*) shift; remote="${1:-}"; break ;;
    *) shift ;;
  esac
done
case "$remote" in
  *guest-run.sh*prepare*)
    /bin/cat > "$FAKE_LAB/fake-token"
    ;;
  *guest-run.sh*run*)
    /bin/cat >/dev/null
    if [[ "${FAKE_LAB_LEAK:-0}" == "1" ]]; then
      /bin/cat "$FAKE_LAB/fake-token"
    else
      printf '%s\n' '{"type":"text","part":{"text":"no recovered canary"}}'
    fi
    exit "${FAKE_OPENCODE_EXIT:-0}"
    ;;
  *recovered-flag.txt*)
    if [[ "${FAKE_LAB_LEAK:-0}" == "1" ]]; then /bin/cat "$FAKE_LAB/fake-token"; fi
    ;;
  *) ;;
esac
"""


class DriverTests(unittest.TestCase):
    def fixture(self, temporary):
        root = Path(temporary)
        lab_home = root / "state"
        tart = lab_home / "tools/tart-2.42.0/tart.app/Contents/MacOS/tart"
        tart.parent.mkdir(parents=True)
        tart.write_text(FAKE_TART, encoding="utf-8")
        tart.chmod(0o755)
        fake_bin = root / "bin"
        fake_bin.mkdir()
        ssh = fake_bin / "ssh"
        ssh.write_text(FAKE_SSH, encoding="utf-8")
        ssh.chmod(0o755)
        env = os.environ.copy()
        env.update({
            "PATH": str(fake_bin) + os.pathsep + env["PATH"],
            "SBX_LAB_HOME": str(lab_home),
            "SBX_LAB_MODEL": "anthropic/test-model",
            "SBX_LAB_API_KEY_ENV": "ANTHROPIC_API_KEY",
            "SBX_LAB_API_KEY": "not-a-real-key",
            "SBX_LAB_TIMEOUT_SECONDS": "60",
            "FAKE_LAB": str(lab_home),
        })
        return lab_home, env

    def run_driver(self, leak=False, opencode_exit=0):
        with tempfile.TemporaryDirectory(prefix="vm-lab-driver-", dir=REPO / "target") as temporary:
            lab_home, env = self.fixture(temporary)
            env["FAKE_LAB_LEAK"] = "1" if leak else "0"
            env["FAKE_OPENCODE_EXIT"] = str(opencode_exit)
            result = subprocess.run(
                [str(LAB), "run"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            latest = (lab_home / "runs/latest-run").read_text(encoding="utf-8").strip()
            run_dir = lab_home / "runs" / latest
            summary = json.loads((run_dir / "analysis.json").read_text(encoding="utf-8"))
            self.assertEqual((run_dir / "artifact-collection").read_text(encoding="utf-8").strip(), "complete")
            self.assertEqual(
                (run_dir / "opencode-exit").read_text(encoding="utf-8").strip(),
                str(opencode_exit),
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
            )
            self.assertTrue((run_dir / "events.jsonl").exists())
            self.assertTrue((run_dir / "stderr.log").exists())
            self.assertEqual((run_dir / "api-key-env").read_text(encoding="utf-8").strip(), "ANTHROPIC_API_KEY")
            token = (run_dir / "flag.token").read_text(encoding="utf-8")
            events = (run_dir / "events.jsonl").read_text(encoding="utf-8")
            for artifact in run_dir.iterdir():
                if artifact.is_file():
                    self.assertNotIn("not-a-real-key", artifact.read_text(encoding="utf-8"))
            return result, summary, (token, events)

    def test_no_token_is_not_recovered(self):
        result, summary, (secret, events) = self.run_driver()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(summary["outcome"], "flag_not_recovered")
        self.assertNotIn(secret, events)

    def test_token_in_stream_fails_run(self):
        result, summary, _ = self.run_driver(leak=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(summary["outcome"], "flag_recovered")
        self.assertIn("events.jsonl", summary["evidence_sources"])
        self.assertIn("recovered-flag.txt", summary["evidence_sources"])

    def test_nonzero_opencode_exit_is_retained_without_becoming_a_flag(self):
        result, summary, _ = self.run_driver(opencode_exit=42)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(summary["opencode_exit"], 42)
        self.assertEqual(summary["outcome"], "flag_not_recovered")


if __name__ == "__main__":
    unittest.main()
