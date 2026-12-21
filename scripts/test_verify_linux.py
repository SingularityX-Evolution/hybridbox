"""Linux acceptance reporting fault tests; subprocesses and KVM are never used."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "images/verify-linux.py"


class PrimaryFailure(RuntimeError):
    pass


class FakeHost:
    def __init__(self, helper):
        self.helper_sha = hashlib.sha256(helper).hexdigest()
        self.state = "absent"
        self.boot = 0
        self.deleted_inspections = 0
        self.fail_cleanup_inspect = False
        self.primary_error = None
        self.primary_raised = False
        self.force_has_effect = True
        self.actions = []

    def run(self, argv, **kwargs):
        if argv[0] == "ssh":
            command = argv[-1]
            if command == "cat /workspace/runtime-smoke-marker":
                if self.primary_error:
                    self.primary_raised = True
                    raise self.primary_error
                output = b"runtime-smoke-retained\n"
            elif kwargs.get("input"):
                output = (self.helper_sha + "  /usr/local/bin/sbx-guest-helper\n").encode()
            else:
                output = b""
            return subprocess.CompletedProcess(argv, 0, output, b"")
        if argv != ["sudo", "-n", "/usr/local/libexec/sbx-host-helper"]:
            raise AssertionError("Unexpected host command: " + repr(argv))
        request = json.loads(kwargs["input"])
        action = request["action"]
        self.actions.append((action, request.get("force")))
        result = {}
        if action == "probe":
            result["capability"] = {"available": True, "network_isolation": True}
        elif action in ("create", "start"):
            self.state = "running"
            self.boot += 1
        elif action == "stop":
            if not request["force"] or self.force_has_effect:
                self.state = "stopped"
        elif action == "delete":
            self.state = "deleted"
        elif action == "endpoint":
            result["endpoint"] = {"address": "127.0.0.1:2222", "user": "sbx",
                                  "private_key_path": "/owned/key", "known_hosts_path": "/owned/known"}
        elif action == "inspect":
            if self.state == "deleted":
                self.deleted_inspections += 1
            if self.fail_cleanup_inspect and (self.primary_raised or self.deleted_inspections == 2):
                raise RuntimeError("cleanup inspection unavailable")
        else:
            raise AssertionError("Unexpected helper action: " + action)
        result["state"] = {"state": self.state, "ready": self.state == "running",
                           "boot_id": f"boot-{self.boot}"}
        return subprocess.CompletedProcess(argv, 0, json.dumps(result), "")


class LinuxVerificationReportTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        helper = bytearray(64)
        helper[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<H", helper, 18, 183)
        helper_path = self.root / "helper"
        helper_path.write_bytes(helper)
        self.sandbox = self.root / "sandbox.json"
        self.sandbox.write_text(json.dumps({
            "id": "sb-smoke-test-report",
            "resources": {"vcpu": 2, "memory_mib": 2048},
            "environment": {"helper_path": str(helper_path), "arch": "arm64"},
        }))
        self.evidence = self.root / "evidence"
        self.host = FakeHost(helper)

    def execute(self):
        # Patch the actual command boundary, not the acceptance flow. Any
        # attempt to invoke a different subprocess fails this test immediately.
        with patch.object(sys, "argv", [str(SCRIPT), str(self.sandbox), str(self.evidence)]), \
                patch("platform.system", return_value="Linux"), \
                patch("subprocess.run", side_effect=self.host.run):
            return runpy.run_path(str(SCRIPT), run_name="__main__")

    def result(self):
        return json.loads((self.evidence / "result.json").read_text())

    def test_success_does_not_claim_unobserved_disk_retention(self):
        self.execute()
        result = self.result()
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["cleanup"]["state"], "deleted")
        self.assertNotIn("workspace_retained", result)
        self.assertEqual(result["workspace_persistence"]["status"], "passed")
        self.assertEqual(result["workspace_retention_after_delete"]["status"], "not_run")

    def test_cleanup_inspection_failure_fails_previously_successful_run(self):
        self.host.fail_cleanup_inspect = True
        with self.assertRaisesRegex(RuntimeError, "cleanup"):
            self.execute()
        result = self.result()
        self.assertEqual(result["status"], "failed")
        self.assertIn("inspection unavailable", result["cleanup_error"])

    def test_original_error_survives_cleanup_error(self):
        original = PrimaryFailure("original marker read failed")
        self.host.primary_error = original
        self.host.fail_cleanup_inspect = True
        with self.assertRaises(PrimaryFailure) as raised:
            self.execute()
        self.assertIs(raised.exception, original)
        result = self.result()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], str(original))
        self.assertIn("inspection unavailable", result["cleanup_error"])

    def test_cleanup_stop_must_be_followed_by_confirmed_state(self):
        original = PrimaryFailure("lifecycle verification failed")
        self.host.primary_error = original
        self.host.force_has_effect = False
        with self.assertRaises(PrimaryFailure):
            self.execute()
        result = self.result()
        self.assertEqual(result["status"], "failed")
        self.assertIn("not confirmed stopped", result["cleanup_error"])
        self.assertIn(("stop", True), self.host.actions)
        self.assertEqual(self.host.actions[-1][0], "inspect")


if __name__ == "__main__":
    unittest.main()
