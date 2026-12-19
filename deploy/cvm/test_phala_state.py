"""Provider read failures must not repeat deployment effects or hide diagnostics."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from phala_state import provider_compose_hash, read_cvm_state
from render import environment_secrets

DEPLOY = Path(__file__).resolve().parent
SECRET = "private-provider-response-do-not-print"
STATE = {
    "status": "running",
    "in_progress": False,
    "progress": None,
    "compose_hash": "a" * 64,
    "compose_file": {
        "docker_compose_file": "services: {}\n",
        "allowed_envs": environment_secrets("services: {}\n"),
    },
}


class ProviderReadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.calls = self.root / "calls.json"
        self.responses = self.root / "responses.json"
        provider = self.root / "phala"
        provider.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, sys\n"
            "calls = pathlib.Path(os.environ['PROVIDER_CALLS'])\n"
            "seen = json.loads(calls.read_text()) if calls.exists() else []\n"
            "path = pathlib.Path(os.environ['PROVIDER_RESPONSES'])\n"
            "responses = json.loads(path.read_text())\n"
            "response = responses[min(len(seen), len(responses) - 1)]\n"
            "seen.append(sys.argv[1:])\n"
            "calls.write_text(json.dumps(seen))\n"
            "print(response['stdout'])\n"
            "print(response.get('stderr', ''), file=sys.stderr)\n"
            "sys.exit(response['exit'])\n"
        )
        provider.chmod(0o700)
        self.environment = {
            **os.environ,
            "PHALA_BIN": str(provider),
            "PHALA_PROFILE": "test",
            "CVM_READY_TIMEOUT_SEC": "5",
            "PROVIDER_CALLS": str(self.calls),
            "PROVIDER_RESPONSES": str(self.responses),
        }
        environment = patch.dict(os.environ, self.environment)
        environment.start()
        self.addCleanup(environment.stop)

    def respond(self, *responses):
        self.calls.unlink(missing_ok=True)
        self.responses.write_text(json.dumps(responses))

    def assert_reads(self, count):
        self.assertEqual(
            json.loads(self.calls.read_text()),
            [["cvms", "get", "cvm_test", "--profile", "test", "--json"]] * count,
        )

    def test_provider_commitment_is_typed_and_independent_of_document_digest(self):
        for value in ("a" * 64, "0x" + "a" * 64):
            self.assertEqual(provider_compose_hash({"compose_hash": value}), "a" * 64)
        for value in (
            None,
            True,
            123,
            {},
            [],
            "a" * 63,
            "A" * 64,
            "0X" + "a" * 64,
            "a" * 64 + "\n",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                provider_compose_hash({"compose_hash": value})
        with self.assertRaises(ValueError):
            provider_compose_hash({"compose_file": STATE["compose_file"]})

    def test_transient_exit_and_invalid_json_then_valid_state(self):
        self.respond(
            {"exit": 1, "stdout": SECRET, "stderr": SECRET},
            {"exit": 0, "stdout": "not JSON " + SECRET},
            {"exit": 0, "stdout": json.dumps(STATE)},
        )
        with patch("phala_state.time.sleep"):
            self.assertEqual(read_cvm_state("cvm_test", "test", 5), STATE)
        self.assert_reads(3)

    def test_persistent_failure_has_bounded_sanitized_cli_diagnostic(self):
        for code, output, reason in (
            (7, SECRET, "exit 7"),
            (0, "not JSON " + SECRET, "invalid JSON"),
        ):
            with self.subTest(reason=reason):
                self.respond({"exit": code, "stdout": output, "stderr": SECRET})
                result = subprocess.run(
                    [
                        sys.executable,
                        str(DEPLOY / "phala_state.py"),
                        "cvm_test",
                        "test",
                        "5",
                    ],
                    capture_output=True,
                    text=True,
                    env=self.environment,
                    timeout=8,
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                # Backoff bounds attempts by the 5 s deadline, not by ATTEMPTS.
                self.assertRegex(result.stderr, r"\d+ attempt\(s\): " + reason)
                self.assertNotIn(SECRET, result.stderr)
                self.assertGreaterEqual(len(json.loads(self.calls.read_text())), 3)

    def test_attempts_share_one_deadline_and_timeout_does_not_leak_output(self):
        with (
            patch("phala_state.time.monotonic", side_effect=[0, 0, 1, 2, 3, 4, 5]),
            patch("phala_state.time.sleep"),
            patch("phala_state.subprocess.run", return_value=Mock(returncode=1)) as run,
            self.assertRaisesRegex(RuntimeError, "3 attempt"),
        ):
            read_cvm_state("cvm_test", "test", 5)
        self.assertEqual(
            [call.kwargs["timeout"] for call in run.call_args_list], [5, 3, 1]
        )
        with (
            patch("phala_state.time.monotonic", side_effect=[0, 0, 5]),
            patch("phala_state.time.sleep") as sleep,
            patch(
                "phala_state.subprocess.run",
                side_effect=subprocess.TimeoutExpired("phala", 5, output=SECRET),
            ) as run,
            self.assertRaisesRegex(
                RuntimeError, "1 attempt\\(s\\): timeout"
            ) as failure,
        ):
            read_cvm_state("cvm_test", "test", 5)
        self.assertNotIn(SECRET, str(failure.exception))
        self.assertEqual(run.call_count, 1)
        sleep.assert_not_called()

    def test_valid_non_object_json_is_refused_after_one_read(self):
        for payload in ([], None, SECRET):
            with self.subTest(payload=payload):
                self.respond({"exit": 0, "stdout": json.dumps(payload)})
                result = subprocess.run(
                    [
                        sys.executable,
                        str(DEPLOY / "phala_state.py"),
                        "cvm_test",
                        "test",
                        "5",
                    ],
                    capture_output=True,
                    text=True,
                    env=self.environment,
                    timeout=8,
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(
                    result.stderr, "CVM provider state must be a JSON object\n"
                )
                self.assert_reads(1)

    def test_hash_script_retries_only_provider_reads(self):
        self.respond(
            {"exit": 1, "stdout": SECRET},
            {"exit": 0, "stdout": json.dumps(STATE)},
        )
        result = subprocess.run(
            ["bash", str(DEPLOY / "read-compose-hash.sh"), "cvm_test"],
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=8,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "a" * 64 + "\n")
        self.assert_reads(2)

    def test_valid_state_is_checked_once_for_exact_hash_compose_and_settled_state(self):
        compose = self.root / "compose.yml"
        compose.write_text("services: {}\n")
        for changes in (
            {},
            None,
            {"compose_hash": "b" * 64},
            {"compose_file": {"docker_compose_file": SECRET}},
            {"in_progress": True},
            {"progress": "updating"},
            {"status": "stopped"},
            {"status": None},
        ):
            with self.subTest(changes=changes):
                state = {} if changes is None else {**STATE, **changes}
                self.respond({"exit": 0, "stdout": json.dumps(state)})
                result = subprocess.run(
                    [
                        "bash",
                        str(DEPLOY / "verify-existing-release.sh"),
                        "cvm_test",
                        "a" * 64,
                        str(compose),
                    ],
                    env=self.environment,
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                self.assertEqual(result.returncode, int(changes != {}))
                if changes != {}:
                    self.assertIn(
                        "expected compose hash and exact rendered compose",
                        result.stderr,
                    )
                self.assertNotIn(SECRET, result.stdout + result.stderr)
                self.assert_reads(1)


if __name__ == "__main__":
    unittest.main()
