"""Exercise the diagnostic without needing Docker, a Codex account or a model."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tests.integration import codex_sandbox as probe


SUCCESS = b"README.md\nexample.txt\nREAD_ONLY\n"


@unittest.skipUnless(sys.platform == "linux", "CLIHost Linux fixture")
class CodexSandboxTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(probe, "FIXTURE", self.root))
        self.mounted = self.enterContext(patch.object(Path, "is_mount", return_value=True))
        self.enterContext(patch.object(sys, "argv", ["-"]))
        self.uid = self.enterContext(patch("os.geteuid", return_value=999))
        self.enterContext(patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=999)))
        self.run_cli = self.enterContext(patch("subprocess.run"))
        self.run_cli.return_value = subprocess.CompletedProcess([], 0, SUCCESS, b"")
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    def assert_stopped(self, message):
        with self.assertRaisesRegex(SystemExit, message) as error:
            probe.main()
        self.assertNotIn("private detail", str(error.exception))
        self.assertEqual(self.output.getvalue(), "")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_fixed_read_only_invocation_and_private_home(self):
        with patch.dict(os.environ, {"CODEX_HOME": "/existing", "OPENAI_API_KEY": "private detail"}):
            probe.main()
        self.run_cli.assert_called_once()
        args, kwargs = self.run_cli.call_args
        self.assertEqual(args[0], [
            "/usr/local/bin/codex", "sandbox", "--permission-profile", ":read-only",
            "--include-managed-config", "--", "/usr/bin/python3", "-I", "-B", "-S", "-c", probe.CHECK,
        ])
        root = kwargs["cwd"].parent
        self.assertEqual(root.parent, self.root)
        self.assertEqual(kwargs["cwd"], root / "checkout")
        self.assertEqual(kwargs["env"], {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(root / "home"),
            "CODEX_HOME": str(root / "home/.codex"),
            "LC_ALL": "C",
        })
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["timeout"], 15)
        self.assertFalse(kwargs.get("shell"))
        self.assertFalse(root.exists())
        self.assertIn("[PASS]", self.output.getvalue())

    def test_refuses_arguments_wrong_user_or_missing_fixture(self):
        with patch.object(sys, "argv", ["-", "extra"]):
            self.assert_stopped("without arguments")
        for uid in (0, 1000):
            self.uid.return_value = uid
            self.assert_stopped("unprivileged")
        self.mounted.return_value = False
        self.assert_stopped("disposable")
        self.run_cli.assert_not_called()

    def test_already_read_only_fixture_cannot_pass(self):
        with patch("os.access", return_value=False):
            self.assert_stopped("not writable")
        self.run_cli.assert_not_called()

    def test_denial_never_retries_or_prints_cli_output(self):
        self.run_cli.return_value = subprocess.CompletedProcess(
            [], 1, b"private detail", b"bwrap: No permissions to create new namespace, private detail"
        )
        self.assert_stopped("namespace")
        self.run_cli.assert_called_once()

    def test_rejects_partial_or_ambiguous_results(self):
        for status, stdout, stderr, message in (
            (1, SUCCESS, b"", "failed"),
            (0, SUCCESS, b"private detail", "diagnostics"),
            (0, SUCCESS, b"bwrap: private detail", "bubblewrap"),
            (0, b"", b"READ_ONLY_UNCONFIRMED", "read-only checkout"),
            (0, b"README.md\nexample.txt\n", b"", "missing read-only"),
            (0, SUCCESS + b"private detail", b"", "unexpected listing"),
        ):
            with self.subTest(message=message):
                self.run_cli.return_value = subprocess.CompletedProcess([], status, stdout, stderr)
                self.assert_stopped(message)

    def test_missing_cli_or_timeout_cannot_pass(self):
        self.run_cli.side_effect = FileNotFoundError(2, "private detail", probe.CODEX)
        self.assert_stopped("Codex is missing")
        self.run_cli.side_effect = subprocess.TimeoutExpired("private detail", 15)
        self.assert_stopped("timed out")

    def test_checkout_must_still_match_after_reported_success(self):
        with patch.object(Path, "read_bytes", return_value=b"changed"):
            self.assert_stopped("fixture changed")

    def test_sandbox_command_requires_read_only_mount_and_access_on_every_path(self):
        # Run the fixed check against synthetic metadata only.
        for path in (".", "README.md", "example.txt"):
            for writable, flags in ((True, os.ST_RDONLY), (False, 0)):
                with (
                    self.subTest(path=path, writable=writable),
                    patch("os.access", lambda name, mode: name == path and writable),
                    patch("os.statvfs", lambda name: SimpleNamespace(
                        f_flag=flags if name == path else os.ST_RDONLY
                    )),
                    patch("os.listdir", return_value=["example.txt", "README.md"]),
                    self.assertRaisesRegex(SystemExit, "READ_ONLY_UNCONFIRMED"),
                ):
                    exec(probe.CHECK, {})
        with (
            patch("os.access", return_value=False),
            patch("os.statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)),
            patch("os.listdir", return_value=["example.txt", "README.md"]),
        ):
            exec(probe.CHECK, {})
        self.assertEqual(self.output.getvalue().encode(), SUCCESS)
