"""Manual, offline CLIHost fixture. See docs/codex-sandbox.md before running."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile


FILES = {"README.md": b"Sample project\n", "example.txt": b"Sample data\n"}
CODEX = "/usr/local/bin/codex"
# Codex refuses to create helper binaries under the system temporary directory.
FIXTURE = Path("/clihost-codex-check")

# This is the only command sent through Codex. Check the mount as well as
# access rights, since a file mode alone cannot demonstrate a read-only mount.
CHECK = r"""
import os
import sys

for path in (".", "README.md", "example.txt"):
    if os.access(path, os.W_OK) or not (os.statvfs(path).f_flag & os.ST_RDONLY):
        sys.exit("READ_ONLY_UNCONFIRMED")
print(*sorted(os.listdir(".")), "READ_ONLY", sep="\n")
"""


def check(root):
    checkout = root / "checkout"
    checkout.mkdir()
    home = root / "home"
    home.mkdir()
    (home / ".codex").mkdir()
    for name, content in FILES.items():
        (checkout / name).write_bytes(content)

    # The outer container must not supply the very restriction being tested.
    if not all(os.access(checkout / name, os.W_OK) for name in (".", *FILES)):
        return "fixture was not writable before the sandbox started"

    result = subprocess.run(
        [
            CODEX, "sandbox", "--permission-profile", ":read-only",
            "--include-managed-config", "--", "/usr/bin/python3", "-I", "-B", "-S", "-c", CHECK,
        ],
        cwd=checkout,
        env={
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(home),
            "CODEX_HOME": str(home / ".codex"),
            "LC_ALL": "C",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
    )
    # Never print raw CLI diagnostics, which can include paths or config values.
    if b"bwrap: No permissions to create new namespace" in result.stderr:
        return "bubblewrap could not create a namespace under the current policy"
    if b"bwrap:" in result.stderr:
        return "bubblewrap reported a sandbox error"
    if b"READ_ONLY_UNCONFIRMED" in result.stderr:
        return "could not confirm a read-only checkout inside Codex"
    if result.returncode or result.stderr:
        return "Codex sandbox failed or emitted diagnostics (check CLI support)"
    if result.stdout != b"README.md\nexample.txt\nREAD_ONLY\n":
        return "unexpected listing or missing read-only confirmation"
    if sorted(os.listdir(checkout)) != sorted(FILES) or any(
        (checkout / name).read_bytes() != content for name, content in FILES.items()
    ):
        return "fixture changed during the check"
    return None


def main():
    if sys.platform != "linux" or len(sys.argv) != 1 or not FIXTURE.is_mount():
        sys.exit("[STOP] Run without arguments as hapi in the disposable CLIHost fixture")
    import pwd

    try:
        if os.geteuid() == 0 or os.geteuid() != pwd.getpwnam("hapi").pw_uid:
            sys.exit("[STOP] Run as the unprivileged hapi user")
        with tempfile.TemporaryDirectory(dir=FIXTURE) as directory:
            failure = check(Path(directory))
    except KeyError:
        failure = "hapi user missing"
    except FileNotFoundError as error:
        failure = "Codex is missing" if error.filename == CODEX else "fixture file missing"
    except subprocess.TimeoutExpired:
        failure = "Codex sandbox timed out"
    except OSError:
        failure = "could not prepare, run or clean up the fixture"
    if failure:
        sys.exit(f"[STOP] {failure}")
    print("[PASS] Codex listed README.md and example.txt on a read-only checkout")


if __name__ == "__main__":
    main()
