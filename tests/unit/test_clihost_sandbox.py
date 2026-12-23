"""Contracts for the universal external worker sandbox (issue #135).

Pure-library tests (bin/clihost_sandbox_lib.py), behavioural dispatcher tests
(bin/clihost-sandbox.sh with a fake docker), static image/selfcheck contracts,
and the docs/CI wiring. Nothing here needs a real daemon: the runtime
acceptance itself is the offline `smoke` fixture run against real Docker (see
CLAUDE.md and the ci.yml worker-sandbox-smoke job).
"""
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN_DIR = REPO_ROOT / "bin"
if str(BIN_DIR) not in sys.path:
    sys.path.insert(0, str(BIN_DIR))

import clihost_sandbox_lib as lib  # noqa: E402

SANDBOX_SH = BIN_DIR / "clihost-sandbox.sh"
SELFCHECK_SH = REPO_ROOT / "sandbox" / "selfcheck.sh"
WORKER_DOCKERFILE = REPO_ROOT / "sandbox" / "Dockerfile"
MAIN_DOCKERFILE = REPO_ROOT / "Dockerfile"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
CLAUDE_MD = REPO_ROOT / "CLAUDE.md"

SPEC = {
    "name": "demo",
    "image": "clihost-sbx-worker:local",
    "cpus": 0.5,
    "memory_mb": 256,
    "pids": 64,
    "network": "none",
    "ro_binds": ["/tmp/fixture:/fixture"],
}


def spec(**overrides):
    merged = dict(SPEC)
    merged.update(overrides)
    return merged


def correct_inspect(s=SPEC):
    mem_bytes = s["memory_mb"] * 1024 * 1024
    return {
        "HostConfig": {
            "NanoCpus": int(s["cpus"] * 1e9),
            "Memory": mem_bytes,
            "MemorySwap": mem_bytes,
            "PidsLimit": s["pids"],
            "NetworkMode": s["network"],
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges"],
            "PortBindings": {},
            "RestartPolicy": {"Name": "no"},
            "Tmpfs": {
                "/home/worker": f"uid=10000,gid=10000,mode=0700",
                "/workspace": f"uid=10000,gid=10000,mode=0700",
                "/scratch": f"uid=10000,gid=10000,mode=0700",
                "/tmp": "uid=10000,gid=10000,mode=1777",
            },
            "Binds": [f"{bind}:ro".split(":")[0] + ":" + bind.split(":")[1] + ":ro"
                      for bind in s.get("ro_binds", [])],
        },
        "Config": {"User": "10000:10000"},
        "NetworkSettings": {"Ports": {}},
        "Mounts": [
            {"Type": "tmpfs", "Destination": "/home/worker", "RW": False},
            {"Type": "tmpfs", "Destination": "/workspace", "RW": False},
            {"Type": "tmpfs", "Destination": "/scratch", "RW": False},
            {"Type": "tmpfs", "Destination": "/tmp", "RW": False},
        ] + [
            {"Type": "bind", "Source": bind.split(":")[0],
             "Destination": bind.split(":")[1], "RW": False}
            for bind in s.get("ro_binds", [])
        ],
    }


class TestSandboxLibRunArgs(unittest.TestCase):
    def test_exact_isolation_argv(self):
        args = lib.build_run_args(spec())
        self.assertEqual(args[0], "run")
        self.assertEqual(args[1], "-d")
        self.assertIn("--name", args)
        self.assertEqual(args[args.index("--name") + 1], "clihost-sbx-demo")
        self.assertEqual(args[args.index("--user") + 1], "10000:10000")
        self.assertEqual(args[args.index("--cpus") + 1], "0.5")
        self.assertEqual(args[args.index("--memory") + 1], str(256 * 1024 * 1024))
        # swap is pinned to the same value: no swap beyond the memory limit
        self.assertEqual(args[args.index("--memory-swap") + 1],
                         args[args.index("--memory") + 1])
        self.assertEqual(args[args.index("--pids-limit") + 1], "64")
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertIn("--read-only", args)
        tmpfs = {args[i + 1] for i, a in enumerate(args) if a == "--tmpfs"}
        self.assertEqual(sorted(tmpfs), sorted([
            "/home/worker:uid=10000,gid=10000,mode=0700",
            "/workspace:uid=10000,gid=10000,mode=0700",
            "/scratch:uid=10000,gid=10000,mode=0700",
            "/tmp:uid=10000,gid=10000,mode=1777",
        ]))
        self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
        self.assertEqual(args[args.index("--security-opt") + 1],
                         "no-new-privileges")
        self.assertEqual(args[args.index("-v") + 1], "/tmp/fixture:/fixture:ro")
        # image and optional command come last, after every flag
        self.assertEqual(args[-1], spec()["image"])
        args_cmd = lib.build_run_args(spec(cmd=["/usr/local/bin/app-server", "--listen"]))
        self.assertEqual(args_cmd[-2:], ["/usr/local/bin/app-server", "--listen"])

    def test_no_ports_ever(self):
        for s in (spec(), spec(cmd=["sleep", "infinity"]), spec(network="sbx-net")):
            args = lib.build_run_args(s)
            for forbidden in ("-p", "-P", "--publish", "--publish-all"):
                self.assertNotIn(forbidden, args)

    def test_validation_failures(self):
        for bad in (
            spec(name="-evil"),
            spec(name="Big"),
            spec(name="a b"),
            spec(name=""),
            spec(network="host"),
            spec(network="bridge"),
            spec(network="default"),
            spec(network=":broken"),
            spec(cpus=0),
            spec(memory_mb=-1),
            spec(pids="many"),
            spec(ro_binds=["/a/b,/tmp:x"]),
            spec(ro_binds=["no-absolute:/fixture"]),
            spec(ro_binds=["/tmp/fix:-evil"]),
            spec(ro_binds=["/tmp/fix:/a:b:c"]),
            spec(cmd="echo hi"),
            spec(image=""),
            spec(image="-evil-image"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(lib.SpecError):
                    lib.build_run_args(bad)

    def test_specs_independent(self):
        other = spec(name="other", cpus=1, memory_mb=512, pids=32, ro_binds=[])
        self.assertTrue(lib.specs_independent(SPEC, other))
        # same limits -> not independent, even with different mounts
        self.assertFalse(lib.specs_independent(SPEC, spec(name="same")))
        # different limits but identical mounts -> still not independent
        self.assertFalse(lib.specs_independent(
            SPEC, spec(name="remounted", cpus=2)))


class TestSandboxLibVerifyInspect(unittest.TestCase):
    def test_correct_container_has_no_violations(self):
        self.assertEqual(lib.verify_inspect(SPEC, correct_inspect()), [])

    def test_each_violation_class_is_caught(self):
        cases = {
            "published port": lambda d: d["HostConfig"].update(
                PortBindings={"8080/tcp": [{}]}),
            "exposed port": lambda d: d["NetworkSettings"].update(
                Ports={"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}),
            "more memory allowed": lambda d: d["HostConfig"].update(
                Memory=str(512 * 1024 * 1024)),
            "swap beyond memory": lambda d: d["HostConfig"].update(
                MemorySwap=str(2 * 512 * 1024 * 1024)),
            "writable rootfs": lambda d: d["HostConfig"].update(ReadonlyRootfs=False),
            "caps kept": lambda d: d["HostConfig"].update(CapDrop=[]),
            "no-new-privileges missing": lambda d: d["HostConfig"].update(
                SecurityOpt=[]),
            "wrong network": lambda d: d["HostConfig"].update(NetworkMode="bridge"),
            "root user": lambda d: d["Config"].update(User="0:0"),
            "restart always": lambda d: d["HostConfig"].update(
                RestartPolicy={"Name": "always"}),
            "missing tmpfs": lambda d: (
                d["Mounts"].pop(0),
                d["HostConfig"]["Tmpfs"].pop("/home/worker"),
            ),
            "writable host bind": lambda d: d["Mounts"].__setitem__(
                4, {"Type": "bind", "Source": "/tmp/fixture",
                    "Destination": "/fixture", "RW": True}),
            "unexpected host bind": lambda d: d["Mounts"].append(
                {"Type": "bind", "Source": "/home/axisrow",
                 "Destination": "/host-home", "RW": False}),
        }
        for name, mutate in cases.items():
            with self.subTest(violation=name):
                data = correct_inspect()
                mutate(data)
                self.assertNotEqual(lib.verify_inspect(SPEC, data), [])


class TestSandboxLibCli(unittest.TestCase):
    def _cli(self, *args, stdin=None):
        return subprocess.run(
            ["python3", str(BIN_DIR / "clihost_sandbox_lib.py"), *args],
            capture_output=True, text=True, input=stdin,
        )

    def test_run_args_cli_round_trip(self):
        out = self._cli("run-args", json.dumps(SPEC))
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("--read-only", out.stdout.splitlines())

    def test_run_args_cli_rejects_bad_spec(self):
        out = self._cli("run-args", json.dumps(spec(network="host")))
        self.assertEqual(out.returncode, 1)
        self.assertIn("forbidden", out.stderr)

    def test_verify_cli_exit_codes(self):
        good = self._cli("verify", json.dumps(SPEC),
                         stdin=json.dumps([correct_inspect()]))
        self.assertEqual(good.returncode, 0, good.stdout)
        bad_data = correct_inspect()
        bad_data["HostConfig"]["PortBindings"] = {"22/tcp": [{}]}
        bad = self._cli("verify", json.dumps(SPEC), stdin=json.dumps([bad_data]))
        self.assertEqual(bad.returncode, 1)
        self.assertIn("ports published", bad.stdout)

    def test_receipt_cli_verdict_and_exit_code(self):
        good = self._cli("receipt", '{"image":"x"}',
                         stdin="a:uid\t1\t\nb:net\t0\tconnected somewhere")
        self.assertEqual(good.returncode, 1)
        payload = json.loads(good.stdout)
        self.assertEqual(payload["verdict"], "fail")
        self.assertEqual(payload["checks"][1]["detail"], "connected somewhere")
        ok = self._cli("receipt", '{"image":"x"}', stdin="a:uid\t1\t\nb:net\t1\t")
        self.assertEqual(ok.returncode, 0)
        self.assertEqual(json.loads(ok.stdout)["verdict"], "pass")

    def test_specs_independent_cli(self):
        other = json.dumps(spec(name="other", cpus=1, memory_mb=512, pids=32,
                                ro_binds=[]))
        self.assertEqual(self._cli("specs-independent", json.dumps(SPEC),
                                   other).returncode, 0)
        same = json.dumps(spec(name="same"))
        self.assertEqual(self._cli("specs-independent", json.dumps(SPEC),
                                   same).returncode, 1)


class TestClihostSandboxDispatcher(unittest.TestCase):
    """Behavioural runs of bin/clihost-sandbox.sh against a fake docker."""

    def _fake_docker(self, tmp_path, selfcheck_output=None, codex_output=None):
        log = tmp_path / "docker.log"
        log.write_text("")
        state = tmp_path / "stopped"
        canned_selfcheck = selfcheck_output if selfcheck_output is not None else "\n".join([
            "ok uid-non-root",
            "ok home-writable",
            "ok workspace-writable",
            "ok scratch-writable",
            "ok rootfs-read-only",
            "ok no-docker-socket",
            "ok no-outbound-network",
            "ok fixture-readable",
            "ok fixture-write-blocked",
            "ok fixture-absent",
            "ok workspace-isolated",
            "ok pids-limit spawned=7 attempted=200",
        ])
        (tmp_path / "selfcheck.txt").write_text(canned_selfcheck + "\n")
        (tmp_path / "codex-probe.txt").write_text((codex_output if codex_output is not None else "\n".join([
            "ok checkout-read-task",
            "ok checkout-write-blocked",
            "ok codex-present version=codex 0.180.0",
            "ok codex-internal-sandbox internal sandbox usable on top of the external one",
            "ok codex-appserver",
            "ok codex-threadsandbox thread started under the controller-supplied policy",
        ])) + "\n")
        for name, cpus, memory_mb, pids, binds in (
            ("smoke-a", 0.5, 256, 64, True),
            ("smoke-b", 1, 512, 32, False),
        ):
            s = spec(name=name, cpus=cpus, memory_mb=memory_mb, pids=pids,
                     ro_binds=["/tmp/fixture:/fixture"] if binds else [])
            (tmp_path / f"inspect-clihost-sbx-{name}.json").write_text(
                json.dumps([correct_inspect(s)]))
        fake = tmp_path / "docker"
        fake.write_text("""#!/bin/bash
printf 'docker' >> "$CLIHOST_TEST_FAKE_LOG"
printf ' %q' "$@" >> "$CLIHOST_TEST_FAKE_LOG"
printf '\\n' >> "$CLIHOST_TEST_FAKE_LOG"

fake_dir="$(dirname "$0")"

first_sbx_name() {
  local a
  for a in "$@"; do
    case "$a" in clihost-sbx-*) echo "$a"; return 0 ;; esac
  done
  echo unknown
}

case "${1:-}" in
  version) echo "29.9.2-fake" ;;
  image) exit 0 ;;
  build) echo "built" ;;
  run) echo "fake-container-id" ;;
  exec)
    for a in "$@"; do
      if [ "$a" = "sbx-codex-probe" ] || [ "$a" = "/usr/local/bin/sbx-codex-probe" ]; then
        cat "$fake_dir/codex-probe.txt"
        exit 0
      fi
      if [ "$a" = "sbx-selfcheck" ] || [ "$a" = "/usr/local/bin/sbx-selfcheck" ]; then
        cat "$fake_dir/selfcheck.txt"
        exit 0
      fi
    done
    if [ -e "$fake_dir/stopped/$(first_sbx_name "$@")" ]; then exit 1; fi
    exit 0 ;;
  stop)
    mkdir -p "$fake_dir/stopped"
    touch "$fake_dir/stopped/$(first_sbx_name "$@")"
    exit 0 ;;
  rm) exit 0 ;;
  ps) exit 0 ;;
  inspect)
    if [ "${2:-}" = "-f" ]; then
      name="$(first_sbx_name "$@")"
      if [ -e "$fake_dir/stopped/${name}" ]; then echo "false"; else echo "true"; fi
      exit 0
    fi
    name="$(first_sbx_name "$@")"
    if [ -f "$fake_dir/inspect-${name}.json" ]; then
      cat "$fake_dir/inspect-${name}.json"
    else
      # any other created worker defaults to the smoke-a isolation profile
      cat "$fake_dir/inspect-clihost-sbx-smoke-a.json"
    fi ;;
  *) exit 2 ;;
esac
""")
        fake.chmod(stat.S_IRWXU)
        return log

    def _run_seq(self, seq, selfcheck_output=None, codex_output=None):
        """Run a sequence of dispatcher invocations in ONE shared environment
        (same fake docker, state dir, spec files). A callable item runs
        mid-sequence inside the shared tmp dir (for spec tampering etc).
        Returns (results, specs, docker_log_text)."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log_path = self._fake_docker(tmp_path, selfcheck_output, codex_output)
            env = dict(os.environ)
            env["SANDBOX_STATE_DIR"] = str(tmp_path / "state")
            env["SANDBOX_IMAGE"] = "clihost-sbx-worker:fake"
            env["HOME"] = str(tmp_path / "home")
            os.makedirs(env["HOME"])
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            env["CLIHOST_TEST_FAKE_LOG"] = str(log_path)
            results = []
            for item in seq:
                if callable(item):
                    item(tmp_path)
                    continue
                results.append(subprocess.run(
                    ["bash", str(SANDBOX_SH), *item],
                    capture_output=True, text=True, env=env,
                ))
            spec_dir = tmp_path / "state"
            specs = {
                p.stem: json.loads(p.read_text())
                for p in sorted(spec_dir.glob("*.json"))
            } if spec_dir.is_dir() else {}
            return results, specs, log_path.read_text()

    def _with_fake(self, args, selfcheck_output=None, codex_output=None):
        """Single dispatcher invocation against the fake docker; returns
        (result, specs, docker_log_text) — the temp dir is already gone."""
        results, specs, log = self._run_seq([args], selfcheck_output, codex_output)
        return results[0], specs, log

    def test_help_prints_usage_and_bare_invocation_exits_two(self):
        result, _, _ = self._with_fake(["help"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Usage", result.stderr)
        bare, _, _ = self._with_fake([])
        self.assertEqual(bare.returncode, 2)
        unknown, _, _ = self._with_fake(["bogus"])
        self.assertEqual(unknown.returncode, 1)
        self.assertIn("unknown subcommand", unknown.stderr)

    def test_create_records_full_isolation_argv_and_spec(self):
        result, specs, log = self._with_fake([
            "create", "demo", "--cpus", "0.5", "--memory-mb", "256",
            "--pids", "64", "--ttl-sec", "0", "--network", "none",
            "--ro-dir", "/tmp/fixture:/fixture",
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        run_lines = [line for line in log.splitlines()
                     if line.startswith("docker run")]
        self.assertEqual(len(run_lines), 1, log)
        for flag in ("--read-only", "--cap-drop", "--security-opt", "--user",
                     "--memory", "--memory-swap", "--pids-limit", "--tmpfs"):
            self.assertIn(flag, run_lines[0], flag)
        self.assertNotRegex(run_lines[0], r"-p( |$)|--publish|-P( |$)")
        self.assertIn("clihost-sbx-demo", run_lines[0])
        self.assertIn("no ttl", result.stderr)
        self.assertEqual(specs.get("demo", {}).get("network"), "none")
        self.assertEqual(specs.get("demo", {}).get("ttl_sec"), 0)

    def test_create_defaults_to_offline_and_ttl_watchdog(self):
        result, specs, log = self._with_fake(["create", "plain"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--network none", log)
        self.assertIn("ttl 3600s", result.stderr)
        self.assertEqual(specs.get("plain", {}).get("ttl_sec"), 3600)

    def test_create_fails_closed_on_bad_input_without_docker_run(self):
        for args in (
            ["create", "-evil"],
            ["create", "Big"],
            ["create", "ok-name", "--network", "host"],
            ["create", "ok-name", "--network", "bridge"],
            ["create", "ok-name", "--unknown-flag"],
            ["create", "ok-name", "--cpus", "0"],
        ):
            with self.subTest(args=args):
                result, _, log = self._with_fake(args)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("docker run", log)

    def test_exec_requires_separator_and_passes_end_of_options(self):
        bad, _, _ = self._with_fake(["exec", "demo", "true"])
        self.assertNotEqual(bad.returncode, 0)
        good, _, log = self._with_fake(["exec", "demo", "--", "git", "--version"])
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertRegex(log, r"exec -u 10000:10000 -w /workspace clihost-sbx-demo git --version")

    def test_verify_matches_live_container_against_recorded_spec(self):
        results, specs, _ = self._run_seq([
            ["create", "demo", "--cpus", "0.5", "--memory-mb", "256",
             "--pids", "64", "--ttl-sec", "0", "--network", "none",
             "--ro-dir", "/tmp/fixture:/fixture"],
            ["verify", "demo"],
        ])
        self.assertEqual(results[0].returncode, 0, results[0].stderr)
        self.assertEqual(specs.get("demo", {}).get("cpus"), 0.5)
        verified = results[1]
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
        self.assertEqual(verified.stdout, "")

    def test_verify_fails_when_live_container_drifts_from_spec(self):
        def tamper_spec(tmp_path):
            spec_file = tmp_path / "state" / "demo.json"
            spec_file.write_text(json.dumps(spec(memory_mb=999)))

        results, _, _ = self._run_seq([
            ["create", "demo", "--memory-mb", "256", "--ttl-sec", "0"],
            tamper_spec,
            ["verify", "demo"],
        ])
        # A tampered recorded spec (operator edited it after create) must not
        # match the live container: verification fails instead of passing.
        self.assertNotEqual(results[1].returncode, 0)
        self.assertIn("memory", results[1].stdout)

    def test_smoke_happy_path_passes_offline(self):
        result, _, log = self._with_fake(["smoke"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("smoke: all checks passed", result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["verdict"], "pass")
        check_names = {c["check"] for c in receipt["checks"]}
        for expected in (
            "worker-a:uid-non-root",
            "worker-a:rootfs-read-only",
            "worker-a:no-docker-socket",
            "worker-a:no-outbound-network",
            "worker-a:fixture-write-blocked",
            "worker-b:fixture-absent",
            "worker-b:workspace-isolated",
            "worker-b:pids-limit",
            "workers-independent-limits",
            "inspect-smoke-a",
            "inspect-smoke-b",
            "stop-independence",
            "ttl-enforced",
        ):
            self.assertIn(expected, check_names)
        self.assertEqual(receipt["meta"]["network"], "none")
        run_lines = [line for line in log.splitlines()
                     if line.startswith("docker run")]
        self.assertEqual(len(run_lines), 3, log)
        for line in run_lines:
            self.assertIn("--network none", line)
            self.assertNotRegex(line, r"-p( |$)|--publish|-P( |$)")

    def test_codex_pilot_build_image_and_run_offline(self):
        # issue #135 acceptance 2: gated codex image build + pilot receipt.
        results, specs, log = self._run_seq([
            ["build-image", "--codex"],
            ["codex-pilot"],
        ])
        self.assertEqual(results[0].returncode, 0, results[0].stderr)
        build_line = [line for line in log.splitlines()
                      if line.startswith("docker build")][0]
        self.assertIn("--build-arg INSTALL_CODEX=true", build_line)
        self.assertIn("clihost-sbx-worker-codex:local", build_line)
        self.assertEqual(results[1].returncode, 0, results[1].stdout + results[1].stderr)
        receipt = json.loads(results[1].stdout)
        self.assertEqual(receipt["verdict"], "pass")
        check_names = {c["check"] for c in receipt["checks"]}
        for expected in (
            "codex:checkout-read-task",
            "codex:checkout-write-blocked",
            "codex:codex-present",
            "codex:codex-internal-sandbox",
            "codex:codex-appserver",
            "codex:codex-threadsandbox",
        ):
            self.assertIn(expected, check_names)
        self.assertIn("supplied by the trusted controller", receipt["meta"]["sandbox_policy"])
        run_lines = [line for line in log.splitlines() if line.startswith("docker run")]
        self.assertEqual(len(run_lines), 1, log)
        self.assertIn("--network none", run_lines[0])
        self.assertIn("/checkout", run_lines[0])
        self.assertIn("clihost-sbx-worker-codex:local", run_lines[0])

    def test_codex_pilot_fails_cleanly_on_empty_probe_output(self):
        # review finding: an empty probe exec (container died before exec)
        # must become a FAIL receipt row, not an unbound-variable crash.
        result, _, _ = self._with_fake(["codex-pilot"], codex_output="")
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["verdict"], "fail")
        failed = {c["check"] for c in receipt["checks"] if not c["pass"]}
        self.assertIn("codex:probe-output", failed)

    def test_codex_pilot_fails_closed_on_probe_failure(self):
        failing = "\n".join([
            "ok checkout-read-task",
            "FAIL checkout-write-blocked wrote into the read-only checkout",
        ])
        result, _, _ = self._with_fake(["codex-pilot"], codex_output=failing)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["verdict"], "fail")
        failed = {c["check"] for c in receipt["checks"] if not c["pass"]}
        self.assertIn("codex:checkout-write-blocked", failed)

    def test_smoke_fails_closed_when_a_selfcheck_check_fails(self):
        failing = "\n".join([
            "ok uid-non-root",
            "FAIL no-outbound-network connected to 1.1.1.1:53",
        ])
        result, _, _ = self._with_fake(["smoke"], selfcheck_output=failing)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["verdict"], "fail")
        failed = {c["check"]: c for c in receipt["checks"]
                  if not c["pass"]}
        self.assertIn("worker-a:no-outbound-network", failed)

    def test_state_dir_mode_is_private_700(self):
        # The spec files record worker configs; the state dir must be 0700.
        mode = {}

        def record_state_dir_mode(tmp_path):
            state_dir = tmp_path / "state"
            mode["value"] = stat.S_IMODE(state_dir.stat().st_mode)

        results, _, _ = self._run_seq([
            ["create", "demo", "--ttl-sec", "0"],
            record_state_dir_mode,
        ])
        self.assertEqual(results[0].returncode, 0, results[0].stderr)
        self.assertEqual(mode.get("value"), 0o700, "state dir must be private")

    def test_create_forwards_container_command_into_spec_and_argv(self):
        results, specs, log = self._run_seq([
            ["create", "demo", "--ttl-sec", "0", "--", "/usr/local/bin/app-server", "--listen"],
        ])
        self.assertEqual(results[0].returncode, 0, results[0].stderr)
        self.assertEqual(specs.get("demo", {}).get("cmd"),
                         ["/usr/local/bin/app-server", "--listen"])
        run_line = [line for line in log.splitlines() if line.startswith("docker run")][0]
        self.assertTrue(run_line.endswith("/usr/local/bin/app-server --listen"), run_line)

    def test_create_survives_hostile_field_values_without_json_corruption(self):
        # A quote or JSON metacharacter in --image / --ro-dir must fail closed
        # with a clean error — never corrupt the spec JSON, never reach docker.
        for args in (
            ["create", "evil", "--image", 'img";,"name":"injected', "--ttl-sec", "0"],
            ["create", "evil", "--ro-dir", "/tmp/a\"b:/fixture", "--ttl-sec", "0"],
            ["create", "evil", "--cpus", "0.5; DROP", "--ttl-sec", "0"],
            ["create", "evil", "--unknown-flag", "x"],
        ):
            with self.subTest(args=args):
                result, _, log = self._run_seq([args])
                self.assertNotEqual(result[0].returncode, 0, result[0].stdout)
                self.assertIn("ERROR", result[0].stderr)
                self.assertNotIn("Traceback", result[0].stderr)
                self.assertNotIn("docker run", log)


class TestSandboxStaticContracts(unittest.TestCase):
    def setUp(self):
        self.dispatcher = SANDBOX_SH.read_text()
        self.selfcheck = SELFCHECK_SH.read_text()
        self.worker_dockerfile = WORKER_DOCKERFILE.read_text()

    def test_scripts_parse_and_use_strict_bash_mode(self):
        for script in (SANDBOX_SH, SELFCHECK_SH):
            with self.subTest(script=script.name):
                self.assertEqual(
                    subprocess.run(["bash", "-n", str(script)],
                                   capture_output=True, text=True).returncode, 0)
        self.assertTrue(SANDBOX_SH.read_text().startswith(
            "#!/bin/bash\nset -euo pipefail\n"))

    def test_scheduler_is_host_only_never_copied_into_an_image(self):
        main = MAIN_DOCKERFILE.read_text()
        self.assertNotIn("clihost-sandbox", main)
        self.assertNotIn("clihost_sandbox_lib", main)
        self.assertNotIn("sandbox/Dockerfile", main)

    def test_scheduler_never_uses_sudo(self):
        for line in self.dispatcher.splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                self.assertNotRegex(line, re.compile(r"(^|[|;&(`$]\s*)sudo\b"))

    def test_selfcheck_pins_the_in_container_contract(self):
        # uid 10000 / fresh mounts / read-only rootfs / no docker socket /
        # offline / ro fixture / cross-worker isolation / pids probe.
        for marker in (
            "uid-non-root",
            "var/run/docker.sock",
            "/dev/tcp/192.0.2.1/53",
            "rootfs-read-only",
            "fixture-write-blocked",
            "workspace-isolated",
            "pids-limit",
            "--workspace-must-be-empty",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.selfcheck)

    def test_worker_image_is_minimal_non_root_without_secrets(self):
        self.assertIn("USER 10000:10000", self.worker_dockerfile)
        self.assertIn("useradd -m -u 10000", self.worker_dockerfile)
        # tini as PID 1: without a reaper, zombies from short-lived children
        # hold the cgroup pids budget and break later `docker exec` calls.
        self.assertIn('ENTRYPOINT ["/usr/bin/tini", "-g", "--"]',
                      self.worker_dockerfile)
        self.assertNotRegex(self.worker_dockerfile,
                            re.compile(r"(TOKEN|PASSWORD|SECRET|KEY\s*=)"))
        # no docker CLI installs on the worker image
        self.assertNotRegex(self.worker_dockerfile,
                            re.compile(r"apt-get install[^\n]*\bdocker\b"))
        # network fetches follow the repo retry convention
        self.assertIn("for i in 1 2 3 4 5", self.worker_dockerfile)

    def test_codex_layer_is_gated_like_every_install_key(self):
        # issue #135 pilot: the Codex layer is a build-time gated addition on
        # the same runtime; the default build stays harness-free.
        for marker in (
            "ARG INSTALL_CODEX=false",
            "FROM debian:bookworm-slim AS runtime-false",
            "FROM node:22-bookworm-slim AS runtime-true",
            "FROM runtime-${INSTALL_CODEX} AS runtime",
            'case "${INSTALL_CODEX}" in',
            "Skipping Codex (INSTALL_CODEX=false)",
            "INSTALL_CODEX='${INSTALL_CODEX}' is invalid",
            "npm install -g @openai/codex@latest",
            "COPY codex-probe.sh /usr/local/bin/sbx-codex-probe",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.worker_dockerfile)
        # the npm install sits ONLY inside the strict gate's true branch
        npm_pos = self.worker_dockerfile.index("npm install -g @openai/codex")
        gate_pos = self.worker_dockerfile.index('case "${INSTALL_CODEX}" in')
        gate_end = self.worker_dockerfile.index("esac", gate_pos)
        self.assertGreater(npm_pos, gate_pos)
        self.assertLess(npm_pos, gate_end)

    def test_codex_probe_pins_the_pilot_contract(self):
        # issue #135 acceptance 2, executed inside the worker container.
        self.codex_probe = (REPO_ROOT / "sandbox" / "codex-probe.sh").read_text()
        for marker in (
            "codex-present",
            # read-only task succeeds (container boundary is the sandbox)
            "checkout-read-task",
            "checkout-write-blocked",
            # diagnostic: is codex's own sandbox usable inside the container
            "codex-internal-sandbox",
            # app-server handshake + controller-supplied sandbox policy
            "codex app-server",
            '"method":"initialize"',
            '"method":"initialized"',
            '"method":"thread/start"',
            "sandboxPolicy",
            "codex-appserver",
            "codex-threadsandbox",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.codex_probe)
        # no real credentials and no model turn in the pilot probe
        for forbidden in ("apiKey", "OPENAI_API_KEY", "login", "turn/start"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.codex_probe)

    def test_ci_runs_the_worker_sandbox_smoke(self):
        ci = CI_YML.read_text()
        self.assertIn("worker-sandbox-smoke", ci)
        self.assertIn("clihost-sandbox.sh smoke", ci)
        self.assertIn("clihost-sandbox.sh build-image", ci)
        # issue #135 acceptance 2 runs in CI too (offline codex pilot)
        self.assertIn("clihost-sandbox.sh build-image --codex", ci)
        self.assertIn("clihost-sandbox.sh codex-pilot", ci)

    def test_claude_md_documents_the_sandbox(self):
        docs = CLAUDE_MD.read_text()
        for marker in (
            "Universal external worker sandbox (issue #135)",
            "clihost-sandbox.sh",
            "clihost_sandbox_lib.py",
            "sbx-selfcheck",
            "--network none",
            "clihost-sbx-worker",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, docs)


if __name__ == "__main__":
    unittest.main()
