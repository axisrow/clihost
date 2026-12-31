"""Offline CLI checks. Neither Docker nor host proc/cgroup files are used."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BIN = Path(__file__).resolve().parents[2] / "bin"
sys.path.insert(0, str(BIN))
import clihost_runtime as runtime  # noqa: E402


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.meta = self.root / "state/last-collect.json"
        self.env = dict(os.environ, CLIHOST_BILLING_DIR=str(self.root),
                        PATH=f"{self.root}:{os.environ['PATH']}", CLIHOST_BILLING_INTERVAL="300")
        self.write("proc/stat", "cpu0 0\ncpu1 0\n")
        self.write("proc/meminfo", "MemAvailable: 100 kB\nSwapFree: 0 kB\nSwapTotal: 1 kB\n")
        for resource in ("cpu", "io", "memory"):
            self.write(f"proc/pressure/{resource}", "some avg10=0.01 avg60=0.00")
        self.rows = []
        for i, key in enumerate("ab", 1):
            app = "clihost-" + key
            self.rows.append(dict(app=app, container=app + ".web.1", id=key * 64,
                                  status="running", command="PRIVATE"))
            group = f"sys/fs/cgroup/docker/{key * 64}"
            self.write(group + "/cpu.stat", f"usage_usec {100*i}\nnr_throttled {i}")
            self.write(group + "/memory.current", str(1024*i))
            self.write(group + "/memory.events", f"oom {i}\noom_kill 0")
            self.write(group + "/memory.max", "max")
        self.save()

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)

    def save(self, seconds=0):
        ts = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=seconds)
        self.write(self.meta, json.dumps(dict(ts=ts.isoformat(), samples=len(self.rows),
                                              workers=self.rows)))

    def cli(self, *args):
        return subprocess.check_output([str(BIN / "clihost-billing.sh"), *args],
                                       env=self.env, text=True)

    def snapshot(self, *args):
        return json.loads(self.cli("runtime", "--linux-root", str(self.root),
                                   "--host-id", "fixture", "--slots", "3", *args))

    def test_capacity_and_counters(self):
        result = self.snapshot("--sample-ms", "50")
        self.assertEqual(result["host"]["health"], "healthy")
        self.assertEqual(result["host"]["available_slots"], 1)
        self.assertEqual(result["host"]["memory_available_bytes"], 102400)
        a, b = result["workers"]
        self.assertEqual((a["cpu_usage_us"], b["cpu_usage_us"]), (100, 200))
        self.assertEqual((a["memory_current_bytes"], b["memory_current_bytes"]), (1024, 2048))
        self.assertEqual((b["oom"], b["throttled_periods"]), (2, 2))
        self.assertEqual(b["cpu_delta_us"], 0)
        self.assertEqual(b["progress"], "unknown")
        self.assertIsNone(b["memory_peak_bytes"])
        self.assertIsNone(b["memory_limit_bytes"])
        self.write("proc/pressure/io", "some avg10=94.00 avg60=0.01")
        self.assertEqual(self.snapshot()["host"]["health"], "saturated")

    def test_app_projection(self):
        result = self.snapshot("--app", "clihost-a")
        self.assertNotIn("host", result)
        self.assertEqual(len(result["workers"]), 1)
        for private in ("PRIVATE", "clihost-b", "b"*64):
            self.assertNotIn(private, json.dumps(result))

    def test_missing_stale_and_invalid(self):
        self.save(900)
        self.assertEqual(self.snapshot()["collector"], "stale")
        self.assertEqual(self.snapshot()["workers"], [])
        self.rows[0]["id"] = "../bad"
        self.save()
        self.assertEqual(self.snapshot()["collector"], "unavailable")
        self.meta.unlink()
        self.assertIsNone(self.snapshot()["host"]["available_slots"])

    def test_fractionally_stale_inventory_has_no_capacity(self):
        self.save(750.125)
        result = self.snapshot()
        self.assertEqual(result["collector"], "stale")
        self.assertEqual(result["workers"], [])
        self.assertIsNone(result["host"]["available_slots"])

    def test_inventory_age_boundaries(self):
        ts = runtime.parse_ts(json.loads(self.meta.read_text())["ts"])
        for elapsed, state, age in [(-0.25, "unavailable", None),
                                    (750, "fresh", 750), (750.25, "stale", 750)]:
            with self.subTest(elapsed=elapsed), patch.object(runtime.time, "time", return_value=ts + elapsed):
                self.assertEqual(runtime.inventory(self.meta, 300)[:2], (state, age))

    def test_counter_reset(self):
        self.assertIsNone(runtime.cpu_delta(100, 5))
        self.assertIsNone(runtime.cpu_delta(None, 5))
        self.assertEqual(runtime.cpu_delta(100, 105), 5)

    def test_collect_to_runtime(self):
        self.jobs()
        self.write("docker", """#!/bin/bash
case "$1" in
  ps) if [[ "$*" == *--filter* ]]; then echo clihost-a.web.1
      else echo '{"ID":"aaaaaaaaaaaa","Names":"clihost-a.web.1","State":"running","Size":"1MB"}'; fi ;;
  inspect) echo '{"name":"/clihost-a.web.1","status":"running","id":"%s","started_at":"%s"}' ;;
  stats) echo '{"Name":"clihost-a.web.1","CPUPerc":"10.00%%"}' ;;
esac
""" % ("a"*64, self.rows[0]["started_at"]))
        (self.root / "docker").chmod(0o700)
        self.cli("collect")
        before = self.cli("raw", "--per-container")
        workers = self.snapshot()["workers"]
        self.assertEqual(len(workers), 1)
        self.assertEqual(workers[0]["cpu_usage_us"], 100)
        self.assertEqual(workers[0]["process_event"], "started")
        self.assertGreater(workers[0]["process_age_s"], 0)
        self.assertEqual(workers[0]["progress"], "running")
        self.assertEqual(workers[0]["job_id"], "job-12")
        self.assertNotIn("job_id", next((self.root / "samples").glob("*.jsonl")).read_text())
        self.assertEqual(before, self.cli("raw", "--per-container"))

    def install_inventory_stub(self):
        self.write("docker", """#!/bin/bash
for key in a b; do
    name=clihost-$key.web.1
    id=$(printf "$key%.0s" {1..64})
    case "$1" in
        ps) if [[ "$*" == *--filter* ]]; then
                [[ "$key" == b && "$MODE" == stats_only ]] && exit 0
                [[ "$key" == b && "$MODE" == filter_partial ]] && exit 7
                echo "$name"
            else
                [[ "$key" == b && "$MODE" == partial ]] && exit 1
                [[ "$key" == b && "$MODE" == *_only ]] && exit 0
                echo '{"ID":"'"${id:0:12}"'","Names":"'"$name"'","State":"running"}'
            fi ;;
        inspect) if [[ "${!#}" == "$name" ]]; then
                [[ "$key" == b && "$MODE" == inspect_failed_only ]] && exit 1
                [[ "$key" == b && "$MODE" == empty_only ]] && exit 0
                echo '{"name":"/'"$name"'","status":"running","id":"'"$id"'"}'
                [[ "$key" == b && "$MODE" == inspect_error ]] && exit 1
            fi ;;
        stats) [[ "$key" == b && "$MODE" == *_only && "$MODE" != stats_only ]] && exit 0
            echo '{"Name":"'"$name"'","CPUPerc":"10.00%"}' ;;
    esac
done
if [[ "$1" == ps ]]; then
    if [[ "$MODE" == failed && "$*" != *--filter* ]]; then exit 1; fi
    if [[ "$MODE" == filter_failed && "$*" == *--filter* ]]; then exit 1; fi
fi
""")
        (self.root / "docker").chmod(0o700)

    def test_filter_failure_preserves_billing_and_invalidates_inventory(self):
        self.install_inventory_stub()
        for mode, code in (("filter_partial", 7), ("filter_failed", 1)):
            with self.subTest(mode=mode):
                self.save()
                self.env["MODE"] = mode
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    self.cli("collect")
                self.assertEqual(error.exception.returncode, code)
                self.assertEqual(json.loads(self.cli("raw", "--per-container")), [])
                self.assertFalse(list((self.root / "samples").glob("*.jsonl")))
                result = self.snapshot()
                self.assertEqual(result["collector"], "unavailable")
                self.assertIsNone(result["host"]["available_slots"])

    def test_incomplete_inventory_never_advertises_slots(self):
        self.install_inventory_stub()
        for mode in ("complete", "partial", "failed", "inspect_only", "stats_only",
                     "inspect_failed_only", "empty_only", "inspect_error"):
            with self.subTest(mode=mode):
                self.env["MODE"] = mode
                self.cli("collect")
                result = self.snapshot("--slots", "2", "--sample-ms", "100")
                if mode == "complete":
                    self.assertEqual(result["host"]["health"], "saturated")
                    self.assertEqual(result["host"]["available_slots"], 0)
                else:
                    self.assertEqual(result["collector"], "unavailable", result["host"])
                    self.assertIsNone(result["host"]["available_slots"])
                    self.assertEqual(result["workers"], [])

    def jobs(self, **changes):
        now = datetime.datetime.now(datetime.timezone.utc)
        self.rows[0]["started_at"] = (now - datetime.timedelta(seconds=100)).isoformat()
        self.save()
        job = dict(app="clihost-a", started_at=self.rows[0]["started_at"], job_id="job-12",
                   progress="running", progress_at=(now - datetime.timedelta(seconds=10)).isoformat(),
                   transcript="PRIVATE")
        job.update(changes)
        path = self.meta.with_name("runtime-jobs.json")
        self.write(path, json.dumps(dict(host_id="fixture", ts=now.isoformat(),
                                         jobs={"a"*64: job})))
        path.chmod(0o600)
        return path

    def test_trusted_progress(self):
        for state in ("running", "waiting_on_model", "waiting_on_gate",
                      "waiting_on_input", "suspected_stall"):
            with self.subTest(state=state):
                self.jobs(progress=state)
                a, b = self.snapshot()["workers"]
                self.assertEqual((a["job_id"], a["progress"]), ("job-12", state))
                self.assertGreaterEqual(a["progress_age_s"], 10)
                self.assertNotIn("PRIVATE", json.dumps(a))
                self.assertIsNone(b["job_id"])
                self.assertEqual(b["progress"], "unknown")

    def test_process_lifecycle_does_not_imply_progress(self):
        self.jobs(progress=None, progress_at=None)
        a = self.snapshot()["workers"][0]
        self.assertEqual((a["job_id"], a["progress"], a["progress_age_s"]),
                         ("job-12", "unknown", None))
        now = datetime.datetime.now(datetime.timezone.utc)
        self.rows[0].update(status="exited", finished_at=now.isoformat())
        self.save()
        a = self.snapshot()["workers"][0]
        self.assertEqual(a["process_event"], "finished")
        self.assertIsNone(a["job_id"])
        self.rows[0].update(status="running", started_at=now.isoformat())
        self.save()
        self.assertIsNone(self.snapshot()["workers"][0]["job_id"])

    def test_untrusted_or_mismatched_jobs(self):
        for key, value in (("app", "clihost-b"), ("started_at", "2020-01-01T00:00:00Z"),
                           ("progress_at", "2099-01-01T00:00:00Z"), ("progress", "PRIVATE")):
            self.jobs(**{key: value})
            self.assertEqual(self.snapshot()["workers"][0]["progress"], "unknown")
        for key, value in (("host_id", "other"), ("ts", "2020-01-01T00:00:00Z")):
            path = self.jobs()
            data = json.loads(path.read_text())
            data[key] = value
            self.write(path, json.dumps(data))
            self.assertIsNone(self.snapshot()["workers"][0]["job_id"])
        path = self.jobs()
        path.chmod(0o666)
        self.assertIsNone(self.snapshot()["workers"][0]["job_id"])
        path.chmod(0o600)
        link = path.with_suffix(".target")
        path.rename(link)
        path.symlink_to(link)
        self.assertIsNone(self.snapshot()["workers"][0]["job_id"])

    def test_tenant_view_requires_grant(self):
        self.jobs()
        snapshot = self.snapshot()
        grants = {"alice": "clihost-a", "bob": "clihost-b"}
        with self.assertRaises(PermissionError):
            runtime.tenant_view(snapshot, "clihost-a", grants)
        alice = runtime.tenant_view(snapshot, "alice", grants)
        self.assertEqual(alice["workers"][0]["job_id"], "job-12")
        bob = runtime.tenant_view(snapshot, "bob", grants)
        self.assertEqual(len(bob["workers"]), 1)
        self.assertNotIn("host", bob)
        for private in ("clihost-a", "job-12", "PRIVATE", "a"*64):
            self.assertNotIn(private, json.dumps(bob))
