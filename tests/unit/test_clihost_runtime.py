"""Offline CLI checks. Neither Docker nor host proc/cgroup files are used."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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

    def test_counter_reset(self):
        self.assertIsNone(runtime.cpu_delta(100, 5))
        self.assertIsNone(runtime.cpu_delta(None, 5))
        self.assertEqual(runtime.cpu_delta(100, 105), 5)

    def test_collect_to_runtime(self):
        self.write("docker", """#!/bin/bash
case "$1" in
  ps) if [[ "$*" == *--filter* ]]; then echo clihost-a.web.1
      else echo '{"ID":"aaaaaaaaaaaa","Names":"clihost-a.web.1","State":"running","Size":"1MB"}'; fi ;;
  inspect) echo '{"name":"/clihost-a.web.1","status":"running","id":"%s"}' ;;
  stats) echo '{"Name":"clihost-a.web.1","CPUPerc":"10.00%%"}' ;;
esac
""" % ("a"*64))
        (self.root / "docker").chmod(0o700)
        self.cli("collect")
        before = self.cli("raw", "--per-container")
        workers = self.snapshot()["workers"]
        self.assertEqual(len(workers), 1)
        self.assertEqual(workers[0]["cpu_usage_us"], 100)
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
