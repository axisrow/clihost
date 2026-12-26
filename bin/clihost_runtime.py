"""One-shot operator view of the billing inventory and native Linux counters."""
import argparse
import json
import os
from pathlib import Path
import re
import time

from clihost_billing_lib import parse_ts


def read(path):
    try:
        return path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""


def number(value):
    return int(value) if value.isdecimal() and len(value) <= 20 else None


def counters(path):
    return {parts[0]: number(parts[1]) for line in read(path).splitlines()
            if len(parts := line.split()) == 2}


def pressure(path):
    match = re.search(r"^some avg10=(\d+(?:\.\d+)?) ", read(path), re.M)
    return float(match[1]) if match and float(match[1]) <= 100 else None


def host_metrics(root, slots, active):
    proc = root / "proc"
    memory = {key: int(kb) * 1024 for key, kb in re.findall(
        r"^(MemAvailable|SwapTotal|SwapFree):\s+(\d+) kB$", read(proc / "meminfo"), re.M)}
    psi = {k: pressure(proc / "pressure" / k) for k in ("cpu", "memory", "io")}
    cpus = len(re.findall(r"^cpu\d+ ", read(proc / "stat"), re.M)) or None
    free = inodes = None
    try:
        fs = os.statvfs(root)
        free = fs.f_bavail * fs.f_frsize
        if fs.f_files:
            inodes = fs.f_favail
    except OSError:
        pass
    available = None if active is None else max(0, slots - active)
    health = "unknown"
    if 0 in (available, free, inodes, memory.get("MemAvailable")) or any(
            value is not None and value >= 90 for value in psi.values()):
        health = "saturated"
    elif None not in (available, cpus, free, inodes, memory.get("MemAvailable"), *psi.values()):
        health = "healthy"
    return dict(cpu_count=cpus, pressure_some_avg10_pct=psi,
                memory_available_bytes=memory.get("MemAvailable"),
                swap_total_bytes=memory.get("SwapTotal"), swap_free_bytes=memory.get("SwapFree"),
                disk_free_bytes=free, inodes_free=inodes, slot_limit=slots,
                active_slots=active, available_slots=available, health=health)


def cgroup(root, cid):
    base = root / "sys/fs/cgroup"
    path = base / "system.slice" / f"docker-{cid}.scope"
    if not path.is_dir():
        path = base / "docker" / cid
    return path


def cpu_delta(before, after):
    if before is None or after is None or after < before:
        return None
    return after - before


def worker(root, row, before):
    cid = row["id"]
    path = cgroup(root, cid)
    cpu = counters(path / "cpu.stat")
    events = counters(path / "memory.events")
    disk = row.get("rootfs_bytes")
    return dict(app=row["app"], container=row["container"], container_id=cid,
                job_id=None, observed_status=row["status"], progress="unknown",
                progress_age_s=None, cpu_usage_us=cpu.get("usage_usec"),
                cpu_delta_us=cpu_delta(before, cpu.get("usage_usec")),
                throttled_periods=cpu.get("nr_throttled"), oom=events.get("oom"),
                oom_kill=events.get("oom_kill"),
                memory_current_bytes=number(read(path / "memory.current")),
                memory_limit_bytes=number(read(path / "memory.max")),
                memory_peak_bytes=number(read(path / "memory.peak")),
                disk_used_bytes=disk if type(disk) is int and disk > 0 else None,
                disk_limit_bytes=None)


def inventory(path, interval):
    try:
        data = json.loads(read(path))
    except ValueError:
        data = None
    if not isinstance(data, dict):
        return "unavailable", None, []
    ts = parse_ts(data.get("ts"))
    age = int(time.time() - ts) if ts is not None else None
    if age is None or age < 0:
        return "unavailable", None, []
    if age > 2.5 * interval:
        return "stale", age, []
    rows = data.get("workers")
    # Empty ps output also occurs on daemon failure. Never advertise free slots.
    if not isinstance(rows, list) or not rows or len(rows) != data.get("samples"):
        return "unavailable", age, []
    seen = set()
    for row in rows:
        if (not isinstance(row, dict)
                or not isinstance(row.get("id"), str)
                or not isinstance(row.get("container"), str)
                or not re.fullmatch("[a-f0-9]{64}", row["id"])
                or row["id"] in seen
                or not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", row["container"])
                or row.get("app") != row["container"].split(".")[0]
                or row.get("status") not in ("running", "exited", "created", "dead",
                                             "paused", "restarting", "removing")):
            return "unavailable", age, []
        seen.add(row["id"])
    return "fresh", age, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("interval", type=int)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--slots", required=True, type=int)
    parser.add_argument("--app")
    parser.add_argument("--sample-ms", type=int, default=0)
    parser.add_argument("--linux-root", type=Path, default=Path("/"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.slots < 1 or args.interval < 1:
        parser.error("slots and interval must be positive")
    if args.sample_ms and not 50 <= args.sample_ms <= 1000:
        parser.error("sample-ms must be zero or 50..1000")
    state, age, rows = inventory(args.metadata, args.interval)
    snapshot = dict(source="billing+linux", monotonic_ns=time.monotonic_ns(),
                    host_id=args.host_id, collector=state, age_s=age)
    if args.app is None:
        active = sum(row["status"] in ("running", "paused", "restarting") for row in rows)
        snapshot["host"] = host_metrics(args.linux_root, args.slots, active if rows else None)
    selected = [row for row in rows if args.app is None or row["app"] == args.app]
    before = {}
    if args.sample_ms and selected:
        for row in selected:
            path = cgroup(args.linux_root, row["id"])
            before[row["id"]] = counters(path / "cpu.stat").get("usage_usec")
        time.sleep(args.sample_ms / 1000)
    snapshot["workers"] = [worker(args.linux_root, row, before.get(row["id"]))
                           for row in selected]
    snapshot["elapsed_ns"] = time.monotonic_ns() - snapshot["monotonic_ns"]
    if args.app is None and snapshot["host"]["health"] == "healthy":
        if any(w["observed_status"] == "running" and w["cpu_usage_us"] is None
               for w in snapshot["workers"]):
            snapshot["host"]["health"] = "unknown"
    print(json.dumps(snapshot, allow_nan=False))


if __name__ == "__main__":
    main()
