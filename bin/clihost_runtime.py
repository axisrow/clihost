"""One-shot operator view of the billing inventory and native Linux counters."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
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
    elapsed = time.time() - ts if ts is not None else None
    if elapsed is None or elapsed < 0:
        return "unavailable", None, []
    age = int(elapsed)
    if elapsed > 2.5 * interval:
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


def event_time(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|\+00:00)", value):
        return None
    ts = parse_ts(value)
    return ts if ts and ts > 0 else None


def trusted_jobs(path, host_id, interval, now):
    """Only the trusted host account may publish the latest job snapshot."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size > 1024 * 1024):
                return None, {}
            raw = source.read(1024 * 1024 + 1)
            if len(raw) != info.st_size:
                return None, {}
            data = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return None, {}
    if not isinstance(data, dict) or data.get("host_id") != host_id:
        return None, {}
    ts = event_time(data.get("ts"))
    if ts is None or not 0 <= now - ts <= 2.5 * interval:
        return None, {}
    return (ts, data["jobs"]) if isinstance(data.get("jobs"), dict) else (None, {})


def add_events(result, row, snapshot, now):
    started = event_time(row.get("started_at"))
    finished = event_time(row.get("finished_at"))
    result.update(process_event=None, process_age_s=None, progress_at=None)
    if started is None or started > now:
        return
    if row["status"] in ("exited", "dead"):
        if finished is not None and started <= finished <= now:
            result.update(process_event="finished", process_age_s=int(now - finished))
        return
    if row["status"] != "running":
        return
    result.update(process_event="started", process_age_s=int(now - started))
    published, jobs = snapshot
    job = jobs.get(row["id"])
    if (not isinstance(job, dict) or job.get("app") != row["app"]
            or job.get("started_at") != row["started_at"]
            or not isinstance(job.get("job_id"), str)
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", job["job_id"])
            or started > published):
        return
    result["job_id"] = job["job_id"]
    progress = job.get("progress")
    when = event_time(job.get("progress_at"))
    if (progress in ("running", "waiting_on_model", "waiting_on_gate",
                     "waiting_on_input", "suspected_stall")
            and when is not None and started <= when <= published):
        result.update(progress=progress, progress_at=job["progress_at"],
                      progress_age_s=int(now - when))


def tenant_view(snapshot, principal, grants):
    """Host API. The caller supplies an authenticated principal and private grants."""
    app = grants.get(principal) if isinstance(principal, str) and principal else None
    if not isinstance(app, str) or not app:
        raise PermissionError("no application grant")
    return dict(collector=snapshot["collector"], age_s=snapshot["age_s"],
                workers=[w for w in snapshot["workers"] if w["app"] == app])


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
    if selected:
        now = time.time()
        jobs = trusted_jobs(args.metadata.with_name("runtime-jobs.json"), args.host_id,
                            args.interval, now)
        for result, row in zip(snapshot["workers"], selected):
            add_events(result, row, jobs, now)
    snapshot["elapsed_ns"] = time.monotonic_ns() - snapshot["monotonic_ns"]
    if args.app is None and snapshot["host"]["health"] == "healthy":
        if any(w["observed_status"] == "running" and w["cpu_usage_us"] is None
               for w in snapshot["workers"]):
            snapshot["host"]["health"] = "unknown"
    print(json.dumps(snapshot, allow_nan=False))


if __name__ == "__main__":
    main()
