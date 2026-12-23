#!/usr/bin/env python3
"""Session-list assertions for the headless AO pilot fixtures (issue #144).

Reads `ao session ls --json` output on stdin and checks the worker-session ID
set against the expected one. Exits 0 with a human summary, or 1 with the
mismatch on stderr. Used inside the fixture container (stdlib only).

Usage: count_sessions.py --expect-ids ID1,ID2   # set equality (no duplicates)
       count_sessions.py --expect-count N       # at least N worker sessions
"""
import argparse
import json
import sys


def worker_ids(payload):
    # Pinned AO ls shape: {"data": [...], "meta": ...}; tolerate a bare list
    # and a {"sessions": [...]} shape for robustness.
    sessions = (
        payload if isinstance(payload, list)
        else payload.get("data") or payload.get("sessions") or []
    )
    return [s.get("id", "") for s in sessions if s.get("role", "worker") != "orchestrator"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expect-ids", default="")
    ap.add_argument("--expect-count", type=int, default=None)
    args = ap.parse_args()

    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        print(f"FAIL: session ls output is not JSON: {exc}", file=sys.stderr)
        return 1

    ids = worker_ids(payload)
    ok = True

    if args.expect_count is not None:
        if len(ids) < args.expect_count:
            print(
                f"FAIL: expected at least {args.expect_count} worker session(s), got {len(ids)}: {ids}",
                file=sys.stderr,
            )
            ok = False

    if args.expect_ids:
        expected = set(filter(None, args.expect_ids.split(",")))
        actual = set(ids)
        if actual != expected:
            print(
                f"FAIL: worker session ids {sorted(actual)} != expected {sorted(expected)}"
                f" (duplicates: {len(ids) != len(actual)})",
                file=sys.stderr,
            )
            ok = False

    if ok:
        print(f"OK: worker sessions {sorted(ids)}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
