"""Offline preview of one synthetic, externally selected quota candidate."""
from datetime import datetime, timezone
import json
import re
import sys


# Narrow synthetic subset of the documented bridge source labels.
SOURCES = {"codex": ("oauth", "codex-cli"), "claude": ("oauth", "cli")}


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value
    ):
        raise ValueError
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def utc(value):
    return value.isoformat().replace("+00:00", "Z")


def positive_int(value):
    return type(value) is int and value > 0


def preview(case):
    """No account lookup, polling, capacity reservation, selection or launch."""
    try:
        return _preview(case)
    except (KeyError, TypeError, ValueError, OverflowError, AttributeError):
        # Never echo rejected input, raw provider diagnostics or account fields.
        return {"decision": "unknown"}


def _preview(case):
    grant = case["grant"]
    scope = grant["scope"]
    mode = case["mode"]
    if (not isinstance(scope, str) or not scope.strip() or scope != case["sampleScope"]
            or case.get("authorized") is not True or case.get("backendAllowed") is not True
            or (mode == "automatic" and case.get("sourceExhaustionConfirmed") is not True)):
        return {"decision": "denied"}

    if mode not in ("manual", "paced", "automatic"):
        raise ValueError
    content = case["structuredContent"]
    if "error" in content or not isinstance(content["providers"], list):
        raise ValueError
    row, = content["providers"]
    if ("error" in row or row["provider"] != grant["provider"]
            or row["source"] != grant["source"]
            or row["source"] not in SOURCES[row["provider"]]):
        raise ValueError

    usage = row["usage"]
    now = instant(case["now"])
    age = (now - instant(usage["updatedAt"])).total_seconds()
    if not positive_int(grant["maxAgeSeconds"]) or not 0 <= age <= grant["maxAgeSeconds"]:
        raise ValueError

    windows = {}
    deadlines = []
    if "retryAfterUntil" in case:
        cooldown = instant(case["retryAfterUntil"])
        if cooldown > now:
            deadlines.append(cooldown)
    for lane, minutes in grant["windows"].items():
        if lane not in ("primary", "secondary", "tertiary") or not positive_int(minutes):
            raise ValueError
        window = usage[lane]
        used = window["usedPercent"]
        reset = instant(window["resetsAt"])
        if (window.get("usageKnown") is not True or type(used) not in (int, float)
                or not 0 <= used <= 100 or reset <= now
                or not positive_int(window["windowMinutes"]) or window["windowMinutes"] != minutes):
            raise ValueError
        if used == 100:
            deadlines.append(reset)
        pace = row.get("pace")
        forecast = pace.get(lane) if pace is not None else None
        lasts = forecast.get("willLastToReset") if forecast is not None else None
        windows[lane] = {
            "remainingPercent": 100 - used,
            "resetsAt": utc(reset),
            "willLastToReset": lasts if isinstance(lasts, bool) else None,
        }
    if not windows:
        raise ValueError

    # A verified blocking deadline takes precedence over any prediction.
    if deadlines:
        return {"decision": "wait", "recheckAt": utc(max(deadlines)), "windows": windows}
    decision = "manual" if mode == "manual" else "eligible"
    if mode == "paced":
        forecasts = [window["willLastToReset"] for window in windows.values()]
        if None in forecasts:
            decision = "unknown"
        elif not all(forecasts):
            decision = "defer"
    return {"decision": decision, "windows": windows}


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


if __name__ == "__main__":
    try:
        result = preview(json.load(sys.stdin, object_pairs_hook=unique_fields))
    except (ValueError, RecursionError):
        result = {"decision": "unknown"}
    print(json.dumps(result, allow_nan=False))
    sys.exit(1 if result["decision"] == "unknown" else 0)
