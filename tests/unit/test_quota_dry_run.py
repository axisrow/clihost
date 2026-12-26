"""Synthetic CodexBar-MCP structuredContent only."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "bin/quota_dry_run.py"
FIXTURE = ROOT / "tests/acceptance/fixtures/quota-paced.json"
sys.path.insert(0, str(SCRIPT.parent))
from quota_dry_run import preview  # noqa: E402


@pytest.fixture
def case():
    return json.loads(FIXTURE.read_text())


def row(case):
    return case["structuredContent"]["providers"][0]


def test_cli(case):
    row(case)["usage"]["identity"] = "secret"
    row(case)["pace"]["primary"]["summary"] = "secret"
    result = subprocess.run([sys.executable, SCRIPT], input=json.dumps(case),
                            text=True, capture_output=True, check=True)
    assert not result.stderr
    assert json.loads(result.stdout) == {
        "decision": "eligible",
        "windows": {"primary": {"remainingPercent": 65, "willLastToReset": True,
                                "resetsAt": "2026-12-26T14:00:00Z"}},
    }


@pytest.mark.parametrize("data", ["secret", "null", '{"authorized":false,"authorized":true}'])
def test_invalid_input_is_redacted(data):
    result = subprocess.run([sys.executable, SCRIPT], input=data, text=True, capture_output=True)
    assert result.returncode != 0 and not result.stderr
    assert json.loads(result.stdout) == {"decision": "unknown"}


@pytest.mark.parametrize("change", [
    {"sampleScope": "other-tenant"}, {"authorized": False}, {"authorized": 1},
    {"backendAllowed": False}, {"backendAllowed": "true"},
])
def test_deny_before_exposing_usage(case, change):
    assert preview(case | change) == {"decision": "denied"}


@pytest.mark.parametrize("change", [
    {"usageKnown": False}, {"usageKnown": 1}, {"usedPercent": True},
    {"usedPercent": -1}, {"usedPercent": 101}, {"usedPercent": float("nan")},
    {"windowMinutes": 60}, {"resetsAt": None}, {"resetsAt": "2026-12-26T12:00:00Z"},
    {"resetsAt": "2026-12-26T13:00:00"},
])
def test_bad_window(case, change):
    row(case)["usage"]["primary"].update(change)
    assert preview(case) == {"decision": "unknown"}


@pytest.mark.parametrize("stamp", ["2026-12-26T11:58:59Z", "2026-12-26T12:00:01Z", None])
def test_bad_sample_time(case, stamp):
    row(case)["usage"]["updatedAt"] = stamp
    assert preview(case) == {"decision": "unknown"}


@pytest.mark.parametrize("change", [
    {"provider": "codex"}, {"source": "web"}, {"source": None},
    {"error": "secret"}, {"usage": {}},
])
def test_untrusted_row(case, change):
    row(case).update(change)
    assert preview(case) == {"decision": "unknown"}


def test_partial_and_mixed_results(case):
    content = case["structuredContent"]
    content["error"] = "secret"
    assert preview(case) == {"decision": "unknown"}
    del content["error"]
    content["providers"].append(row(case))
    assert preview(case) == {"decision": "unknown"}


def test_all_configured_windows_and_native_pace(case):
    case["grant"]["windows"]["secondary"] = 10080
    assert preview(case) == {"decision": "unknown"}
    r = row(case)
    r["usage"]["secondary"] = dict(r["usage"]["primary"], usedPercent=99.5, windowMinutes=10080)
    assert preview(case)["decision"] == "unknown"
    r["pace"]["secondary"] = {"willLastToReset": False}
    result = preview(case)
    assert result["decision"] == "defer"
    assert result["windows"]["secondary"]["remainingPercent"] == 0.5
    assert preview(case | {"mode": "manual"})["decision"] == "manual"


def test_exhaustion_and_cooldown_override_positive_pace(case):
    r = row(case)
    case["retryAfterUntil"] = "2026-12-26T12:02:00Z"
    assert preview(case)["decision"] == "wait"
    r["usage"]["primary"].update(usedPercent=100, resetsAt="2026-12-26T12:01:00Z")
    assert preview(case)["recheckAt"] == case["retryAfterUntil"]
    case["grant"]["windows"]["secondary"] = 10080
    r["usage"]["secondary"] = dict(r["usage"]["primary"], windowMinutes=10080,
                                   resetsAt="2026-12-26T16:00:00+02:00")
    assert preview(case)["recheckAt"] == "2026-12-26T14:00:00Z"


def test_selection_and_confirmed_exhaustion(case):
    case["mode"] = "manual"
    assert preview(case)["decision"] == "manual"
    case["mode"] = "automatic"
    assert preview(case)["decision"] == "denied"
    case["sourceExhaustionConfirmed"] = True
    assert preview(case)["decision"] == "eligible"
    case["backendAllowed"] = False
    assert preview(case) == {"decision": "denied"}


def test_mismatched_harness_source_even_when_grant_agrees(case):
    case["grant"]["source"] = row(case)["source"] = "codex-cli"
    assert preview(case) == {"decision": "unknown"}


def test_codex_reset_does_not_release_an_old_sample(case):
    case["grant"]["provider"] = row(case)["provider"] = "codex"
    case["grant"]["source"] = row(case)["source"] = "codex-cli"
    row(case)["usage"]["primary"]["usedPercent"] = 100
    case["now"] = "2026-12-26T12:00:50Z"
    assert preview(case)["decision"] == "wait"
    case["now"] = "2026-12-26T14:00:00Z"
    assert preview(case) == {"decision": "unknown"}


def test_unknown_forecast_never_invents_a_pace(case):
    row(case)["pace"]["primary"]["willLastToReset"] = "true"
    result = preview(case)
    assert result["decision"] == "unknown"
    assert result["windows"]["primary"]["willLastToReset"] is None


@pytest.mark.parametrize("change", [
    {"mode": "unsupported"}, {"retryAfterUntil": "bad"},
    {"structuredContent": {"providers": []}}, {"structuredContent": None},
])
def test_invalid_envelope(case, change):
    assert preview(case | change) == {"decision": "unknown"}


@pytest.mark.parametrize("pace", [None, {"primary": None}])
@pytest.mark.parametrize("used,cooldown,deadline", [
    (35, None, None),
    (35, "2026-12-26T12:02:00Z", "2026-12-26T12:02:00Z"),
    (100, None, "2026-12-26T14:00:00Z"),
    (100, "2026-12-26T15:00:00Z", "2026-12-26T15:00:00Z"),
])
def test_null_pace_preserves_blocking_deadlines(case, pace, used, cooldown, deadline):
    row(case)["pace"] = pace
    row(case)["usage"]["primary"]["usedPercent"] = used
    if cooldown:
        case["retryAfterUntil"] = cooldown
    result = preview(case)
    assert result["decision"] == ("wait" if deadline else "unknown")
    assert result.get("recheckAt") == deadline
    assert result["windows"]["primary"]["willLastToReset"] is None
