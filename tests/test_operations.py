"""Guard the simulated SOC queue and the operations runbook index.

The queue is a deterministic model, so its committed output must equal a fresh
run. The runbook index is the operational entry point, so every path it
advertises must exist.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from analysis.queue.simulate import (  # noqa: E402
    ROLE_OT_ENGINEER,
    ROLE_OWNER,
    SLA,
    build,
    compute_metrics,
    latency_stats,
    parse_timestamp,
)

RUNBOOKS = REPO_ROOT / "docs" / "runbooks"
README = RUNBOOKS / "README.md"
QUEUE_FILE = REPO_ROOT / "analysis" / "queue" / "queue.jsonl"
SUMMARY_JSON = REPO_ROOT / "analysis" / "out" / "queue-summary.json"
SUMMARY_MD = REPO_ROOT / "analysis" / "out" / "queue-summary.md"


def _queue_tickets() -> list[dict]:
    return [
        json.loads(line)
        for line in QUEUE_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_committed_queue_summary_equals_a_fresh_run() -> None:
    tickets, summary, report = build()
    committed = json.loads(SUMMARY_JSON.read_text(encoding="utf-8"))
    assert committed == summary
    assert SUMMARY_MD.read_text(encoding="utf-8") == report
    assert _queue_tickets() == tickets


def test_every_ticket_has_ordered_timestamps_and_a_role_owner() -> None:
    tickets = _queue_tickets()
    assert tickets
    assert sum(ticket["raw_alerts"] for ticket in tickets) == 151
    for ticket in tickets:
        opened = parse_timestamp(ticket["ticket_opened_at"])
        acknowledged = parse_timestamp(ticket["acknowledged_at"])
        resolved = parse_timestamp(ticket["resolved_at"])
        assert opened <= acknowledged <= resolved, ticket["ticket_id"]
        assert ticket["owner"] == ROLE_OWNER
        assert ticket["support_role"] in (None, ROLE_OT_ENGINEER)
        assert ticket["status"] == "resolved"
        assert ticket["mtta_seconds"] == int(round((acknowledged - opened).total_seconds()))
        assert ticket["mttr_seconds"] == int(round((resolved - opened).total_seconds()))


def test_mtta_math_on_a_small_fixture() -> None:
    # Three tickets with explicit latencies; the p95 uses nearest-rank, so the
    # third value is the 95th percentile for a sample of three.
    tickets = [
        {
            "severity": "critical",
            "acknowledged_at": "2026-01-01T00:00:10Z",
            "resolved_at": "2026-01-01T00:01:40Z",
            "mtta_seconds": 10,
            "mttr_seconds": 100,
            "mtta_breach": 10 > SLA["critical"]["mtta_seconds"],
            "mttr_breach": 100 > SLA["critical"]["mttr_seconds"],
        },
        {
            "severity": "high",
            "acknowledged_at": "2026-01-01T00:01:00Z",
            "resolved_at": "2026-01-01T00:16:40Z",
            "mtta_seconds": 60,
            "mttr_seconds": 1000,
            "mtta_breach": 60 > SLA["high"]["mtta_seconds"],
            "mttr_breach": 1000 > SLA["high"]["mttr_seconds"],
        },
        {
            "severity": "medium",
            "acknowledged_at": "2026-01-01T01:06:40Z",
            "resolved_at": "2026-01-02T01:00:00Z",
            "mtta_seconds": 4000,
            "mttr_seconds": 90000,
            "mtta_breach": 4000 > SLA["medium"]["mtta_seconds"],
            "mttr_breach": 90000 > SLA["medium"]["mttr_seconds"],
        },
    ]
    metrics = compute_metrics(tickets)
    assert metrics["mtta_seconds"] == {
        "count": 3,
        "mean": 1356.7,
        "median": 60.0,
        "p95": 4000.0,
    }
    assert metrics["mttr_seconds"] == {
        "count": 3,
        "mean": 30366.7,
        "median": 1000.0,
        "p95": 90000.0,
    }
    assert metrics["sla_breaches"]["mtta"] == 1
    assert metrics["sla_breaches"]["mttr"] == 1
    assert metrics["sla_breaches"]["total"] == 2


def test_latency_stats_are_stable_for_empty_and_single_values() -> None:
    assert latency_stats([]) == {"count": 0, "mean": None, "median": None, "p95": None}
    assert latency_stats([42]) == {"count": 1, "mean": 42.0, "median": 42.0, "p95": 42.0}


def test_queue_summary_contains_the_simulation_label_and_required_counts() -> None:
    _, summary, report = build()
    assert summary["simulation"] is True
    assert "SIMULATION" in summary["label"]
    assert "not observed" in summary["label"]
    assert summary["raw_alerts"] == 151
    assert summary["tickets"] == 24
    assert summary["acknowledged"] == 24
    assert summary["resolved"] == 24
    assert summary["mtta_seconds"]["count"] == 24
    assert summary["mttr_seconds"]["count"] == 24
    assert summary["sla_breaches"]["total"] == (
        summary["sla_breaches"]["mtta"] + summary["sla_breaches"]["mttr"]
    )
    assert summary["queue_depth_by_hour"]
    assert "not observed" in report
    assert "deterministic model" in report
    assert "SIMULATION" in SUMMARY_MD.read_text(encoding="utf-8")


def test_every_runbook_path_in_the_index_exists() -> None:
    text = README.read_text(encoding="utf-8")
    paths = re.findall(r"\[[^\]]+\]\(([^)]+\.md)\)", text)
    assert paths, "runbook index has no links"
    assert "detections" in text.lower()
    assert "health signals" in text.lower()
    for value in paths:
        if value.startswith("http://") or value.startswith("https://"):
            continue
        assert (RUNBOOKS / value).resolve().exists(), value


def test_every_stable_runbook_row_points_at_an_existing_file() -> None:
    for line in README.read_text(encoding="utf-8").splitlines():
        if "| stable |" not in line:
            continue
        match = re.search(r"\[[^\]]+\]\(([^)]+\.md)\)", line)
        assert match, line
        assert (RUNBOOKS / match.group(1)).resolve().exists(), line
