"""Guard the Phase 3 tabletop record.

The tabletop is a simulation over the committed 2026-11-24 snapshot. These tests
check that the narrative and the machine-readable record stay consistent, use
role labels only, carry the simulation label, and preserve a deterministic
content digest. They do not execute the exercise or prove any containment.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOC = REPO_ROOT / "docs" / "TABLETOP_2026-12-08.md"
SUMMARY = REPO_ROOT / "deploy" / "evidence" / "tabletop" / "summary.json"
REPORT = REPO_ROOT / "deploy" / "evidence" / "tabletop" / "report.md"

REQUIRED_OFFSETS = ["T+0", "T+5", "T+15", "T+30", "T+60", "T+2h", "T+12h"]
REQUIRED_ROLES = [
    "Asset owner",
    "OT change board",
    "Safety reviewer",
    "SOC-ANALYST-1",
    "OT-ENGINEER-1",
    "Incident commander",
    "Plant operator",
    "Vendor/remote access owner",
    "Legal counsel",
]
REQUIRED_DECISIONS = [
    "Continue operation vs shutdown",
    "Block at gateway vs stop PLC",
    "Preserve evidence vs restore",
    "Notify regulator vs not",
]
REQUIRED_FINDINGS = {
    "queue under-staffing",
    "runbook gaps",
    "missing plant/host telemetry",
    "second reviewer",
    "what would be different in a plant",
}
REQUIRED_INJECT_FIELDS = [
    "id",
    "offset",
    "at_utc",
    "inject",
    "decision",
    "owner",
    "safety_signoff",
    "containment",
    "evidence",
    "regulatory",
]
FORBIDDEN_NAMES = (
    "Liam",
    "CarPer",
    "Alice",
    "Bob",
    "Carol",
    "Dave",
    "Eve",
    "Mallory",
    "Trent",
)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def _load_summary() -> dict:
    return json.loads(SUMMARY.read_text(encoding="utf-8"))


def _canonical(value: dict) -> str:
    """Stable JSON form used for the content digest."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(value: dict) -> str:
    body = {key: item for key, item in value.items() if key != "content_digest"}
    return "sha256:" + hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def test_document_summary_and_report_exist() -> None:
    for path in (DOC, SUMMARY, REPORT):
        assert path.is_file(), path
        assert path.read_text(encoding="utf-8").strip(), path


def test_document_contains_the_required_injects_and_sections() -> None:
    text = DOC.read_text(encoding="utf-8")
    for offset in REQUIRED_OFFSETS:
        assert offset in text, offset
    for heading in (
        "## 1. Scenario",
        "## 3. Minute-by-minute inject timeline",
        "## 4. Decision table",
        "## 5. Findings and actions",
        "## 6. What this does not prove",
        "### 3.1 Picture-changing inject 1",
        "### 3.2 Picture-changing inject 2",
    ):
        assert heading in text, heading

    lowered = text.lower()
    assert "picture-changing inject 1" in lowered
    assert "approved change window" in lowered
    assert "picture-changing inject 2" in lowered
    assert "queue is blind" in lowered
    assert "detection producer" in lowered

    # The scenario must carry the committed queue numbers, and it must be a
    # simulation label rather than an incident claim.
    assert "151" in text
    assert "24 tickets" in text
    assert "27 sla breaches" in lowered
    assert "22 mtta" in lowered
    assert "5 mttr" in lowered
    assert "SIMULATION" in text
    assert "not a claim of a real incident" in lowered


def test_document_uses_role_labels_and_no_personal_names() -> None:
    text = DOC.read_text(encoding="utf-8")
    for role in REQUIRED_ROLES:
        assert role in text, role
    for name in FORBIDDEN_NAMES:
        assert not re.search(rf"\b{re.escape(name)}\b", text), name
    assert not EMAIL_RE.search(text)


def test_summary_has_required_fields_and_consistent_counts() -> None:
    summary = _load_summary()
    assert summary["schema_version"] == 1
    assert summary["simulation"] is True
    assert "SIMULATION" in summary["simulation_label"]
    assert "not a real incident" in summary["simulation_label"]

    scenario = summary["scenario"]
    assert scenario["id"] == "TT-2026-11-24-ALERT-FLOOD"
    assert scenario["snapshot"] == "lab-2026-11-24"
    assert scenario["raw_alerts"] == 151
    assert scenario["episodes"] == 24
    assert scenario["tickets"] == 24
    assert scenario["analysts"] == 1
    assert scenario["sla_breaches"]["mtta"] == 22
    assert scenario["sla_breaches"]["mttr"] == 5
    assert scenario["sla_breaches"]["total"] == 27
    assert scenario["sla_breaches"]["total"] == (
        scenario["sla_breaches"]["mtta"] + scenario["sla_breaches"]["mttr"]
    )

    assert summary["participants"] == [
        "asset owner",
        "OT change board",
        "safety reviewer",
        "SOC-ANALYST-1",
        "OT-ENGINEER-1",
        "incident commander",
        "plant operator",
        "vendor/remote access owner",
        "legal counsel",
    ]

    assert summary["inject_count"] == 7
    assert len(summary["injects"]) == 7
    assert [inject["offset"] for inject in summary["injects"]] == REQUIRED_OFFSETS
    for inject in summary["injects"]:
        for field in REQUIRED_INJECT_FIELDS:
            assert inject[field], (inject["id"], field)

    questions = [decision["question"] for decision in summary["decisions"]]
    assert questions == REQUIRED_DECISIONS
    for decision in summary["decisions"]:
        assert decision["decision"]
        assert decision["deciding_roles"]
        assert decision["safety_signoff"]
        assert decision["rationale"]
        assert decision["reversible"]

    areas = {finding["area"] for finding in summary["findings"]}
    assert REQUIRED_FINDINGS <= areas
    finding_ids = {finding["id"] for finding in summary["findings"]}
    assert len(finding_ids) == len(summary["findings"])
    assert summary["actions"]
    for action in summary["actions"]:
        assert action["finding_id"] in finding_ids
        assert action["action"]
        assert action["owner_role"]
        assert isinstance(action["due_days"], int) and action["due_days"] > 0
        assert action["verification"]

    assert summary["what_this_does_not_prove"]
    does_not_prove = " ".join(summary["what_this_does_not_prove"]).lower()
    for phrase in (
        "no real plant",
        "no regulator",
        "no named people",
        "no observed analyst timestamps",
        "no actual containment",
    ):
        assert phrase in does_not_prove, phrase

    assert summary["content_digest"].startswith("sha256:")


def test_summary_is_deterministic() -> None:
    summary = _load_summary()
    assert summary["content_digest"] == _digest(summary)
    # A generated-at field would make the checked-in record non-deterministic.
    assert "generated_at" not in summary
    assert "created_at" not in summary


def test_report_renders_the_simulation_label_and_required_content() -> None:
    text = REPORT.read_text(encoding="utf-8")
    lowered = text.lower()
    assert "SIMULATION" in text
    assert "not a real incident" in lowered
    assert "TT-2026-11-24-ALERT-FLOOD" in text
    assert "7" in text
    assert "queue under-staffing" in lowered
    assert "runbook gaps" in lowered
    assert "missing plant/host telemetry" in lowered
    assert "second reviewer" in lowered
    assert "what would be different in a plant" in lowered
    for name in FORBIDDEN_NAMES:
        assert not re.search(rf"\b{re.escape(name)}\b", text), name
    assert not EMAIL_RE.search(text)
