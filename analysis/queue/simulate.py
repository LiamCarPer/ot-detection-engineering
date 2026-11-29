"""Build a deterministic simulated SOC queue from the committed lab snapshot.

The input is the pinned 2026-11-24 alert burst (151 alerts, 160 seconds) and
the case-study summary. The output is one ticket per 60-second episode plus a
summary of acknowledgement and resolution times under a documented staffing
model. **The timestamps are modelled, not observed.** No analyst action times
exist in the lab data; this script turns the queue-shape question into a
reproducible arithmetic exercise, not a claim about human performance.

Usage:
    python analysis/queue/simulate.py
    python analysis/queue/simulate.py --check
"""

from __future__ import annotations

import argparse
import heapq
import json
import math
import statistics
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analysis.lab_case_study import build_episodes, load_alerts, parse_timestamp  # noqa: E402

ALERTS = REPO_ROOT / "analysis" / "data" / "lab-2026-11-24" / "alerts.jsonl"
CASE_SUMMARY = REPO_ROOT / "analysis" / "out" / "summary.json"
CATALOGUE = REPO_ROOT / "metadata" / "detection-catalog.yaml"
OUT_DIR = REPO_ROOT / "analysis" / "out"
QUEUE_FILE = REPO_ROOT / "analysis" / "queue" / "queue.jsonl"
SUMMARY_JSON = OUT_DIR / "queue-summary.json"
SUMMARY_MD = OUT_DIR / "queue-summary.md"

# The episode window is the case study's, so the ticket count is auditable
# against analysis/out/summary.json rather than being a second definition.
EPISODE_WINDOW_SECONDS = 60
GROUP_WAIT_SECONDS = 30
CRITICAL_GROUP_WAIT_SECONDS = 0
HANDOVER_MINUTES = 10

# One SOC analyst per shift, no surge. The service times are deliberately
# round numbers: they are a staffing assumption, not a measurement.
SERVICE_MINUTES = {
    "critical": 60,
    "high": 30,
    "medium": 20,
    "low": 10,
    "unmapped": 30,
}
PRIORITY = {
    "critical": 0,
    "high": 1,
    "unmapped": 1,
    "medium": 2,
    "low": 3,
}

# SLA targets. MTTA is measured from ticket open (episode first seen plus
# group_wait) to acknowledgement; MTTR from ticket open to resolution.
SLA = {
    "critical": {"mtta_seconds": 5 * 60, "mttr_seconds": 2 * 60 * 60},
    "high": {"mtta_seconds": 15 * 60, "mttr_seconds": 8 * 60 * 60},
    "medium": {"mtta_seconds": 60 * 60, "mttr_seconds": 24 * 60 * 60},
    "low": {"mtta_seconds": 4 * 60 * 60, "mttr_seconds": 72 * 60 * 60},
    "unmapped": {"mtta_seconds": 15 * 60, "mttr_seconds": 8 * 60 * 60},
}

# The catalogue has no lab_alert_types for a few rules, and the lab emits three
# alert types the repository does not implement. These aliases are explicit and
# traceable; an alert type with no row here stays "unmapped" rather than being
# guessed.
ALERT_TYPE_ALIASES = {
    "HMI_LOGIN_FAILURE": "ot_hmi_login_failure",
    "OT_BRUTE_FORCE_SCAN": "ot_modbus_exception_flood",
    "OT_PORT_SCAN": "ot_firewall_control_port_scan",
    "DETECTION_SERVICE_DOWN": "ot_detection_service_down",
}

OT_CONTROL_TYPES = {
    "UNAUTHORIZED_MODBUS_WRITE",
    "PROCESS_SAFETY_VIOLATION",
    "DNP3_UNAUTHORIZED_CONTROL",
    "DNP3_RESTART_COMMAND",
    "DNP3_UNSOLICITED_DISABLED",
    "OPCUA_WRITE_REQUEST",
    "OPCUA_METHOD_CALL",
    "S7COMM_PROGRAM_DOWNLOAD",
    "S7COMM_PROGRAM_UPLOAD",
    "S7COMM_CHANGE_OPERATING_MODE",
    "MODBUS_COIL_WRITE",
    "MODBUS_BLOCK_READ",
    "PLC_LOGIC_TAMPERED",
    "DETECTION_SERVICE_DOWN",
}

ROLE_OWNER = "SOC-ANALYST-1"
ROLE_OT_ENGINEER = "OT-ENGINEER-1"

SIMULATION_LABEL = (
    "SIMULATION — deterministic model over the committed 151-alert snapshot; "
    "timestamps are modelled, not observed."
)


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def severity_map() -> tuple[dict[str, str], dict[str, str]]:
    """Return alert-type -> severity and alert-type -> basis.

    The primary source is the catalogue's lab_alert_types. The aliases cover
    rules whose catalogue record has no lab_alert_types and the lab-only alert
    types that map to an existing correlation rule. C2_BEACON has no matching
    repository rule, so it stays unmapped.
    """
    catalogue = yaml.safe_load(CATALOGUE.read_text(encoding="utf-8"))
    by_rule = {str(rule["id"]): rule for rule in catalogue["rules"]}
    by_rule_path = {str(rule["rule"]): rule for rule in catalogue["rules"]}
    severity: dict[str, str] = {}
    basis: dict[str, str] = {}
    for rule in catalogue["rules"]:
        for alert_type in rule.get("lab_alert_types") or []:
            severity[str(alert_type)] = str(rule["severity"])
            basis[str(alert_type)] = f"catalogue {rule['rule']} lab_alert_types"

    for alert_type, rule_id in ALERT_TYPE_ALIASES.items():
        rule = by_rule.get(rule_id)
        if rule is None:
            rule = by_rule_path.get(f"rules/sigma/ot/{rule_id}.yml")
        if rule is None:
            raise SystemExit(f"alias for {alert_type} points at unknown rule {rule_id}")
        severity[alert_type] = str(rule["severity"])
        basis[alert_type] = f"catalogue alias {rule['rule']} (lab-only alert type)"
    return severity, basis


def ticket_severity(
    alert_type: str, severity: dict[str, str], basis: dict[str, str]
) -> tuple[str, str]:
    if alert_type in severity:
        return severity[alert_type], basis[alert_type]
    return "unmapped", "no catalogue lab_alert_type and no explicit alias"


def campaign_for(episode: Any, campaigns: list[dict[str, Any]]) -> dict[str, Any] | None:
    first = iso(episode.first)
    for campaign in campaigns:
        if campaign.get("source_ip") != episode.source_ip:
            continue
        if campaign["first_seen"] <= first <= campaign["last_seen"]:
            return campaign
    return None


def shift_for(moment: datetime) -> str:
    return "day" if 7 <= moment.hour < 19 else "night"


def build_tickets() -> list[dict[str, Any]]:
    alerts = load_alerts(ALERTS)
    summary = json.loads(CASE_SUMMARY.read_text(encoding="utf-8"))
    episodes = build_episodes(alerts, EPISODE_WINDOW_SECONDS)
    campaigns = summary["campaigns"]["items"]
    severity, basis = severity_map()

    tickets: list[dict[str, Any]] = []
    for index, episode in enumerate(episodes, start=1):
        severity_value, severity_basis = ticket_severity(episode.alert_type, severity, basis)
        wait = CRITICAL_GROUP_WAIT_SECONDS if severity_value == "critical" else GROUP_WAIT_SECONDS
        opened = episode.first + timedelta(seconds=wait)
        campaign = campaign_for(episode, campaigns)
        tickets.append(
            {
                "ticket_id": f"T{index:02d}",
                "alert_type": episode.alert_type,
                "source_ip": episode.source_ip,
                "dest_ip": episode.dest_ip,
                "raw_alerts": episode.count,
                "episode_first_seen": iso(episode.first),
                "episode_last_seen": iso(episode.last),
                "ticket_opened_at": iso(opened),
                "severity": severity_value,
                "severity_basis": severity_basis,
                "campaign_id": campaign["id"] if campaign else None,
                "campaign_label": campaign["label"] if campaign else None,
                "shift": shift_for(opened),
                "owner": ROLE_OWNER,
                "support_role": (
                    ROLE_OT_ENGINEER if episode.alert_type in OT_CONTROL_TYPES else None
                ),
                "modelled_service_minutes": SERVICE_MINUTES[severity_value],
                "acknowledged_at": None,
                "resolved_at": None,
                "status": "open",
            }
        )
    return tickets


def next_shift_boundary(moment: datetime) -> datetime:
    base = moment.replace(minute=0, second=0, microsecond=0)
    for day in (0, 1):
        day_base = base + timedelta(days=day)
        for hour in (7, 19):
            candidate = day_base.replace(hour=hour)
            if candidate > moment:
                return candidate
    raise AssertionError("no shift boundary found")


def skip_handover(moment: datetime) -> datetime:
    for hour in (7, 19):
        start = moment.replace(hour=hour, minute=0, second=0, microsecond=0)
        end = start + timedelta(minutes=HANDOVER_MINUTES)
        if start <= moment < end:
            return end
    return moment


def simulate_queue(tickets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Single-server, severity-priority queue with critical preemption.

    Acknowledgement is when SOC-ANALYST-1 starts the ticket, not when the
    ticket is created. A critical ticket preempts non-critical work; a
    preempted ticket keeps its original acknowledgement time. Work pauses for
    the 10-minute shift handover at 07:00 and 19:00 UTC.
    """
    scheduled = [dict(ticket) for ticket in tickets]
    for ticket in scheduled:
        ticket["_opened"] = parse_timestamp(ticket["ticket_opened_at"])
        ticket["_remaining"] = ticket["modelled_service_minutes"] * 60
        ticket["_ack"] = None
        ticket["_resolved"] = None
        ticket["_seq"] = 0

    ordered = sorted(scheduled, key=lambda item: (item["_opened"], item["ticket_id"]))
    waiting: list[tuple] = []
    sequence = 0
    index = 0
    moment = ordered[0]["_opened"]
    current: dict[str, Any] | None = None

    def push(ticket: dict[str, Any]) -> None:
        nonlocal sequence
        sequence += 1
        ticket["_seq"] = sequence
        heapq.heappush(
            waiting,
            (
                PRIORITY[ticket["severity"]],
                ticket["_opened"],
                ticket["ticket_id"],
                sequence,
                ticket,
            ),
        )

    while index < len(ordered) or waiting or current is not None:
        moment = skip_handover(moment)
        while index < len(ordered) and ordered[index]["_opened"] <= moment:
            push(ordered[index])
            index += 1

        if (
            current is not None
            and current["severity"] != "critical"
            and waiting
            and waiting[0][4]["severity"] == "critical"
        ):
            push(current)
            current = None

        if current is None:
            if waiting:
                current = heapq.heappop(waiting)[4]
                if current["_ack"] is None:
                    current["_ack"] = moment
            elif index < len(ordered):
                moment = max(moment, skip_handover(ordered[index]["_opened"]))
                continue
            else:
                break

        finish = moment + timedelta(seconds=current["_remaining"])
        next_arrival = ordered[index]["_opened"] if index < len(ordered) else None
        boundary = next_shift_boundary(moment)

        if next_arrival is not None and next_arrival <= min(finish, boundary):
            current["_remaining"] -= (next_arrival - moment).total_seconds()
            moment = next_arrival
            continue

        if boundary < finish and (next_arrival is None or boundary <= next_arrival):
            current["_remaining"] -= (boundary - moment).total_seconds()
            moment = boundary + timedelta(minutes=HANDOVER_MINUTES)
            continue

        moment = finish
        current["_resolved"] = moment
        current = None

    for ticket in scheduled:
        if ticket["_ack"] is None or ticket["_resolved"] is None:
            ticket["status"] = "open"
            ticket["acknowledged_at"] = None
            ticket["resolved_at"] = None
            ticket["mtta_seconds"] = None
            ticket["mttr_seconds"] = None
            ticket["mtta_breach"] = None
            ticket["mttr_breach"] = None
            continue
        mtta = int(round((ticket["_ack"] - ticket["_opened"]).total_seconds()))
        mttr = int(round((ticket["_resolved"] - ticket["_opened"]).total_seconds()))
        ticket["acknowledged_at"] = iso(ticket["_ack"])
        ticket["resolved_at"] = iso(ticket["_resolved"])
        ticket["mtta_seconds"] = mtta
        ticket["mttr_seconds"] = mttr
        ticket["mtta_breach"] = mtta > SLA[ticket["severity"]]["mtta_seconds"]
        ticket["mttr_breach"] = mttr > SLA[ticket["severity"]]["mttr_seconds"]
        ticket["status"] = "resolved"

    for ticket in scheduled:
        for key in [key for key in ticket if key.startswith("_")]:
            del ticket[key]
    return sorted(scheduled, key=lambda item: item["ticket_id"])


def latency_stats(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"count": 0, "mean": None, "median": None, "p95": None}
    ordered = sorted(values)
    # Nearest-rank p95: the smallest value at or above the 95th percentile.
    rank = max(1, math.ceil(0.95 * len(ordered)))
    return {
        "count": len(ordered),
        "mean": round(statistics.mean(ordered), 1),
        "median": round(statistics.median(ordered), 1),
        "p95": round(float(ordered[rank - 1]), 1),
    }


def compute_metrics(tickets: list[dict[str, Any]]) -> dict[str, Any]:
    mtta = [ticket["mtta_seconds"] for ticket in tickets if ticket.get("mtta_seconds") is not None]
    mttr = [ticket["mttr_seconds"] for ticket in tickets if ticket.get("mttr_seconds") is not None]
    mtta_breaches = sum(1 for ticket in tickets if ticket.get("mtta_breach") is True)
    mttr_breaches = sum(1 for ticket in tickets if ticket.get("mttr_breach") is True)

    by_severity: list[dict[str, Any]] = []
    for severity in ("critical", "high", "medium", "low", "unmapped"):
        subset = [ticket for ticket in tickets if ticket["severity"] == severity]
        if not subset:
            continue
        by_severity.append(
            {
                "severity": severity,
                "tickets": len(subset),
                "mtta_seconds": SLA[severity]["mtta_seconds"],
                "mttr_seconds": SLA[severity]["mttr_seconds"],
                "mtta_breaches": sum(1 for ticket in subset if ticket.get("mtta_breach") is True),
                "mttr_breaches": sum(1 for ticket in subset if ticket.get("mttr_breach") is True),
            }
        )

    return {
        "tickets": len(tickets),
        "acknowledged": sum(1 for ticket in tickets if ticket.get("acknowledged_at")),
        "resolved": sum(1 for ticket in tickets if ticket.get("resolved_at")),
        "mtta_seconds": latency_stats(mtta),
        "mttr_seconds": latency_stats(mttr),
        "sla_breaches": {
            "mtta": mtta_breaches,
            "mttr": mttr_breaches,
            "total": mtta_breaches + mttr_breaches,
            "by_severity": by_severity,
        },
        "severity_counts": dict(sorted(Counter(ticket["severity"] for ticket in tickets).items())),
    }


def queue_depth_by_hour(tickets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    opened = [parse_timestamp(ticket["ticket_opened_at"]) for ticket in tickets]
    resolved = [
        parse_timestamp(ticket["resolved_at"]) for ticket in tickets if ticket.get("resolved_at")
    ]
    if not opened:
        return []
    start = min(opened).replace(minute=0, second=0, microsecond=0)
    end = max(resolved).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)

    rows: list[dict[str, Any]] = []
    hour = start
    while hour < end:
        hour_end = hour + timedelta(hours=1)
        opened_count = sum(
            1
            for ticket in tickets
            if hour <= parse_timestamp(ticket["ticket_opened_at"]) < hour_end
        )
        ack_count = sum(
            1
            for ticket in tickets
            if ticket.get("acknowledged_at")
            and hour <= parse_timestamp(ticket["acknowledged_at"]) < hour_end
        )
        resolved_count = sum(
            1
            for ticket in tickets
            if ticket.get("resolved_at")
            and hour <= parse_timestamp(ticket["resolved_at"]) < hour_end
        )
        open_at_end = sum(
            1
            for ticket in tickets
            if parse_timestamp(ticket["ticket_opened_at"]) < hour_end
            and (
                not ticket.get("resolved_at") or parse_timestamp(ticket["resolved_at"]) >= hour_end
            )
        )
        rows.append(
            {
                "hour": iso(hour),
                "opened": opened_count,
                "acknowledged": ack_count,
                "resolved": resolved_count,
                "open_at_end": open_at_end,
            }
        )
        hour = hour_end
    return rows


def build_summary(tickets: list[dict[str, Any]]) -> dict[str, Any]:
    summary = json.loads(CASE_SUMMARY.read_text(encoding="utf-8"))
    metrics = compute_metrics(tickets)
    first_opened = min(parse_timestamp(ticket["ticket_opened_at"]) for ticket in tickets)
    last_resolved = max(parse_timestamp(ticket["resolved_at"]) for ticket in tickets)
    return {
        "label": SIMULATION_LABEL,
        "simulation": True,
        "ticket_unit": "one ticket per 60-second episode; not one per notification group",
        "snapshot": summary["snapshot"],
        "raw_alerts": summary["alerts"]["raw"],
        "case_study_episodes": summary["episodes"]["total"],
        "tickets": metrics["tickets"],
        "acknowledged": metrics["acknowledged"],
        "resolved": metrics["resolved"],
        "first_ticket_opened_at": iso(first_opened),
        "last_ticket_resolved_at": iso(last_resolved),
        "mtta_seconds": metrics["mtta_seconds"],
        "mttr_seconds": metrics["mttr_seconds"],
        "sla_breaches": metrics["sla_breaches"],
        "severity_counts": metrics["severity_counts"],
        "queue_depth_by_hour": queue_depth_by_hour(tickets),
        "provenance": {
            "source_repository": summary["provenance"]["source_repository"],
            "source_commit": summary["provenance"]["source_commit"],
            "captured_at": summary["provenance"]["captured_at"],
            "captured_until": summary["provenance"]["captured_until"],
            "alerts": "analysis/data/lab-2026-11-24/alerts.jsonl",
            "case_study": "analysis/out/summary.json",
            "catalogue": "metadata/detection-catalog.yaml",
            "tickets": "analysis/queue/queue.jsonl",
            "generated_by": "analysis/queue/simulate.py",
        },
        "model": {
            "staffing": "one SOC-ANALYST-1 per shift; no surge analyst",
            "shifts": "24/7 simulated watch, day 07:00-19:00 UTC, night 19:00-07:00 UTC",
            "handover": f"{HANDOVER_MINUTES}-minute pause at 07:00 and 19:00 UTC",
            "queue_policy": (
                "critical, then high/unmapped, then medium, then low; FIFO within rank; "
                "an arriving critical preempts non-critical work"
            ),
            "acknowledgement": "when SOC-ANALYST-1 starts the ticket",
            "resolution": "when the modelled service time completes",
            "group_wait_seconds": {
                "critical": CRITICAL_GROUP_WAIT_SECONDS,
                "other": GROUP_WAIT_SECONDS,
            },
            "service_minutes": SERVICE_MINUTES,
            "sla_seconds": SLA,
            "episode_window_seconds": EPISODE_WINDOW_SECONDS,
        },
        "assumptions": [
            "One ticket per 60-second episode, matching analysis/out/summary.json; "
            "notification grouping is not the ticket unit.",
            "Ticket open is the episode first seen plus the Alertmanager group_wait: "
            "0 s for critical, 30 s otherwise.",
            "One SOC-ANALYST-1 works the queue; OT-ENGINEER-1 is a named support "
            "role, but engineer queue capacity is not modelled.",
            "Critical preempts non-critical work; a preempted ticket keeps its "
            "original acknowledgement time and resumes later.",
            "Service times are fixed per severity and are not measured: critical "
            "60 min, high/unmapped 30 min, medium 20 min, low 10 min.",
            "Severity is the catalogue's rule severity for the alert type. "
            "HMI_LOGIN_FAILURE, OT_BRUTE_FORCE_SCAN, OT_PORT_SCAN and "
            "DETECTION_SERVICE_DOWN use explicit catalogue aliases; C2_BEACON has "
            "no repository rule and stays unmapped, with the high SLA applied.",
            "MTTA is acknowledged_at minus ticket_opened_at. MTTR is resolved_at "
            "minus ticket_opened_at. Times are UTC and rounded to the nearest second.",
        ],
        "does_not_prove": [
            "It does not observe analyst actions: the lab has no acknowledgement "
            "or resolution timestamps.",
            "It is not a forecast of a real SOC, a plant's staffing level, or a 24/7 service.",
            "It does not model parallel OT engineering, vendor support, incident "
            "command or shift fatigue.",
            "It does not score detection quality, only queue arithmetic over a fixed snapshot.",
        ],
    }


def render_markdown(summary: dict[str, Any], tickets: list[dict[str, Any]]) -> str:
    mtta = summary["mtta_seconds"]
    mttr = summary["mttr_seconds"]
    breaches = summary["sla_breaches"]
    lines = [
        "# Simulated SOC queue — 2026-11-24 lab snapshot",
        "",
        f"**{summary['label']}**",
        "",
        "This is a deterministic model over the committed 151-alert snapshot. It "
        "creates one ticket per 60-second episode (the case study's 24 episodes), "
        "then applies the staffing, shift, priority and service-time rules below. "
        "The timestamps are **not observed**; the lab data contains no analyst "
        "action times.",
        "",
        "## At a glance",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Raw alerts | {summary['raw_alerts']} |",
        f"| Case-study episodes | {summary['case_study_episodes']} |",
        f"| Tickets | {summary['tickets']} |",
        f"| Acknowledged | {summary['acknowledged']} |",
        f"| Resolved | {summary['resolved']} |",
        f"| MTTA mean / median / p95 (s) | {mtta['mean']} / {mtta['median']} / {mtta['p95']} |",
        f"| MTTR mean / median / p95 (s) | {mttr['mean']} / {mttr['median']} / {mttr['p95']} |",
        f"| SLA breaches — MTTA / MTTR / total | {breaches['mtta']} / "
        f"{breaches['mttr']} / {breaches['total']} |",
        f"| First ticket opened | {summary['first_ticket_opened_at']} |",
        f"| Last ticket resolved | {summary['last_ticket_resolved_at']} |",
        "",
        "## Severity and SLA",
        "",
        "| Severity | Tickets | MTTA target (s) | MTTR target (s) | "
        "MTTA breaches | MTTR breaches |",
        "| :-- | --: | --: | --: | --: | --: |",
    ]
    for row in breaches["by_severity"]:
        lines.append(
            f"| {row['severity']} | {row['tickets']} | {row['mtta_seconds']} | "
            f"{row['mttr_seconds']} | {row['mtta_breaches']} | {row['mttr_breaches']} |"
        )

    lines += [
        "",
        "`unmapped` is an alert type with no repository rule or catalogue severity; "
        "it is treated as high for SLA purposes and is not silently relabelled.",
        "",
        "## Queue depth by hour (UTC)",
        "",
        "| Hour | Opened | Acknowledged | Resolved | Open at hour end |",
        "| :-- | --: | --: | --: | --: |",
    ]
    for row in summary["queue_depth_by_hour"]:
        lines.append(
            f"| {row['hour']} | {row['opened']} | {row['acknowledged']} | "
            f"{row['resolved']} | {row['open_at_end']} |"
        )

    lines += [
        "",
        "## Ticket detail",
        "",
        "| Ticket | Opened | Acknowledged | Resolved | Severity | Alert type | "
        "Campaign | MTTA (s) | MTTR (s) |",
        "| :-- | :-- | :-- | :-- | :-- | :-- | :-- | --: | --: |",
    ]
    for ticket in sorted(tickets, key=lambda item: item["ticket_id"]):
        lines.append(
            f"| {ticket['ticket_id']} | {ticket['ticket_opened_at']} | "
            f"{ticket['acknowledged_at']} | {ticket['resolved_at']} | "
            f"{ticket['severity']} | {ticket['alert_type']} | "
            f"{ticket['campaign_id'] or '—'} | {ticket['mtta_seconds']} | "
            f"{ticket['mttr_seconds']} |"
        )

    lines += [
        "",
        "## Model assumptions",
        "",
    ]
    for assumption in summary["assumptions"]:
        lines.append(f"- {assumption}")

    lines += [
        "",
        "## What this does not prove",
        "",
    ]
    for item in summary["does_not_prove"]:
        lines.append(f"- {item}")

    lines += [
        "",
        "## Reproduce",
        "",
        "```bash",
        "make queue",
        "make queue-check",
        "```",
        "",
        "`make queue-check` fails if `analysis/queue/queue.jsonl`, "
        "`analysis/out/queue-summary.json` or this file differs from a fresh run.",
        "",
    ]
    return "\n".join(lines)


def write_outputs(tickets: list[dict[str, Any]], summary: dict[str, Any], report: str) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    QUEUE_FILE.parent.mkdir(parents=True, exist_ok=True)
    QUEUE_FILE.write_text(
        "".join(json.dumps(ticket, sort_keys=True) + "\n" for ticket in tickets),
        encoding="utf-8",
    )
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    SUMMARY_MD.write_text(report, encoding="utf-8")


def build() -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    tickets = simulate_queue(build_tickets())
    summary = build_summary(tickets)
    return tickets, summary, render_markdown(summary, tickets)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if committed outputs drift")
    args = parser.parse_args(argv)

    tickets, summary, report = build()
    expected = {
        QUEUE_FILE: "".join(json.dumps(ticket, sort_keys=True) + "\n" for ticket in tickets),
        SUMMARY_JSON: json.dumps(summary, indent=2, sort_keys=True) + "\n",
        SUMMARY_MD: report,
    }

    if args.check:
        stale = [
            path.relative_to(REPO_ROOT).as_posix()
            for path, content in expected.items()
            if not path.exists() or path.read_text(encoding="utf-8") != content
        ]
        if stale:
            print(f"queue outputs are stale: {', '.join(stale)}")
            return 1
        print("queue outputs are current")
        return 0

    write_outputs(tickets, summary, report)
    print(
        f"{summary['raw_alerts']} alerts -> {summary['tickets']} tickets; "
        f"MTTA mean {summary['mtta_seconds']['mean']} s, "
        f"MTTR mean {summary['mttr_seconds']['mean']} s; "
        f"{summary['sla_breaches']['total']} SLA breaches"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
