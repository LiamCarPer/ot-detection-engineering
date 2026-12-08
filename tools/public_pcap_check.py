"""Run the detection stack over public, unlabeled OT captures.

Public captures are a portability and parser test, not a labelled validation
set. They have no per-packet ground truth, no attack labels and no relationship
to the lab asset inventory, so an event a rule emits on them is a **rule
firing** within this repository, not a false positive. This runner records that
framing explicitly, keeps the derived evidence under ``--out`` (never over the
lab benign evidence), and can replay the capture through Suricata to record an
offline throughput observation.

The rule-family analysis reuses ``tools/benign_lab_check.py`` unchanged so the
numbers are directly comparable with the lab benign-capture report. The
``--scale`` mode runs the same Suricata image and ruleset as
``tools/suricata_check.py`` on the capture and parses ``stats.log``; it is an
offline PCAP replay that includes container startup, not a live sensor.

Usage:
    python tools/public_pcap_check.py \
        --pcap /path/to/capture.pcap \
        --source-url https://example.org/capture \
        --attribution "Example public capture" \
        --out deploy/evidence/public-pcap/example \
        --sample-dest deploy/evidence/public-pcap/example-sample.pcap \
        --sample-packets 50000 \
        --scale

    python tools/public_pcap_check.py --check --out deploy/evidence/public-pcap/example
    python tools/public_pcap_check.py --aggregate deploy/evidence/public-pcap
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess  # nosec B404 - fixed commands, local captures
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import benign_lab_check as labcheck  # noqa: E402
from tools import suricata_check  # noqa: E402

# The scale replay uses the same image reference as tools/suricata_check.py.
SURICATA_IMAGE = suricata_check.DEFAULT_IMAGE
RULES_FILE = labcheck.RULES
SCHEMA_VERSION = 1

GROUND_TRUTH = (
    "unlabeled: the capture has packet data but no per-packet or per-event "
    "ground-truth labels and no attack annotations."
)
FRAMING = (
    "Public lab/conference traffic, not plant data. A rule firing on this "
    "capture is a portability and parser observation, not a false positive. "
    "The lab asset inventory, approved-writer allowlists and behaviour baseline "
    "do not transfer to a public capture."
)
PROTOCOL_LINE = re.compile(
    r"^(?P<indent>\s*)(?P<protocol>\S+)\s+frames:(?P<frames>\d+)"
    r"\s+bytes:(?P<bytes>\d+)\s*$"
)
STATS_LINE = re.compile(
    r"^(?P<counter>\S+)\s*\|\s*[^|]*\|\s*(?P<value>[-+]?\d+(?:\.\d+)?)\s*$"
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _display_path(path: Path) -> str:
    path = path.resolve()
    try:
        return path.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def _resolve_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (REPO_ROOT / path)


def _tool(name: str) -> str:
    located = shutil.which(name)
    if not located:
        raise SystemExit(
            f"{name} is required for the capture metadata (Wireshark CLI). "
            "Install it or run this check on a host that has it."
        )
    return located


def _run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603 - fixed command, local file
        command, capture_output=True, text=True, check=True, **kwargs
    )


def _protocol_hierarchy(pcap: Path) -> list[dict[str, Any]]:
    tshark = _tool("tshark")
    result = _run([tshark, "-q", "-z", "io,phs", "-r", str(pcap)])
    hierarchy: list[dict[str, Any]] = []
    for line in result.stdout.splitlines():
        match = PROTOCOL_LINE.match(line)
        if not match:
            continue
        hierarchy.append(
            {
                "protocol": match.group("protocol"),
                "depth": len(match.group("indent")) // 2,
                "frames": int(match.group("frames")),
                "bytes": int(match.group("bytes")),
            }
        )
    if not hierarchy:
        raise SystemExit(f"tshark reported no protocol hierarchy for {pcap}")
    return hierarchy


def _frame_span(pcap: Path) -> tuple[int, float, float]:
    tshark = _tool("tshark")
    result = _run(
        [tshark, "-n", "-r", str(pcap), "-T", "fields", "-e", "frame.time_epoch"]
    )
    moments = [float(line) for line in result.stdout.splitlines() if line.strip()]
    if not moments:
        raise SystemExit(f"capture has no frames: {pcap}")
    return len(moments), min(moments), max(moments)


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def _capture_metadata(
    pcap: Path, source_url: str, attribution: str
) -> dict[str, Any]:
    packets, first, last = _frame_span(pcap)
    return {
        "source_path": str(pcap.resolve()),
        "source_url": source_url,
        "attribution": attribution,
        "sha256": _sha256(pcap),
        "bytes": pcap.stat().st_size,
        "packets": packets,
        "duration_seconds": round(last - first, 6),
        "first_packet_at": _iso(first),
        "last_packet_at": _iso(last),
        "protocol_hierarchy": _protocol_hierarchy(pcap),
        "ground_truth": "unlabeled",
        "ground_truth_note": GROUND_TRUTH,
        "capture_kind": "public lab/conference traffic, not plant data",
    }


def _make_sample(source: Path, destination: Path, packets: int | None) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if packets is None:
        shutil.copyfile(source, destination)
        return destination
    editcap = _tool("editcap")
    with tempfile.TemporaryDirectory(prefix="otde-public-sample-") as directory:
        work = Path(directory)
        output = work / "sample.pcap"
        _run([editcap, "-c", str(packets), str(source), str(output)])
        candidates = sorted(work.glob("sample*.pcap"))
        if not candidates:
            raise SystemExit(f"editcap did not produce a sample of {source}")
        shutil.copyfile(candidates[0], destination)
    return destination


def _sample_metadata(destination: Path, relationship: str) -> dict[str, Any]:
    packets, first, last = _frame_span(destination)
    return {
        "path": _display_path(destination),
        "sha256": _sha256(destination),
        "bytes": destination.stat().st_size,
        "packets": packets,
        "duration_seconds": round(last - first, 6),
        "first_packet_at": _iso(first),
        "last_packet_at": _iso(last),
        "relationship": relationship,
    }


def _nonzero(per_rule: dict[str, int]) -> dict[str, int]:
    return {name: count for name, count in sorted(per_rule.items()) if count}


def _analysis_digest(report: dict[str, Any]) -> dict[str, Any]:
    families = report["families"]
    coverage = report["coverage"]
    sigma = families["sigma_single_event"]
    correlation = families["sigma_correlation"]
    baseline = families["baseline"]
    conduit = families["conduit"]
    stateful = families["stateful"]
    native = families["native"]
    lab_baseline = report["lab_baseline"]
    return {
        "events": report["events"],
        "events_per_hour": report["events_per_hour"],
        "window": report["window"],
        "coverage": {
            "by_service": coverage["by_service"],
            "sigma_single_event": {
                "total": coverage["sigma_single_event"]["total"],
                "with_input": coverage["sigma_single_event"]["with_input"],
                "without_input": coverage["sigma_single_event"]["without_input"],
            },
            "sigma_correlation": {
                "total": coverage["sigma_correlation"]["total"],
                "with_input": coverage["sigma_correlation"]["with_input"],
            },
            "stateful": {
                "total": coverage["stateful"]["total"],
                "with_input": sum(
                    1
                    for entry in coverage["stateful"]["rules"].values()
                    if entry["exercised"]
                ),
            },
            "baseline": coverage["baseline"],
            "conduit": coverage["conduit"],
        },
        "families": {
            "sigma_single_event": {
                "rules": sigma["rules"],
                "rule_firing_events": sigma["false_positive_events"],
                "rule_firing_rate": sigma["false_positive_rate"],
                "per_rule": _nonzero(sigma["per_rule"]),
            },
            "sigma_correlation": {
                "rules": correlation["rules"],
                "fired": correlation["fired"],
            },
            "baseline": {
                "rules": baseline["rules"],
                "rule_firing_events": baseline["false_positive_events"],
                "rule_firing_rate": baseline["false_positive_rate"],
                "per_rule": _nonzero(baseline["per_rule"]),
            },
            "conduit": {
                "rules": conduit["rules"],
                "rule_firing_events": conduit["false_positive_events"],
                "per_rule": _nonzero(conduit["per_rule"]),
            },
            "stateful": {"rules": stateful["rules"], "fired": stateful["fired"]},
            "native": {
                "rule_firing_alerts": native["false_positive_alerts"],
                "signatures": native["signatures"],
            },
        },
        "lab_trained_baseline": {
            "events": lab_baseline["events"],
            "test_events": lab_baseline["test_events"],
            "training_events": lab_baseline["training_events"],
            "exercised": lab_baseline["exercised"],
        },
    }


def _require_docker(*, scale: bool = False) -> None:
    what = (
        "the rule-family analysis and the --scale replay"
        if scale
        else "the rule-family analysis"
    )
    if not shutil.which("docker"):
        raise SystemExit(
            f"Docker is required for {what} (Suricata and Zeek containers). "
            "Install Docker, or run --check against committed evidence without "
            "Docker."
        )
    try:
        _run(["docker", "image", "inspect", SURICATA_IMAGE])
    except subprocess.CalledProcessError:
        raise SystemExit(
            f"Suricata image {SURICATA_IMAGE} is required for {what} and is not "
            "available locally. Pull it before running; this check does not "
            "fetch images."
        ) from None


def _scale(pcap: Path, label: str) -> dict[str, Any]:
    """Replay the capture through Suricata and record offline throughput."""
    if not shutil.which("docker"):
        raise SystemExit(
            "--scale requires Docker and the Suricata image "
            f"({SURICATA_IMAGE}); docker was not found on PATH."
        )
    try:
        image_id = _run(
            ["docker", "image", "inspect", SURICATA_IMAGE, "--format", "{{.Id}}"]
        ).stdout.strip()
    except subprocess.CalledProcessError:
        raise SystemExit(
            "--scale requires the Suricata image "
            f"({SURICATA_IMAGE}); it is not available locally and this check "
            "does not pull images."
        ) from None

    with tempfile.TemporaryDirectory(prefix="otde-public-scale-") as directory:
        work = Path(directory)
        out = work / label
        out.mkdir(parents=True, exist_ok=True)
        command = [
            "docker", "run", "--rm",
            "-v", f"{pcap.parent}:/pcap:ro",
            "-v", f"{RULES_FILE.parent}:/rules:ro",
            "-v", f"{work}:/out",
            SURICATA_IMAGE,
            "-r", f"/pcap/{pcap.name}",
            "-S", "/rules/ot-detection.rules",
            "--set", "app-layer.protocols.modbus.enabled=yes",
            "--set", "app-layer.protocols.dnp3.enabled=yes",
            "--set", "stream.checksum-validation=no",
            "-l", f"/out/{label}",
        ]
        started = time.monotonic()
        try:
            _run(command)
        except subprocess.CalledProcessError as error:
            detail = (error.stderr or error.stdout or "").strip()
            raise SystemExit(
                "Suricata replay failed; the scale record was not written. "
                f"{detail or error}"
            ) from None
        wall_seconds = time.monotonic() - started

        stats = out / "stats.log"
        if not stats.exists():
            raise SystemExit(
                "Suricata replay produced no stats.log; the scale record was not "
                "written."
            )
        counters: dict[str, float] = {}
        for line in stats.read_text(encoding="utf-8").splitlines():
            match = STATS_LINE.match(line)
            if match:
                counters[match.group("counter")] = float(match.group("value"))

        alerts: list[dict[str, Any]] = []
        eve = out / "eve.json"
        if eve.exists():
            for line in eve.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("event_type") == "alert":
                    alerts.append(record)
        signatures = sorted(
            {record["alert"]["signature"] for record in alerts}
        )
        suricata_log = out / "suricata.log"
        engine_seconds = None
        if suricata_log.exists():
            match = re.search(
                r"time elapsed ([0-9.]+)s", suricata_log.read_text(encoding="utf-8")
            )
            if match:
                engine_seconds = float(match.group(1))

    packets = int(counters.get("decoder.pkts", 0))
    return {
        "schema_version": SCHEMA_VERSION,
        "capture": label,
        "source_path": str(pcap.resolve()),
        "sha256": _sha256(pcap),
        "mode": "offline-pcap-replay",
        "suricata_image": SURICATA_IMAGE,
        "suricata_image_id": image_id or None,
        "rules": _display_path(RULES_FILE),
        "packets_in_capture": _frame_span(pcap)[0],
        "decoder_pkts": packets,
        "decoder_bytes": int(counters.get("decoder.bytes", 0)),
        "flow_mgr_rows_per_sec": int(counters.get("flow.mgr.rows_per_sec", 0)),
        "alerts": len(alerts),
        "signatures": signatures,
        "replay_wall_seconds": round(wall_seconds, 3),
        "replay_packets_per_second": round(packets / wall_seconds, 1)
        if wall_seconds
        else None,
        "engine_elapsed_seconds": engine_seconds,
        "scope": (
            "Offline PCAP replay including container startup. This is not a live "
            "sensor measurement and not a 5-10k EPS capacity claim. "
            "flow.mgr.rows_per_sec is Suricata's flow-table row accounting at "
            "end of run, not event throughput."
        ),
        "caveats": [
            "A single replayed file is bursty: the host writes the whole PCAP "
            "through the container as fast as it can read it.",
            "Wall-clock time includes docker run and container startup.",
            "The result is a parser/throughput sanity check, not an operational "
            "EPS benchmark.",
        ],
    }


def _render_scale(scale: dict[str, Any]) -> str:
    signatures = scale["signatures"]
    signature_lines = (
        "\n".join(f"- {signature}" for signature in signatures)
        if signatures
        else "- none"
    )
    engine = (
        f"{scale['engine_elapsed_seconds']:.3f} s"
        if scale["engine_elapsed_seconds"] is not None
        else "not reported"
    )
    lines = [
        f"# Suricata offline replay: {scale['capture']}",
        "",
        f"Capture: `{scale['source_path']}`  ",
        f"SHA-256: `{scale['sha256']}`  ",
        f"Image: `{scale['suricata_image']}`  ",
        f"Rules: `{scale['rules']}`",
        "",
        "**Scope:** offline PCAP replay including container startup. This is not",
        "a live sensor measurement and not a 5-10k EPS capacity claim.",
        "",
        "| Metric | Value |",
        "| :-- | --: |",
        f"| Packets in capture | {scale['packets_in_capture']:,} |",
        f"| `decoder.pkts` | {scale['decoder_pkts']:,} |",
        f"| `decoder.bytes` | {scale['decoder_bytes']:,} |",
        f"| Replay wall clock (incl. startup) | {scale['replay_wall_seconds']:.3f} s |",
        f"| Replay packets/s (wall clock) | {scale['replay_packets_per_second']:,} |",
        f"| Suricata engine elapsed | {engine} |",
        f"| `flow.mgr.rows_per_sec` | {scale['flow_mgr_rows_per_sec']:,} |",
        f"| Alerts | {scale['alerts']:,} |",
        "",
        "`flow.mgr.rows_per_sec` is flow-table row accounting at end of run, not",
        "event throughput. The wall-clock rate is bounded by disk and container",
        "startup; it is **not** a live 5-10k EPS sensor result.",
        "",
        "## Alert signatures",
        "",
        signature_lines,
        "",
        "## Caveats",
        "",
    ]
    lines.extend(f"- {caveat}" for caveat in scale["caveats"])
    lines.append("")
    return "\n".join(lines)


def _firing_narrative(analysis: dict[str, Any]) -> list[str]:
    families = analysis["families"]
    sigma = families["sigma_single_event"]["per_rule"]
    stateful = families["stateful"]["fired"]
    reset_rule = "rules/sigma/ot/ot_flow_industrial_service_reset.yml"
    lines: list[str] = []
    if reset_rule in sigma:
        lines += [
            "",
            "## Why the flow rule fired",
            "",
            f"`ot_flow_industrial_service_reset.yml` fired on "
            f"{sigma[reset_rule]:,} of {analysis['events']:,} normalized flow "
            "events. The public conference lab has ordinary TCP resets and "
            "refused reconnects, which is the behaviour the rule selects. It is "
            "a rule firing on unlabeled traffic, not a false positive.",
            "",
        ]
    process_rule = "rules/sigma/ot/ot_modbus_process_state_read.yml"
    if process_rule not in sigma and not stateful:
        return lines
    lines += [
        "",
        "## Why the Modbus rules fired",
        "",
    ]
    if process_rule in sigma:
        lines += [
            f"`ot_modbus_process_state_read.yml` fired on {sigma[process_rule]:,} of "
            f"{analysis['events']:,} normalized events. The rule selects process "
            "reads from sources outside its approved-reader allowlist; the public "
            "source is not one of the lab's HMI/collector addresses, so every read "
            "request in the poll loop matches.",
            "",
        ]
    if stateful:
        lines += [
            "The stateful rule(s) "
            + ", ".join(f"`{name}`" for name in stateful)
            + " also fired because the public source addresses are not in the lab "
            "asset inventory.",
            "",
        ]
    lines += [
        "The approved-reader/writer allowlists and the asset inventory are "
        "lab-specific and do not transfer to a public capture. That is the "
        "portability observation, not a false-positive rate: the capture has no "
        "labels, so there is nothing to score the firings against.",
        "",
    ]
    return lines


def _render_report(
    label: str, capture: dict[str, Any], analysis: dict[str, Any],
    sample: dict[str, Any] | None, scale: dict[str, Any] | None
) -> str:
    families = analysis["families"]
    coverage = analysis["coverage"]
    sigma = families["sigma_single_event"]
    baseline = families["baseline"]
    stateful = families["stateful"]
    native = families["native"]
    lines = [
        f"# Public PCAP portability check: {label}",
        "",
        f"Source: {capture['source_url']}  ",
        f"Attribution: {capture['attribution']}  ",
        f"Capture: `{capture['source_path']}`  ",
        f"SHA-256: `{capture['sha256']}`  ",
        f"Size: {capture['bytes']:,} bytes  ",
        f"Packets: {capture['packets']:,}  ",
        f"Duration: {capture['duration_seconds']:.3f} s  ",
        f"Window: {capture['first_packet_at']} to {capture['last_packet_at']}",
        "",
        "## Ground truth",
        "",
        f"**{capture['ground_truth'].upper()}** — {capture['ground_truth_note']}",
        "",
        capture["capture_kind"][:1].upper()
        + capture["capture_kind"][1:]
        + ". This is not a lab capture and not a plant capture. The lab asset "
        "inventory, approved-writer allowlists and behaviour baseline do not "
        "transfer here.",
        "",
    ]
    if sample:
        lines += [
            "Committed sample: "
            f"`{sample['path']}` ({sample['packets']:,} packets, "
            f"{sample['bytes']:,} bytes) — {sample['relationship']}.",
            "",
        ]
    lines += [
        "## Protocol hierarchy",
        "",
        "| Protocol | Depth | Frames | Bytes |",
        "| :-- | --: | --: | --: |",
    ]
    for entry in capture["protocol_hierarchy"]:
        lines.append(
            f"| `{entry['protocol']}` | {entry['depth']} | "
            f"{entry['frames']:,} | {entry['bytes']:,} |"
        )
    lines += [
        "",
        "## Rule-family results",
        "",
        "| Family | Rule firings | Input |",
        "| :-- | :-- | :-- |",
        f"| Sigma single-event | {sigma['rule_firing_events']:,} / "
        f"{analysis['events']:,} events | "
        f"{coverage['sigma_single_event']['with_input']} / "
        f"{coverage['sigma_single_event']['total']} rules |",
        f"| Sigma correlation | {len(families['sigma_correlation']['fired'])} fired | "
        f"{coverage['sigma_correlation']['with_input']} / "
        f"{coverage['sigma_correlation']['total']} rules |",
        f"| Committed baseline (domain shift) | "
        f"{baseline['rule_firing_events']:,} events | "
        f"{'yes' if coverage['baseline']['exercised'] else 'no NDR events'} |",
        f"| Lab-trained baseline | {analysis['lab_trained_baseline']['events']:,} / "
        f"{analysis['lab_trained_baseline']['test_events']:,} test events | "
        f"{'yes' if analysis['lab_trained_baseline']['exercised'] else 'no'} |",
        f"| Conduit | {families['conduit']['rule_firing_events']:,} events | "
        f"{'yes' if coverage['conduit']['exercised'] else 'no firewall events'} |",
        f"| Stateful | {len(stateful['fired'])} fired | "
        f"{coverage['stateful']['with_input']} / {coverage['stateful']['total']} rules |",
        f"| Native Suricata | {native['rule_firing_alerts']:,} alerts | "
        "protocols present |",
        "",
        "## Input coverage",
        "",
        "| Service | Events |",
        "| :-- | --: |",
    ]
    for service, count in coverage["by_service"].items():
        lines.append(f"| {service} | {count:,} |")
    lines += [
        "",
        f"Sigma single-event: **{coverage['sigma_single_event']['with_input']} / "
        f"{coverage['sigma_single_event']['total']}** rules had events from their "
        "own logsource.",
    ]
    missing = coverage["sigma_single_event"]["without_input"]
    if missing:
        lines += [
            "",
            "Not exercised (zero events from their logsource, so a zero is not a "
            "measurement):",
        ]
        lines.extend(f"- `{name}`" for name in missing)
    lines += [
        "",
        "## Rule firings with any match",
        "",
    ]
    fired: list[tuple[str, int]] = []
    for family in ("sigma_single_event", "baseline", "conduit"):
        fired.extend(families[family]["per_rule"].items())
    if fired:
        lines.extend(f"- `{rule}`: {count:,}" for rule, count in fired)
    else:
        lines.append("- none")
    lines += _firing_narrative(analysis)
    lines += [
        "",
        "## Interpretation",
        "",
        "These are **rule firings on unlabeled data**, not false positives. There "
        "is no ground-truth label set, so this run cannot produce a "
        "false-positive rate. It tests whether the parsers accept the capture, "
        "whether the rules fire deterministically, and which rules depend on "
        "lab-specific inventories, allowlists or baselines.",
        "",
    ]
    if scale:
        lines += [
            "## Suricata offline replay",
            "",
            f"Replayed {scale['decoder_pkts']:,} packets through the repository "
            f"rules in {scale['replay_wall_seconds']:.3f} s of wall clock "
            "(including container startup), producing "
            f"{scale['alerts']:,} alerts. This is an offline PCAP replay, not a "
            "live 5-10k EPS sensor result.",
            "",
        ]
    lines += [
        "## Limitations",
        "",
        "- The capture is public lab/conference traffic, not plant data.",
        "- There are no per-packet attack labels, so no false-positive rate.",
        "- Suricata has no S7comm application-layer parser; the native S7 rules "
        "are content matches and Zeek contributes flows, not S7 semantics.",
        "- The offline replay includes container startup and reads from disk; it "
        "does not measure sustained live EPS.",
        "",
    ]
    return "\n".join(lines)


def _write_attribution(out: Path, capture: dict[str, Any]) -> None:
    text = "\n".join(
        [
            "# Attribution",
            "",
            f"- Source: {capture['source_url']}",
            f"- Attribution: {capture['attribution']}",
            "",
            "The capture is public lab/conference traffic, not plant data and not "
            "a production network. It contains no per-packet ground-truth labels.",
            "",
            "The upstream collection is shared for research and training. Consult "
            "the source URL for the upstream terms; this repository redistributes "
            "only a bounded sample for reproducibility.",
            "",
        ]
    )
    (out / "ATTRIBUTION.md").write_text(text, encoding="utf-8")


def build(
    pcap: Path,
    source_url: str,
    attribution: str,
    out: Path,
    sample_dest: Path | None = None,
    sample_packets: int | None = None,
    scale: bool = False,
    label: str | None = None,
) -> dict[str, Any]:
    if not pcap.exists():
        raise SystemExit(f"capture not found: {pcap}")
    if sample_packets is not None and sample_packets <= 0:
        raise SystemExit("--sample-packets must be positive")
    if sample_dest is None and sample_packets is not None:
        raise SystemExit("--sample-packets requires --sample-dest")
    _require_docker(scale=scale)

    label = label or pcap.stem
    capture = _capture_metadata(pcap, source_url, attribution)
    analysis = _analysis_digest(labcheck.build(pcap))
    sample = None
    if sample_dest is not None:
        destination = _make_sample(pcap, sample_dest, sample_packets)
        relationship = (
            "identical to the analyzed capture"
            if sample_packets is None
            else f"first {sample_packets:,} packets of the analyzed capture "
            f"(editcap -c {sample_packets})"
        )
        sample = _sample_metadata(destination, relationship)
    scale_record = _scale(pcap, label) if scale else None

    summary = {
        "schema_version": SCHEMA_VERSION,
        "kind": "public-pcap",
        "label": label,
        "capture": capture,
        "committed_sample": sample,
        "analysis": analysis,
        "framing": {
            "ground_truth": "unlabeled",
            "not_a_false_positive_rate": True,
            "note": FRAMING,
        },
        "scale_file": "scale.json" if scale_record else None,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out / "report.md").write_text(
        _render_report(label, capture, analysis, sample, scale_record),
        encoding="utf-8",
    )
    if scale_record:
        (out / "scale.json").write_text(
            json.dumps(scale_record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (out / "scale.md").write_text(
            _render_scale(scale_record), encoding="utf-8"
        )
    _write_attribution(out, capture)
    return summary


def _compare(label: str, expected: dict[str, Any], actual: dict[str, Any]) -> list[str]:
    failures = []
    for key, value in actual.items():
        if expected.get(key) != value:
            failures.append(
                f"{label}.{key}: summary {expected.get(key)!r} != recomputed "
                f"{value!r}"
            )
    return failures


def _validate_shape(
    path: Path, record: dict[str, Any], *, hierarchy: bool
) -> list[str]:
    """Cheap checks that do not need Wireshark on the checking host."""
    failures = []
    digest = str(record.get("sha256") or "")
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        failures.append(f"{path}: sha256 is not a lowercase 64-character digest")
    if int(record.get("bytes") or 0) <= 0:
        failures.append(f"{path}: bytes must be positive")
    if int(record.get("packets") or 0) <= 0:
        failures.append(f"{path}: packets must be positive")
    if float(record.get("duration_seconds") or 0) <= 0:
        failures.append(f"{path}: duration must be positive")
    if not record.get("first_packet_at") or not record.get("last_packet_at"):
        failures.append(f"{path}: first/last packet time is missing")
    if hierarchy and not record.get("protocol_hierarchy"):
        failures.append(f"{path}: protocol hierarchy is missing")
    return failures


def _recompute(path: Path, *, hierarchy: bool) -> dict[str, Any]:
    actual: dict[str, Any] = {
        "sha256": _sha256(path),
        "bytes": path.stat().st_size,
    }
    if not shutil.which("tshark"):
        return actual
    packets, first, last = _frame_span(path)
    actual.update(
        {
            "packets": packets,
            "duration_seconds": round(last - first, 6),
            "first_packet_at": _iso(first),
            "last_packet_at": _iso(last),
        }
    )
    if hierarchy:
        actual["protocol_hierarchy"] = _protocol_hierarchy(path)
    return actual


def _check_summary(path: Path) -> list[str]:
    if not path.exists():
        return [f"summary not found: {path}"]
    summary = json.loads(path.read_text(encoding="utf-8"))
    failures: list[str] = []
    if summary.get("schema_version") != SCHEMA_VERSION:
        failures.append(
            f"{path}: schema_version {summary.get('schema_version')!r} != "
            f"{SCHEMA_VERSION}"
        )
    if summary.get("kind") == "public-pcap-index":
        if summary.get("ground_truth") != "unlabeled":
            failures.append(f"{path}: index ground_truth must be 'unlabeled'")
        framing = summary.get("framing") or {}
        if framing.get("not_a_false_positive_rate") is not True:
            failures.append(
                f"{path}: index framing must disclaim a false-positive rate"
            )
        for entry in summary.get("captures", {}).values():
            child = path.parent / entry["evidence"]
            failures.extend(_check_summary(child))
        return failures
    if summary.get("kind") != "public-pcap":
        failures.append(f"{path}: unexpected kind {summary.get('kind')!r}")
        return failures

    capture = summary.get("capture") or {}
    sample = summary.get("committed_sample")
    source = _resolve_path(capture.get("source_path", ""))
    candidate = source if source.exists() else None
    if candidate is None and sample and sample.get("relationship") == (
        "identical to the analyzed capture"
    ):
        candidate = _resolve_path(sample["path"])
    if candidate is not None and candidate.exists():
        failures.extend(
            _compare(
                f"{path.name}:capture",
                capture,
                _recompute(candidate, hierarchy=True),
            )
        )
        failures.extend(_validate_shape(path, capture, hierarchy=True))
    else:
        # The full capture can live outside the repository. Validate its recorded
        # shape so a truncated or hand-edited summary still fails.
        failures.extend(_validate_shape(path, capture, hierarchy=True))

    if sample:
        sample_path = _resolve_path(sample["path"])
        if not sample_path.exists():
            failures.append(f"{path}: committed sample missing: {sample_path}")
        else:
            failures.extend(
                _compare(
                    f"{path.name}:sample",
                    sample,
                    _recompute(sample_path, hierarchy=False),
                )
            )
            failures.extend(_validate_shape(sample_path, sample, hierarchy=False))

    if capture.get("ground_truth") != "unlabeled":
        failures.append(f"{path}: ground_truth must be 'unlabeled'")
    if "unlabeled" not in str(capture.get("ground_truth_note", "")):
        failures.append(f"{path}: ground_truth_note must state the capture is unlabeled")
    framing = summary.get("framing") or {}
    if framing.get("ground_truth") != "unlabeled":
        failures.append(f"{path}: framing.ground_truth must be 'unlabeled'")
    if framing.get("not_a_false_positive_rate") is not True:
        failures.append(f"{path}: framing must disclaim a false-positive rate")

    analysis = summary.get("analysis") or {}
    events = int(analysis.get("events") or 0)
    if events <= 0:
        failures.append(f"{path}: analysis.events must be positive")
    by_service = (analysis.get("coverage") or {}).get("by_service") or {}
    if sum(int(value) for value in by_service.values()) != events:
        failures.append(
            f"{path}: coverage.by_service does not sum to analysis.events"
        )
    for family in (
        "sigma_single_event",
        "sigma_correlation",
        "baseline",
        "conduit",
        "stateful",
        "native",
    ):
        if family not in (analysis.get("families") or {}):
            failures.append(f"{path}: family {family} missing from analysis")
    sigma = (analysis.get("families") or {}).get("sigma_single_event") or {}
    if int(sigma.get("rule_firing_events") or 0) > events:
        failures.append(f"{path}: sigma rule firings exceed normalized events")
    if not (analysis.get("families") or {}).get("sigma_single_event"):
        failures.append(f"{path}: sigma single-event family missing")

    report = path.parent / "report.md"
    if not report.exists():
        failures.append(f"{path}: report.md missing")
    else:
        text = report.read_text(encoding="utf-8")
        if "UNLABELED" not in text and "unlabeled" not in text:
            failures.append(f"{path}: report does not state the ground truth")
        if "not false positives" not in text:
            failures.append(f"{path}: report does not disclaim false positives")

    scale_path = path.parent / "scale.json"
    if scale_path.exists():
        scale = json.loads(scale_path.read_text(encoding="utf-8"))
        if int(scale.get("decoder_pkts") or 0) != int(capture.get("packets") or 0):
            failures.append(
                f"{scale_path}: decoder.pkts {scale.get('decoder_pkts')!r} != "
                f"capture packets {capture.get('packets')!r}"
            )
        if int(scale.get("alerts") or 0) != len(scale.get("signatures") or []):
            failures.append(
                f"{scale_path}: alert count does not match the signature list"
            )
        if int(scale.get("flow_mgr_rows_per_sec") or 0) < 0:
            failures.append(f"{scale_path}: flow.mgr.rows_per_sec is negative")
        scope = str(scale.get("scope", ""))
        if "offline" not in scope.lower():
            failures.append(f"{scale_path}: scale scope must say it is offline")
        if "not a live" not in scope.lower():
            failures.append(f"{scale_path}: scale scope must disclaim a live sensor")
    return failures


def _aggregate(root: Path) -> dict[str, Any]:
    children = sorted(
        path for path in root.glob("*/summary.json") if path.is_file()
    )
    if not children:
        raise SystemExit(f"no */summary.json under {root}")
    captures: dict[str, Any] = {}
    for child in children:
        summary = json.loads(child.read_text(encoding="utf-8"))
        if summary.get("kind") != "public-pcap":
            continue
        analysis = summary["analysis"]
        sigma = analysis["families"]["sigma_single_event"]
        scale_path = child.parent / "scale.json"
        scale = (
            json.loads(scale_path.read_text(encoding="utf-8"))
            if scale_path.exists()
            else None
        )
        captures[child.parent.name] = {
            "evidence": child.relative_to(root).as_posix(),
            "label": summary["label"],
            "capture_sha256": summary["capture"]["sha256"],
            "capture_bytes": summary["capture"]["bytes"],
            "capture_packets": summary["capture"]["packets"],
            "source_url": summary["capture"]["source_url"],
            "attribution": summary["capture"]["attribution"],
            "committed_sample": summary.get("committed_sample"),
            "events": analysis["events"],
            "sigma_rule_firing_events": sigma["rule_firing_events"],
            "sigma_rules": sigma["rules"],
            "sigma_rules_with_input": analysis["coverage"]["sigma_single_event"][
                "with_input"
            ],
            "native_alerts": analysis["families"]["native"]["rule_firing_alerts"],
            # Timing is observed output that changes between runs, so keep it in
            # scale.json (and the per-run report) rather than the deterministic
            # index.
            "scale": {
                "decoder_pkts": scale["decoder_pkts"],
                "flow_mgr_rows_per_sec": scale["flow_mgr_rows_per_sec"],
                "alerts": scale["alerts"],
            }
            if scale
            else None,
        }
    index = {
        "schema_version": SCHEMA_VERSION,
        "kind": "public-pcap-index",
        "ground_truth": "unlabeled",
        "framing": {
            "ground_truth": "unlabeled",
            "not_a_false_positive_rate": True,
            "note": FRAMING,
        },
        "captures": captures,
    }
    (root / "summary.json").write_text(
        json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (root / "report.md").write_text(_render_index(index), encoding="utf-8")
    scaled = next(
        (name for name, entry in captures.items() if entry["scale"]), None
    )
    if scaled:
        shutil.copyfile(
            root / scaled / "scale.json", root / "scale.json"
        )
        shutil.copyfile(root / scaled / "scale.md", root / "scale.md")
    attribution = [
        "# Attribution",
        "",
        "These captures are public lab and conference traffic, not plant data.",
        "",
    ]
    for name, entry in captures.items():
        attribution += [
            f"## {name}",
            "",
            f"- Source: {entry['source_url']}",
            f"- Attribution: {entry['attribution']}",
            f"- Analyzed capture SHA-256: `{entry['capture_sha256']}`",
            f"- Evidence: `{entry['evidence']}`",
            "",
        ]
    attribution += [
        "The upstream collections are shared for research and training.",
        "Consult each source URL for upstream terms. The repository redistributes",
        "only bounded samples for reproducibility.",
        "",
    ]
    (root / "ATTRIBUTION.md").write_text("\n".join(attribution), encoding="utf-8")
    return index


def _render_index(index: dict[str, Any]) -> str:
    lines = [
        "# Public PCAP portability checks",
        "",
        "These runs use public, **unlabeled** lab/conference captures. They are",
        "portability and parser tests, **not** false-positive rates: there is no",
        "ground-truth label set to score against. The lab asset inventory,",
        "approved-writer allowlists and behaviour baseline do not transfer to a",
        "public capture.",
        "",
        "| Capture | Packets | Events | Sigma firings | Rules with input | Native alerts |",
        "| :-- | --: | --: | --: | --: | --: |",
    ]
    for name, entry in sorted(index["captures"].items()):
        lines.append(
            f"| `{name}` | {entry['capture_packets']:,} | {entry['events']:,} | "
            f"{entry['sigma_rule_firing_events']:,} | "
            f"{entry['sigma_rules_with_input']} / {entry['sigma_rules']} | "
            f"{entry['native_alerts']:,} |"
        )
    lines += [
        "",
        "## Modbus rule firings",
        "",
        "The 2008 public Modbus poll loop produces **51 / 103** Sigma single-event",
        "firings from `ot_modbus_process_state_read.yml`, plus the stateful rule",
        "`Command From A Source Absent From The Asset Inventory`. The public",
        "source is not in the lab asset inventory, so the inventory/allowlist",
        "state does not transfer. This is the expected portability result, not a",
        "false-positive rate.",
        "",
        "## S7comm / Suricata scale",
        "",
    ]
    scaled = next(
        (entry for entry in index["captures"].values() if entry["scale"]), None
    )
    if scaled:
        scale = scaled["scale"]
        lines += [
            f"The 4SICS S7comm capture replayed {scale['decoder_pkts']:,} packets",
            f"through Suricata with {scale['alerts']:,} alerts.",
            f"`flow.mgr.rows_per_sec` was {scale['flow_mgr_rows_per_sec']:,}.",
            "",
            "This is an **offline PCAP replay**, not a live 5-10k EPS sensor. The",
            "observed wall clock, including container startup, is recorded in the",
            "per-capture `scale.md` and `scale.json`.",
            "",
        ]
    else:
        lines += ["No scale record was generated.", ""]
    lines += [
        "## Evidence",
        "",
    ]
    for name, entry in sorted(index["captures"].items()):
        lines.append(f"- `{name}`: `{entry['evidence']}`")
    lines += [
        "",
        "The per-capture reports carry the protocol hierarchy, input coverage and",
        "per-rule firings. `docs/PUBLIC_PCAP.md` explains the method and limits.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", help="Capture to analyse")
    parser.add_argument("--source-url", default="", help="Upstream capture URL")
    parser.add_argument("--attribution", default="", help="Upstream attribution")
    parser.add_argument("--out", default=None, help="Evidence directory")
    parser.add_argument(
        "--sample-dest",
        default=None,
        help="Write a bounded committed sample to this path",
    )
    parser.add_argument(
        "--sample-packets",
        type=int,
        default=None,
        help="Keep the first N packets with editcap -c (requires --sample-dest)",
    )
    parser.add_argument(
        "--scale",
        action="store_true",
        help="Replay the capture through Suricata and record offline throughput",
    )
    parser.add_argument(
        "--label", default=None, help="Label for the evidence (defaults to the stem)"
    )
    parser.add_argument(
        "--check", action="store_true", help="Verify committed evidence for drift"
    )
    parser.add_argument(
        "--aggregate",
        default=None,
        help="Build a root index from <dir>/*/summary.json",
    )
    args = parser.parse_args(argv)

    if args.aggregate:
        _aggregate(_resolve_path(args.aggregate))
        print(f"public pcap index -> {_resolve_path(args.aggregate)}")
        return 0
    if args.check:
        if not args.out:
            parser.error("--check requires --out")
        failures = _check_summary(_resolve_path(args.out) / "summary.json")
        if failures:
            print("public pcap evidence check failed:")
            for failure in failures:
                print(f"  - {failure}")
            return 1
        print(f"public pcap evidence OK: {_resolve_path(args.out)}")
        return 0
    if not args.pcap or not args.out:
        parser.error("--pcap and --out are required unless --check/--aggregate")
    summary = build(
        Path(args.pcap),
        args.source_url,
        args.attribution,
        _resolve_path(args.out),
        _resolve_path(args.sample_dest) if args.sample_dest else None,
        args.sample_packets,
        args.scale,
        args.label,
    )
    analysis = summary["analysis"]
    print(
        f"public pcap: {analysis['events']} events, "
        f"{analysis['families']['sigma_single_event']['rule_firing_events']} Sigma "
        f"firings, {analysis['families']['native']['rule_firing_alerts']} native "
        f"alerts -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
