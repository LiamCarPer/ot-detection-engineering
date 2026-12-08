"""Guard the committed public-PCAP portability evidence.

The captures are unlabeled, so these tests do not assert a false-positive rate.
They assert that the committed metadata, SHA-256 digests, bounded samples and
unlabeled-ground-truth warnings are reproducible, and that ``--check`` fails
when the evidence drifts.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = REPO_ROOT / "deploy" / "evidence" / "public-pcap"
TOOL = REPO_ROOT / "tools" / "public_pcap_check.py"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check(out: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), "--check", "--out", str(out)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_committed_summaries_check_without_drift() -> None:
    for directory in (EVIDENCE / "modbus", EVIDENCE / "4sics", EVIDENCE):
        result = _check(directory)
        assert result.returncode == 0, result.stdout + result.stderr


def test_modbus_capture_and_sample_hashes_match() -> None:
    summary = _load(EVIDENCE / "modbus" / "summary.json")
    capture = summary["capture"]
    sample = summary["committed_sample"]
    pcap = REPO_ROOT / sample["path"]
    assert pcap.exists()
    assert _sha256(pcap) == capture["sha256"] == sample["sha256"]
    assert pcap.stat().st_size == capture["bytes"] == sample["bytes"]
    assert capture["packets"] == 102
    assert sample["packets"] == 102
    assert capture["sha256"] == (
        "9e055a2d15a8e447be131002137341ae5f8f8b91b64576cd2fdbd854e141373e"
    )


def test_4sics_full_capture_and_bounded_sample_are_recorded() -> None:
    summary = _load(EVIDENCE / "4sics" / "summary.json")
    capture = summary["capture"]
    sample = summary["committed_sample"]
    pcap = REPO_ROOT / sample["path"]
    assert pcap.exists()
    assert _sha256(pcap) == sample["sha256"]
    assert pcap.stat().st_size == sample["bytes"]
    assert capture["packets"] == 246_137
    assert capture["sha256"] == (
        "8c6ee02dc26b1b5298a7c9b4dc83cc779bd2a3219d5c5cbc51e3d4d325763bc2"
    )
    assert sample["packets"] == 50_000
    assert sample["bytes"] == 5_568_136
    assert sample["relationship"].startswith("first 50,000 packets")


def test_total_committed_pcap_stays_bounded() -> None:
    total = sum(
        (REPO_ROOT / summary["committed_sample"]["path"]).stat().st_size
        for summary in (
            _load(EVIDENCE / "modbus" / "summary.json"),
            _load(EVIDENCE / "4sics" / "summary.json"),
        )
    )
    assert total < 6 * 1024 * 1024


def test_ground_truth_is_unlabeled() -> None:
    root = _load(EVIDENCE / "summary.json")
    assert root["ground_truth"] == "unlabeled"
    assert root["framing"]["ground_truth"] == "unlabeled"
    assert root["framing"]["not_a_false_positive_rate"] is True
    for name in ("modbus", "4sics"):
        summary = _load(EVIDENCE / name / "summary.json")
        capture = summary["capture"]
        assert capture["ground_truth"] == "unlabeled"
        assert "unlabeled" in capture["ground_truth_note"]
        report = (EVIDENCE / name / "report.md").read_text(encoding="utf-8")
        assert "unlabeled" in report.lower()
        assert "not false positives" in report
        assert "false-positive rate" in report


def test_modbus_rule_firings_are_reported_as_portability_data() -> None:
    summary = _load(EVIDENCE / "modbus" / "summary.json")
    analysis = summary["analysis"]
    sigma = analysis["families"]["sigma_single_event"]
    assert analysis["events"] == 103
    assert sigma["rule_firing_events"] == 51
    assert sigma["per_rule"] == {
        "rules/sigma/ot/ot_modbus_process_state_read.yml": 51
    }
    assert "Command From A Source Absent From The Asset Inventory" in (
        analysis["families"]["stateful"]["fired"]
    )
    report = (EVIDENCE / "modbus" / "report.md").read_text(encoding="utf-8")
    assert "51 of 103" in report
    assert "not a false-positive rate" in report


def test_4sics_s7_scale_record_is_offline_replay() -> None:
    summary = _load(EVIDENCE / "4sics" / "summary.json")
    scale = _load(EVIDENCE / "4sics" / "scale.json")
    capture = summary["capture"]
    assert capture["packets"] == scale["decoder_pkts"] == 246_137
    assert scale["alerts"] == 0
    assert scale["signatures"] == []
    assert scale["flow_mgr_rows_per_sec"] == 6_553
    assert scale["replay_wall_seconds"] > 0
    assert "offline" in scale["scope"].lower()
    assert "not a live" in scale["scope"].lower()
    hierarchy = {
        entry["protocol"]: entry["frames"]
        for entry in capture["protocol_hierarchy"]
    }
    assert hierarchy["s7comm"] == 47_463
    # The aggregate copy is the same record.
    assert _load(EVIDENCE / "scale.json") == scale


def test_docs_state_the_method_and_the_limit() -> None:
    text = (REPO_ROOT / "docs" / "PUBLIC_PCAP.md").read_text(encoding="utf-8")
    for phrase in (
        "51 / 103",
        "not a false-positive rate",
        "unlabeled",
        "246,137",
        "not a live sensor",
        "automayt",
        "Netresec",
    ):
        assert phrase in text


def test_check_fails_when_the_summary_drifts(tmp_path: Path) -> None:
    summary = _load(EVIDENCE / "modbus" / "summary.json")
    summary["capture"]["sha256"] = "0" * 64
    (tmp_path / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    result = _check(tmp_path)
    assert result.returncode != 0
    assert "sha256" in (result.stdout + result.stderr)
