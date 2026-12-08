"""Guard the committed Modbus RTU example frames and the decoder output.

The Rust tests already decode these frames; this check runs the built binary
over the same fixture from the Python side, so a hand-edit that breaks the
CRC or drops a required function code fails the normal test run.
"""

from __future__ import annotations

import json
import os
import subprocess
from functools import lru_cache
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS = REPO_ROOT / "tools"
CRATE = "modbus-rtu-dpi"
FRAMES = TOOLS / CRATE / "examples" / "frames.hex"

BAD_CRC_FRAME = "01060400000149c5"


def _target_dir() -> Path:
    configured = os.environ.get("CARGO_TARGET_DIR")
    if not configured:
        return TOOLS / "target"
    path = Path(configured)
    return path if path.is_absolute() else TOOLS / path


@lru_cache(maxsize=1)
def _binary() -> Path:
    subprocess.run(
        ["cargo", "build", "--quiet", "-p", CRATE],
        cwd=TOOLS,
        check=True,
    )
    return _target_dir() / "debug" / CRATE


def _frames() -> list[bytes]:
    frames = []
    for line in FRAMES.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        frames.append(bytes.fromhex(line))
    return frames


def _crc16(data: bytes) -> int:
    """CRC-16/Modbus: reflected polynomial 0xA001, initial value 0xFFFF."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def _events() -> list[dict]:
    result = subprocess.run(
        [str(_binary()), str(FRAMES)],
        capture_output=True,
        text=True,
        check=True,
    )
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def test_examples_contain_one_deliberately_bad_crc() -> None:
    invalid = [
        frame.hex()
        for frame in _frames()
        if _crc16(frame[:-2]) != int.from_bytes(frame[-2:], "little")
    ]
    assert invalid == [BAD_CRC_FRAME], invalid


def test_examples_cover_write_single_write_multiple_and_read() -> None:
    functions = {event["function_code"] for event in _events()}
    assert {3, 6, 16} <= functions, functions


def test_write_single_register_event_fields() -> None:
    events = [event for event in _events() if event["function_code"] == 6 and event["crc_valid"]]
    assert events, "no valid Write Single Register event"
    event = events[0]
    assert event["transport"] == "rtu"
    assert event["unit_id"] == 1
    assert event["direction"] == "request"
    assert event["function_name"] == "Write Single Register"
    assert event["register"] == 1024
    assert event["register_end"] == 1024
    assert event["value"] == 1


def test_write_multiple_registers_event_fields() -> None:
    events = [event for event in _events() if event["function_code"] == 16]
    assert events, "no Write Multiple Registers event"
    event = events[0]
    assert event["register"] == 3999
    assert event["register_end"] == 4000
    assert event["quantity"] == 2
    assert event["values"] == [1, 2]


def test_read_holding_registers_event_fields() -> None:
    events = [event for event in _events() if event["function_code"] == 3]
    assert events, "no Read Holding Registers event"
    event = events[0]
    assert event["register"] == 0
    assert event["register_end"] == 9
    assert event["quantity"] == 10


def test_bad_crc_stays_visible_without_losing_the_pdu() -> None:
    bad = [event for event in _events() if not event["crc_valid"]]
    assert len(bad) == 1
    event = bad[0]
    assert event["function_code"] == 6
    assert event["register"] == 1024
    assert "decode_error" not in event
