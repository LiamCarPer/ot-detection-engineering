"""Guard the committed DNP3 example frames and the decoder output.

The Rust tests already decode these frames; this check runs the built binary
over the same fixture from the Python side, so a hand-edit that breaks the
link CRC or the SAv5 application object fails the normal test run.
"""

from __future__ import annotations

import json
import os
import subprocess
from functools import lru_cache
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS = REPO_ROOT / "tools"
CRATE = "dnp3-dpi"
FRAMES = TOOLS / CRATE / "examples" / "frames.hex"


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


def _events() -> list[dict]:
    result = subprocess.run(
        [str(_binary()), str(FRAMES)],
        capture_output=True,
        text=True,
        check=True,
    )
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def test_examples_still_cover_the_control_rules() -> None:
    functions = {event["function_code"] for event in _events()}
    assert {5, 13, 21, 32} <= functions, functions


def test_secure_authentication_request_exposes_group_120_variation_3() -> None:
    events = [event for event in _events() if event["function_code"] == 32]
    assert len(events) == 1, events
    event = events[0]
    assert event["function_name"] == "Authenticate Request"
    assert event["direction"] == "request"
    assert event["link_function_name"] == "CONFIRMED_USER_DATA"
    assert event["object_group"] == 120
    assert event["object_variation"] == 3
    assert event["object_qualifier"] == 0x06


def test_authentication_example_json_does_not_claim_a_decoded_payload() -> None:
    event = next(event for event in _events() if event["function_code"] == 32)
    # Metadata only: the challenge is not decrypted or validated.
    assert "decode_error" not in event
    assert "control_code" not in event
