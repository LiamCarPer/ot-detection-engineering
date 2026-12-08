"""Guard the committed OPC UA example frames and the decoder output.

The Rust tests already decode these frames; this check runs the built binary
over the same fixture from the Python side. The SignAndEncrypt OPN pins the
metadata a passive decoder can expose without decrypting the body.
"""

from __future__ import annotations

import json
import os
import subprocess
from functools import lru_cache
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS = REPO_ROOT / "tools"
CRATE = "opcua-dpi"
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


def _raw_frames() -> list[bytes]:
    frames = []
    for line in FRAMES.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        frames.append(bytes.fromhex(line))
    return frames


def _events() -> list[dict]:
    result = subprocess.run(
        [str(_binary()), str(FRAMES)],
        capture_output=True,
        text=True,
        check=True,
    )
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def test_examples_still_cover_the_service_rules() -> None:
    services = {event.get("opcua_service") for event in _events()}
    assert {"WriteRequest", "CallRequest", "BrowseRequest"} <= services, services


def test_example_message_sizes_cover_their_frames() -> None:
    for frame in _raw_frames():
        assert len(frame) >= 8
        assert int.from_bytes(frame[4:8], "little") == len(frame)


def test_sign_and_encrypt_open_is_exposed_as_metadata() -> None:
    events = [
        event
        for event in _events()
        if event["message_type"] == "OPN" and event.get("security_policy_uri") == "SignAndEncrypt"
    ]
    assert len(events) == 1, events
    event = events[0]
    assert event["chunk_type"] == "F"
    assert event["secure_channel_id"] == 1
    # The body is encrypted: the decoder must not invent a plaintext service.
    assert "opcua_service" not in event


def test_none_policy_open_is_kept() -> None:
    events = [
        event
        for event in _events()
        if event["message_type"] == "OPN" and event.get("security_policy_uri") == "None"
    ]
    assert len(events) == 1, events
