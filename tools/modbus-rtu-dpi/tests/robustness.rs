//! Robustness tests: decoding malformed input must never panic.
//!
//! The decoder sits at a trust boundary and parses attacker-controlled serial
//! bytes, so every truncation and single-byte mutation of a known-good frame is
//! fed back through the public entry points. A panic here is a denial-of-service
//! bug.

use modbus_rtu_dpi::parse_frame;

/// Decode every non-comment line of `examples/frames.hex` into bytes.
fn example_frames() -> Vec<Vec<u8>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/frames.hex");
    let text = std::fs::read_to_string(&path).expect("examples/frames.hex is readable");
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).expect("line is hex"))
                .collect()
        })
        .collect()
}

/// Feed bytes through the full decode and JSON path.
fn check(bytes: &[u8]) {
    if let Ok(frame) = parse_frame(bytes) {
        let _ = frame.decode();
        let _ = frame.event().to_json();
    }
}

#[test]
fn truncations_and_mutations_never_panic() {
    for frame in example_frames() {
        for cut in 0..=frame.len() {
            check(&frame[..cut]);
        }
        for index in 0..frame.len() {
            for value in [0x00u8, 0xFF] {
                let mut mutated = frame.clone();
                mutated[index] = value;
                check(&mutated);
            }
        }
    }
}

#[test]
fn arbitrary_short_buffers_never_panic() {
    let mut state = 0x9E37_79B9u32;
    for len in 0..=32usize {
        for _ in 0..128 {
            let mut bytes = vec![0u8; len];
            for byte in &mut bytes {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (state >> 24) as u8;
            }
            check(&bytes);
        }
    }
}
