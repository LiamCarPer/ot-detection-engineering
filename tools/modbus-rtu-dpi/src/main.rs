//! Command-line front end for the Modbus RTU DPI decoder.
//!
//! Reads hex-encoded RTU frames (one per line, whitespace tolerated, `#`
//! comments ignored) from a file or standard input and writes one normalized
//! JSON event per frame to standard output.

use std::io::{self, Read, Write};

use modbus_rtu_dpi::parse_frame;

/// Decode one ASCII hex digit.
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(line: &str) -> Option<Vec<u8>> {
    // Work on bytes rather than a `str` slice: slicing a multi-byte UTF-8
    // character on an even offset would panic on a char boundary.
    let cleaned: Vec<u8> = line
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace() && *byte != b':' && *byte != b'-')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return None;
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| Some((hex_nibble(cleaned[i])? << 4) | hex_nibble(cleaned[i + 1])?))
        .collect()
}

fn usage() {
    eprintln!("modbus-rtu-dpi — decode Modbus RTU frames into normalized JSON events");
    eprintln!();
    eprintln!("USAGE: modbus-rtu-dpi [FILE]");
    eprintln!();
    eprintln!("Reads hex-encoded RTU frames from FILE, or standard input when omitted.");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        usage();
        return;
    }

    let mut input = String::new();
    if let Some(path) = args.first() {
        if let Err(error) = std::fs::read_to_string(path).map(|text| input = text) {
            eprintln!("error: cannot read {path}: {error}");
            std::process::exit(2);
        }
    } else if let Err(error) = io::stdin().read_to_string(&mut input) {
        eprintln!("error: cannot read standard input: {error}");
        std::process::exit(2);
    }

    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut decoded = 0usize;
    let mut bad_crc = 0usize;
    let mut errors = 0usize;

    for (index, line) in input.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(bytes) = decode_hex(line) else {
            eprintln!("line {}: invalid hex", index + 1);
            errors += 1;
            continue;
        };
        match parse_frame(&bytes) {
            Ok(frame) => {
                let event = frame.event();
                if !event.crc_valid {
                    // Still emit the event: the decoded PDU is observable and
                    // `crc_valid:false` is part of the normalized output.
                    eprintln!("line {}: CRC mismatch", index + 1);
                    bad_crc += 1;
                }
                if event.decode_error.is_some() {
                    errors += 1;
                } else {
                    decoded += 1;
                }
                writeln!(out, "{}", event.to_json()).ok();
            }
            Err(error) => {
                eprintln!("line {}: {error}", index + 1);
                errors += 1;
            }
        }
    }

    eprintln!("decoded {decoded} event(s), {bad_crc} CRC mismatch(es), {errors} error(s)");
    if errors > 0 {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::decode_hex;

    #[test]
    fn decodes_hex_with_separators() {
        assert_eq!(
            decode_hex("01 06:04-00"),
            Some(vec![0x01, 0x06, 0x04, 0x00])
        );
    }

    #[test]
    fn rejects_odd_length() {
        assert_eq!(decode_hex("001"), None);
    }

    #[test]
    fn rejects_non_ascii_without_panicking() {
        assert_eq!(decode_hex("€a"), None);
        assert_eq!(decode_hex("😀"), None);
    }
}
