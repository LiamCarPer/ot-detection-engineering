//! Regression test for the committed example frames.
//!
//! The example input and the decoder must not drift: these frames are what a
//! collector or `tools/decoder_check.py` can feed through the detection rules,
//! so a change in framing has to break a test here before it breaks the
//! detection proof. The bad-CRC frame is deliberately invalid and is checked
//! for `crc_valid:false` rather than a parse failure.

use modbus_rtu_dpi::{parse_frame, Direction, Event};

/// Decode every non-comment line of `examples/frames.hex` into frames.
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

fn example_events() -> Vec<Event> {
    example_frames()
        .iter()
        .map(|bytes| {
            parse_frame(bytes)
                .expect("example frame is structurally complete")
                .event()
        })
        .collect()
}

#[test]
fn examples_cover_the_required_function_codes() {
    let functions: Vec<u8> = example_events()
        .iter()
        .map(|event| event.function_code)
        .collect();
    for expected in [3u8, 6, 16] {
        assert!(
            functions.contains(&expected),
            "examples/frames.hex no longer decodes function {expected}: {functions:?}"
        );
    }
}

#[test]
fn valid_examples_decode_without_errors() {
    let events = example_events();
    let valid: Vec<&Event> = events.iter().filter(|event| event.crc_valid).collect();
    assert_eq!(valid.len(), 3, "three frames must carry a valid CRC");
    for event in valid {
        assert!(
            event.decode_error.is_none(),
            "valid example event unexpectedly failed: {event:?}"
        );
    }
}

#[test]
fn examples_decode_representative_fields() {
    let events = example_events();

    let write_single = events
        .iter()
        .find(|event| event.function_code == 6 && event.crc_valid)
        .expect("Write Single Register example");
    assert_eq!(write_single.unit_id, 1);
    assert_eq!(write_single.direction, Direction::Request);
    assert_eq!(write_single.function_name, "Write Single Register");
    assert_eq!(
        (write_single.register, write_single.value),
        (Some(1024), Some(1))
    );
    assert_eq!(write_single.register_end, Some(1024));

    let write_multiple = events
        .iter()
        .find(|event| event.function_code == 16)
        .expect("Write Multiple Registers example");
    assert_eq!(
        (write_multiple.register, write_multiple.quantity),
        (Some(3999), Some(2))
    );
    assert_eq!(write_multiple.register_end, Some(4000));
    assert_eq!(write_multiple.values, vec![1, 2]);

    let read = events
        .iter()
        .find(|event| event.function_code == 3)
        .expect("Read Holding Registers example");
    assert_eq!((read.register, read.quantity), (Some(0), Some(10)));
    assert_eq!(read.register_end, Some(9));
}

#[test]
fn the_bad_crc_example_is_visible() {
    let bad = example_events()
        .into_iter()
        .find(|event| !event.crc_valid)
        .expect("a bad-CRC example is present");
    assert_eq!(bad.function_code, 6);
    assert_eq!(bad.register, Some(1024));
    assert!(bad.decode_error.is_none());
    assert!(bad.to_json().contains("\"transport\":\"rtu\""));
    assert!(bad.to_json().contains("\"crc_valid\":false"));
}
