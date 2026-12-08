//! Regression test for the committed example frames.
//!
//! The example input and the decoder must not drift: these frames are the ones
//! `tools/decoder_check.py` feeds through the Sigma rules, so a change in
//! framing has to break a test here before it breaks the detection proof.

use opcua_dpi::parse_stream;

/// Decode every non-comment line of `examples/frames.hex` into events.
fn example_events() -> Vec<opcua_dpi::Event> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/frames.hex");
    let text = std::fs::read_to_string(&path).expect("examples/frames.hex is readable");
    let mut events = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes: Vec<u8> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).expect("line is hex"))
            .collect();
        for frame in parse_stream(&bytes) {
            events.push(frame.expect("example frame parses").event());
        }
    }
    events
}

#[test]
fn example_frames_cover_the_detection_rules() {
    let services: Vec<Option<String>> = example_events()
        .into_iter()
        .map(|event| event.opcua_service)
        .collect();
    // WriteRequest, CallRequest and BrowseRequest: one frame per rule.
    for expected in ["WriteRequest", "CallRequest", "BrowseRequest"] {
        assert!(
            services
                .iter()
                .any(|service| service.as_deref() == Some(expected)),
            "examples/frames.hex no longer decodes {expected}: {services:?}"
        );
    }
}

#[test]
fn example_frames_include_a_sign_and_encrypt_open() {
    let events = example_events();
    let opn = events
        .iter()
        .find(|event| {
            event.message_type == "OPN"
                && event.security_policy_uri.as_deref() == Some("SignAndEncrypt")
        })
        .expect("a SignAndEncrypt OPN example is present");

    assert_eq!(opn.chunk_type, "F");
    assert_eq!(opn.secure_channel_id, Some(1));
    assert_eq!(opn.sequence_number, Some(1));
    assert!(
        opn.opcua_service.is_none(),
        "an encrypted body must not yield a plaintext service"
    );
    assert!(opn
        .to_json()
        .contains("\"security_policy_uri\":\"SignAndEncrypt\""));
}

#[test]
fn example_frames_keep_the_none_policy_open() {
    let none = example_events()
        .into_iter()
        .find(|event| {
            event.message_type == "OPN" && event.security_policy_uri.as_deref() == Some("None")
        })
        .expect("the SecurityPolicy None example is still present");
    assert_eq!(none.secure_channel_id, Some(1));
}
