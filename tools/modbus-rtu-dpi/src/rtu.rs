//! Modbus RTU framing on top of the Modbus PDU decoder.
//!
//! An RTU frame is a one-octet slave/unit address, the Modbus PDU (starting
//! with the function code) and a two-octet CRC-16/Modbus transmitted low octet
//! first. RTU carries no transaction or length field, so a frame is exactly the
//! octets supplied for one line.
//!
//! A CRC mismatch does not discard the frame: the PDU is still decoded and the
//! event carries `"crc_valid":false` and `"crc_status":"invalid"`, because a corrupted frame is itself worth
//! observing. Only a frame too short to hold an address, function and CRC is
//! rejected structurally.

use std::fmt;

use modbus_dpi::pdu::{self, DecodeError, DecodedPdu, Direction};

use crate::crc::crc16;

/// Length of the unit/Slave address.
pub const ADDRESS_LEN: usize = 1;
/// Length of the trailing CRC-16/Modbus.
pub const CRC_LEN: usize = 2;
/// Smallest structurally complete frame: address, function code and CRC.
pub const MIN_FRAME_LEN: usize = ADDRESS_LEN + 1 + CRC_LEN;

/// Reasons a buffer cannot be treated as an RTU frame at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtuError {
    /// Fewer octets than an address, function code and CRC.
    Incomplete { needed: usize },
}

impl fmt::Display for RtuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RtuError::Incomplete { needed } => {
                write!(
                    f,
                    "incomplete RTU frame: need {needed} octets for address, function and CRC"
                )
            }
        }
    }
}

impl std::error::Error for RtuError {}

/// A structurally complete RTU frame with its CRC validated in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Unit/Slave address.
    pub unit_id: u8,
    /// Raw PDU bytes, starting with the function code.
    pub pdu: Vec<u8>,
    /// CRC as it appeared on the wire (low octet first).
    pub crc: u16,
    /// CRC computed over the address and PDU.
    pub crc_computed: u16,
    /// Whether the received CRC matches the computed CRC.
    pub crc_valid: bool,
}

/// Decode one RTU frame from the bytes supplied for a single line.
///
/// The last two octets are always the CRC; everything between the address and
/// the CRC is the PDU. There is no length field to disagree with, so trailing
/// octets are part of the PDU rather than a second frame.
pub fn parse_frame(bytes: &[u8]) -> Result<Frame, RtuError> {
    if bytes.len() < MIN_FRAME_LEN {
        return Err(RtuError::Incomplete {
            needed: MIN_FRAME_LEN,
        });
    }

    let crc_offset = bytes.len() - CRC_LEN;
    let unit_id = bytes[0];
    let pdu = bytes[ADDRESS_LEN..crc_offset].to_vec();
    let crc = u16::from_le_bytes([bytes[crc_offset], bytes[crc_offset + 1]]);
    let crc_computed = crc16(&bytes[..crc_offset]);

    Ok(Frame {
        unit_id,
        pdu,
        crc,
        crc_computed,
        crc_valid: crc == crc_computed,
    })
}

impl Frame {
    /// Decode the PDU strictly, returning a structured error on bad input.
    pub fn decode(&self) -> Result<DecodedPdu, DecodeError> {
        pdu::decode(&self.pdu)
    }

    /// Build the normalized event. A PDU that cannot be decoded is surfaced
    /// with `decode_error` rather than dropped, and a bad CRC is reported with
    /// `crc_valid:false` without suppressing the decoded fields.
    pub fn event(&self) -> Event {
        let decoded = match self.decode() {
            Ok(decoded) => decoded,
            Err(error) => pdu::error_event(&self.pdu, &error),
        };
        Event::from_parts(self, decoded)
    }
}

/// Normalized Modbus RTU event emitted for each frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Unit/Slave address.
    pub unit_id: u8,
    /// Whether the frame CRC matched.
    pub crc_valid: bool,
    /// Request or response, inferred from the PDU shape.
    pub direction: Direction,
    /// Function code with any exception bit removed.
    pub function_code: u8,
    /// Raw function-code octet for exception responses.
    pub raw_function_code: Option<u8>,
    /// Function name, or `Unsupported`.
    pub function_name: String,
    /// Exception code for an exception response.
    pub exception_code: Option<u8>,
    /// Starting register for FC3/4/6/16/22/23.
    pub register: Option<u16>,
    /// Last register covered by `register + quantity - 1`, when both are known.
    pub register_end: Option<u32>,
    /// Register quantity for FC3/4/16/23 and coil quantity for FC1/2/15.
    pub quantity: Option<u16>,
    /// Written value for FC5/6/16/23 where derivable.
    pub value: Option<u32>,
    /// Register values for multi-register reads and writes.
    pub values: Vec<u16>,
    /// Coil values for FC1/2/5/15.
    pub coils: Vec<bool>,
    /// Structured reason the PDU could not be decoded.
    pub decode_error: Option<String>,
}

impl Event {
    fn from_parts(frame: &Frame, decoded: DecodedPdu) -> Self {
        Event {
            unit_id: frame.unit_id,
            crc_valid: frame.crc_valid,
            direction: decoded.direction,
            function_code: decoded.function_code,
            raw_function_code: decoded.raw_function_code,
            function_name: decoded.function_name.to_string(),
            exception_code: decoded.exception_code,
            register: decoded.register,
            register_end: register_end(decoded.register, decoded.quantity, decoded.function_code),
            quantity: decoded.quantity,
            value: decoded.value,
            values: decoded.values,
            coils: decoded.coils,
            decode_error: decoded.decode_error,
        }
    }

    /// Serialize the event as a single JSON object.
    pub fn to_json(&self) -> String {
        let mut fields = vec![
            "\"transport\":\"rtu\"".to_string(),
            format!("\"unit_id\":{}", self.unit_id),
            format!("\"crc_valid\":{}", self.crc_valid),
            format!(
                "\"crc_status\":\"{}\"",
                if self.crc_valid { "valid" } else { "invalid" }
            ),
            format!("\"direction\":\"{}\"", self.direction.as_str()),
            format!("\"function_code\":{}", self.function_code),
            format!("\"function_name\":\"{}\"", escape_json(&self.function_name)),
        ];

        push_u8(&mut fields, "raw_function_code", self.raw_function_code);
        push_u8(&mut fields, "exception_code", self.exception_code);
        push_u16(&mut fields, "register", self.register);
        if let Some(end) = self.register_end {
            fields.push(format!("\"register_end\":{end}"));
        }
        push_u16(&mut fields, "quantity", self.quantity);
        if let Some(value) = self.value {
            fields.push(format!("\"value\":{value}"));
        }
        if !self.values.is_empty() {
            let values: Vec<String> = self.values.iter().map(u16::to_string).collect();
            fields.push(format!("\"values\":[{}]", values.join(",")));
        }
        if !self.coils.is_empty() {
            let coils: Vec<String> = self.coils.iter().map(bool::to_string).collect();
            fields.push(format!("\"coils\":[{}]", coils.join(",")));
        }
        if let Some(error) = &self.decode_error {
            fields.push(format!("\"decode_error\":\"{}\"", escape_json(error)));
        }

        format!("{{{}}}", fields.join(","))
    }
}

/// Last address covered by a starting address and quantity.
///
/// Single-address writes (FC5/FC6/FC22) do not carry a quantity on the wire, so
/// they default to one. A zero quantity has no range.
fn register_end(start: Option<u16>, quantity: Option<u16>, function: u8) -> Option<u32> {
    let start = start?;
    let quantity = quantity.or(match function {
        pdu::WRITE_SINGLE_COIL | pdu::WRITE_SINGLE_REGISTER | pdu::MASK_WRITE_REGISTER => Some(1),
        _ => None,
    })?;
    if quantity == 0 {
        return None;
    }
    Some(u32::from(start) + u32::from(quantity) - 1)
}

fn push_u16(fields: &mut Vec<String>, name: &str, value: Option<u16>) {
    if let Some(value) = value {
        fields.push(format!("\"{name}\":{value}"));
    }
}

fn push_u8(fields: &mut Vec<String>, name: &str, value: Option<u8>) {
    if let Some(value) = value {
        fields.push(format!("\"{name}\":{value}"));
    }
}

/// Escape a string for JSON output. Function names are fixed today, but the
/// decoder must never let an attacker-controlled byte break a JSON line.
fn escape_json(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                escaped.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => escaped.push(character),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an RTU frame with a valid trailing CRC.
    fn build_frame(unit_id: u8, pdu: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ADDRESS_LEN + pdu.len() + CRC_LEN);
        bytes.push(unit_id);
        bytes.extend_from_slice(pdu);
        let crc = crc16(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_a_write_single_register_frame() {
        let bytes = build_frame(1, &[6, 0x04, 0x00, 0x00, 0x01]);
        let frame = parse_frame(&bytes).expect("frame parses");
        assert_eq!(frame.unit_id, 1);
        assert_eq!(frame.pdu, vec![6, 0x04, 0x00, 0x00, 0x01]);
        assert!(frame.crc_valid);
        assert_eq!(frame.crc, frame.crc_computed);

        let event = frame.event();
        assert_eq!(event.direction, Direction::Request);
        assert_eq!(event.function_code, 6);
        assert_eq!(event.function_name, "Write Single Register");
        assert_eq!(event.register, Some(1024));
        assert_eq!(event.register_end, Some(1024));
        assert_eq!(event.value, Some(1));
        assert!(event.decode_error.is_none());

        let json = event.to_json();
        assert!(json.contains("\"transport\":\"rtu\""));
        assert!(json.contains("\"unit_id\":1"));
        assert!(json.contains("\"crc_valid\":true"));
        assert!(json.contains("\"register_end\":1024"));
    }

    #[test]
    fn parses_a_write_multiple_registers_frame() {
        let pdu = [16, 0x0F, 0x9F, 0x00, 0x02, 0x04, 0x00, 0x01, 0x00, 0x02];
        let event = parse_frame(&build_frame(17, &pdu))
            .expect("frame parses")
            .event();
        assert_eq!(event.unit_id, 17);
        assert_eq!(event.function_code, 16);
        assert_eq!(event.register, Some(3999));
        assert_eq!(event.quantity, Some(2));
        assert_eq!(event.register_end, Some(4000));
        assert_eq!(event.values, vec![1, 2]);
        assert_eq!(event.value, Some(1));
    }

    #[test]
    fn parses_a_read_holding_registers_frame() {
        let event = parse_frame(&build_frame(1, &[3, 0x00, 0x00, 0x00, 0x0A]))
            .expect("frame parses")
            .event();
        assert_eq!(event.direction, Direction::Request);
        assert_eq!(event.function_code, 3);
        assert_eq!(event.register, Some(0));
        assert_eq!(event.quantity, Some(10));
        assert_eq!(event.register_end, Some(9));
    }

    #[test]
    fn a_bad_crc_is_reported_without_losing_the_pdu() {
        let mut bytes = build_frame(1, &[6, 0x04, 0x00, 0x00, 0x01]);
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;

        let frame = parse_frame(&bytes).expect("frame is structurally complete");
        assert!(!frame.crc_valid);
        assert_ne!(frame.crc, frame.crc_computed);

        let event = frame.event();
        assert!(!event.crc_valid);
        assert_eq!(event.function_code, 6);
        assert_eq!(event.register, Some(1024));
        assert!(event.decode_error.is_none());
        assert!(event.to_json().contains("\"crc_valid\":false"));
    }

    #[test]
    fn a_truncated_frame_is_rejected() {
        assert_eq!(
            parse_frame(&[0x01, 0x06, 0x00]),
            Err(RtuError::Incomplete {
                needed: MIN_FRAME_LEN
            })
        );
        assert_eq!(
            parse_frame(&[]),
            Err(RtuError::Incomplete {
                needed: MIN_FRAME_LEN
            })
        );
    }

    #[test]
    fn a_malformed_pdu_is_surfaced_with_a_decode_error() {
        let event = parse_frame(&build_frame(1, &[3, 0x00, 0x00]))
            .expect("frame parses")
            .event();
        assert_eq!(event.function_code, 3);
        assert_eq!(event.function_name, "Read Holding Registers");
        assert!(event.decode_error.is_some());
    }

    #[test]
    fn an_unsupported_function_is_surfaced() {
        let event = parse_frame(&build_frame(1, &[0x07]))
            .expect("frame parses")
            .event();
        assert_eq!(event.function_name, "Unsupported");
        assert!(event.decode_error.is_some());
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x1234_5678u32;
        for len in 0..=64usize {
            for _ in 0..64 {
                let mut bytes = vec![0u8; len];
                for byte in &mut bytes {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    *byte = (state >> 24) as u8;
                }
                if let Ok(frame) = parse_frame(&bytes) {
                    let _ = frame.decode();
                    let _ = frame.event().to_json();
                }
            }
        }
    }
}
