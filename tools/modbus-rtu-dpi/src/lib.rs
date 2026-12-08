//! Modbus RTU deep packet inspection.
//!
//! Validates the CRC-16/Modbus trailer of a serial RTU frame and decodes the
//! PDU with the Modbus/TCP decoder's semantics, emitting a normalized event
//! that the repository's detection content consumes. The crate adds only
//! framing and CRC handling; it reuses `modbus-dpi`'s dependency-free PDU
//! decoder and also forbids unsafe code.
//!
//! ```
//! use modbus_rtu_dpi::parse_frame;
//!
//! # fn frame() -> Vec<u8> { vec![] }
//! # let bytes = frame();
//! if let Ok(decoded) = parse_frame(&bytes) {
//!     println!("{}", decoded.event().to_json());
//! }
//! ```

#![forbid(unsafe_code)]

pub mod crc;
pub mod rtu;

pub use crc::crc16;
pub use modbus_dpi::{DecodeError, DecodedPdu, Direction};
pub use rtu::{parse_frame, Event, Frame, RtuError, ADDRESS_LEN, CRC_LEN, MIN_FRAME_LEN};
