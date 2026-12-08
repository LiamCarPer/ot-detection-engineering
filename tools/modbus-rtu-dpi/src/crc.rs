//! CRC-16/Modbus as used by the RTU serial framing.
//!
//! Parameters: polynomial `0x8005`, reflected input and output, initial value
//! `0xFFFF`, no final XOR. The reflected polynomial is `0xA001`. On the wire the
//! CRC is transmitted low octet first. Check value:
//! `crc16(b"123456789") == 0x4B37`.

const POLYNOMIAL_REFLECTED: u16 = 0xA001;

/// Compute the CRC-16/Modbus of `data`.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ POLYNOMIAL_REFLECTED;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::crc16;

    #[test]
    fn matches_the_standard_check_value() {
        assert_eq!(crc16(b"123456789"), 0x4B37);
    }

    #[test]
    fn an_empty_message_has_the_initial_value() {
        assert_eq!(crc16(&[]), 0xFFFF);
    }
}
