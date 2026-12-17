//! Green Book Ed.10, 10.9.2 — the gateway protocol pre-fixed fields.
//!
//! A prefixed telegram inserts four fields before the COSEM APDU
//! (Figure 169):
//!
//! ```text
//! +--------+------------+----------+-------------------+---------------------+
//! | 0xE6   | Network ID | Length L | Physical address  | COSEM APDU (payload)|
//! | 0xE7   | (8 bits)   | (8 bits) | (L * 8 bits)      |                     |
//! +--------+------------+----------+-------------------+---------------------+
//! ```
//!
//! - `0xE6` marks a request from a client to a server (or a push request from
//!   a server to a client); `0xE7` marks a response from a server to a client.
//! - **Network ID** selects the destination network. Only the single-network
//!   value `0x00` is accepted (Green Book 10.9.2: "If only one network exists,
//!   0x00 shall be used"); other values are rejected.
//! - **Length L / physical device address**: the protocol-dependent address is
//!   handled by the [`PhysicalDeviceAddress`] generic type. On input any `L` in
//!   `1..=MAX_ADDRESS_LEN` is accepted and the big-endian address value is
//!   decoded into `A` (leading zero octets are allowed, so trimmed `L = 1` as
//!   well as padded `L = 3`/`L = 4` forms are understood). On output (`0xE7`)
//!   the address is written in `A`'s canonical big-endian form
//!   ([`PhysicalDeviceAddress::be_len`]).
//!
//! Per Green Book 10.9.2 a telegram with pre-fixed fields that a device does
//! not support shall simply be discarded, so malformed/unsupported prefixes
//! produce [`PrefixError`] and callers drop the telegram.

use core::fmt;

/// First byte of a prefixed request (client → server, or push server → client).
pub const HEADER_REQUEST: u8 = 0xE6;
/// First byte of a prefixed response (server → client).
pub const HEADER_RESPONSE: u8 = 0xE7;
/// The only network ID used while multi-network is not implemented.
pub const NETWORK_ID: u8 = 0x00;
/// Maximum accepted input physical device address length (octets).
pub const MAX_ADDRESS_LEN: u8 = 4;
/// Header + Network ID + Length.
const PREFIX_FIXED_LEN: usize = 3;

/// Direction encoded by the prefix header byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixKind {
    /// `0xE6`: request from a client to a server (or push from server to client).
    Request,
    /// `0xE7`: response from a server to a client.
    Response,
}

/// Physical device address codec (Green Book 10.9.2: the address format
/// depends on the communication protocol).
pub trait PhysicalDeviceAddress: Copy + Eq {
    /// Decode a big-endian address from `bytes` (leading zero octets allowed).
    ///
    /// Returns [`PrefixError::UnsupportedAddress`] when the value does not fit
    /// this address type and [`PrefixError::UnsupportedAddressLength`] for an
    /// empty or too long slice.
    fn from_be_bytes(bytes: &[u8]) -> Result<Self, PrefixError>;

    /// Canonical wire length of this address in octets (used on output).
    fn be_len(&self) -> u8;

    /// Write the canonical big-endian representation into `out`.
    ///
    /// `out.len()` must be at least `self.be_len()`.
    fn put_be(&self, out: &mut [u8]);
}

fn be_value(bytes: &[u8]) -> Result<u32, PrefixError> {
    if bytes.is_empty() || bytes.len() > MAX_ADDRESS_LEN as usize {
        return Err(PrefixError::UnsupportedAddressLength(
            u8::try_from(bytes.len()).unwrap_or(u8::MAX),
        ));
    }
    let mut value: u32 = 0;
    for &byte in bytes {
        value = (value << 8) | u32::from(byte);
    }
    Ok(value)
}

impl PhysicalDeviceAddress for u16 {
    fn from_be_bytes(bytes: &[u8]) -> Result<Self, PrefixError> {
        let value = be_value(bytes)?;
        match u16::try_from(value) {
            Ok(value) => Ok(value),
            Err(_) => Err(PrefixError::UnsupportedAddress(value)),
        }
    }

    fn be_len(&self) -> u8 {
        2
    }

    fn put_be(&self, out: &mut [u8]) {
        out[..2].copy_from_slice(&self.to_be_bytes());
    }
}

impl PhysicalDeviceAddress for u32 {
    fn from_be_bytes(bytes: &[u8]) -> Result<Self, PrefixError> {
        be_value(bytes)
    }

    fn be_len(&self) -> u8 {
        4
    }

    fn put_be(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.to_be_bytes());
    }
}

/// Parsed pre-fixed fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayPrefix<A: PhysicalDeviceAddress> {
    pub kind: PrefixKind,
    pub network_id: u8,
    /// Physical device address (Green Book 10.9.2, Figure 169).
    pub physical_device_address: A,
}

/// Why a telegram starting with `0xE6`/`0xE7` was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixError {
    /// The telegram ends before the prefix (and payload) is complete.
    Truncated,
    /// Network ID other than [`NETWORK_ID`] (multi-network is not implemented).
    UnsupportedNetworkId(u8),
    /// Physical device address length outside `1..=MAX_ADDRESS_LEN`.
    UnsupportedAddressLength(u8),
    /// Physical device address does not fit the target address type.
    UnsupportedAddress(u32),
}

impl fmt::Display for PrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrefixError::Truncated => write!(f, "truncated gateway-protocol prefix"),
            PrefixError::UnsupportedNetworkId(id) => write!(
                f,
                "unsupported network ID {id:#04x} (only {NETWORK_ID:#04x} is supported)"
            ),
            PrefixError::UnsupportedAddressLength(len) => write!(
                f,
                "unsupported physical device address length {len} (supported: 1..={MAX_ADDRESS_LEN})"
            ),
            PrefixError::UnsupportedAddress(addr) => {
                write!(f, "unsupported physical device address {addr:#06x}")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PrefixError {}

impl<A: PhysicalDeviceAddress> GatewayPrefix<A> {
    /// Number of bytes the pre-fixed fields occupy on the wire.
    pub fn prefix_len(&self) -> usize {
        PREFIX_FIXED_LEN + usize::from(self.physical_device_address.be_len())
    }

    /// Write the prefix followed by `apdu` into `out` and return bytes written.
    ///
    /// Returns `None` if `out` is shorter than [`Self::prefix_len`] +
    /// `apdu.len()`.
    pub fn put(&self, apdu: &[u8], out: &mut [u8]) -> Option<usize> {
        let address_len = usize::from(self.physical_device_address.be_len());
        let total = PREFIX_FIXED_LEN + address_len + apdu.len();
        if out.len() < total {
            return None;
        }
        out[0] = match self.kind {
            PrefixKind::Request => HEADER_REQUEST,
            PrefixKind::Response => HEADER_RESPONSE,
        };
        out[1] = self.network_id;
        out[2] = self.physical_device_address.be_len();
        self.physical_device_address
            .put_be(&mut out[PREFIX_FIXED_LEN..PREFIX_FIXED_LEN + address_len]);
        out[PREFIX_FIXED_LEN + address_len..total].copy_from_slice(apdu);
        Some(total)
    }
}

/// Split an APDU into an optional gateway-protocol prefix and the payload.
///
/// - `Ok(None)` — the APDU has no prefix (a plain COSEM APDU);
/// - `Ok(Some((prefix, payload)))` — a valid prefix followed by the COSEM APDU;
/// - `Err(_)` — the telegram starts with `0xE6`/`0xE7` but is malformed or
///   unsupported; it shall be discarded.
pub fn parse<A: PhysicalDeviceAddress>(
    apdu: &[u8],
) -> Result<Option<(GatewayPrefix<A>, &[u8])>, PrefixError> {
    let Some(&header) = apdu.first() else {
        return Ok(None);
    };
    let kind = match header {
        HEADER_REQUEST => PrefixKind::Request,
        HEADER_RESPONSE => PrefixKind::Response,
        _ => return Ok(None),
    };
    if apdu.len() < PREFIX_FIXED_LEN {
        return Err(PrefixError::Truncated);
    }
    let network_id = apdu[1];
    if network_id != NETWORK_ID {
        // Green Book 10.9.2: with a single network 0x00 shall be used; other
        // network IDs would require multi-network routing.
        return Err(PrefixError::UnsupportedNetworkId(network_id));
    }
    let address_len = apdu[2];
    if address_len == 0 || address_len > MAX_ADDRESS_LEN {
        return Err(PrefixError::UnsupportedAddressLength(address_len));
    }
    let prefix_len = PREFIX_FIXED_LEN + usize::from(address_len);
    if apdu.len() < prefix_len {
        return Err(PrefixError::Truncated);
    }
    let physical_device_address = A::from_be_bytes(&apdu[PREFIX_FIXED_LEN..prefix_len])?;
    if apdu.len() == prefix_len {
        return Err(PrefixError::Truncated);
    }
    Ok(Some((
        GatewayPrefix {
            kind,
            network_id,
            physical_device_address,
        },
        &apdu[prefix_len..],
    )))
}

/// Encode an `0xE6` request prefix + APDU into `out`; returns bytes written.
pub fn put_request<A: PhysicalDeviceAddress>(
    network_id: u8,
    physical_device_address: A,
    apdu: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    GatewayPrefix {
        kind: PrefixKind::Request,
        network_id,
        physical_device_address,
    }
    .put(apdu, out)
}

/// Encode an `0xE7` response prefix + APDU into `out`; returns bytes written.
pub fn put_response<A: PhysicalDeviceAddress>(
    network_id: u8,
    physical_device_address: A,
    apdu: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    GatewayPrefix {
        kind: PrefixKind::Response,
        network_id,
        physical_device_address,
    }
    .put(apdu, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_apdu_has_no_prefix() {
        let apdu = [0x60, 0x1D, 0xA1, 0x09];
        assert_eq!(parse::<u16>(&apdu), Ok(None));
        assert_eq!(parse::<u32>(&[]), Ok(None));
    }

    #[test]
    fn parses_request_and_strips_prefix() {
        let telegram = [0xE6, 0x00, 0x02, 0x00, 0x80, 0xC0, 0x01, 0x00];
        let (prefix, payload) = parse::<u16>(&telegram).unwrap().unwrap();
        assert_eq!(
            prefix,
            GatewayPrefix {
                kind: PrefixKind::Request,
                network_id: 0x00,
                physical_device_address: 0x0080,
            }
        );
        assert_eq!(payload, &[0xC0, 0x01, 0x00]);
    }

    #[test]
    fn parses_response_prefix() {
        let telegram = [0xE7, 0x00, 0x02, 0xFF, 0xFE, 0xC4, 0x01];
        let (prefix, payload) = parse::<u16>(&telegram).unwrap().unwrap();
        assert_eq!(prefix.kind, PrefixKind::Response);
        assert_eq!(prefix.physical_device_address, 0xFFFE);
        assert_eq!(payload, &[0xC4, 0x01]);
    }

    #[test]
    fn rejects_truncated_and_empty_payload() {
        assert_eq!(
            parse::<u16>(&[0xE6, 0x00, 0x02]),
            Err(PrefixError::Truncated)
        );
        assert_eq!(
            parse::<u16>(&[0xE6, 0x00, 0x02, 0x00, 0x80]),
            Err(PrefixError::Truncated)
        );
    }

    #[test]
    fn accepts_one_byte_address_and_normalizes_to_u16() {
        // `E6 00 01 80` — L = 1, address 0x80 (as sent by Gurux).
        let telegram = [0xE6, 0x00, 0x01, 0x80, 0xC0, 0x01, 0x00];
        let (prefix, payload) = parse::<u16>(&telegram).unwrap().unwrap();
        assert_eq!(prefix.kind, PrefixKind::Request);
        assert_eq!(prefix.network_id, 0x00);
        assert_eq!(prefix.physical_device_address, 0x0080);
        assert_eq!(payload, &[0xC0, 0x01, 0x00]);
    }

    #[test]
    fn rejects_unsupported_network_id() {
        assert_eq!(
            parse::<u16>(&[0xE6, 0x01, 0x02, 0x00, 0x80, 0xC0]),
            Err(PrefixError::UnsupportedNetworkId(0x01))
        );
    }

    #[test]
    fn accepts_padded_addresses_up_to_four_bytes() {
        // L = 3: big-endian `00 00 80`.
        let telegram = [0xE6, 0x00, 0x03, 0x00, 0x00, 0x80, 0xC0, 0x01];
        let (prefix, payload) = parse::<u16>(&telegram).unwrap().unwrap();
        assert_eq!(prefix.physical_device_address, 0x0080);
        assert_eq!(payload, &[0xC0, 0x01]);

        // L = 4: big-endian `00 00 12 34`.
        let telegram = [0xE6, 0x00, 0x04, 0x00, 0x00, 0x12, 0x34, 0xC0];
        let (prefix, payload) = parse::<u16>(&telegram).unwrap().unwrap();
        assert_eq!(prefix.physical_device_address, 0x1234);
        assert_eq!(payload, &[0xC0]);

        // A 4-byte value that does not fit u16 is rejected for u16 ...
        assert_eq!(
            parse::<u16>(&[0xE6, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0xC0]),
            Err(PrefixError::UnsupportedAddress(0x0001_0000))
        );
        // ... but fits u32.
        let (prefix, _) = parse::<u32>(&[0xE6, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0xC0])
            .unwrap()
            .unwrap();
        assert_eq!(prefix.physical_device_address, 0x0001_0000);

        // L = 5 exceeds the supported limit.
        assert_eq!(
            parse::<u16>(&[0xE6, 0x00, 0x05, 0, 0, 0, 0, 0x80, 0xC0]),
            Err(PrefixError::UnsupportedAddressLength(5))
        );
        // L = 0 is rejected.
        assert_eq!(
            parse::<u16>(&[0xE6, 0x00, 0x00, 0x60]),
            Err(PrefixError::UnsupportedAddressLength(0))
        );
        // Truncated address.
        assert_eq!(
            parse::<u16>(&[0xE6, 0x00, 0x04, 0x00, 0x00]),
            Err(PrefixError::Truncated)
        );
    }

    #[test]
    fn encodes_request_and_response_with_canonical_address_len() {
        let payload = [0xC0, 0x01, 0x00];
        let mut out = [0u8; 16];
        let n = put_request(0x00, 0x0081u16, &payload, &mut out).unwrap();
        assert_eq!(&out[..n], &[0xE6, 0x00, 0x02, 0x00, 0x81, 0xC0, 0x01, 0x00]);
        let (prefix, rest) = parse::<u16>(&out[..n]).unwrap().unwrap();
        assert_eq!(prefix.kind, PrefixKind::Request);
        assert_eq!(prefix.physical_device_address, 0x0081);
        assert_eq!(rest, &payload);

        let n = put_response(0x00, 0x0080u16, &payload, &mut out).unwrap();
        assert_eq!(&out[..n], &[0xE7, 0x00, 0x02, 0x00, 0x80, 0xC0, 0x01, 0x00]);
        let (prefix, rest) = parse::<u16>(&out[..n]).unwrap().unwrap();
        assert_eq!(prefix.kind, PrefixKind::Response);
        assert_eq!(prefix.physical_device_address, 0x0080);
        assert_eq!(rest, &payload);

        // u32 uses its canonical 4-octet representation on output.
        let n = put_response(0x00, 0x0001_0000u32, &payload, &mut out).unwrap();
        assert_eq!(
            &out[..n],
            &[0xE7, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0xC0, 0x01, 0x00]
        );
    }

    #[test]
    fn put_rejects_short_buffer() {
        let mut out = [0u8; 4];
        assert_eq!(put_request(0x00, 0x0080u16, &[0xC0], &mut out), None);
    }
}
