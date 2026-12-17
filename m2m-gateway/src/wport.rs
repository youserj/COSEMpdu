//! wPort value spaces (project constraints on top of Green Book 7.4.2).
//!
//! A metering device (ПУ) acts as a DLMS/COSEM **server**: the wPort that
//! addresses it is its `server_SAP`, which must be `1` or `0x0010..=0x007E`.
//! The gateway reserves `0x0080..=0xFFFE` for the virtual wPorts it allocates on
//! behalf of HES (client) sessions; those values must never be used as a
//! meter's own wPort.

/// The Management Logical Device wPort (`0x0001`), fixed by Green Book.
pub const METER_WPORT_SINGLE: u16 = 0x0001;
/// The gateway's own Management Logical Device wPort as seen by HES: it exposes
/// the `SAP assignment` object (class 17) of the virtual physical device.
pub const MANAGEMENT_WPORT: u16 = METER_WPORT_SINGLE;
/// First value of the allowed meter wPort range (`0x0010`).
pub const METER_WPORT_MIN: u16 = 0x0010;
/// Last value of the allowed meter wPort range (`0x007E`).
pub const METER_WPORT_MAX: u16 = 0x007E;

/// First gateway-allocated virtual wPort (`0x0080`).
pub const VIRTUAL_WPORT_MIN: u16 = 0x0080;
/// Last gateway-allocated virtual wPort (`0xFFFE`).
pub const VIRTUAL_WPORT_MAX: u16 = 0xFFFE;

/// Number of virtual wPorts available (`0x80..=0xFFFE`).
pub const VIRTUAL_WPORT_COUNT: u16 = VIRTUAL_WPORT_MAX - VIRTUAL_WPORT_MIN + 1;

/// Whether `wport` is a valid meter (server) wPort: `1` or `0x10..=0x7E`.
pub const fn is_meter_wport(wport: u16) -> bool {
    wport == METER_WPORT_SINGLE || (wport >= METER_WPORT_MIN && wport <= METER_WPORT_MAX)
}

/// Whether `wport` belongs to the gateway's virtual (HES-facing) range.
pub const fn is_virtual_wport(wport: u16) -> bool {
    wport >= VIRTUAL_WPORT_MIN && wport <= VIRTUAL_WPORT_MAX
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_wport_ranges() {
        assert!(is_meter_wport(1));
        assert!(is_meter_wport(0x10));
        assert!(is_meter_wport(0x7E));
        assert!(!is_meter_wport(0));
        assert!(!is_meter_wport(0x0F));
        assert!(!is_meter_wport(0x7F));
        assert!(!is_meter_wport(0x80));
        assert!(!is_meter_wport(0xFFFF));
    }

    #[test]
    fn virtual_wport_ranges() {
        assert!(!is_virtual_wport(0x7F));
        assert!(is_virtual_wport(0x80));
        assert!(is_virtual_wport(0xFFFE));
        assert!(!is_virtual_wport(0xFFFF));
    }

    #[test]
    fn count_matches_range() {
        assert_eq!(
            VIRTUAL_WPORT_COUNT,
            VIRTUAL_WPORT_MAX - VIRTUAL_WPORT_MIN + 1
        );
    }
}
