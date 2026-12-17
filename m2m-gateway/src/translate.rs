//! WPDU address translation for one proxied HES ↔ meter session.
//!
//! The HES is configured as if it talked to the meter directly: it puts the
//! meter's virtual wPort into the **destination** field. The gateway keeps that
//! illusion:
//!
//! - HES → meter: `source = hes_client_wport`, `destination = meter_wport`;
//! - meter → HES: `source = hes_meter_wport` (the virtual wPort the HES used),
//!   `destination = hes_client_wport`.
//!
//! The HES client wPort (`client_SAP`) **must not** be rewritten: a COSEM
//! server selects the Association LN / AA by the calling wPort of the received
//! WPDU (Green Book 10.3.6.2, `server::LogicalDevice::assoc_for_client`).
//! Consequently one meter connection carries at most one AA per client wPort;
//! the gateway reserves that client wPort for the proxying HES session.

/// The wPorts that identify one proxied session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPorts {
    /// The HES client's own wPort (source on the HES side; preserved toward the
    /// meter so the meter picks the matching client SAP / Association LN).
    pub hes_client_wport: u16,
    /// The virtual wPort the HES used to select this meter (destination on the
    /// HES side, source on the way back).
    pub hes_meter_wport: u16,
    /// The meter's real (server) wPort.
    pub meter_wport: u16,
}

impl SessionPorts {
    /// `(source, destination)` for a WPDU travelling HES → meter.
    pub const fn to_meter(self) -> (u16, u16) {
        (self.hes_client_wport, self.meter_wport)
    }

    /// `(source, destination)` for a WPDU travelling meter → HES.
    pub const fn to_hes(self) -> (u16, u16) {
        (self.hes_meter_wport, self.hes_client_wport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: SessionPorts = SessionPorts {
        hes_client_wport: 0x10,
        hes_meter_wport: 0x80,
        meter_wport: 0x01,
    };

    #[test]
    fn to_meter_preserves_client_sap_and_uses_real_destination() {
        assert_eq!(SESSION.to_meter(), (0x10, 0x01));
    }

    #[test]
    fn to_hes_uses_virtual_source_and_hes_destination() {
        assert_eq!(SESSION.to_hes(), (0x80, 0x10));
    }
}
