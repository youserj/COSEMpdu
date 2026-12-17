//! Routing of WPDUs between several logical devices that share one physical
//! input (a TCP/BLE listener) and one device-wide [`Pools`].
//!
//! `Dispatcher` is the single place that knows:
//!
//! - which `LogicalDevice` owns which `server_SAP` (the `destination wPort` of a WPDU);
//! - the shared [`Pools`] (dedicated keys / block transfers / HLS handshakes);
//! - the lifetime rule of the slot handles stored in `Settings`: the pools live
//!   longer than every [`Session`], so an index is never resolved against a
//!   different pool instance.
//!
//! Flow (B2 — bind on the first WPDU):
//!
//! ```text
//! read → (frame, len); session.set_rx_len(len)
//! first frame:  dispatcher.bind_and_process(&mut session, frame)
//! next frames:  dispatcher.process(&mut session, frame)
//! disconnect:   dispatcher.close(&mut session)
//! ```
//!
//! The application is responsible for keeping `server_sap` unique and for giving
//! each device its own keys / system title (two devices must not share a GUEK:
//! one key with two independent invocation-counter sequences would reuse the IV).

use crate::{
    ConnectionManager, Error, LogicalDevice, Pools, Session, TransportRef, Wrapper, NO_SERVER_SAP,
};

/// Routes WPDUs of one physical input to its logical devices.
///
/// `N` — physical connection limit; `D`/`BT`/`H` — the shared pool depths.
pub struct Dispatcher<
    'a,
    const N: usize = 3,
    const D: usize = 3,
    const BT: usize = 3,
    const H: usize = 3,
> {
    pools: &'a mut Pools<D, BT, H>,
    connection_manager: &'a mut ConnectionManager<N>,
    devices: &'a mut [LogicalDevice<N>],
}

impl<'a, const N: usize, const D: usize, const BT: usize, const H: usize>
    Dispatcher<'a, N, D, BT, H>
{
    /// Create a dispatcher over `devices` and the shared `pools`.
    ///
    /// # Panics
    ///
    /// With the `block_transfer_with_get_or_read` feature, a zero-depth block
    /// pool (`BT = 0`) is a configuration error: the conformance block advertises
    /// long GET, but a transfer could never be tracked.
    ///
    /// `Error::DuplicateServerSap` — two devices advertise the same `server_SAP`
    /// (routing would be ambiguous).
    pub fn new(
        pools: &'a mut Pools<D, BT, H>,
        connection_manager: &'a mut ConnectionManager<N>,
        devices: &'a mut [LogicalDevice<N>],
    ) -> Result<Self, Error> {
        #[cfg(feature = "block_transfer_with_get_or_read")]
        assert!(
            BT > 0,
            "the `block_transfer_with_get_or_read` feature requires a non-empty block pool (BT > 0)"
        );
        for (i, device) in devices.iter().enumerate() {
            if devices[i + 1..]
                .iter()
                .any(|other| other.server_sap() == device.server_sap())
            {
                return Err(Error::DuplicateServerSap);
            }
        }
        Ok(Self {
            pools,
            connection_manager,
            devices,
        })
    }

    /// The device owning `sap`, if any.
    pub fn device(&self, sap: u16) -> Option<&LogicalDevice<N>> {
        self.devices.iter().find(|s| s.server_sap() == sap)
    }

    /// The device owning `sap`, if any.
    pub fn device_mut(&mut self, sap: u16) -> Option<&mut LogicalDevice<N>> {
        self.devices.iter_mut().find(|s| s.server_sap() == sap)
    }

    /// Handle the **first** WPDU of a connection: route by `destination wPort`,
    /// attach the session to the owning device and process the frame (the APDU
    /// is `session.rx()`, see [`Session::parts`]).
    ///
    /// `Ok(false)` — no device owns the destination wPort (or the frame is not
    /// ours): the WPDU is discarded by the wrapper sublayer (Green Book 7.3.3.5),
    /// the session stays unbound and the connection stays open.
    ///
    /// `Err(Error::NoSlot)` — the owning device is full; other errors from
    /// `process_request` are fatal for the connection.
    ///
    /// An already bound session is processed as usual (idempotent).
    pub fn bind_and_process<const A: usize>(
        &mut self,
        session: &mut Session<A>,
        received: Wrapper,
    ) -> Result<bool, Error> {
        if session.is_bound() {
            return self.process(session, received);
        }
        let dest = received.destination_port();
        let client = received.source_port();
        let Some(device) = self.devices.iter_mut().find(|s| s.server_sap() == dest) else {
            return Ok(false);
        };
        let server_sap = device.server_sap();
        self.connection_manager
            .attach(session, server_sap, dest, client)?;
        let pools = &mut *self.pools;
        let (associations, _transport_ref, apdu, tx) = session.parts();
        device.process_request(associations, apdu, tx, received, pools)
    }

    /// Handle a subsequent WPDU of a bound session.
    ///
    /// The device is taken from [`Session::server_sap`]; a WPDU addressed to
    /// another wPort is discarded ([`LogicalDevice::process_request`] returns `Ok(false)`,
    /// Green Book 10.3.6.2 / 7.3.3.5).
    ///
    /// The session must have been bound by [`Self::bind_and_process`].
    pub fn process<const A: usize>(
        &mut self,
        session: &mut Session<A>,
        received: Wrapper,
    ) -> Result<bool, Error> {
        if !session.is_bound() {
            debug_assert!(false, "process() on an unbound session");
            return Ok(false);
        }
        let sap = session.server_sap();
        let Some(device) = self.devices.iter_mut().find(|s| s.server_sap() == sap) else {
            debug_assert!(false, "the bound device is not in this dispatcher");
            return Ok(false);
        };
        let pools = &mut *self.pools;
        let (associations, _transport_ref, apdu, tx) = session.parts();
        device.process_request(associations, apdu, tx, received, pools)
    }

    /// Release everything the connection took: its transport slot and the AA pool
    /// slots (dedicated keys / block transfers / HLS handshakes) of its device,
    /// then unbind the session (a second `close` is a no-op).
    ///
    /// A no-op for an unbound session (nothing was taken).
    pub fn close<const A: usize>(&mut self, session: &mut Session<A>) {
        if !session.is_bound() {
            return;
        }
        let sap = session.server_sap();
        self.connection_manager.release(session);
        let pools = &mut *self.pools;
        if let Some(device) = self.devices.iter_mut().find(|s| s.server_sap() == sap) {
            device.on_disconnect_session(session, pools);
        }
        // The transport slot is released: the session is free again (rebindable).
        session.server_sap = NO_SERVER_SAP;
        session.transport_ref = TransportRef::Unbound;
    }
}
