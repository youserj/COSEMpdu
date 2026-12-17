//! DLMS/COSEM transport channels (no_alloc).
//!
//! Physical channels are enabled by the Cargo features `optical`, `tcp`, `ble`.
//! Each channel has its own slot pool with independent state.

#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::buffer::{ArrayBuffer, ByteBuffer, Error as BufferError, Reader};
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::error::Result;

/// Maximum xDLMS APDU size (without the transport header).
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub const MAX_APDU: usize = 1024;

/// Headroom for the transport header on top of `MAX_APDU`.
///
/// COSEM Wrapper: version(2) + source wPort(2) + destination wPort(2) +
/// length(2) = 8 bytes; HDLC adds address/control/FCS.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub const TRANSPORT_OVERHEAD: usize = 8;

/// COSEM Wrapper header version (always 1).
#[cfg(any(feature = "tcp", feature = "ble"))]
pub const WRAPPER_VERSION: u16 = 1;

/// COSEM Wrapper header size (version + source + destination + length).
#[cfg(any(feature = "tcp", feature = "ble"))]
pub const WPDU_HEADER_LEN: usize = 8;

/// HDLC frame overhead inside the session buffer: flag(1) + address(2) +
/// control(1) + HCS(2) + FCS(2) + flag(1) = 9 bytes.
///
/// TODO: byte stuffing is not yet accounted for - once the HDLC channel is
/// implemented, the receive buffer must also fit the escaped payload (a byte
/// equal to `0x7E`/`0x7D` is sent as two), or the decoder must un-stuff in place.
#[cfg(feature = "optical")]
pub const HDLC_FRAME_OVERHEAD: usize = 9;

/// Physical medium the connection arrives on.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    #[cfg(feature = "optical")]
    Optical,
    #[cfg(feature = "tcp")]
    Tcp,
    #[cfg(feature = "ble")]
    Ble,
}

/// Settings of the current connection (2 kinds: HDLC and Wrapper).
///
/// Unlike a plain slot index, it stores the channel state/settings
/// right in the session: for Wrapper — the agreed [`Wrapper`] (ports), for
/// the optical port — [`HdlcState`] (HDLC counters).
///
/// [`TransportRef::Unbound`] — the session was created but is not yet attached to
/// a server (a shared physical input serves several servers; see
/// [`crate::ConnectionManager::attach`]).
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportRef {
    /// No server attached yet: no address, no media slot taken.
    Unbound,
    #[cfg(feature = "optical")]
    Hdlc(HdlcState),
    #[cfg(any(feature = "tcp", feature = "ble"))]
    Wrapper(Wrapper),
}

#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
impl TransportRef {
    /// Address of this end of the connection on the medium.
    ///
    /// Wrapper: our `source wPort` (the client's is `destination wPort`). HDLC:
    /// our own (upper) address, which the client puts in the *destination*
    /// address field of its frames — so the common term is neither source nor
    /// destination.
    pub fn own_address(&self) -> u16 {
        match self {
            Self::Unbound => {
                debug_assert!(false, "TransportRef::Unbound has no address (attach first)");
                0
            }
            #[cfg(any(feature = "tcp", feature = "ble"))]
            Self::Wrapper(w) => w.source_port(),
            #[cfg(feature = "optical")]
            Self::Hdlc(h) => h.address,
        }
    }

    /// Transport overhead in bytes: how many bytes are reserved for the framing
    /// at the front of each session buffer. The max APDU is `buffer_len - overhead`
    /// (see [`crate::Settings::max_receive_pdu`] / `max_send_pdu`).
    ///
    /// Wrapper: the 8-byte WPDU header. HDLC: the frame header/trailer
    /// ([`HDLC_FRAME_OVERHEAD`]).
    pub const fn pdu_overhead(&self) -> u8 {
        match self {
            // Never queried before `attach` (processing derives it from the frame).
            Self::Unbound => 0,
            #[cfg(any(feature = "tcp", feature = "ble"))]
            Self::Wrapper(_) => WPDU_HEADER_LEN as u8,
            #[cfg(feature = "optical")]
            Self::Hdlc(_) => HDLC_FRAME_OVERHEAD as u8,
        }
    }
}

// ---------------------------------------------------------------------------
// COSEM Wrapper (TCP/BLE): connection settings + WPDU header codec
// ---------------------------------------------------------------------------

/// COSEM Wrapper (TCP/BLE): connection addresses + WPDU header codec.
///
/// Stores only the wPort pair (own → client). The APDU length is **not** part of
/// the frame metadata: it is the extent of the received data in the session
/// buffer and is returned by [`Wrapper::get`] separately (an HDLC frame carries
/// no length field at all).
#[cfg(any(feature = "tcp", feature = "ble"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wrapper {
    source_port: u16,      // server's own wPort (fixed)
    destination_port: u16, // client wPort (changes per connection)
}

#[cfg(any(feature = "tcp", feature = "ble"))]
impl Wrapper {
    pub const fn new(source_port: u16, destination_port: u16) -> Self {
        Self {
            source_port,
            destination_port,
        }
    }

    /// The server's own wPort (fixed for all connections).
    pub fn source_port(&self) -> u16 {
        self.source_port
    }

    /// The client wPort (changes per connection).
    pub fn destination_port(&self) -> u16 {
        self.destination_port
    }

    /// Write the response header at the cursor (with a zero length placeholder) and
    /// return the offset of the length field, to be patched once the APDU length is
    /// known.
    ///
    /// The addresses are reversed: the request's destination wPort (just validated
    /// as ours) becomes our source wPort, and the client wPort becomes the
    /// destination (Green Book 7.4.2.5.1: `TCP-DATA.request` takes
    /// `Local_wPort`/`Remote_wPort` from the indication).
    pub fn put_response_header<const N: usize>(&self, tx: &mut ArrayBuffer<N>) -> Result<usize> {
        tx.put_u16(WRAPPER_VERSION)?;
        tx.put_u16(self.destination_port)?;
        tx.put_u16(self.source_port)?;
        let len_pos = tx.pos();
        tx.put_u16(0)?; // length placeholder
        Ok(len_pos)
    }

    /// Build the whole WPDU: header + payload via `write_apdu`.
    ///
    /// Writes version/ports with a length placeholder, calls `write_apdu` to write
    /// the APDU (returns its length), patches the length into the header and returns
    /// the total WPDU size.
    pub fn put<E, F>(
        &self,
        buf: &mut ByteBuffer<'_>,
        write_apdu: F,
    ) -> core::result::Result<usize, E>
    where
        F: FnOnce(&mut ByteBuffer<'_>) -> core::result::Result<usize, E>,
        E: From<BufferError>,
    {
        let start = buf.pos();
        buf.put_u16(WRAPPER_VERSION)?;
        buf.put_u16(self.source_port())?;
        buf.put_u16(self.destination_port())?;
        let len_pos = buf.pos();
        buf.put_u16(0)?;

        let apdu_len = write_apdu(buf)?;

        buf.write_at(&(apdu_len as u16).to_be_bytes(), len_pos)?;
        Ok(buf.pos() - start)
    }

    /// Decode the WPDU header: returns the addresses and the APDU length.
    ///
    /// The length is returned separately (it is not stored in the frame): it tells
    /// the channel how many payload bytes to read.
    ///
    /// Only wrapper version 1 is known: for any other version the header layout
    /// (including the length field) is unknown, so the frame cannot even be
    /// discarded safely — the caller must treat this as a fatal transport error,
    /// because the stream cannot be resynchronised.
    pub fn get(reader: &mut Reader<'_>) -> Result<(Self, u16)> {
        if reader.get_u16()? != WRAPPER_VERSION {
            return Err(cosempdu::Error::Message("unsupported wrapper version"));
        }
        let source_port = reader.get_u16()?;
        let destination_port = reader.get_u16()?;
        let apdu_len = reader.get_u16()?;
        Ok((
            Self {
                source_port,
                destination_port,
            },
            apdu_len,
        ))
    }
}

// ---------------------------------------------------------------------------
// HDLC (optical port)
// ---------------------------------------------------------------------------

/// HDLC (optical port) connection state: our address + frame counters.
#[cfg(feature = "optical")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdlcState {
    /// Our own (upper) address on the bus: the client places it in the
    /// *destination* address field of its frames.
    pub address: u16,
    pub send_seq: u8,
    pub recv_seq: u8,
    pub window: u8,
}

#[cfg(feature = "optical")]
impl HdlcState {
    pub const fn new(address: u16) -> Self {
        Self {
            address,
            send_seq: 0,
            recv_seq: 0,
            window: 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Pools (only for enabled features)
// ---------------------------------------------------------------------------

/// HDLC slots-in-use counter (frame counters/address live in
/// `TransportRef::Hdlc`).
///
/// `N` is the slot limit (matches the number of sessions `LogicalDevice::<N>`).
#[cfg(feature = "optical")]
pub struct HdlcPool<const N: usize> {
    address: u16,
    used: usize,
}

#[cfg(feature = "optical")]
impl<const N: usize> HdlcPool<N> {
    pub const fn new(address: u16) -> Self {
        Self { address, used: 0 }
    }

    /// Our own (upper) HDLC address (same for all connections).
    pub fn address(&self) -> u16 {
        self.address
    }

    /// Override our own HDLC address (before accepting connections).
    pub fn set_address(&mut self, address: u16) {
        self.address = address;
    }

    /// Occupy a slot; `None` if the limit `N` is reached.
    pub fn alloc(&mut self) -> Option<()> {
        if self.used < N {
            self.used += 1;
            Some(())
        } else {
            None
        }
    }

    /// Release a slot.
    pub fn free(&mut self) {
        if self.used > 0 {
            self.used -= 1;
        }
    }
}

/// Wrapper slots-in-use counter (TCP/BLE). Connection settings (the port pair) are
/// stored in `TransportRef::Wrapper`; our own wPort is [`crate::SERVER_SAP`].
#[cfg(any(feature = "tcp", feature = "ble"))]
pub struct WrapperPool<const N: usize> {
    used: usize,
}

#[cfg(any(feature = "tcp", feature = "ble"))]
impl<const N: usize> WrapperPool<N> {
    pub const fn new() -> Self {
        Self { used: 0 }
    }

    /// Occupy a slot; `None` if the limit `N` is reached.
    pub fn alloc(&mut self) -> Option<()> {
        if self.used < N {
            self.used += 1;
            Some(())
        } else {
            None
        }
    }

    /// Release a slot.
    pub fn free(&mut self) {
        if self.used > 0 {
            self.used -= 1;
        }
    }
}

/// Media-level connection manager of one physical device.
///
/// Green Book Ed. 10, 4.8 / Figure 6: the generic communication profile
/// includes the media connection managers; they belong to the physical device
/// (shared by all [`crate::LogicalDevice`]s), not to an individual server AP.
///
/// It owns the per-media connection slot pools and the HDLC address of the
/// optical port. A [`crate::Session`] still carries its own `TransportRef`
/// (wPort pair / HDLC frame counters) for the lifetime of the connection.
///
/// `N` — maximum number of concurrent transport connections of the physical
/// device.
pub struct ConnectionManager<const N: usize = 3> {
    #[cfg(feature = "optical")]
    optical: HdlcPool<N>,
    #[cfg(feature = "tcp")]
    tcp: WrapperPool<N>,
    #[cfg(feature = "ble")]
    ble: WrapperPool<N>,
}

impl<const N: usize> Default for ConnectionManager<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ConnectionManager<N> {
    /// Create a connection manager with no active connections.
    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "optical")]
            optical: HdlcPool::new(0),
            #[cfg(feature = "tcp")]
            tcp: WrapperPool::new(),
            #[cfg(feature = "ble")]
            ble: WrapperPool::new(),
        }
    }

    /// Set the physical device's own HDLC address (optical port).
    #[cfg(feature = "optical")]
    pub fn set_hdlc_address(&mut self, address: u16) {
        self.optical.set_address(address);
    }

    /// The physical device's own HDLC address (optical port).
    #[cfg(feature = "optical")]
    pub fn hdlc_address(&self) -> u16 {
        self.optical.address()
    }

    /// Create a session for a new connection and attach it to the logical
    /// device owning `server_sap`: takes a media transport slot and returns a
    /// [`crate::Session`].
    #[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
    pub fn on_connect<const A: usize>(
        &mut self,
        server_sap: u16,
        media: crate::Media,
    ) -> core::result::Result<crate::Session<A>, crate::Error> {
        let mut session = crate::Session::new(media, TransportRef::Unbound);
        let dest = match media {
            #[cfg(feature = "optical")]
            crate::Media::Optical => self.optical.address(),
            #[cfg(any(feature = "tcp", feature = "ble"))]
            _ => server_sap,
        };
        self.attach(&mut session, server_sap, dest, 0)?;
        Ok(session)
    }

    /// Attach an unbound [`crate::Session`] to the logical device owning
    /// `server_sap` (B2: after routing the first WPDU by destination wPort /
    /// HDLC address).
    ///
    /// `dest` — the frame's destination address (the server's wPort for the
    /// wrapper, the device's HDLC address for the optical port); `client` —
    /// the client wPort (wrapper only, unused for HDLC).
    ///
    /// Validates the address, takes one media slot, fills
    /// [`crate::Session::transport_ref`] and sets [`crate::Session::server_sap`].
    ///
    /// Errors: [`crate::Error::ForeignAddress`] — the frame is not ours;
    /// [`crate::Error::NoSlot`] — the connection limit is reached;
    /// [`crate::Error::AlreadyBound`] — the session belongs to another server.
    #[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
    pub fn attach<const A: usize>(
        &mut self,
        session: &mut crate::Session<A>,
        server_sap: u16,
        dest: u16,
        client: u16,
    ) -> core::result::Result<(), crate::Error> {
        #[cfg(feature = "optical")]
        let _ = client;
        if session.is_bound() {
            return if session.server_sap() == server_sap {
                Ok(())
            } else {
                Err(crate::Error::AlreadyBound)
            };
        }
        let transport_ref = match session.media() {
            #[cfg(feature = "optical")]
            crate::Media::Optical => {
                if dest != self.optical.address() {
                    return Err(crate::Error::ForeignAddress);
                }
                self.optical.alloc().ok_or(crate::Error::NoSlot)?;
                TransportRef::Hdlc(HdlcState::new(self.optical.address()))
            }
            #[cfg(feature = "tcp")]
            crate::Media::Tcp => {
                if dest != server_sap {
                    return Err(crate::Error::ForeignAddress);
                }
                self.tcp.alloc().ok_or(crate::Error::NoSlot)?;
                TransportRef::Wrapper(Wrapper::new(server_sap, client))
            }
            #[cfg(feature = "ble")]
            crate::Media::Ble => {
                if dest != server_sap {
                    return Err(crate::Error::ForeignAddress);
                }
                self.ble.alloc().ok_or(crate::Error::NoSlot)?;
                TransportRef::Wrapper(Wrapper::new(server_sap, client))
            }
        };
        session.transport_ref = transport_ref;
        session.server_sap = server_sap;
        Ok(())
    }

    /// Release the media slot taken by a bound session. A no-op for an unbound
    /// session.
    #[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
    pub fn release<const A: usize>(&mut self, session: &crate::Session<A>) {
        if !session.is_bound() {
            return;
        }
        match session.media() {
            #[cfg(feature = "optical")]
            crate::Media::Optical => self.optical.free(),
            #[cfg(feature = "tcp")]
            crate::Media::Tcp => self.tcp.free(),
            #[cfg(feature = "ble")]
            crate::Media::Ble => self.ble.free(),
        }
    }
}
