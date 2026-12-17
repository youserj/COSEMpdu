//! DLMS/COSEM session — shared by all transport channels.
//!
//! `Session` (with `rx`/`tx` buffers) belongs to the **caller** (the connection
//! task or [`LogicalDevice::serve`]), not to `LogicalDevice`: the server holds only the registry,
//! catalog and slot counters, while the exchange buffers live in the session.
//!
//! Association parameters are factored out into [`Settings`] so they can be
//! borrowed independently of `rx`/`tx` (e.g. `&Settings` + `&mut rx`
//! on receive and `&Settings` + `&mut tx` on reply).

use crate::client_sap;
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
use crate::transport::{Media, TransportRef, MAX_APDU, TRANSPORT_OVERHEAD};
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
use crate::Error;
use cosempdu::acse::{ApplicationContextName, SystemTitle};
use cosempdu::apdu::{Conformance, CosemAttributeDescriptor};
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
use cosempdu::buffer::{ArrayBuffer, ByteBuffer, Reader};

/// Receive buffer size (APDU + transport header).
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub const RX_BUF: usize = MAX_APDU + TRANSPORT_OVERHEAD;

/// Receive buffer size fallback when no medium is compiled in (only [`Settings`]
/// is used, e.g. tests): there is no transport header, so it equals the fallback
/// APDU size.
#[cfg(not(any(feature = "optical", feature = "tcp", feature = "ble")))]
pub const RX_BUF: usize = DEFAULT_MAX_PDU as usize;

/// Transmit buffer size (APDU + transport header).
///
/// Default: same size as [`RX_BUF`]. `tx` only ever holds one response (or one
/// datablock), so it can be tuned independently of `rx`. With the `tx-buf-120`
/// feature it is 120 bytes (testing / very constrained builds); block transfer
/// then automatically uses smaller blocks. 120 is the minimum that still fits a
/// ciphered AARE (`LN_WITH_CIPHERING`, ~95 B).
#[cfg(all(
    any(feature = "optical", feature = "tcp", feature = "ble"),
    feature = "tx-buf-120"
))]
pub const TX_BUF: usize = 120;

/// Transmit buffer size (APDU + transport header); default = [`RX_BUF`] size.
#[cfg(all(
    any(feature = "optical", feature = "tcp", feature = "ble"),
    not(feature = "tx-buf-120")
))]
pub const TX_BUF: usize = MAX_APDU + TRANSPORT_OVERHEAD;

/// Transmit buffer size fallback when no medium is compiled in (see [`RX_BUF`]).
#[cfg(not(any(feature = "optical", feature = "tcp", feature = "ble")))]
pub const TX_BUF: usize = DEFAULT_MAX_PDU as usize;

/// Fallback xDLMS APDU size for a context created without a transport
/// ([`Settings::with_sap`], tests). It sizes the fallback [`RX_BUF`]/[`TX_BUF`]
/// when no medium is compiled in.
pub const DEFAULT_MAX_PDU: u16 = 2048;

/// Transport overhead assumed by a context created without a transport
/// ([`Settings::with_sap`]): the session buffers include the header, so the
/// `server-max-receive-pdu-size` must be reduced back to [`DEFAULT_MAX_PDU`].
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
const DEFAULT_PDU_OVERHEAD: u8 = TRANSPORT_OVERHEAD as u8;

/// No transport header when no medium is compiled in.
#[cfg(not(any(feature = "optical", feature = "tcp", feature = "ble")))]
const DEFAULT_PDU_OVERHEAD: u8 = 0;

/// DLMS/COSEM association states (per AA: one connection may carry several).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AssociationState {
    Idle = 0,
    Associating = 1,
    Associated = 2,
    Disconnecting = 3,
}

/// Packed association state and authentication flag (one byte).
///
/// Bits 0..1 hold the [`AssociationState`]; bit 2 is the "authenticated" flag
/// (sender-acse-requirements bit 0). Keeping both in one byte shrinks [`Settings`]
/// and keeps the AA state machine atomic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State(u8);

impl State {
    /// The "authenticated" flag (sender-acse-requirements bit 0).
    const AUTHENTICATED: u8 = 0x04;
    /// Bits holding the [`AssociationState`].
    const STATE_MASK: u8 = 0x03;

    /// Idle, unauthenticated.
    pub const fn new() -> Self {
        Self(0)
    }

    /// The association state.
    pub const fn assoc(self) -> AssociationState {
        match self.0 & Self::STATE_MASK {
            0 => AssociationState::Idle,
            1 => AssociationState::Associating,
            2 => AssociationState::Associated,
            _ => AssociationState::Disconnecting,
        }
    }

    /// Replace the association state (the authenticated flag is preserved).
    pub fn set_assoc(&mut self, state: AssociationState) {
        self.0 = (self.0 & !Self::STATE_MASK) | (state as u8);
    }

    /// Whether the client chose authentication (sender-acse-requirements bit 0).
    pub const fn authenticated(self) -> bool {
        self.0 & Self::AUTHENTICATED != 0
    }

    /// Set/clear the authenticated flag.
    pub fn set_authenticated(&mut self, authenticated: bool) {
        if authenticated {
            self.0 |= Self::AUTHENTICATED;
        } else {
            self.0 &= !Self::AUTHENTICATED;
        }
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

/// State of an in-progress `get-response-with-datablock` transfer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GetBlock {
    /// Descriptor of the attribute being read.
    pub descriptor: CosemAttributeDescriptor,
    /// Number of the last data block **sent**. Green Book 9.4.6.3: the client
    /// confirms the block it received (not the desired next one), so
    /// `Get-Request-Next` must carry this number; the server then sends
    /// `block_number + 1`.
    pub block_number: u32,
}

/// Dedicated key (size encoded by the variant: 16 or 32 bytes).
///
/// The type is always a **real** key: "no dedicated key for this AA" is
/// represented by `Option<DedicatedKey>` (`None`) at the lookup boundaries
/// (`DedicatedPool::key`, `DedicatedKey::from_slice`), not by a sentinel variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedicatedKey {
    /// AES-128 → 16 bytes (security_suite 0/1).
    #[cfg(feature = "aes128")]
    Aes128([u8; 16]),
    /// AES-256 → 32 bytes (security_suite 2).
    #[cfg(feature = "aes256")]
    Aes256([u8; 32]),
}

impl DedicatedKey {
    /// Build a key from the slice length (16 → `Aes128`, 32 → `Aes256`).
    ///
    /// `None` — the length is not supported (or the matching AES feature is off).
    pub fn from_slice(key: &[u8]) -> Option<Self> {
        match key.len() {
            #[cfg(feature = "aes128")]
            16 => {
                let mut buf = [0u8; 16];
                buf.copy_from_slice(key);
                Some(DedicatedKey::Aes128(buf))
            }
            #[cfg(feature = "aes256")]
            32 => {
                let mut buf = [0u8; 32];
                buf.copy_from_slice(key);
                Some(DedicatedKey::Aes256(buf))
            }
            _ => None,
        }
    }

    /// The 16-byte AES-128 key, if this is an AES-128 dedicated key.
    pub fn as_aes128(&self) -> Option<[u8; 16]> {
        match self {
            #[cfg(feature = "aes128")]
            DedicatedKey::Aes128(k) => Some(*k),
            _ => None,
        }
    }

    /// Securely wipe the key material in place.
    pub(crate) fn wipe(&mut self) {
        #[cfg(feature = "aes128")]
        if let DedicatedKey::Aes128(k) = self {
            crate::wipe::secure_wipe(&mut k[..]);
        }
        #[cfg(feature = "aes256")]
        if let DedicatedKey::Aes256(k) = self {
            crate::wipe::secure_wipe(&mut k[..]);
        }
        #[cfg(not(any(feature = "aes128", feature = "aes256")))]
        let _ = self;
    }
}

/// Sentinel for "no pool slot" in [`Settings::dedicated_slot`].
pub const NO_SLOT: u8 = u8::MAX;

/// Sentinel for "no server attached" in [`Session::server_sap`].
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub const NO_SERVER_SAP: u16 = u16::MAX;

/// Dedicated-key state of one AA: the key and its invocation-counter pair.
///
/// Stored in the shared `DedicatedPool` (indexed by
/// [`Settings::dedicated_slot`]) rather than inline in [`Settings`], so AAs
/// without a dedicated key do not pay for it
/// in RAM. The key is a session key for the AA (Green Book 3.2.62), so its
/// counters start at 0 when the key is established (9.2.3.3.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedicatedKeyState {
    /// The dedicated encryption key.
    pub key: DedicatedKey,
    /// Lowest acceptable incoming `ded-*` IC (client → server).
    pub client_ic: u32,
    /// Next outgoing `ded-*` IC (server → client).
    pub server_ic: u32,
}

impl DedicatedKeyState {
    /// A freshly established key: counters start at 0.
    pub const fn new(key: DedicatedKey) -> Self {
        Self {
            key,
            client_ic: 0,
            server_ic: 0,
        }
    }
}

/// Client calling-AE-qualifier — the ECDSA public key for HLS signing.
///
/// Like `DedicatedKey`, stored by value (`CallingAeQualifier::None` = qualifier
/// absent), but not in the session's persistent RAM: it lives only during the handshake
/// (shared scratch in `lib.rs`); reset to `None` after the signature check.
#[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallingAeQualifier {
    /// No qualifier.
    None,
    /// ECDSA P-256: 64-byte public key (x || y).
    #[cfg(feature = "ecdsa_p256")]
    P256([u8; 64]),
    /// ECDSA P-384: 96-byte public key (x || y).
    #[cfg(feature = "ecdsa_p384")]
    P384([u8; 96]),
}

#[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
impl CallingAeQualifier {
    /// Build from the slice length (64 → `P256`, 96 → `P384`, else `None`).
    pub fn from_slice(key: &[u8]) -> Self {
        match key.len() {
            #[cfg(feature = "ecdsa_p256")]
            64 => {
                let mut buf = [0u8; 64];
                buf.copy_from_slice(key);
                CallingAeQualifier::P256(buf)
            }
            #[cfg(feature = "ecdsa_p384")]
            96 => {
                let mut buf = [0u8; 96];
                buf.copy_from_slice(key);
                CallingAeQualifier::P384(buf)
            }
            _ => CallingAeQualifier::None,
        }
    }
}

/// Default number of association slots a connection carries: one per client level
/// (the three Association LN instances: public / reader / configurator).
///
/// This is only the **default** for [`Session`]'s `A` parameter. Under RAM pressure
/// instantiate a `Session<1>`/`Session<2>` (or call `ConnectionManager::on_connect::<A>`): each
/// unused slot costs a full `Settings` (the bulky dedicated-key and block-transfer
/// state lives in server-side pools, not in `Settings`).
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub const ASSOC_SLOTS: usize = 3;

/// Association contexts carried by one connection (`A` slots).
///
/// A connection may carry several AAs, told apart by the calling wPort (Green Book
/// 10.3.6.2); a slot is found by the context's `client_sap` (which, in this
/// implementation, is the client wPort).
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub type Associations<const A: usize = ASSOC_SLOTS> = [Option<Settings>; A];

/// The context of the AA with `sap` (client_SAP), if established.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub fn association(associations: &[Option<Settings>], sap: u8) -> Option<&Settings> {
    associations
        .iter()
        .flatten()
        .find(|settings| settings.client_sap == sap)
}

/// The context of the AA with `sap` (client_SAP), if established.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub fn association_mut(associations: &mut [Option<Settings>], sap: u8) -> Option<&mut Settings> {
    associations
        .iter_mut()
        .flatten()
        .find(|settings| settings.client_sap == sap)
}

/// Store the context of an accepted AA in a free slot.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub fn association_insert(associations: &mut [Option<Settings>], settings: Settings) -> bool {
    match associations.iter_mut().find(|slot| slot.is_none()) {
        Some(slot) => {
            *slot = Some(settings);
            true
        }
        None => false,
    }
}

/// Release the AA with `sap` (after RLRQ).
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub fn association_release(associations: &mut [Option<Settings>], sap: u8) {
    for slot in associations.iter_mut() {
        if slot
            .as_ref()
            .is_some_and(|settings| settings.client_sap == sap)
        {
            *slot = None;
        }
    }
}

/// Whether any association is established on this connection.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub fn associations_active(associations: &[Option<Settings>]) -> bool {
    associations.iter().any(|slot| slot.is_some())
}

/// DLMS association settings/state (independent of the `rx`/`tx` buffers).
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// Negotiated conformance (result of AARQ/AARE).
    pub conformance: Conformance,
    /// Index of the current Association LN association in the object catalog
    /// (`AttrKey.object`); `u8::MAX` means no association selected.
    pub assoc_idx: u8,
    /// Client client_SAP (0x10 public / 0x20 reader / 0x30 configurator). TODO: make without this field, only assoc_idx
    pub client_sap: u8,
    /// Negotiated application-context-name (result of AARQ/AARE).
    pub app_context: ApplicationContextName,
    /// Client system-title (calling-AP-title from AARQ); `None` if not provided.
    pub system_title_c: Option<SystemTitle>,
    /// Index into the shared `Pools`' dedicated-key pool for this AA's
    /// key + invocation counters, or [`NO_SLOT`] when the AA has no dedicated key.
    pub dedicated_slot: u8,
    /// Maximum PDU size that can be sent to the client
    /// (min(server send capacity, client_max_receive_pdu_size); for block-transfer slicing).
    /// `0` means "not negotiated: use the buffer/server capacity".
    pub tx_max: u16,
    /// Transport overhead: how many bytes are reserved for the transport header
    /// at the front of each session buffer (rx and tx).
    /// Max APDU sizes are derived from it: [`Self::max_receive_pdu`] /
    /// [`Self::max_send_pdu`]. One byte is enough — the Wrapper header is 8 B,
    /// the HDLC frame overhead 9 B.
    pub pdu_overhead: u8,
    /// Index into the shared `BlockPool` for the in-progress
    /// `get-response-with-datablock` transfer, or [`NO_SLOT`] when none.
    pub block_slot: u8,
    /// Index into the shared `HlsPool` for the in-progress HLS
    /// handshake, or [`NO_SLOT`] when none. HLS state is per connection; the
    /// pool is device-wide.
    pub hls_slot: u8,
    /// Association state (packed with the authenticated flag, see [`State`]).
    pub state: State,
}

impl Settings {
    pub const fn new() -> Self {
        Self::with_sap(0)
    }

    /// Access-context settings based only on `client_sap`
    /// (no authentication/ciphering/signing); `assoc_idx` stays `u8::MAX`.
    pub const fn with_sap(client_sap: u8) -> Self {
        Self {
            conformance: Conformance([0; 3]),
            assoc_idx: u8::MAX,
            client_sap,
            app_context: ApplicationContextName::LogicalNameNoCiphering,
            system_title_c: None,
            dedicated_slot: NO_SLOT,
            tx_max: 0,
            pdu_overhead: DEFAULT_PDU_OVERHEAD,
            block_slot: NO_SLOT,
            hls_slot: NO_SLOT,
            state: State::new(),
        }
    }

    /// Public-client context (SAP 0x10).
    pub const fn public() -> Self {
        Self::with_sap(client_sap::PUBLIC)
    }

    /// Reader-client context (SAP 0x20).
    pub const fn reader() -> Self {
        Self::with_sap(client_sap::READER)
    }

    /// Configurator-client context (SAP 0x30).
    pub const fn configurator() -> Self {
        Self::with_sap(client_sap::CONFIGURATOR)
    }

    /// Maximum APDU *receive* size of this association: the receive buffer minus
    /// the transport overhead.
    pub const fn max_receive_pdu(&self) -> u16 {
        pdu_capacity(RX_BUF, self.pdu_overhead)
    }

    /// Maximum APDU *send* size of this association: the transmit buffer minus the
    /// transport overhead.
    pub const fn max_send_pdu(&self) -> u16 {
        pdu_capacity(TX_BUF, self.pdu_overhead)
    }

    /// Whether the association is ciphered (application-context with ciphering).
    pub const fn is_ciphered(&self) -> bool {
        matches!(
            self.app_context,
            ApplicationContextName::LogicalNameCiphering
                | ApplicationContextName::ShortNameCiphering
        )
    }

    /// Whether the request is digitally signed.
    ///
    /// TODO: derive from `security_suite` (SecuritySetup attribute, read after
    /// client_SAP): suites 1/2 support ECDSA, suite 0 does not.
    pub const fn is_digitally_signed(&self) -> bool {
        false
    }
}

/// Max APDU that fits into a buffer of `buf_len` bytes after reserving
/// `overhead` bytes for the transport framing; clamped to the `u16` range of the
/// DLMS PDU fields.
const fn pdu_capacity(buf_len: usize, overhead: u8) -> u16 {
    let cap = buf_len.saturating_sub(overhead as usize);
    if cap > u16::MAX as usize {
        u16::MAX
    } else {
        cap as u16
    }
}

/// Session: transport channel + association settings + exchange buffers.
///
/// `A` is the number of association slots carried by one connection (default
/// [`ASSOC_SLOTS`]). Lower it (e.g. `Session<1>`) to save RAM when a connection
/// needs fewer concurrent AAs.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub struct Session<const A: usize = ASSOC_SLOTS> {
    /// Association contexts of this connection (one per client level at most).
    pub associations: Associations<A>,
    /// Receive buffer.
    pub rx: ArrayBuffer<RX_BUF>,
    /// Transmit buffer.
    pub tx: ArrayBuffer<TX_BUF>,
    /// Transport channel settings/state of the current connection
    /// ([`TransportRef::Unbound`] until [`crate::ConnectionManager::attach`]).
    pub transport_ref: TransportRef,
    /// `server_SAP` of the server this session is attached to, or
    /// [`NO_SERVER_SAP`] while unbound. Used by a dispatcher to find the server
    /// on disconnect (several servers may share one physical input).
    pub server_sap: u16,
    /// Channel the connection was opened on (for counter release in `release`).
    media: Media,
}

#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
impl<const A: usize> Session<A> {
    pub const fn new(media: Media, transport_ref: TransportRef) -> Self {
        Self {
            associations: [None; A],
            rx: ArrayBuffer::new(),
            tx: ArrayBuffer::new(),
            transport_ref,
            server_sap: NO_SERVER_SAP,
            media,
        }
    }

    /// Whether the session is attached to a server (see [`crate::ConnectionManager::attach`]).
    pub fn is_bound(&self) -> bool {
        self.server_sap != NO_SERVER_SAP
    }

    /// `server_SAP` of the attached server ([`NO_SERVER_SAP`] while unbound).
    pub fn server_sap(&self) -> u16 {
        self.server_sap
    }

    pub fn media(&self) -> Media {
        self.media
    }

    /// Split the session into independently borrowable parts:
    /// `(associations, transport_ref, apdu, tx)`.
    ///
    /// `apdu` is the received APDU as a mutable slice (`rx[..pos]`): the ciphering
    /// APDUs are decrypted in place, so the dispatcher gets a mutable view of
    /// exactly the received bytes (not the whole `RX_BUF` buffer).
    pub fn parts(
        &mut self,
    ) -> (
        &mut [Option<Settings>],
        &mut TransportRef,
        &mut [u8],
        &mut ArrayBuffer<TX_BUF>,
    ) {
        let len = self.rx.pos();
        (
            &mut self.associations,
            &mut self.transport_ref,
            &mut self.rx.as_bytes_mut()[..len],
            &mut self.tx,
        )
    }

    /// Accumulated receive bytes (slice up to the current position).
    pub fn rx(&self) -> &[u8] {
        self.rx.extract()
    }

    /// Length of the accumulated receive data.
    pub fn rx_len(&self) -> usize {
        self.rx.pos()
    }

    /// Transient `Reader` over the received bytes.
    pub fn reader(&self) -> Reader<'_> {
        Reader::new(self.rx.extract())
    }

    /// Full rx buffer for reading from the channel (then `set_rx_len`).
    pub fn rx_mut(&mut self) -> &mut [u8] {
        self.rx.as_bytes_mut()
    }

    /// Set the length of valid receive bytes.
    pub fn set_rx_len(&mut self, len: usize) {
        let _ = self.rx.set_pos(len);
    }

    /// Response bytes (slice up to the current position).
    pub fn tx(&self) -> &[u8] {
        self.tx.extract()
    }

    /// Length of the response bytes.
    pub fn tx_len(&self) -> usize {
        self.tx.pos()
    }

    /// Transient `ByteBuffer` for writing the response (then `set_tx_len`).
    pub fn tx_buffer(&mut self) -> ByteBuffer<'_> {
        ByteBuffer::new(self.tx.as_bytes_mut())
    }

    /// Set the length of valid response bytes.
    pub fn set_tx_len(&mut self, len: usize) {
        let _ = self.tx.set_pos(len);
    }

    /// Encode the response into the tx buffer and record its length.
    ///
    /// Encapsulates the repeated pair `tx_buffer()` → encode → `set_tx_len(n)`.
    pub fn encode_tx<E, F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut ByteBuffer<'_>) -> Result<usize, E>,
        Error: From<E>,
    {
        let n = f(&mut self.tx_buffer())?;
        self.set_tx_len(n);
        Ok(())
    }

    /// Append bytes to the rx buffer. Returns `false` on overflow.
    pub fn push_rx(&mut self, data: &[u8]) -> bool {
        if self.rx.remaining() < data.len() {
            return false;
        }
        self.rx.write(data).is_ok()
    }

    /// Reset the rx buffer (after processing a frame).
    ///
    /// With the `wipe-rx` feature the received bytes — including the plaintext of
    /// a decrypted ciphering APDU and plaintext LLS secrets — are securely
    /// zeroed before the cursor is reset.
    pub fn clear_rx(&mut self) {
        #[cfg(feature = "wipe-rx")]
        {
            let len = self.rx.pos();
            crate::wipe::secure_wipe(&mut self.rx.as_bytes_mut()[..len]);
        }
        self.rx.clear();
    }
}

/// Safety net for error paths: wipe whatever is still uncleared when the session
/// is dropped (a normal frame is already wiped by [`Session::clear_rx`]).
#[cfg(all(
    feature = "wipe-rx",
    any(feature = "optical", feature = "tcp", feature = "ble")
))]
impl<const A: usize> Drop for Session<A> {
    fn drop(&mut self) {
        let len = self.rx.pos();
        crate::wipe::secure_wipe(&mut self.rx.as_bytes_mut()[..len]);
    }
}

#[cfg(test)]
mod state_tests {
    use super::{AssociationState, State};

    #[test]
    fn state_packs_assoc_and_authenticated() {
        let mut s = State::new();
        assert_eq!(s.assoc(), AssociationState::Idle);
        assert!(!s.authenticated());

        s.set_authenticated(true);
        s.set_assoc(AssociationState::Associated);
        assert_eq!(s.assoc(), AssociationState::Associated);
        assert!(s.authenticated());

        // Changing the association state preserves the authenticated flag.
        s.set_assoc(AssociationState::Disconnecting);
        assert!(s.authenticated());

        // Clearing authentication preserves the association state.
        s.set_authenticated(false);
        assert_eq!(s.assoc(), AssociationState::Disconnecting);
        assert!(!s.authenticated());

        assert_eq!(core::mem::size_of::<State>(), 1);
    }
}

#[cfg(all(test, feature = "aes128"))]
mod key_wipe_tests {
    use super::DedicatedKey;

    #[test]
    fn dedicated_key_wipe_zeroes_key() {
        let mut key = DedicatedKey::Aes128([9; 16]);
        key.wipe();
        assert_eq!(key.as_aes128(), Some([0; 16]));
    }
}

#[cfg(all(test, feature = "wipe-rx", feature = "tcp"))]
mod wipe_tests {
    use super::{Media, Session, TransportRef};

    #[test]
    fn clear_rx_wipes_received_bytes() {
        let mut session = Session::<1>::new(Media::Tcp, TransportRef::Unbound);
        session.rx_mut()[..4].copy_from_slice(&[1, 2, 3, 4]);
        session.set_rx_len(4);
        session.clear_rx();

        assert_eq!(session.rx_len(), 0);
        assert_eq!(&session.rx_mut()[..4], &[0, 0, 0, 0]);
    }
}
