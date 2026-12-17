//! Gateway Management Logical Device (`wPort = 0x0001`) — a COSEM server for
//! HES that exposes the meter table as `SAP assignment` (Blue Book 4.4.5).
//!
//! The gateway is a *virtual physical device*: every registered meter is a
//! logical device whose `SAP` is the virtual wPort assigned by the gateway and
//! whose `logical_device_name` is the meter's LDN (Blue Book 4.1.8.2). HES opens
//! a `Public` (`0x10`) association to the Management LD (`wPort = 1`) and reads
//! `0-0:41.0.0.255`, attribute 2 — the standard `SAP assignment` object
//! (Blue Book 4.1.8.5 requires it readable at least by the public client).
//!
//! The DLMS/COSEM server itself (ACSE, GET, block transfer, RLRQ) is the
//! `server` crate's [`LogicalDevice`]; the class 17 descriptor lives in `dlms1`
//! (`dlms1::ic::SapAssignment`) and only the registry-backed attribute value
//! codec lives here.
//!
//! For large tables the value is served with `get-response-with-datablock` /
//! `get-request-next`: the `management-gbt` feature enables the server's block
//! transfer conformance.
//!
//! When the `management-ld` feature is disabled this module compiles to a stub
//! that never answers a management frame, so the gateway stays a pure proxy.

use std::sync::{Arc, Mutex};

use server::Wrapper;
use tokio::sync::mpsc;

use crate::registry::MeterRegistry;

#[cfg(feature = "management-ld")]
use cosempdu::axdr::put_length;
#[cfg(feature = "management-ld")]
use cosempdu::buffer::ByteBuffer;
#[cfg(feature = "management-ld")]
use cosempdu::data::{put_window, Codec, Data};
#[cfg(feature = "management-ld")]
use dlms1::ic::{AttributeAccessMode, InterfaceClass, SapAssignment};
#[cfg(feature = "management-ld")]
use dlms1::obis::ObisCode;
#[cfg(feature = "management-ld")]
use server::{
    Access, AttrDesc, AttrKind, AttrSpec, LogicalDevice, Media, Pools, Session, TransportRef,
};

#[cfg(feature = "management-ld")]
use crate::registry::Ldn;
#[cfg(feature = "management-ld")]
use crate::wport::MANAGEMENT_WPORT;

/// `0-0:41.0.0.255` — SAP assignment of the current physical device
/// (Blue Book 6.2.34).
#[cfg(feature = "management-ld")]
const SAP_ASSIGNMENT_OBIS: ObisCode = ObisCode::SAP_ASSIGNMENT;

/// Maximum number of concurrent HES connections attached to the Management LD.
#[cfg(feature = "management-ld")]
const MANAGEMENT_SESSIONS: usize = 64;
/// Block-transfer slots (concurrent `get-response-with-datablock` transfers).
#[cfg(feature = "management-ld")]
const MANAGEMENT_BLOCKS: usize = 8;

/// A-XDR type tags used by `asslist_type`.
#[cfg(feature = "management-ld")]
const ARRAY_TAG: u8 = 0x01;
#[cfg(feature = "management-ld")]
const STRUCTURE_TAG: u8 = 0x02;
#[cfg(feature = "management-ld")]
const LONG_UNSIGNED_TAG: u8 = 0x12;
#[cfg(feature = "management-ld")]
const OCTET_STRING_TAG: u8 = 0x09;

/// Shared gateway Management Logical Device.
#[cfg(feature = "management-ld")]
pub type SharedManagement =
    Arc<Mutex<server::PhysicalDevice<1, MANAGEMENT_SESSIONS, 1, MANAGEMENT_BLOCKS, 1>>>;
/// Shared gateway Management Logical Device (stub without `management-ld`).
#[cfg(not(feature = "management-ld"))]
pub type SharedManagement = Arc<Mutex<()>>;

/// Per-HES-connection Management LD state (the server `Session` is allocated
/// lazily on the first management frame).
#[cfg(feature = "management-ld")]
pub struct ManagementConn {
    session: Option<Session>,
}

#[cfg(feature = "management-ld")]
impl ManagementConn {
    pub fn new() -> Self {
        Self { session: None }
    }
}

#[cfg(feature = "management-ld")]
impl Default for ManagementConn {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-HES-connection Management LD state (stub without `management-ld`).
#[cfg(not(feature = "management-ld"))]
pub struct ManagementConn;

#[cfg(not(feature = "management-ld"))]
impl ManagementConn {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(not(feature = "management-ld"))]
impl Default for ManagementConn {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Registry-backed codec (feature `management-ld`)
// ---------------------------------------------------------------------------

/// `SAP assignment` object descriptor (class 17, version 0) from `dlms1`.
#[cfg(feature = "management-ld")]
static SAP_ASSIGNMENT_OBJ: SapAssignment = SapAssignment::new(SAP_ASSIGNMENT_OBIS);

/// A-XDR length-prefix size (matches `cosempdu::axdr::put_length`).
#[cfg(feature = "management-ld")]
fn length_prefix_len(value: usize) -> usize {
    if value <= 0x7F {
        1
    } else {
        let bits = 64 - (value as u64).leading_zeros();
        1 + ((bits + 7) / 8) as usize
    }
}

/// Encode an A-XDR length (number of elements/octets) into `out`.
#[cfg(feature = "management-ld")]
fn encode_length(out: &mut [u8], value: usize) -> usize {
    if value <= 0x7F {
        out[0] = value as u8;
        1
    } else {
        let bits = 64 - (value as u64).leading_zeros();
        let num = ((bits + 7) / 8) as usize;
        out[0] = 0x80 | num as u8;
        let be = (value as u64).to_be_bytes();
        out[1..1 + num].copy_from_slice(&be[8 - num..]);
        1 + num
    }
}

/// Encode the `array` header (`0x01` + element count).
#[cfg(feature = "management-ld")]
fn encode_array_header(out: &mut [u8], count: usize) -> usize {
    out[0] = ARRAY_TAG;
    1 + encode_length(&mut out[1..], count)
}

/// Encode one `asslist_element`: `structure { SAP: long-unsigned,
/// logical_device_name: octet-string }`.
#[cfg(feature = "management-ld")]
fn encode_entry(out: &mut [u8], sap: u16, ldn: &[u8]) -> usize {
    let mut pos = 0usize;
    out[pos] = STRUCTURE_TAG;
    pos += 1;
    out[pos] = 2; // two fields
    pos += 1;
    out[pos] = LONG_UNSIGNED_TAG;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&sap.to_be_bytes());
    pos += 2;
    out[pos] = OCTET_STRING_TAG;
    pos += 1;
    pos += encode_length(&mut out[pos..], ldn.len());
    out[pos..pos + ldn.len()].copy_from_slice(ldn);
    pos + ldn.len()
}

/// Encoded size of one `asslist_element`.
#[cfg(feature = "management-ld")]
fn entry_len(ldn_len: usize) -> usize {
    6 + length_prefix_len(ldn_len) + ldn_len
}

/// Total encoded size of the `SAP_assignment_list` value.
#[cfg(feature = "management-ld")]
fn encoded_len(entries: &[(u16, Ldn)]) -> usize {
    let header = 1 + length_prefix_len(entries.len());
    let body: usize = entries
        .iter()
        .map(|(_, ldn)| entry_len(ldn.as_slice().len()))
        .sum();
    header + body
}

/// Read-only codec for `SAP_assignment_list` backed by the live registry.
///
/// The snapshot is rebuilt on each call, so the HES sees newly registered
/// meters immediately and persisted offline meters stay listed.
#[cfg(feature = "management-ld")]
struct SapAssignmentCodec {
    registry: Arc<Mutex<MeterRegistry>>,
}

#[cfg(feature = "management-ld")]
impl SapAssignmentCodec {
    fn new(registry: Arc<Mutex<MeterRegistry>>) -> Self {
        Self { registry }
    }

    fn snapshot(&self) -> cosempdu::Result<Vec<(u16, Ldn)>> {
        self.registry
            .lock()
            .map(|registry| registry.sap_assignment())
            .map_err(|_| cosempdu::Error::Message("registry lock poisoned"))
    }

    fn put_block_inner(
        &self,
        offset: usize,
        max: usize,
        buf: &mut ByteBuffer<'_>,
    ) -> cosempdu::Result<(usize, bool)> {
        let entries = self.snapshot()?;
        let total = encoded_len(&entries);
        if offset >= total {
            return Ok((0, true));
        }
        let start = buf.pos();
        let max_end = offset.saturating_add(max);
        let mut logical = 0usize;

        let mut header = [0u8; 8];
        let hlen = encode_array_header(&mut header, entries.len());
        put_window(&header[..hlen], logical, offset, max, buf)?;
        logical += hlen;

        let mut entry = [0u8; 32];
        for (sap, ldn) in &entries {
            if logical >= max_end {
                break;
            }
            let elen = encode_entry(&mut entry, *sap, ldn.as_slice());
            put_window(&entry[..elen], logical, offset, max, buf)?;
            logical += elen;
        }

        let written = buf.pos() - start;
        let last = offset + written >= total;
        Ok((written, last))
    }
}

#[cfg(feature = "management-ld")]
impl Codec for SapAssignmentCodec {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        let entries = self.snapshot()?;
        let total = encoded_len(&entries);
        // Fail fast so `handle_get` switches to block transfer instead of
        // encoding a huge table into the small TX buffer.
        if total > buf.remaining(None) {
            return Err(cosempdu::Error::Message(
                "SAP assignment does not fit the buffer",
            ));
        }
        let start = buf.pos();
        buf.put_u8(ARRAY_TAG)?;
        put_length(buf, entries.len())?;
        for (sap, ldn) in &entries {
            buf.put_u8(STRUCTURE_TAG)?;
            buf.put_u8(2)?;
            buf.put_u8(LONG_UNSIGNED_TAG)?;
            buf.write(&sap.to_be_bytes())?;
            buf.put_u8(OCTET_STRING_TAG)?;
            put_length(buf, ldn.as_slice().len())?;
            buf.write(ldn.as_slice())?;
        }
        Ok(buf.pos() - start)
    }

    fn assign(&mut self, _data: &Data<'_>) -> cosempdu::Result<()> {
        Err(cosempdu::Error::Message("SAP assignment is read-only"))
    }

    fn put_block(
        &self,
        offset: usize,
        max: usize,
        buf: &mut ByteBuffer<'_>,
    ) -> Option<cosempdu::Result<(usize, bool)>> {
        if !cfg!(feature = "management-gbt") {
            return None;
        }
        Some(self.put_block_inner(offset, max, buf))
    }
}

// ---------------------------------------------------------------------------
// Construction + per-frame processing
// ---------------------------------------------------------------------------

/// Build the gateway Management Logical Device (stub without `management-ld`).
#[cfg(not(feature = "management-ld"))]
pub fn new(_registry: Arc<Mutex<MeterRegistry>>) -> SharedManagement {
    Arc::new(Mutex::new(()))
}

/// Build the gateway Management Logical Device over the `server` crate catalog
/// plus the gateway's `SAP assignment` object.
#[cfg(feature = "management-ld")]
pub fn new(registry: Arc<Mutex<MeterRegistry>>) -> SharedManagement {
    let app_objects: [(&'static dyn InterfaceClass, ObisCode); 1] =
        server::objects![SAP_ASSIGNMENT_OBJ];

    let objects: &'static [&'static dyn InterfaceClass] =
        Box::leak(Box::new(server::merge_objects::<
            { server::OBJECTS.len() + 1 },
        >(server::OBJECTS, &app_objects)));

    let codec: &'static SapAssignmentCodec = Box::leak(Box::new(SapAssignmentCodec::new(registry)));
    let app_attrs = [AttrSpec {
        key: SAP_ASSIGNMENT_OBJ.sap_assignment_list(),
        access: Access::new(
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::ReadOnly,
        ),
        kind: AttrKind::Static(codec),
    }];

    let attrs: &'static [AttrDesc] = Box::leak(Box::new(server::merge_attrs::<
        { server::ATTRS.len() + 1 },
    >(
        server::OBJECTS,
        &app_objects,
        server::ATTRS,
        &app_attrs,
    )));

    let codecs: &'static [&'static dyn Codec] =
        Box::leak(Box::new(server::merge_codecs::<
            { server::DEFAULT_STATIC_ATTR_COUNT + 1 },
        >(server::ATTRS, &app_attrs)));

    let methods: &'static [server::MethodDesc] =
        Box::leak(Box::new(server::merge_methods::<{ server::METHOD_COUNT }>(
            server::OBJECTS,
            &app_objects,
            server::METHODS,
            &[],
        )));

    // The `server` default catalog uses four RAM slots: LDN (0), optional
    // Security setup policy (1), reader/configurator secrets (2, 3).
    let mutable: &'static mut [Option<&'static mut dyn Codec>] =
        Box::leak(Box::new([None, None, None, None]));
    server::init_mutable_defaults(&mut *mutable);

    let device = LogicalDevice::<MANAGEMENT_SESSIONS>::with_capacity(
        objects,
        attrs,
        methods,
        codecs,
        mutable,
        MANAGEMENT_WPORT,
    );
    let pools = Pools::<1, MANAGEMENT_BLOCKS, 1>::new();
    Arc::new(Mutex::new(server::PhysicalDevice {
        logical_devices: [device],
        pools,
        connection_manager: server::ConnectionManager::new(),
    }))
}

/// Process one management frame (stub without `management-ld`).
#[cfg(not(feature = "management-ld"))]
pub async fn handle_frame(
    _conn: &mut ManagementConn,
    _management: &SharedManagement,
    _frame: Wrapper,
    _apdu: &[u8],
    _to_hes: &mpsc::Sender<Vec<u8>>,
) -> bool {
    false
}

/// Process one WPDU addressed to the gateway's Management LD and enqueue the
/// response WPDU (if any) toward the HES connection.
///
/// Returns `false` only when the connection must be closed (fatal error or
/// channel closed).
#[cfg(feature = "management-ld")]
pub async fn handle_frame(
    conn: &mut ManagementConn,
    management: &SharedManagement,
    frame: Wrapper,
    apdu: &[u8],
    to_hes: &mpsc::Sender<Vec<u8>>,
) -> bool {
    let session = conn
        .session
        .get_or_insert_with(|| Session::new(Media::Tcp, TransportRef::Unbound));
    let rx = session.rx_mut();
    if apdu.len() > rx.len() {
        return false;
    }
    rx[..apdu.len()].copy_from_slice(apdu);
    session.set_rx_len(apdu.len());

    let outcome = {
        let mut guard = management.lock().unwrap();
        guard.dispatcher().bind_and_process(session, frame)
    };
    // Do not leave request plaintext in the session buffer before the await.
    session.clear_rx();

    match outcome {
        Ok(true) => {
            // `session.tx()` is the complete WPDU (header + response APDU).
            let response = session.tx().to_vec();
            to_hes.send(response).await.is_ok()
        }
        // A frame silently discarded by the wrapper sublayer: keep the link.
        Ok(false) => true,
        Err(e) => {
            eprintln!("m2m-gateway: management: {e}");
            false
        }
    }
}

/// Release the management session when the HES connection closes.
#[cfg(not(feature = "management-ld"))]
pub fn close(_conn: &mut ManagementConn, _management: &SharedManagement) {}

/// Release the management session when the HES connection closes.
#[cfg(feature = "management-ld")]
pub fn close(conn: &mut ManagementConn, management: &SharedManagement) {
    if let Some(session) = conn.session.as_mut() {
        let mut guard = management.lock().unwrap();
        guard.dispatcher().close(session);
    }
    conn.session = None;
}

#[cfg(all(test, feature = "management-ld"))]
mod tests {
    use super::*;
    use cosempdu::acse::{AARQapdu, ACSEApdu, ApplicationContextName, AssociationResult};
    use cosempdu::apdu::{
        Conformance, CosemAttributeDescriptor, GetDataResult, GetRequest, GetResponse,
        ImplicitTagged, InitiateRequest, InvokeIdAndPriority,
    };
    use cosempdu::buffer::Reader;
    use cosempdu::data::{Arena, Data};
    use server::WPDU_HEADER_LEN;
    use std::mem::MaybeUninit;
    use std::sync::OnceLock;

    /// `server::init_mutable_defaults` uses process-global `OnceCell`s, so the
    /// management device can be created only once per process. Tests share one
    /// device + registry and serialize access to the registry with `TEST_LOCK`.
    static TEST_REGISTRY: OnceLock<Arc<Mutex<MeterRegistry>>> = OnceLock::new();
    static TEST_MANAGEMENT: OnceLock<SharedManagement> = OnceLock::new();
    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn test_environment() -> (SharedManagement, Arc<Mutex<MeterRegistry>>) {
        let registry = TEST_REGISTRY
            .get_or_init(|| Arc::new(Mutex::new(MeterRegistry::new())))
            .clone();
        let management = TEST_MANAGEMENT
            .get_or_init(|| new(Arc::clone(&registry)))
            .clone();
        (management, registry)
    }

    fn reset_registry(registry: &Arc<Mutex<MeterRegistry>>, meters: &[&[u8]]) {
        let mut fresh = MeterRegistry::new();
        for name in meters {
            fresh.register(Ldn::try_new(name).unwrap(), 1).unwrap();
        }
        *registry.lock().unwrap() = fresh;
    }

    fn registry_with_meters() -> Arc<Mutex<MeterRegistry>> {
        let mut registry = MeterRegistry::new();
        registry
            .register(Ldn::try_new(b"METER0001").unwrap(), 1)
            .unwrap();
        registry
            .register(Ldn::try_new(b"METER0002").unwrap(), 0x10)
            .unwrap();
        Arc::new(Mutex::new(registry))
    }

    #[test]
    fn codec_encodes_sap_assignment() {
        let codec = SapAssignmentCodec::new(registry_with_meters());
        let mut backing = [0u8; 128];
        let n = {
            let mut buf = ByteBuffer::new(&mut backing);
            codec.put(&mut buf).unwrap()
        };
        assert!(n > 0);

        let mut arena_storage = [MaybeUninit::uninit(); 32];
        let mut arena = Arena::new(&mut arena_storage);
        let value = Data::get(&mut Reader::new(&backing[..n]), &mut arena).unwrap();
        let items = value.as_array().unwrap();
        assert_eq!(items.len(), 2);

        let first = items[0].as_structure().unwrap();
        assert_eq!(first[0].as_long_unsigned(), Some(0x0080));
        assert_eq!(first[1].as_octet_string(), Some(&b"METER0001"[..]));
        let second = items[1].as_structure().unwrap();
        assert_eq!(second[0].as_long_unsigned(), Some(0x0081));
        assert_eq!(second[1].as_octet_string(), Some(&b"METER0002"[..]));
    }

    #[cfg(feature = "management-gbt")]
    #[test]
    fn put_block_reassembles_the_value() {
        let codec = SapAssignmentCodec::new(registry_with_meters());
        let mut full = [0u8; 128];
        let total = {
            let mut buf = ByteBuffer::new(&mut full);
            codec.put(&mut buf).unwrap()
        };

        let mut assembled = Vec::new();
        let mut offset = 0usize;
        loop {
            let mut chunk = [0u8; 7];
            let (written, last) = {
                let mut buf = ByteBuffer::new(&mut chunk);
                codec.put_block(offset, 7, &mut buf).unwrap().unwrap()
            };
            assert!(written > 0);
            assembled.extend_from_slice(&chunk[..written]);
            offset += written;
            if last {
                break;
            }
        }
        assert_eq!(assembled, &full[..total]);
    }

    #[tokio::test]
    async fn answers_aarq_and_get_sap_assignment() {
        let _guard = TEST_LOCK.lock().await;
        let (management, registry) = test_environment();
        reset_registry(&registry, &[b"METER0001", b"METER0002"]);
        let mut conn = ManagementConn::new();
        let (to_hes, mut from_mgmt) = mpsc::channel::<Vec<u8>>(4);
        // Client wPort 0x10, gateway Management LD wPort = 1.
        let request_wrapper = Wrapper::new(0x10, MANAGEMENT_WPORT);

        // AARQ (LN, public, no security) with InitiateRequest.
        let mut init_buf = [0u8; 32];
        let init_len = {
            let mut buf = ByteBuffer::new(&mut init_buf);
            InitiateRequest::new(Conformance([0x00, 0x00, 0x10]), 1024)
                .put(&mut buf)
                .unwrap();
            buf.pos()
        };
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&init_buf[..init_len]);
        let mut aarq_buf = [0u8; 64];
        let aarq_len = {
            let mut buf = ByteBuffer::new(&mut aarq_buf);
            aarq.put(&mut buf).unwrap();
            buf.pos()
        };
        assert!(
            handle_frame(
                &mut conn,
                &management,
                request_wrapper,
                &aarq_buf[..aarq_len],
                &to_hes
            )
            .await
        );

        let response = from_mgmt.recv().await.unwrap();
        let (resp_wrapper, resp_len) = Wrapper::get(&mut Reader::new(&response)).unwrap();
        assert_eq!(resp_wrapper.source_port(), MANAGEMENT_WPORT);
        assert_eq!(resp_wrapper.destination_port(), 0x10);
        let apdu = &response[WPDU_HEADER_LEN..WPDU_HEADER_LEN + resp_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(aare) => assert_eq!(aare.result, AssociationResult::Accepted),
            other => panic!("expected AARE, got {other:?}"),
        }

        // GET 0-0:41.0.0.255 attribute 2 (SAP assignment).
        let mut get_buf = [0u8; 32];
        let get_len = {
            let mut buf = ByteBuffer::new(&mut get_buf);
            GetRequest::put_normal(
                InvokeIdAndPriority(0xC1),
                CosemAttributeDescriptor {
                    class_id: 17,
                    instance_id: SAP_ASSIGNMENT_OBIS.bytes,
                    attribute_id: SAP_ASSIGNMENT_OBJ.sap_assignment_list().attribute_id,
                },
                None,
                &mut buf,
            )
            .unwrap();
            buf.pos()
        };
        assert!(
            handle_frame(
                &mut conn,
                &management,
                request_wrapper,
                &get_buf[..get_len],
                &to_hes
            )
            .await
        );

        let response = from_mgmt.recv().await.unwrap();
        let (_, resp_len) = Wrapper::get(&mut Reader::new(&response)).unwrap();
        let apdu = &response[WPDU_HEADER_LEN..WPDU_HEADER_LEN + resp_len as usize];
        match GetResponse::get(&mut Reader::new(apdu)).unwrap() {
            GetResponse::Normal(normal) => match normal.result {
                GetDataResult::Data(mut reader) => {
                    let mut arena_storage = [MaybeUninit::uninit(); 32];
                    let mut arena = Arena::new(&mut arena_storage);
                    let value = Data::get(&mut reader, &mut arena).unwrap();
                    let items = value.as_array().unwrap();
                    assert_eq!(items.len(), 2);
                    assert_eq!(
                        items[0].as_structure().unwrap()[0].as_long_unsigned(),
                        Some(0x0080)
                    );
                    assert_eq!(
                        items[1].as_structure().unwrap()[1].as_octet_string(),
                        Some(&b"METER0002"[..])
                    );
                }
                other => panic!("expected data, got {other:?}"),
            },
            other => panic!("expected normal response, got {other:?}"),
        }
    }

    fn encode_aarq(max_pdu: u16, conformance: Conformance) -> Vec<u8> {
        let mut init_buf = [0u8; 32];
        let init_len = {
            let mut buf = ByteBuffer::new(&mut init_buf);
            InitiateRequest::new(conformance, max_pdu)
                .put(&mut buf)
                .unwrap();
            buf.pos()
        };
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&init_buf[..init_len]);
        let mut aarq_buf = [0u8; 64];
        let len = {
            let mut buf = ByteBuffer::new(&mut aarq_buf);
            aarq.put(&mut buf).unwrap();
            buf.pos()
        };
        aarq_buf[..len].to_vec()
    }

    fn encode_get(class_id: u16, obis: [u8; 6], attribute_id: i8) -> Vec<u8> {
        let mut get_buf = [0u8; 32];
        let len = {
            let mut buf = ByteBuffer::new(&mut get_buf);
            GetRequest::put_normal(
                InvokeIdAndPriority(0xC1),
                CosemAttributeDescriptor {
                    class_id,
                    instance_id: obis,
                    attribute_id,
                },
                None,
                &mut buf,
            )
            .unwrap();
            buf.pos()
        };
        get_buf[..len].to_vec()
    }

    async fn recv_apdu(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        let response = rx.recv().await.unwrap();
        let (_wrapper, len) = Wrapper::get(&mut Reader::new(&response)).unwrap();
        response[WPDU_HEADER_LEN..WPDU_HEADER_LEN + len as usize].to_vec()
    }

    #[cfg(feature = "management-gbt")]
    #[tokio::test]
    async fn answers_large_sap_assignment_with_block_transfer() {
        use cosempdu::apdu::{ConformanceBits, DataBlockGResult};

        let _guard = TEST_LOCK.lock().await;
        let (management, registry) = test_environment();
        let names: Vec<Vec<u8>> = (0..8u8)
            .map(|i| format!("METER000{i}").into_bytes())
            .collect();
        let names: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
        reset_registry(&registry, &names);
        let mut conn = ManagementConn::new();
        let (to_hes, mut from_mgmt) = mpsc::channel::<Vec<u8>>(8);
        let request_wrapper = Wrapper::new(0x10, MANAGEMENT_WPORT);

        // Small client max PDU (64) forces block transfer for the 8-entry table.
        let conformance = Conformance::from_bits(ConformanceBits {
            get: true,
            block_transfer_with_get_or_read: true,
            ..Default::default()
        });
        let aarq = encode_aarq(64, conformance);
        assert!(handle_frame(&mut conn, &management, request_wrapper, &aarq, &to_hes).await);
        let _aare = recv_apdu(&mut from_mgmt).await;

        let get = encode_get(
            17,
            SAP_ASSIGNMENT_OBIS.bytes,
            SAP_ASSIGNMENT_OBJ.sap_assignment_list().attribute_id,
        );
        assert!(handle_frame(&mut conn, &management, request_wrapper, &get, &to_hes).await);

        let mut assembled = Vec::new();
        let mut expected_block = 0u32;
        loop {
            let apdu = recv_apdu(&mut from_mgmt).await;
            match GetResponse::get(&mut Reader::new(&apdu)).unwrap() {
                GetResponse::WithDatablock(block) => {
                    assert_eq!(block.result.block_number, expected_block);
                    match block.result.result {
                        DataBlockGResult::RawData(bytes) => assembled.extend_from_slice(bytes),
                        other => panic!("unexpected block result: {other:?}"),
                    }
                    if block.result.last_block {
                        break;
                    }
                    // `get-request-next` confirms the block just received.
                    let mut next = [0u8; 7];
                    next[0] = 0xC0;
                    next[1] = 0x02;
                    next[2] = block.invoke.0;
                    next[3..].copy_from_slice(&expected_block.to_be_bytes());
                    assert!(
                        handle_frame(&mut conn, &management, request_wrapper, &next, &to_hes).await
                    );
                    expected_block += 1;
                }
                other => panic!("expected datablock response, got {other:?}"),
            }
        }

        assert!(
            expected_block >= 1,
            "the test value must span multiple blocks"
        );
        let mut arena_storage = [MaybeUninit::uninit(); 128];
        let mut arena = Arena::new(&mut arena_storage);
        let value = Data::get(&mut Reader::new(&assembled), &mut arena).unwrap();
        assert_eq!(value.as_array().unwrap().len(), 8);
    }
}
