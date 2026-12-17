//! Desktop DLMS/COSEM server over TCP (COSEM Wrapper + ACSE + xDLMS).
//!
//! Accepts TCP connections (default `127.0.0.1:4059`), concurrently
//! serves each via `tokio::spawn`: association (`AARQ` → `AARE`),
//! then a loop processing xDLMS requests (GET) until close/timeout.
//!
//! Each connection owns its own `Session` (buffers `rx`/`tx`), so
//! read/process/write proceed without holding the `LogicalDevice` mutex over network I/O —
//! the mutex is taken only for the short parse/encode phase.
//!
//! The TCP transport (`Channel`/`Listener`) lives in the separate `tcp-channel`
//! crate: this binary demonstrates an OS application (std + tokio), while the
//! `server` core stays transport-agnostic and `no_std`-friendly.
//!
//! The `Session` starts unbound; `server::Dispatcher` routes the first WPDU to the
//! server owning its `destination wPort` (`server_SAP`) and binds the session, so
//! several logical devices can share this listener and one device-wide `Pools`.
//!
//! By default the server uses a small **120-byte `TX_BUF`** (feature
//! `tx-buf-120`), so large responses go through `get-response-with-datablock`
//! while a ciphered AARE (`LN_WITH_CIPHERING`, ~95 bytes) still fits. Run
//! `cargo run -p tcp-pc-server --no-default-features` for the full-size buffer.

use anyhow::{anyhow, Result};
#[cfg(test)]
use cosempdu::apdu::Conformance;
use cosempdu::data::Codec;
use dlms1::common_data_types::{DoubleLongUnsigned, OctetString, Unsigned};
use dlms1::ic::{
    AttributeAccessMode, AttributeKey, Clock, DataObject, InterfaceClass, Register, ScalUnit,
};
use dlms1::obis::ObisCode;
use server::{
    Access, AttrDesc, AttrKind, AttrSpec, Channel, Listener, LogicalDevice, Media, Pools,
    SecurityKeys, Session, TransportRef, SERVER_SAP,
};
use static_cell::StaticCell;
use std::sync::Arc;
use std::time::Duration;
use tcp_channel::{TcpChannel, TcpListener};
use tokio::sync::Mutex;

// PC storage backend, chosen at compile time:
// - `pc-fast` (default): in-RAM image, no wear/erase — fastest (FRAM-like);
// - `pc-nor`: W25Q16JL-style NOR emulator (4 KiB sectors, program/erase, wear).
#[cfg(all(feature = "pc-fast", feature = "pc-nor"))]
compile_error!("enable only one of `pc-fast` / `pc-nor`");

#[cfg(not(feature = "pc-nor"))]
mod pc_fast;
#[cfg(feature = "pc-nor")]
mod pc_nor;

#[cfg(not(feature = "pc-nor"))]
use pc_fast::FastNvm as FileNvm;
#[cfg(feature = "pc-nor")]
use pc_nor::NorNvm as FileNvm;

/// Idle read timeout for a connection.
///
/// Must be longer than the client's keep-alive interval. The gateway default
/// keep-alive is 900 s; the server reaps an idle connection after this period.
const READ_TIMEOUT_SECS: u64 = 900;

/// Listen address/port (standard DLMS/COSEM-over-TCP port 4059).
const BIND_ADDR: &str = "127.0.0.1:4059";

/// Number of concurrent DLMS sessions (compile-time; transport pools follow this `N`).
const MAX_SESSIONS: usize = 3;

/// Shared physical-device state: the logical device(s) and the device-wide pools.
///
/// A physical device may hold several `LogicalDevice`s (each with its own
/// `server_SAP`); `Dispatcher` routes a WPDU to the logical device owning its
/// `destination wPort` and uses one shared `Pools` for all of them. With a single
/// logical device this is only a uniform entry point (the dispatcher also handles
/// the bind-on-first-WPDU step).
type PhysicalDevice = server::PhysicalDevice<1, MAX_SESSIONS>;

type SharedPhysicalDevice = Arc<Mutex<PhysicalDevice>>;

// --- HLS GMAC (mechanism 5) authentication material (demo/test values) ---
//
// Security suite 0 (AES-GCM-128); security control byte SC = 0x10. The client
// must use the same values (see `doc/hls_gmac.md`). These keys are for a local
// test server only — provision real keys per device.

/// Global unicast encryption key (GUEK) = GMAC block-cipher key `EK`.
const GUEK: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];
/// Global authentication key (GAK) = GMAC authentication key `AK`.
const GAK: [u8; 16] = [
    0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
];
/// Master key (KEK) used by `key_transfer` to wrap GUEK/GAK.
const KEK: [u8; 16] = [
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
];

/// Uppercase hex string (startup parameter banner).
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Application objects (on top of the default `server::OBJECTS` catalog).
static DATA_OBJ: DataObject = DataObject::new(ObisCode::new(0, 0, 96, 1, 0, 255));
static DATA_OBJ2: DataObject = DataObject::new(ObisCode::new(0, 0, 96, 1, 1, 255));
static REG_OBJ: Register = Register::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL);
static CLOCK_OBJ: Clock = Clock::new(ObisCode::CLOCK);

/// Application `(object, OBIS)` pairs — compile-time input for `server::merge_objects`.
/// The standard `Invocation counter` object (`0.0.43.1.1.255`) is already part of
/// the default catalog (under the ciphering features).
const APP_OBJECTS: [(&dyn InterfaceClass, ObisCode); 4] =
    server::objects![DATA_OBJ, DATA_OBJ2, REG_OBJ, CLOCK_OBJ];

/// Full catalog: default (`server::OBJECTS`) + application objects,
/// sorted by OBIS (compile-time).
static OBJECTS: &[&dyn InterfaceClass] = &server::merge_objects::<
    { server::OBJECTS.len() + APP_OBJECTS.len() },
>(server::OBJECTS, &APP_OBJECTS);

/// Register `value` attribute (read-only, 100).
static DATA_VALUE2: OctetString<10> = OctetString::new(b"hello");
static DATA_VALUE: StaticCell<Unsigned> = StaticCell::new();
static REG_SU: ScalUnit = ScalUnit::new(3, 10);
static REG_VALUE: DoubleLongUnsigned = DoubleLongUnsigned(100);

/// Application attributes (on top of the default `server::ATTRS`; any order —
/// sorting is done in `server::merge_attrs`). OBIS is taken from the object.
const APP_ATTRS: &[AttrSpec] = &[
    AttrSpec {
        key: AttributeKey::new(DATA_OBJ.obis, 2),
        access: Access::new(
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::NoAccess,
            AttributeAccessMode::ReadAndWrite,
        ),
        kind: AttrKind::Persistent(5),
    },
    AttrSpec {
        key: AttributeKey::new(DATA_OBJ2.obis, 2),
        access: Access::new(
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::NoAccess,
            AttributeAccessMode::WriteOnly,
        ),
        kind: AttrKind::Static(&DATA_VALUE2),
    },
    AttrSpec {
        key: AttributeKey::new(REG_OBJ.obis, 2),
        access: Access::new(
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::NoAccess,
            AttributeAccessMode::WriteOnly,
        ),
        kind: AttrKind::Static(&REG_VALUE),
    },
    AttrSpec {
        key: AttributeKey::new(REG_OBJ.obis, 3),
        access: Access::new(
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::NoAccess,
            AttributeAccessMode::WriteOnly,
        ),
        kind: AttrKind::Static(&REG_SU),
    },
];

/// Full registry: default (`server::ATTRS`) + application attributes; OBIS is resolved
/// to the object index, sorted by key (compile-time).
static ATTRS: &[AttrDesc] = &server::merge_attrs::<{ server::ATTRS.len() + APP_ATTRS.len() }>(
    server::OBJECTS,
    &APP_OBJECTS,
    server::ATTRS,
    APP_ATTRS,
);

/// ROM codec array for Static attributes.
static CODECS: &[&dyn Codec] = &server::merge_codecs::<
    { server::static_attr_count(server::ATTRS) + server::static_attr_count(APP_ATTRS) },
>(server::ATTRS, APP_ATTRS);

/// Method registry resolved against the merged object catalog.
static METHODS: [server::MethodDesc; server::METHOD_COUNT] =
    server::merge_methods::<{ server::METHOD_COUNT }>(
        server::OBJECTS,
        &APP_OBJECTS,
        server::METHODS,
        &[],
    );

static mut MUT: [Option<&'static mut dyn Codec>; 6] = [None, None, None, None, None, None];

/// NVM offset of the GUEK invocation-counter records (`NVM_IC_LEN` bytes each)
/// in the **hot** backend (`NVM_IC_PATH`).
const NVM_IC_OFFSET: usize = 0x1000;
/// NVM offset of the Security-setup key records (`NVM_KEY_LEN` bytes each) in
/// the **cold** backend (`NVM_KEYS_PATH`); both are separate files.
const NVM_KEY_OFFSET: usize = 0x1000;
/// NVM offset and fixed record size of the `Persistent` attribute records in
/// the attribute backend (`NVM_ATTR_PATH`). `72` matches the ring backend's
/// largest record and fits the demo's small values.
const NVM_ATTR_OFFSET: usize = 0x1000;
const NVM_ATTR_SLOT_LEN: usize = 72;

/// Static storage for the NVM backends: the attach methods take `&'static mut`,
/// and the project is no-heap — `StaticCell` gives a `'static` place without
/// `Box::leak`. Counters (hot), keys (cold) and attributes use separate
/// cells/backends.
static NVM_IC_CELL: StaticCell<FileNvm> = StaticCell::new();
static NVM_KEYS_CELL: StaticCell<FileNvm> = StaticCell::new();
static NVM_ATTRS_CELL: StaticCell<FileNvm> = StaticCell::new();

/// OS entropy for the HLS `StoC` (Green Book 9.2.3.5).
///
/// `false` if the OS source is unavailable: the server then refuses HLS
/// associations instead of issuing predictable challenges. On an embedded
/// device, pass the hardware TRNG function instead (same signature).
fn os_rng(out: &mut [u8]) -> bool {
    getrandom::getrandom(out).is_ok()
}

#[tokio::main]
async fn main() -> Result<()> {
    let data_value = DATA_VALUE.init(Unsigned(1));
    unsafe {
        // Default slots are initialized by the server (LDN + LLS secrets). The
        // server system title is derived from MAN_ID + the last 5 octets of the
        // LDN value.
        server::init_mutable_defaults(&mut *core::ptr::addr_of_mut!(MUT));
        MUT[5] = Some(data_value);
    }

    let mut server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
        OBJECTS,
        ATTRS,
        &METHODS,
        CODECS,
        unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
        SERVER_SAP,
    );
    // Provision the global keys used by HLS GMAC and `key_transfer`.
    server.set_security_keys(SecurityKeys {
        kek: KEK,
        guek: GUEK,
        gbek: [0u8; 16],
        gak: GAK,
    });
    // Persist the Security keys and GUEK invocation counters (Blue Book 6.2.36)
    // in two independent NVM regions: the counters are rewritten on every
    // protected APDU (hot), the keys only on `key_transfer` (cold). Order: RAM
    // defaults above → attach NVM → restore keys → restore counters.
    // `NVM_PATH=none` disables persistence.
    let nvm_disabled = std::env::var("NVM_PATH").map_or(false, |v| v == "none");
    if !nvm_disabled {
        let ic_path = std::env::var("NVM_IC_PATH").unwrap_or_else(|_| "cosem-ic.bin".to_string());
        let key_path =
            std::env::var("NVM_KEYS_PATH").unwrap_or_else(|_| "cosem-keys.bin".to_string());
        let attr_path =
            std::env::var("NVM_ATTR_PATH").unwrap_or_else(|_| "cosem-attrs.bin".to_string());
        match (
            FileNvm::open(&ic_path),
            FileNvm::open(&key_path),
            FileNvm::open(&attr_path),
        ) {
            (Ok(ic), Ok(keys), Ok(attrs)) => {
                let ic: &'static mut dyn server::Nvm = NVM_IC_CELL.init(ic);
                let keys: &'static mut dyn server::Nvm = NVM_KEYS_CELL.init(keys);
                let attrs: &'static mut dyn server::Nvm = NVM_ATTRS_CELL.init(attrs);
                server.set_nvm_ic(ic, NVM_IC_OFFSET);
                server.set_nvm_keys(keys, NVM_KEY_OFFSET);
                server.set_nvm_persistent(attrs, NVM_ATTR_OFFSET, NVM_ATTR_SLOT_LEN);
                match server.load_security_keys() {
                    Ok(()) => {
                        println!("nvm: security keys at {key_path} (offset 0x{NVM_KEY_OFFSET:X})")
                    }
                    Err(e) => eprintln!("nvm: cannot load security keys: {e}"),
                }
                match server.load_invocation_counters() {
                    Ok(()) => println!(
                        "nvm: invocation counters at {ic_path} (offset 0x{NVM_IC_OFFSET:X})"
                    ),
                    Err(e) => eprintln!("nvm: cannot load invocation counters: {e}"),
                }
                let mut scratch = [0u8; NVM_ATTR_SLOT_LEN];
                match server.load_persistent(&mut scratch) {
                    Ok(()) => println!(
                        "nvm: persistent attributes at {attr_path} (offset 0x{NVM_ATTR_OFFSET:X})"
                    ),
                    Err(e) => eprintln!("nvm: cannot load persistent attributes: {e}"),
                }
            }
            (Err(e), _, _) => eprintln!("nvm: cannot open {ic_path}: {e}"),
            (_, Err(e), _) => eprintln!("nvm: cannot open {key_path}: {e}"),
            (_, _, Err(e)) => eprintln!("nvm: cannot open {attr_path}: {e}"),
        }
    } else {
        println!("nvm: disabled (NVM_PATH=none)");
    }

    let mut pools = Pools::<3, 3, 3>::new();
    // Cryptographically strong `StoC` from the OS (Green Book 9.2.3.5). On a
    // real device pass the hardware TRNG function instead (`fn(&mut [u8]) -> bool`).
    pools.set_rng(os_rng);
    let device = Arc::new(Mutex::new(PhysicalDevice {
        logical_devices: [server],
        pools,
        connection_manager: server::ConnectionManager::new(),
    }));

    let read_timeout = Duration::from_secs(
        std::env::var("TCP_READ_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(READ_TIMEOUT_SECS),
    );
    let mut listener = TcpListener::bind(BIND_ADDR).await?;
    println!("tcp-pc-server: listening on {BIND_ADDR}");
    println!(
        "buffers: RX_BUF = {} B (APDU {} B), TX_BUF = {} B (APDU {} B)",
        server::RX_BUF,
        server::RX_BUF - server::WPDU_HEADER_LEN,
        server::TX_BUF,
        server::TX_BUF - server::WPDU_HEADER_LEN,
    );
    println!(
        "nvm backend: {}",
        if cfg!(feature = "pc-nor") {
            "NOR flash emulator (W25Q16JL: 4 KiB sectors, program/erase, wear)"
        } else {
            "fast PC store (in-RAM image, no erase/wear)"
        }
    );
    {
        // Loaded from NVM above (or 0 on a blank record): the GUEK invocation
        // counters restored at startup.
        let guard = device.lock().await;
        let srv = &guard.logical_devices[0];
        println!(
            "IC: server (outgoing) = {}, client (received) = {}",
            srv.server_invocation_counter(),
            srv.client_invocation_counter(),
        );
    }
    // The server system title is derived from MAN_ID + the last 5 octets of the
    // LDN (the demo uses the default LDN, so those 5 octets are zero).
    let server_sys_t = {
        let mut t = [0u8; 8];
        t[..3].copy_from_slice(&server::MAN_ID);
        t
    };
    println!("HLS GMAC authentication parameters (mechanism 5, security suite 0, SC = 0x10):");
    println!("  server Sys-T : {}", hex(&server_sys_t));
    println!("  GUEK (EK)    : {}", hex(&GUEK));
    println!("  GAK  (AK)    : {}", hex(&GAK));
    println!("  KEK          : {}", hex(&KEK));
    println!("  StoC RNG     : OS entropy (getrandom)");

    // Persistence policy: `NVM_FLUSH=request` (default) commits before each
    // response; `NVM_FLUSH=batch` defers (every `NVM_FLUSH_EVERY` requests and
    // a background `NVM_FLUSH_MS` timer).
    let flush = match std::env::var("NVM_FLUSH").as_deref() {
        Ok("batch") => FlushConfig {
            mode: FlushMode::Batch,
            every: std::env::var("NVM_FLUSH_EVERY")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(64),
        },
        _ => FlushConfig::default(),
    };
    if flush.mode == FlushMode::Batch {
        let ms = std::env::var("NVM_FLUSH_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1000u64);
        println!(
            "nvm flush: batched (every {} requests, background {ms} ms)",
            flush.every
        );
        let dev = Arc::clone(&device);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(ms));
            loop {
                ticker.tick().await;
                let mut guard = dev.lock().await;
                flush_all(&mut guard);
            }
        });
    } else {
        println!("nvm flush: per request (durable before the response)");
    }

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("shutdown: flushing invocation counters and persistent attributes");
                let mut guard = device.lock().await;
                for logical_device in &mut guard.logical_devices {
                    logical_device.persist_invocation_counters();
                }
                flush_all(&mut guard);
                break;
            }
            accepted = listener.accept() => {
                let mut channel = accepted.map_err(|e| anyhow!("accept: {e:?}"))?;
                channel.set_read_timeout(read_timeout);
                let server = Arc::clone(&device);
                tokio::spawn(async move {
                    if let Err(e) = handle_connection_with(server, channel, flush).await {
                        eprintln!("connection failed: {e:#}");
                    }
                });
            }
        }
    }
    Ok(())
}

/// Serve one connection with the default persistence policy (per request).
#[cfg_attr(not(test), allow(dead_code))]
async fn handle_connection(device: SharedPhysicalDevice, channel: TcpChannel) -> Result<()> {
    handle_connection_with(device, channel, FlushConfig::default()).await
}

/// How the demo persists `Persistent` attributes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FlushMode {
    /// Flush after every request: the response is sent only after a durable
    /// commit; a failed commit turns the response into `temporary-failure`.
    Request,
    /// Batch: flush every `every` requests (0 = only by the background timer).
    Batch,
}

#[derive(Clone, Copy)]
struct FlushConfig {
    mode: FlushMode,
    every: usize,
}

impl Default for FlushConfig {
    fn default() -> Self {
        Self {
            mode: FlushMode::Request,
            every: 0,
        }
    }
}

/// Flush every logical device's `Persistent` attributes into one scratch.
/// Returns `true` if any backend reported a storage error (the dirty bits are
/// kept for the next attempt).
fn flush_all(device: &mut PhysicalDevice) -> bool {
    let mut scratch = [0u8; NVM_ATTR_SLOT_LEN];
    let mut failed = false;
    for logical_device in &mut device.logical_devices {
        if let Err(e) = logical_device.flush_persistent(&mut scratch) {
            eprintln!("nvm: cannot flush persistent attributes: {e}");
            failed = true;
        }
    }
    failed
}

/// Rewrite a `Set-Response-Normal` / `Action-Response-Normal` success into
/// `temporary-failure` when the durable commit failed, so the client does not
/// treat an unpersisted change as applied. Both frames share the layout
/// `tag | choice(=1) | invoke-id | result`.
fn patch_storage_failure(session: &mut Session) {
    const SET_RESPONSE: u8 = 0xC5;
    const ACTION_RESPONSE: u8 = 0xC7;
    const TEMPORARY_FAILURE: u8 = 2;

    let len = session.tx_len();
    let base = server::WPDU_HEADER_LEN;
    if len < base + 4 {
        return;
    }
    let mut buf = session.tx_buffer();
    let bytes = buf.as_bytes_mut();
    let tag = bytes[base];
    if (tag == SET_RESPONSE || tag == ACTION_RESPONSE) && bytes[base + 1] == 1 {
        bytes[base + 3] = TEMPORARY_FAILURE;
    }
}

/// Same as [`handle_connection`], with an explicit persistence policy.
async fn handle_connection_with(
    device: SharedPhysicalDevice,
    mut channel: TcpChannel,
    flush: FlushConfig,
) -> Result<()> {
    // The session (with rx/tx buffers) belongs to this connection task. It starts
    // unbound: the dispatcher attaches it to a server on the first WPDU (B2).
    let mut session: Session = Session::new(Media::Tcp, TransportRef::Unbound);
    let mut since_flush = 0usize;

    // xDLMS request loop (AARQ/AARE, GET/SET, RLRQ/RLRE). It runs until the channel
    // errors (peer closed or the read timeout fired). Releasing the last AA does not
    // close the connection (Green Book 9.3.3 / 9.4.5.2: an RLRE leaves the supporting
    // protocol layer connected), so another AA may follow on the same TCP connection;
    // an idle connection is reaped by the read timeout.
    let result = loop {
        if let Err(e) =
            request_session(&device, &mut session, &mut channel, flush, &mut since_flush).await
        {
            break Err(e);
        }
    };

    // Always release the transport slot (and the global GUEK if this
    // connection owned it), then unbind the session and flush any deferred
    // changes (in batch mode the timer may not have fired yet).
    let mut guard = device.lock().await;
    guard.dispatcher().close(&mut session);
    flush_all(&mut guard);
    result
}

/// Handle one xDLMS request (AARQ/GET/SET/RLRQ): read into session.rx (without
/// the mutex) → process (short mutex, no I/O) → write from session.tx (without
/// the mutex).
async fn request_session(
    device: &SharedPhysicalDevice,
    session: &mut Session,
    channel: &mut TcpChannel,
    flush: FlushConfig,
    since_flush: &mut usize,
) -> Result<()> {
    let (received, apdu_len) = channel
        .read(session.rx_mut())
        .await
        .map_err(|e| anyhow!("read: {e:?}"))?;
    session.set_rx_len(apdu_len);

    // Route by `destination wPort`: the first WPDU also binds the session to its
    // server; a frame for an unknown wPort is dropped before any server is locked
    // (Green Book 7.3.3.5).
    let mut storage_failed = false;
    let result = {
        let mut guard = device.lock().await;
        let outcome = guard.dispatcher().bind_and_process(session, received);
        // Persist `Persistent` attributes changed by this request (only dirty
        // slots are rewritten, all in one `commit`). In request mode the commit
        // happens before the response; in batch mode it is deferred.
        match flush.mode {
            FlushMode::Request => storage_failed = flush_all(&mut guard),
            FlushMode::Batch => {
                *since_flush += 1;
                if flush.every != 0 && *since_flush >= flush.every {
                    storage_failed = flush_all(&mut guard);
                    *since_flush = 0;
                }
            }
        }
        outcome
    };
    // Wipe the request plaintext before writing the response (a write error or a
    // request error must not leave decrypted data behind).
    session.clear_rx();
    // Request mode: a failed durable commit must not be reported as success.
    if storage_failed && flush.mode == FlushMode::Request {
        patch_storage_failure(session);
    }
    let send = result.map_err(|e| anyhow!("request: {e:?}"))?;

    if send {
        channel
            .write(session.tx())
            .await
            .map_err(|e| anyhow!("write: {e:?}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosempdu::acse::{
        AARQapdu, ACSEApdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
        AssociationResult,
    };
    use cosempdu::apdu::InitiateRequest;
    use cosempdu::apdu::{
        CosemAttributeDescriptor, GetDataResult, GetRequest, GetResponse, GetResponseNormal,
        ImplicitTagged, InvokeIdAndPriority,
    };
    use cosempdu::buffer::ByteBuffer;
    use cosempdu::buffer::Reader;
    use server::Wrapper;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn storage_failure_patches_set_and_action_responses() {
        for tag in [0xC5u8, 0xC7u8] {
            let mut session: Session = Session::new(Media::Tcp, TransportRef::Unbound);
            let n = {
                let mut b = session.tx_buffer();
                for _ in 0..server::WPDU_HEADER_LEN {
                    b.put_u8(0).unwrap();
                }
                b.put_u8(tag).unwrap();
                b.put_u8(1).unwrap();
                b.put_u8(0x41).unwrap();
                b.put_u8(0).unwrap();
                b.pos()
            };
            session.set_tx_len(n);
            patch_storage_failure(&mut session);
            assert_eq!(session.tx()[server::WPDU_HEADER_LEN + 3], 2);
        }
    }

    static mut NO_MUT: [Option<&'static mut dyn Codec>; 0] = [];
    const REG_SPEC: &[AttrSpec] = &[AttrSpec {
        key: AttributeKey::new(REG_OBJ.obis, 2),
        access: Access::new(
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::NoAccess,
            AttributeAccessMode::WriteOnly,
        ),
        kind: AttrKind::Static(&REG_VALUE),
    }];
    static REG_ATTRS: [AttrDesc; server::ATTRS.len() + REG_SPEC.len()] =
        server::merge_attrs::<{ server::ATTRS.len() + REG_SPEC.len() }>(
            server::OBJECTS,
            &APP_OBJECTS,
            server::ATTRS,
            REG_SPEC,
        );
    static REG_CODECS: [&dyn Codec;
        server::static_attr_count(server::ATTRS) + server::static_attr_count(REG_SPEC)] =
        server::merge_codecs::<
            { server::static_attr_count(server::ATTRS) + server::static_attr_count(REG_SPEC) },
        >(server::ATTRS, REG_SPEC);

    #[test]
    fn tx_buf_value() {
        #[cfg(feature = "tx-buf-120")]
        assert_eq!(server::TX_BUF, 120);
        #[cfg(not(feature = "tx-buf-120"))]
        assert_eq!(server::TX_BUF, server::RX_BUF);
    }

    /// Real AARQ WPDU from a DLMS client (LN without ciphering): version 1, src=16,
    /// dst=1 (server Wrapper port), APDU length 31. The InitiateRequest tail
    /// `1E 5D FF FF` (vaa-name) is ignored by the project when parsing.
    const AARQ_WPDU: &[u8] = &[
        0x00, 0x01, 0x00, 0x10, 0x00, 0x01, 0x00, 0x1F, 0x60, 0x1D, 0xA1, 0x09, 0x06, 0x07, 0x60,
        0x85, 0x74, 0x05, 0x08, 0x01, 0x01, 0xBE, 0x10, 0x04, 0x0E, 0x01, 0x00, 0x00, 0x00, 0x06,
        0x5F, 0x1F, 0x04, 0x00, 0x62, 0x1E, 0x5D, 0xFF, 0xFF,
    ];

    /// Build a WPDU with an AARQ (client association request) without
    /// authentication, from `source_sap` to `destination` wPort.
    fn make_aarq_wpdu_to(source_sap: u16, destination: u16) -> Vec<u8> {
        let req = InitiateRequest::new(Conformance([0x00, 0x7E, 0x1F]), 1200);
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();

        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&ui[..n]);
        let mut aarq_bytes = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut aarq_bytes)).unwrap();

        let setting = Wrapper::new(source_sap, destination);
        let mut wpdu = vec![0u8; 8 + m];
        let mut buf = ByteBuffer::new(&mut wpdu);
        setting
            .put(&mut buf, |b| b.write(&aarq_bytes[..m]))
            .unwrap();
        wpdu
    }

    /// Same AARQ addressed to the server's wPort (1).
    fn make_aarq_wpdu_from(source_sap: u16) -> Vec<u8> {
        make_aarq_wpdu_to(source_sap, 1)
    }

    /// Anonymous public association (client source_port = 0x10).
    fn make_aarq_wpdu() -> Vec<u8> {
        make_aarq_wpdu_from(0x10)
    }

    /// Build a WPDU with a Get-Request (read register `REG_OBJ` `value`, attr 2).
    fn make_get_wpdu() -> Vec<u8> {
        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: REG_OBJ.class_id().as_u16(),
            instance_id: REG_OBJ.obis().bytes,
            attribute_id: 2,
        };
        let mut apdu = [0u8; 64];
        let n = GetRequest::put_normal(invoke, descriptor, None, &mut ByteBuffer::new(&mut apdu))
            .unwrap();

        // Client: source_port = 16, destination_port = 1 (server port).
        let setting = Wrapper::new(16, 1);
        let mut wpdu = vec![0u8; 8 + n];
        let mut buf = ByteBuffer::new(&mut wpdu);
        setting.put(&mut buf, |b| b.write(&apdu[..n])).unwrap();
        wpdu
    }

    #[tokio::test]
    async fn tcp_handshake_end_to_end() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &ATTRS,
            &[],
            &CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let channel = listener.accept().await.unwrap();
            handle_connection(srv, channel).await.unwrap();
        });

        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(AARQ_WPDU).await.unwrap();

        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.unwrap();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        let mut apdu = vec![0u8; apdu_len as usize];
        socket.read_exact(&mut apdu).await.unwrap();

        let acse = ACSEApdu::get(&mut Reader::new(&apdu)).unwrap();
        match acse {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// Full cycle: AARQ → AARE, then Get-Request → Get-Response.
    #[tokio::test]
    async fn tcp_get_end_to_end() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &REG_ATTRS,
            &[],
            &REG_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let channel = listener.accept().await.unwrap();
            handle_connection(srv, channel).await.unwrap();
        });

        let mut socket = TcpStream::connect(addr).await.unwrap();

        // 1) Association: AARQ → AARE.
        let wpdu = make_aarq_wpdu();
        socket.write_all(&wpdu).await.unwrap();
        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.unwrap();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        let mut aare = vec![0u8; apdu_len as usize];
        socket.read_exact(&mut aare).await.unwrap();
        let acse = ACSEApdu::get(&mut Reader::new(&aare)).unwrap();
        match acse {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
            other => panic!("expected AARE, got {other:?}"),
        }

        // 2) GET: Get-Request → Get-Response (value = DoubleLongUnsigned(100)).
        let get_wpdu = make_get_wpdu();
        socket.write_all(&get_wpdu).await.unwrap();
        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.unwrap();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        let mut resp = vec![0u8; apdu_len as usize];
        socket.read_exact(&mut resp).await.unwrap();

        let response = {
            let mut r = Reader::new(&resp);
            GetResponse::get(&mut r).unwrap()
        };
        match response {
            GetResponse::Normal(GetResponseNormal {
                invoke,
                result: GetDataResult::Data(r),
            }) => {
                assert_eq!(invoke.invoke_id(), 1);
                // DoubleLongUnsigned(100) = [0x06, 0x00, 0x00, 0x00, 0x64].
                assert_eq!(r.as_bytes(), &[0x06, 0x00, 0x00, 0x00, 0x64]);
            }
            _ => panic!("expected GetResponse::Normal with data"),
        }
    }

    /// Full cycle: AARQ → AARE, then Get-Request attr 1 (`logical_name`) for
    /// the base association `0.0.40.0.0.255`.
    #[tokio::test]
    async fn tcp_get_logical_name_base_association() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &REG_ATTRS,
            &[],
            &REG_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let channel = listener.accept().await.unwrap();
            handle_connection(srv, channel).await.unwrap();
        });

        let mut socket = TcpStream::connect(addr).await.unwrap();

        // AARQ → AARE
        socket.write_all(&make_aarq_wpdu()).await.unwrap();
        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.unwrap();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        let mut aare = vec![0u8; apdu_len as usize];
        socket.read_exact(&mut aare).await.unwrap();

        // GET attr 1 of 0.0.40.0.0.255
        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: dlms1::ic::ClassId::AssociationLn.as_u16(),
            instance_id: server::ASSOC_LN_BASE_OBIS.bytes,
            attribute_id: 1,
        };
        let mut apdu = [0u8; 64];
        let n = GetRequest::put_normal(invoke, descriptor, None, &mut ByteBuffer::new(&mut apdu))
            .unwrap();
        let mut wpdu = vec![0u8; 8 + n];
        {
            let mut b = ByteBuffer::new(&mut wpdu);
            Wrapper::new(16, 1)
                .put(&mut b, |b| b.write(&apdu[..n]))
                .unwrap();
        }
        socket.write_all(&wpdu).await.unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(3), async {
            let mut header = [0u8; 8];
            socket.read_exact(&mut header).await.unwrap();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
            let mut resp = vec![0u8; apdu_len as usize];
            socket.read_exact(&mut resp).await.unwrap();
            resp
        })
        .await
        .expect("GET response timeout");

        let response = {
            let mut r = Reader::new(&resp);
            GetResponse::get(&mut r).unwrap()
        };
        match response {
            GetResponse::Normal(GetResponseNormal {
                result: GetDataResult::Data(r),
                ..
            }) => {
                assert_eq!(r.as_bytes(), &[0x09, 0x06, 0, 0, 40, 0, 0, 255]);
            }
            other => panic!("expected GetResponse::Normal with data, got {other:?}"),
        }
    }

    /// Green Book 9.3.3 / 9.4.5.2: an RLRE does not disconnect the supporting
    /// protocol layer — the same TCP connection can establish another AA afterwards.
    #[tokio::test]
    async fn tcp_release_keeps_connection_open() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &ATTRS,
            &[],
            &CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let channel = listener.accept().await.unwrap();
            handle_connection(srv, channel).await.unwrap();
        });

        /// Send one WPDU and read one WPDU back (returns the APDU).
        async fn exchange(socket: &mut TcpStream, wpdu: &[u8]) -> Vec<u8> {
            socket.write_all(wpdu).await.unwrap();
            let mut header = [0u8; 8];
            socket.read_exact(&mut header).await.unwrap();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
            let mut apdu = vec![0u8; apdu_len as usize];
            socket.read_exact(&mut apdu).await.unwrap();
            apdu
        }

        let mut socket = TcpStream::connect(addr).await.unwrap();

        // 1) AARQ → AARE (accepted).
        let aare = exchange(&mut socket, &make_aarq_wpdu()).await;
        match ACSEApdu::get(&mut Reader::new(&aare)).unwrap() {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
            other => panic!("expected AARE, got {other:?}"),
        }

        // 2) RLRQ → RLRE. RLRQ = [APPLICATION 2] with empty content: `62 00`.
        let mut rlrq_wpdu = [0u8; 8 + 2];
        {
            let mut b = ByteBuffer::new(&mut rlrq_wpdu);
            Wrapper::new(0x10, 1)
                .put(&mut b, |b| b.write(&[0x62, 0x00]))
                .unwrap();
        }
        let rlre = exchange(&mut socket, &rlrq_wpdu).await;
        assert_eq!(rlre[0], 0x63, "expected RLRE (A-Release response)");

        // 3) A new AARQ on the SAME connection → AARE accepted: still up.
        let aare = exchange(&mut socket, &make_aarq_wpdu()).await;
        match ACSEApdu::get(&mut Reader::new(&aare)).unwrap() {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
            other => panic!("expected AARE after re-association, got {other:?}"),
        }
    }

    /// A reader association (SAP 0x20) without an authentication mechanism is
    /// rejected: the reader requires LLS (`authentication_mechanism_name`, attr 6).
    #[tokio::test]
    async fn tcp_rejects_reader_aarq_without_mechanism() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &ATTRS,
            &[],
            &CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let channel = listener.accept().await.unwrap();
            handle_connection(srv, channel).await.unwrap();
        });

        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(&make_aarq_wpdu_from(0x20)).await.unwrap();

        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.unwrap();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        let mut apdu = vec![0u8; apdu_len as usize];
        socket.read_exact(&mut apdu).await.unwrap();

        match ACSEApdu::get(&mut Reader::new(&apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedPermanent);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceUser(
                        AcseServiceUser::AuthenticationMechanismNameRequired
                    )
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// Client: connects, sends an LLS AARQ and checks it received AARE (accepted).
    async fn run_client(addr: std::net::SocketAddr) {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(&make_aarq_wpdu()).await.unwrap();

        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.unwrap();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        let mut apdu = vec![0u8; apdu_len as usize];
        socket.read_exact(&mut apdu).await.unwrap();

        let acse = ACSEApdu::get(&mut Reader::new(&apdu)).unwrap();
        match acse {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// Two clients associate with the server concurrently (2 of MAX_SESSIONS sessions).
    #[tokio::test]
    async fn two_concurrent_clients() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &ATTRS,
            &[],
            &CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // accept loop for 2 connections.
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            for _ in 0..2 {
                let channel = listener.accept().await.unwrap();
                let s = Arc::clone(&srv);
                tokio::spawn(handle_connection(s, channel));
            }
        });

        // Two clients send AARQ concurrently and wait for AARE.
        tokio::join!(run_client(addr), run_client(addr));
    }

    /// Wrapper sublayer (Green Book 7.3.3.5): a WPDU addressed to another wPort
    /// is discarded — no response, and the connection stays usable.
    #[tokio::test]
    async fn tcp_discards_foreign_wport() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &ATTRS,
            &[],
            &CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let channel = listener.accept().await.unwrap();
            handle_connection(srv, channel).await.unwrap();
        });

        let mut socket = TcpStream::connect(addr).await.unwrap();

        // Addressed to wPort 2 (bound to no AE here): discarded silently.
        socket.write_all(&make_aarq_wpdu_to(0x10, 2)).await.unwrap();

        // The association then proceeds normally: AARQ (wPort 1) → AARE.
        socket.write_all(&make_aarq_wpdu()).await.unwrap();
        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.unwrap();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        let mut aare = vec![0u8; apdu_len as usize];
        socket.read_exact(&mut aare).await.unwrap();
        match ACSEApdu::get(&mut Reader::new(&aare)).unwrap() {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// A WPDU with an unknown wrapper version cannot be interpreted (the layout,
    /// including the length field, is not known), so the connection is closed
    /// instead of being resynchronised.
    #[tokio::test]
    async fn tcp_closes_on_unsupported_wrapper_version() {
        let server: LogicalDevice<MAX_SESSIONS> = LogicalDevice::<MAX_SESSIONS>::with_capacity(
            OBJECTS,
            &ATTRS,
            &[],
            &CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let server = Arc::new(Mutex::new(PhysicalDevice {
            logical_devices: [server],
            pools: Pools::<3, 3, 3>::new(),
            connection_manager: server::ConnectionManager::new(),
        }));

        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        let serving = tokio::spawn(async move {
            let channel = listener.accept().await.unwrap();
            handle_connection(srv, channel).await
        });

        let mut socket = TcpStream::connect(addr).await.unwrap();
        let mut wpdu = make_aarq_wpdu();
        wpdu[0..2].copy_from_slice(&2u16.to_be_bytes()); // version = 2
        socket.write_all(&wpdu).await.unwrap();

        // No response: the server closes the connection, the client sees EOF.
        let mut header = [0u8; 8];
        assert!(socket.read_exact(&mut header).await.is_err());
        // …and the server side ends with a transport error (unsupported version).
        assert!(serving.await.unwrap().is_err());
    }
}
