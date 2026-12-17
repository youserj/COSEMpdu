//! TCP data plane: a meter listener and a HES listener.
//!
//! # Topology
//!
//! - **Meter listener** ([`MeterConfig::port`]): meters dial in through
//!   the WAN (reverse connection). The gateway opens a short-lived `Public`
//!   (`0x10`) association to the Management LD, reads the SAP assignment list
//!   (or the LDN for single-LD meters), releases it (`RLRQ` → `RLRE`), assigns
//!   virtual wPorts and holds the link with a periodic short-AA probe
//!   ([`MeterConfig::keepalive_interval`]).
//! - **HES listener** ([`HesConfig::port`]): the dispatch system dials
//!   in. Each WPDU names the meter by its **virtual wPort**. The gateway looks
//!   the meter up and forwards the APDU.
//!
//! # TCP roles and the reverse connection
//!
//! Green Book Ed.10, 7.4.3.5.1: either TCP connection manager may perform the
//! active `OPEN`; the responder performs a passive `OPEN`/`LISTEN`, and both
//! sides do a passive opening at system initialisation. Green Book 10.3.6.7
//! allows the server to open TCP when it has no public IP, because the client
//! cannot reach it. On the meter listener the gateway is therefore the passive
//! TCP side; on the resulting connection it is the DLMS client that sends
//! `AARQ`.
//!
//! # Public wPort arbitration
//!
//! A HES association may itself use `client_sap::Public` (`0x10`) as its client
//! wPort. The gateway does not hold `0x10` between keepalive probes, so there is
//! normally nothing to yield: short-AA probes and HES Public session transitions
//! are serialized (a probe completes `AARQ → AARE → RLRQ → RLRE` first), and the
//! HES frames are forwarded with `source = 0x10`. If a probe left the AA open,
//! the gateway releases it (`RLRQ` → `RLRE`) before handing `0x10` over. Once the
//! meter → HES direction carries the HES `RLRE`, the session is dropped; the
//! gateway does not reopen its own Public AA — the next liveness probe is again a
//! short-lived cycle.
//!
//! # Transparency
//!
//! Only the WPDU wPort fields are rewritten ([`SessionPorts`]); the APDU is
//! forwarded byte-for-byte.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use socket2::SockRef;

use cosempdu::acse::{
    AAREapdu, ACSEApdu, AcseServiceProvider, ApplicationContextName, AssociateSourceDiagnostic,
    AssociationResult,
};
use cosempdu::buffer::{ByteBuffer, Reader};
use server::{Wrapper, WPDU_HEADER_LEN};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::config::{GatewayConfig, HesConfig, MeterConfig};
use crate::frame::{build_wpdu, read_wpdu};
use crate::management::{self, ManagementConn, SharedManagement};
use crate::persist::{self, RegistryStore, StoredAssignment};
use crate::registration;
use crate::registry::{Ldn, MeterRegistry};
use crate::stats::{StatsTable, Traffic};
use crate::translate::SessionPorts;
use crate::wport::{is_meter_wport, MANAGEMENT_WPORT};
#[cfg(feature = "gb-gateway-protocol")]
use server::gateway_protocol::{self as gb, GatewayPrefix, PrefixError, PrefixKind};

/// How long an overloaded HES connection may take to send its first AARQ.
const HES_REJECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum number of short-lived tasks that send `rejected-transient` on HES
/// overload. Kept separate from `max_hes_connections` so an overload cannot
/// turn into an unbounded number of rejection tasks.
const MAX_HES_REJECT_TASKS: usize = 8;
/// Upper bound for waiting on `public_control` during a forced disconnect.
const FORCE_DISCONNECT_LOCK_TIMEOUT: Duration = Duration::from_secs(1);
/// The gateway's `Public` client wPort on meter connections (fixed by DLMS).
const CLIENT_WPORT: u16 = registration::REGISTRATION_CLIENT_WPORT;

/// One active HES session on a meter.
struct SessionHandle {
    /// The HES client wPort to put into the response destination.
    hes_client_wport: u16,
    /// The meter wPort the HES used (response source).
    hes_meter_wport: u16,
    /// Real meter server wPort this association was opened against (the
    /// destination for `RLRQ` on forced disconnect).
    meter_wport: u16,
    /// Writer toward the HES connection that owns this session.
    to_hes: mpsc::Sender<Vec<u8>>,
    /// Green Book 10.9 prefix metadata `(network_id, physical_address)` from
    /// the `0xE6` request; when set, the response is wrapped in `0xE7`.
    prefix: Option<(u8, u16)>,
}

/// One registered meter connection.
struct MeterHandle {
    /// wPort of the Management Logical Device where short-lived Public AA
    /// probes are sent.
    control_wport: u16,
    /// Capability used to build the Public AARQ of a keepalive probe.
    max_apdu: usize,
    /// Outbound WPDUs toward the meter (owned by the writer task).
    tx: mpsc::Sender<Vec<u8>>,
    /// Active sessions, keyed by the source wPort used toward the meter.
    sessions: Mutex<HashMap<u16, SessionHandle>>,
    /// Count of frames addressed to [`CLIENT_WPORT`] with no active session
    /// (AARE/RLRE answers to short-lived Public AA probes).
    public_responses: AtomicU32,
    /// Count of `RLRE` frames addressed to [`CLIENT_WPORT`] with no active
    /// session (the answer to the gateway's own `RLRQ`).
    rlre_responses: AtomicU32,
    /// Whether the last public AARE accepted the association (set by
    /// `meter_reader`, consumed by the probe to decide if RLRQ is needed).
    public_aare_accepted: AtomicBool,
    /// Whether the gateway currently has a Public association open (only while
    /// a short-lived probe is in progress).
    public_aa_up: AtomicBool,
    /// Whether `0x10` is currently owned by a HES Public session.
    public_yielded: AtomicBool,
    /// Serializes short-lived Public AA probes and HES Public session
    /// transitions on client wPort [`CLIENT_WPORT`].
    public_control: tokio::sync::Mutex<()>,
    /// Wakes the keepalive task without waiting a full interval.
    keepalive_now: Arc<Notify>,
    /// Last time any frame was exchanged on this meter connection (HES frame or
    /// meter response). The keepalive probe is sent only after `keepalive_interval`
    /// of silence, so active HES traffic suppresses it and resets the timer.
    last_traffic: Mutex<tokio::time::Instant>,
    /// Maximum number of HES sessions proxied through this meter connection.
    max_sessions_per_meter: usize,
    /// Holds a meter-listener permit for as long as this connection is alive.
    _meter_permit: OwnedSemaphorePermit,

    /// Peer address of the meter TCP connection, shown by the dashboard.
    peer: SocketAddr,
    /// LDNs belonging to this physical connection, for stats events.
    stats_keys: Vec<Ldn>,
    /// Connect/disconnect statistics (in memory).
    stats: StatsPersistence,
    /// Bytes received from the meter (WPDU header + APDU).
    rx_bytes: AtomicU64,
    /// Bytes queued toward the meter (WPDU header + APDU).
    tx_bytes: AtomicU64,
    /// Set once when the disconnect event is logged, so a transport failure,
    /// keepalive timeout and reconnect replacement do not produce duplicates.
    disconnect_logged: AtomicBool,
    /// Wakes the writer task to close the socket when the meter is declared dead
    /// or replaced.
    shutdown: Arc<Notify>,
    alive: AtomicBool,
    /// Reader task, aborted when the meter is replaced after a reconnect.
    reader: Mutex<Option<JoinHandle<()>>>,
}

impl MeterHandle {
    /// Human-readable meter identity for logs: first LDN plus extra-LD count.
    fn log_name(&self) -> String {
        let mut name = match self.stats_keys.first() {
            Some(ldn) => ldn_hex(ldn),
            None => String::from("<unknown>"),
        };
        if self.stats_keys.len() > 1 {
            name.push_str(&format!(" (+{} LD)", self.stats_keys.len() - 1));
        }
        name
    }

    /// Log the meter disconnect once, with the first reason that ended it.
    fn log_disconnect(&self, reason: &str) {
        if !self.disconnect_logged.swap(true, Ordering::Relaxed) {
            let traffic = Traffic {
                rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
                tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            };
            {
                let mut stats = self.stats.lock().unwrap();
                for ldn in &self.stats_keys {
                    stats.record_traffic(*ldn, traffic);
                }
            }
            eprintln!(
                "m2m-gateway: meter disconnected: {} (reason: {reason})",
                self.log_name()
            );
        }
    }

    /// Note traffic on the meter connection (resets the keepalive idle timer).
    fn touch(&self) {
        *self.last_traffic.lock().unwrap() = tokio::time::Instant::now();
    }

    /// Queue one WPDU toward the meter and account for it.
    async fn send_frame(&self, frame: Vec<u8>) -> Result<(), mpsc::error::SendError<Vec<u8>>> {
        let bytes = frame.len() as u64;
        let result = self.tx.send(frame).await;
        if result.is_ok() {
            self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        result
    }

    /// Reserve the HES client wPort as the session key on this meter
    /// connection. The WPDU `source` toward the meter is this client SAP, so
    /// the meter selects the AA/Association LN by it (one AA per client wPort
    /// per connection): an already reserved client wPort cannot be shared.
    fn reserve_session(
        &self,
        hes_client_wport: u16,
        hes_meter_wport: u16,
        meter_wport: u16,
        to_hes: mpsc::Sender<Vec<u8>>,
        prefix: Option<(u8, u16)>,
    ) -> Option<u16> {
        // The DLMS/COSEM server maps the WPDU `source wPort` to a `u8` client
        // SAP (`client_sap::PUBLIC`/`READER`/`CONFIGURATOR`); larger values
        // would be discarded by the server.
        if u8::try_from(hes_client_wport).is_err() {
            return None;
        }
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.len() >= self.max_sessions_per_meter {
            return None;
        }
        if sessions.contains_key(&hes_client_wport) {
            return None;
        }
        sessions.insert(
            hes_client_wport,
            SessionHandle {
                hes_client_wport,
                hes_meter_wport,
                meter_wport,
                to_hes,
                prefix,
            },
        );
        Some(hes_client_wport)
    }
}

/// Shared online-meter map: virtual wPort → meter connection + the real LD wPort.
pub(crate) type LiveMeters = Arc<Mutex<HashMap<u16, LiveMeter>>>;

/// Client SAP of the pre-established AA used for meter `DataNotification` push
/// (`Push setup.push_client_SAP`); must differ from the confirmed Public `0x10`
/// used for registration.
pub(crate) const PUSH_CLIENT_WPORT: u16 = 0x40;
/// xDLMS `data-notification` APDU tag (`[15] IMPLICIT`).
const DATA_NOTIFICATION_TAG: u8 = 15;

/// Active HES connections that may receive meter-initiated `DataNotification`.
#[derive(Default)]
pub(crate) struct HesClients {
    next_id: u16,
    senders: Vec<(u16, mpsc::Sender<Vec<u8>>)>,
}

/// Shared registry of active HES connections.
pub(crate) type SharedHesClients = Arc<Mutex<HesClients>>;

impl HesClients {
    fn register(&mut self, sender: mpsc::Sender<Vec<u8>>) -> u16 {
        // Skip ids still held by active connections after a wrap-around.
        let mut id = self.next_id;
        while self.senders.iter().any(|(existing, _)| *existing == id) {
            id = id.wrapping_add(1);
        }
        self.next_id = id.wrapping_add(1);
        self.senders.push((id, sender));
        id
    }

    fn unregister(&mut self, id: u16) {
        self.senders.retain(|(existing, _)| *existing != id);
    }

    fn senders(&self) -> Vec<mpsc::Sender<Vec<u8>>> {
        self.senders
            .iter()
            .map(|(_, sender)| sender.clone())
            .collect()
    }
}

/// Shared registry persistence backend.
pub(crate) type RegistryPersistence = Arc<Mutex<Box<dyn RegistryStore>>>;

/// Shared connection statistics table.
pub(crate) type StatsPersistence = Arc<Mutex<StatsTable>>;

/// One virtual wPort route into a physical meter connection.
#[derive(Clone)]
pub(crate) struct LiveMeter {
    meter: Arc<MeterHandle>,
    /// Real server wPort of the selected logical device.
    real_wport: u16,
}

/// One dashboard table row (already merged from registry, live map and stats).
#[derive(Clone)]
pub(crate) struct DashboardRow {
    pub ldn: Ldn,
    pub virtual_wport: u16,
    pub connected: bool,
    pub ip: Option<IpAddr>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub connects_24h: u64,
}

/// Merge the registry, the live map and the in-memory stats into dashboard rows.
pub(crate) fn collect_dashboard_rows(
    registry: &Arc<Mutex<MeterRegistry>>,
    live: &LiveMeters,
    stats: &StatsPersistence,
) -> Vec<DashboardRow> {
    let (stats_rows, traffic_rows): (HashMap<Ldn, u64>, HashMap<Ldn, Traffic>) = {
        let mut stats = stats.lock().unwrap();
        let counts = stats.snapshot().into_iter().collect();
        let traffic = stats.traffic_snapshot().into_iter().collect();
        (counts, traffic)
    };
    let entries: Vec<_> = registry
        .lock()
        .unwrap()
        .entries()
        .map(|(ldn, entry)| (*ldn, *entry))
        .collect();
    let live_map = live.lock().unwrap();
    let mut rows: Vec<DashboardRow> = entries
        .into_iter()
        .map(|(ldn, entry)| {
            let live_entry = live_map.get(&entry.virtual_wport);
            let connects_24h = stats_rows.get(&ldn).copied().unwrap_or(0);
            let traffic = live_entry
                .map(|live| Traffic {
                    rx_bytes: live.meter.rx_bytes.load(Ordering::Relaxed),
                    tx_bytes: live.meter.tx_bytes.load(Ordering::Relaxed),
                })
                .unwrap_or_else(|| traffic_rows.get(&ldn).copied().unwrap_or_default());
            DashboardRow {
                ldn,
                virtual_wport: entry.virtual_wport,
                connected: live_entry.is_some(),
                ip: live_entry.map(|live| live.meter.peer.ip()),
                rx_bytes: traffic.rx_bytes,
                tx_bytes: traffic.tx_bytes,
                connects_24h,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.ldn.as_slice().cmp(b.ldn.as_slice()));
    rows
}

/// Result of a manual registry deletion.
pub(crate) struct DeletedMeter {
    pub ldn: Ldn,
    pub virtual_wport: u16,
    pub disconnected: bool,
    pub rlrq_sent: bool,
}

/// Manual registry deletion failure.
#[derive(Debug)]
pub(crate) enum DeleteMeterError {
    NotFound,
    Persist(io::Error),
}

impl fmt::Display for DeleteMeterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "LDN is not in the meter registry"),
            Self::Persist(e) => write!(f, "persist registry: {e}"),
        }
    }
}

impl std::error::Error for DeleteMeterError {}

/// Manually delete an LDN from the meter registry.
///
/// If the meter is currently connected, its routes are removed from the live
/// map and the physical connection is force-disconnected: every active
/// association is released with `RLRQ` (best-effort), HES sessions are
/// notified and the TCP connection is closed. A live meter that keeps running
/// reconnects later and registers again with a fresh virtual wPort; a dead
/// meter frees its slot for other meters.
pub(crate) async fn delete_meter(
    ldn: Ldn,
    registry: &Arc<Mutex<MeterRegistry>>,
    live: &LiveMeters,
    store: &RegistryPersistence,
    stats: &StatsPersistence,
) -> Result<DeletedMeter, DeleteMeterError> {
    let (virtual_wport, meter) = {
        let mut registry_guard = registry.lock().unwrap();
        let Some(entry) = registry_guard.entry_for_ldn(&ldn).copied() else {
            return Err(DeleteMeterError::NotFound);
        };
        let virtual_wport = entry.virtual_wport;
        let meter = live
            .lock()
            .unwrap()
            .get(&virtual_wport)
            .map(|route| Arc::clone(&route.meter));
        store
            .lock()
            .unwrap()
            .remove(&ldn)
            .map_err(DeleteMeterError::Persist)?;
        registry_guard.unregister(&ldn);
        (virtual_wport, meter)
    };

    let (disconnected, rlrq_sent) = match meter {
        Some(meter) => {
            // Stop resolving the meter from HES before touching its socket.
            remove_live(live, &meter);
            let rlrq_sent = force_disconnect_meter(&meter).await;
            (true, rlrq_sent)
        }
        None => (false, false),
    };

    stats.lock().unwrap().remove(&ldn);
    Ok(DeletedMeter {
        ldn,
        virtual_wport,
        disconnected,
        rlrq_sent,
    })
}

/// Force-disconnect one physical meter connection.
///
/// Sends `RLRQ` for every active association (`source` = client SAP,
/// `destination` = meter server wPort) and for the gateway's own Public AA if
/// it is open, notifies HES sessions and closes the socket. Returns whether at
/// least one `RLRQ` was queued.
async fn force_disconnect_meter(meter: &Arc<MeterHandle>) -> bool {
    meter.log_disconnect("deleted");
    meter.alive.store(false, Ordering::Relaxed);

    // Do not block a dashboard request on a keepalive probe that is timing out
    // on a dead meter: `alive = false` makes the probe abort on its next check.
    let _guard = timeout(FORCE_DISCONNECT_LOCK_TIMEOUT, meter.public_control.lock()).await;

    let mut targets: Vec<(u16, u16)> = {
        let mut sessions = meter.sessions.lock().unwrap();
        let targets: Vec<(u16, u16)> = sessions
            .values()
            .map(|session| (session.hes_client_wport, session.meter_wport))
            .collect();
        sessions.clear();
        targets
    };
    if meter.public_aa_up.swap(false, Ordering::Relaxed)
        && !targets.iter().any(|(client, _)| *client == CLIENT_WPORT)
    {
        targets.push((CLIENT_WPORT, meter.control_wport));
    }
    meter.public_yielded.store(false, Ordering::Relaxed);

    let rlrq = registration::release_request();
    let mut rlrq_sent = false;
    for (client_wport, meter_wport) in targets {
        if meter
            .send_frame(build_wpdu(client_wport, meter_wport, &rlrq))
            .await
            .is_ok()
        {
            rlrq_sent = true;
        }
    }

    close_sessions(meter).await;
    meter.shutdown.notify_one();
    meter.keepalive_now.notify_one();
    if let Some(reader) = meter.reader.lock().unwrap().take() {
        reader.abort();
    }
    rlrq_sent
}

/// Run both listeners until cancelled.
pub async fn run(config: GatewayConfig) -> io::Result<()> {
    config
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));

    let mut registry_data = MeterRegistry::new();
    let mut store = persist::open(&config).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("open registry store: {e}"),
        )
    })?;
    eprintln!(
        "m2m-gateway: registry store: {}",
        config.registry_path.display()
    );
    let assignments = store.load().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("load registry store: {e}"),
        )
    })?;
    let pairs: Vec<(Ldn, u16)> = assignments
        .iter()
        .map(|a| (a.ldn, a.virtual_wport))
        .collect();
    registry_data.restore(&pairs).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("restore registry: {e}"))
    })?;
    eprintln!(
        "m2m-gateway: registry loaded {} assignment(s)",
        assignments.len()
    );
    let registry = Arc::new(Mutex::new(registry_data));
    let store: RegistryPersistence = Arc::new(Mutex::new(store));
    let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));

    if let Some(port) = config.dashboard_port {
        let dashboard_ip = config.dashboard_ip;
        let state = crate::dashboard::DashboardState::new(
            Arc::clone(&registry),
            Arc::clone(&live),
            Arc::clone(&stats),
            Arc::clone(&store),
            config.clone(),
        );
        tokio::spawn(async move {
            if let Err(e) = crate::dashboard::run(dashboard_ip, port, state).await {
                eprintln!("m2m-gateway: dashboard stopped: {e}");
            }
        });
    }

    let hes_clients: SharedHesClients = Arc::new(Mutex::new(HesClients::default()));
    let meter_task = tokio::spawn(run_meter_listener(
        config.meter,
        Arc::clone(&registry),
        Arc::clone(&live),
        store,
        Arc::clone(&stats),
        Arc::clone(&hes_clients),
    ));
    let management = management::new(Arc::clone(&registry));
    let hes_task = tokio::spawn(run_hes_listener(
        config.hes,
        registry,
        live,
        management,
        hes_clients,
    ));

    let _ = meter_task.await;
    let _ = hes_task.await;
    Ok(())
}

/// Set `SO_RCVBUF`/`SO_SNDBUF` on an accepted socket and log the actual values
/// once per listener.
fn configure_socket(stream: &TcpStream, requested: usize, logged: &Once, label: &str) {
    let socket = SockRef::from(stream);
    if let Err(e) = socket.set_recv_buffer_size(requested) {
        logged.call_once(|| eprintln!("m2m-gateway: {label} socket buffer: set SO_RCVBUF: {e}"));
        return;
    }
    if let Err(e) = socket.set_send_buffer_size(requested) {
        logged.call_once(|| eprintln!("m2m-gateway: {label} socket buffer: set SO_SNDBUF: {e}"));
        return;
    }
    match (socket.recv_buffer_size(), socket.send_buffer_size()) {
        (Ok(recv), Ok(send)) => logged.call_once(|| {
            eprintln!(
                "m2m-gateway: {label} socket buffers: requested={requested} actual rcv={recv} snd={send}"
            )
        }),
        (recv, send) => logged.call_once(|| {
            eprintln!(
                "m2m-gateway: {label} socket buffers: getsockopt failed: recv={recv:?} send={send:?}"
            )
        }),
    }
}

async fn run_meter_listener(
    config: MeterConfig,
    registry: Arc<Mutex<MeterRegistry>>,
    live: LiveMeters,
    store: RegistryPersistence,
    stats: StatsPersistence,
    hes_clients: SharedHesClients,
) -> io::Result<()> {
    let listener = TcpListener::bind((config.listen_ip, config.port)).await?;
    eprintln!(
        "m2m-gateway: meter listener on {}:{}",
        config.listen_ip, config.port
    );
    let permits = Arc::new(Semaphore::new(config.max_live_meters));
    let socket_logged = Once::new();
    loop {
        let (stream, peer) = listener.accept().await?;
        configure_socket(&stream, config.socket_buffer_bytes, &socket_logged, "meter");
        let permit = match Arc::clone(&permits).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!("m2m-gateway: meter {peer}: connection limit reached");
                drop(stream);
                continue;
            }
        };
        let registry = Arc::clone(&registry);
        let live = Arc::clone(&live);
        let store = store.clone();
        let stats = Arc::clone(&stats);
        let hes_clients = Arc::clone(&hes_clients);
        tokio::spawn(async move {
            if let Err(e) = handle_meter(
                &config,
                registry,
                live,
                store,
                stats,
                hes_clients,
                peer,
                stream,
                permit,
            )
            .await
            {
                eprintln!("m2m-gateway: meter {peer}: {e}");
            }
        });
    }
}

async fn handle_meter(
    config: &MeterConfig,
    registry: Arc<Mutex<MeterRegistry>>,
    live: LiveMeters,
    store: RegistryPersistence,
    stats: StatsPersistence,
    hes_clients: SharedHesClients,
    peer: SocketAddr,
    mut stream: TcpStream,
    meter_permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let registration = registration::register(&mut stream, config)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut entries = Vec::with_capacity(registration.logical_devices.len());
    let mut new_assignments = Vec::new();
    {
        let mut registry = registry.lock().unwrap();
        for logical_device in &registration.logical_devices {
            if !is_meter_wport(logical_device.wport) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "meter wPort {:#06x} is outside 1 / 0x10..=0x7E",
                        logical_device.wport
                    ),
                ));
            }
            let existed = registry.entry_for_ldn(&logical_device.ldn).is_some();
            let entry = registry
                .register(logical_device.ldn, logical_device.wport)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if !existed {
                new_assignments.push(StoredAssignment {
                    ldn: logical_device.ldn,
                    virtual_wport: entry.virtual_wport,
                });
            }
            entries.push(entry);
        }
        if entries.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "registration discovered no logical devices",
            ));
        }

        // Hold the registry lock across the store write so a manual delete
        // cannot interleave between registering an LDN and persisting it.
        if let Err(e) = store.lock().unwrap().append(&new_assignments) {
            for assignment in &new_assignments {
                registry.unregister(&assignment.ldn);
            }
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("persist registry: {e}"),
            ));
        }
    }
    let stats_keys: Vec<Ldn> = registration
        .logical_devices
        .iter()
        .map(|ld| ld.ldn)
        .collect();
    {
        let mut stats = stats.lock().unwrap();
        for logical_device in &registration.logical_devices {
            stats.record_connect(logical_device.ldn);
        }
    }

    // A reconnect replaces the previous (now dead) meter connection. Retire it
    // before the new handle is created so its final RX/TX totals are saved and
    // can be carried over to the new connection.
    let previous: Vec<Arc<MeterHandle>> = {
        let mut live = live.lock().unwrap();
        let mut previous = Vec::new();
        for entry in &entries {
            if let Some(old) = live.remove(&entry.virtual_wport) {
                if !previous
                    .iter()
                    .any(|meter: &Arc<MeterHandle>| Arc::ptr_eq(meter, &old.meter))
                {
                    previous.push(old.meter);
                }
            }
        }
        previous
    };
    for previous in previous {
        if let Some(reader) = previous.reader.lock().unwrap().take() {
            reader.abort();
        }
        previous.log_disconnect("replaced by reconnect");
        previous.alive.store(false, Ordering::Relaxed);
        previous.shutdown.notify_one();
        close_sessions(&previous).await;
        remove_live(&live, &previous);
    }

    // All logical devices of one physical connection share the counters, so the
    // first LDN's last-known totals are the carry-over value.
    let carried = {
        let stats = stats.lock().unwrap();
        stats_keys
            .first()
            .map(|ldn| stats.traffic(ldn))
            .unwrap_or_default()
    };

    let (read_half, write_half) = stream.into_split();
    let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
    let shutdown = Arc::new(Notify::new());
    tokio::spawn(writer_task(write_half, rx, Arc::clone(&shutdown)));

    let meter = Arc::new(MeterHandle {
        control_wport: registration.control_wport,
        max_apdu: config.max_apdu,
        max_sessions_per_meter: config.max_sessions_per_meter,
        _meter_permit: meter_permit,
        peer,
        stats_keys,
        stats,
        rx_bytes: AtomicU64::new(carried.rx_bytes),
        tx_bytes: AtomicU64::new(carried.tx_bytes),
        disconnect_logged: AtomicBool::new(false),
        tx,
        sessions: Mutex::new(HashMap::new()),
        public_responses: AtomicU32::new(0),
        rlre_responses: AtomicU32::new(0),
        public_aare_accepted: AtomicBool::new(false),
        public_aa_up: AtomicBool::new(false),
        public_yielded: AtomicBool::new(false),
        public_control: tokio::sync::Mutex::new(()),
        keepalive_now: Arc::new(Notify::new()),
        last_traffic: Mutex::new(tokio::time::Instant::now()),
        shutdown,
        alive: AtomicBool::new(true),
        reader: Mutex::new(None),
    });

    let virtual_wports = entries
        .iter()
        .map(|entry| format!("{:#06x}", entry.virtual_wport))
        .collect::<Vec<_>>()
        .join(", ");
    eprintln!(
        "m2m-gateway: meter connected: {} ({} LD(s), control wPort={:#06x}, virtual wPort(s)={virtual_wports})",
        meter.log_name(),
        entries.len(),
        registration.control_wport
    );

    {
        let mut live = live.lock().unwrap();
        for entry in &entries {
            live.insert(
                entry.virtual_wport,
                LiveMeter {
                    meter: Arc::clone(&meter),
                    real_wport: entry.real_wport,
                },
            );
        }
    }

    let reader = tokio::spawn(meter_reader(
        read_half,
        Arc::clone(&meter),
        Arc::clone(&live),
        hes_clients,
    ));
    *meter.reader.lock().unwrap() = Some(reader);

    // Keep the meter connection alive with short-lived Public AA probes.
    tokio::spawn(keepalive_task(
        Arc::clone(&meter),
        live,
        config.keepalive_interval,
        config.keepalive_timeout,
        config.keepalive_attempts,
    ));
    Ok(())
}

fn ldn_hex(ldn: &Ldn) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(ldn.as_slice().len() * 2);
    for byte in ldn.as_slice() {
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// Maintain the meter connection with short-lived Public AA probes.
///
/// The gateway does not hold the Public AA between probes: after
/// `keepalive_interval` of silence (and when no HES Public session owns
/// `0x10`), it runs `AARQ -> AARE -> RLRQ -> RLRE` and returns to IDLE.
/// Up to `attempts` probes are tried; if none succeeds, the meter is declared
/// dead and its connection is closed so it can reconnect.
async fn keepalive_task(
    meter: Arc<MeterHandle>,
    live: LiveMeters,
    interval: Duration,
    response_timeout: Duration,
    attempts: u8,
) {
    let aarq = registration::public_aarq(meter.max_apdu);
    let rlrq = registration::release_request();
    // Poll more often than the idle interval so the probe is sent close to
    // `interval` after the last traffic; `keepalive_now` short-circuits the wait.
    let check_period = interval
        .min(Duration::from_secs(60))
        .max(Duration::from_millis(100));
    let mut ticker = tokio::time::interval(check_period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // the first tick fires immediately; skip it

    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = meter.keepalive_now.notified() => {}
        }
        if !meter.alive.load(Ordering::Relaxed) {
            return;
        }
        if meter.public_yielded.load(Ordering::Relaxed)
            || meter.last_traffic.lock().unwrap().elapsed() < interval
        {
            continue;
        }

        // Serialize the probe with HES Public session transitions on 0x10.
        let guard = meter.public_control.lock().await;
        if !meter.alive.load(Ordering::Relaxed) {
            return;
        }
        if meter.public_yielded.load(Ordering::Relaxed)
            || meter.sessions.lock().unwrap().contains_key(&CLIENT_WPORT)
            || meter.last_traffic.lock().unwrap().elapsed() < interval
        {
            drop(guard);
            continue;
        }

        let mut answered = false;
        for _ in 0..attempts {
            if !meter.alive.load(Ordering::Relaxed) || meter.public_yielded.load(Ordering::Relaxed)
            {
                break;
            }
            match probe_short_public_aa(&meter, &aarq, &rlrq, response_timeout).await {
                ProbeOutcome::Success => {
                    answered = true;
                    break;
                }
                ProbeOutcome::NoAnswer => continue,
                // AARE arrived but RLRE did not: the meter may still hold the
                // AA, close the connection instead of probing again.
                ProbeOutcome::BadRelease => break,
            }
        }
        if answered {
            drop(guard);
            continue;
        }
        meter.public_aa_up.store(false, Ordering::Relaxed);
        meter.alive.store(false, Ordering::Relaxed);
        drop(guard);
        declare_dead(&meter, &live).await;
        return;
    }
}

enum ProbeOutcome {
    Success,
    NoAnswer,
    BadRelease,
}

/// Run one short-lived Public AA cycle: `AARQ -> AARE -> RLRQ -> RLRE`.
async fn probe_short_public_aa(
    meter: &MeterHandle,
    aarq: &[u8],
    rlrq: &[u8],
    response_timeout: Duration,
) -> ProbeOutcome {
    meter.public_aare_accepted.store(false, Ordering::Relaxed);
    let before = meter.public_responses.load(Ordering::Relaxed);
    let wpdu = build_wpdu(CLIENT_WPORT, meter.control_wport, aarq);
    if meter.send_frame(wpdu).await.is_err() {
        return ProbeOutcome::NoAnswer;
    }
    meter.public_aa_up.store(true, Ordering::Relaxed);
    if !wait_public_response(meter, before, response_timeout).await {
        return ProbeOutcome::NoAnswer;
    }
    if !meter.public_aare_accepted.load(Ordering::Relaxed) {
        // Rejected AARE (or another response): no AA to release, the link is
        // alive.
        meter.public_aa_up.store(false, Ordering::Relaxed);
        return ProbeOutcome::Success;
    }
    let before_rlre = meter.rlre_responses.load(Ordering::Relaxed);
    let wpdu = build_wpdu(CLIENT_WPORT, meter.control_wport, rlrq);
    if meter.send_frame(wpdu).await.is_err() {
        return ProbeOutcome::BadRelease;
    }
    if !wait_rlre(meter, before_rlre, response_timeout).await {
        return ProbeOutcome::BadRelease;
    }
    meter.public_aa_up.store(false, Ordering::Relaxed);
    ProbeOutcome::Success
}

/// Wait until `public_responses` advances past `before` or the deadline.
async fn wait_public_response(
    meter: &MeterHandle,
    before: u32,
    response_timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + response_timeout;
    loop {
        if meter.public_responses.load(Ordering::Relaxed) != before {
            return true;
        }
        if !meter.alive.load(Ordering::Relaxed) || meter.public_yielded.load(Ordering::Relaxed) {
            return false;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(100))).await;
    }
}

/// Wait until `rlre_responses` advances past `before` or the deadline.
async fn wait_rlre(meter: &MeterHandle, before: u32, response_timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + response_timeout;
    loop {
        if meter.rlre_responses.load(Ordering::Relaxed) != before {
            return true;
        }
        if !meter.alive.load(Ordering::Relaxed) {
            return false;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(100))).await;
    }
}

async fn declare_dead(meter: &Arc<MeterHandle>, live: &LiveMeters) {
    meter.log_disconnect("keepalive timeout");
    meter.alive.store(false, Ordering::Relaxed);
    meter.shutdown.notify_one();
    close_sessions(meter).await;
    remove_live(live, meter);
}

async fn run_hes_listener(
    config: HesConfig,
    registry: Arc<Mutex<MeterRegistry>>,
    live: LiveMeters,
    management: SharedManagement,
    hes_clients: SharedHesClients,
) -> io::Result<()> {
    let listener = TcpListener::bind((config.listen_ip, config.port)).await?;
    eprintln!(
        "m2m-gateway: HES listener on {}:{}",
        config.listen_ip, config.port
    );
    let permits = Arc::new(Semaphore::new(config.max_hes_connections));
    let reject_permits = Arc::new(Semaphore::new(MAX_HES_REJECT_TASKS));
    let socket_logged = Once::new();
    loop {
        let (stream, peer) = listener.accept().await?;
        configure_socket(&stream, config.socket_buffer_bytes, &socket_logged, "HES");
        let permit = match Arc::clone(&permits).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                match Arc::clone(&reject_permits).try_acquire_owned() {
                    Ok(reject_permit) => {
                        tokio::spawn(async move {
                            if let Err(e) = reject_hes_overload(stream, reject_permit).await {
                                eprintln!("m2m-gateway: HES {peer}: reject: {e}");
                            }
                        });
                    }
                    Err(_) => {
                        eprintln!(
                            "m2m-gateway: HES {peer}: connection limit reached (reject path busy)"
                        );
                        drop(stream);
                    }
                }
                continue;
            }
        };
        let registry = Arc::clone(&registry);
        let live = Arc::clone(&live);
        let management = Arc::clone(&management);
        let hes_clients = Arc::clone(&hes_clients);
        tokio::spawn(async move {
            if let Err(e) = handle_hes_connection(
                &config,
                registry,
                live,
                management,
                hes_clients,
                stream,
                permit,
            )
            .await
            {
                eprintln!("m2m-gateway: HES {peer}: {e}");
            }
        });
    }
}

async fn handle_hes_connection(
    config: &HesConfig,
    registry: Arc<Mutex<MeterRegistry>>,
    live: LiveMeters,
    management: SharedManagement,
    hes_clients: SharedHesClients,
    stream: TcpStream,
    _hes_permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let (mut read_half, write_half) = stream.into_split();
    let (to_hes, from_meter) = mpsc::channel::<Vec<u8>>(64);
    let hes_shutdown = Arc::new(Notify::new());
    tokio::spawn(writer_task(
        write_half,
        from_meter,
        Arc::clone(&hes_shutdown),
    ));
    // Register immediately: a pre-established AA HES connection may only wait
    // for meter-initiated DataNotification and send no frames of its own.
    let client_id = hes_clients.lock().unwrap().register(to_hes.clone());

    let mut buf = [0u8; crate::frame::MAX_APDU_LEN];
    // virtual wPort → client wPort (session key on the meter connection).
    let mut sessions: HashMap<u16, u16> = HashMap::new();
    let mut management_conn = ManagementConn::new();

    loop {
        let (frame, n) = match read_wpdu(&mut read_half, &mut buf).await {
            Ok(value) => value,
            Err(_) => break,
        };
        if !dispatch_hes_frame(
            config,
            &registry,
            &live,
            &management,
            &mut management_conn,
            &mut sessions,
            &to_hes,
            &frame,
            &buf[..n],
        )
        .await
        {
            break;
        }
    }

    cleanup_sessions(&live, &sessions, config.io_timeout).await;
    management::close(&mut management_conn, &management);
    hes_shutdown.notify_one();
    hes_clients.lock().unwrap().unregister(client_id);
    Ok(())
}

/// Parse a GB 10.9 pre-fixed telegram and validate that its physical device
/// address is a gateway virtual wPort.
#[cfg(feature = "gb-gateway-protocol")]
fn parse_gateway_prefix(apdu: &[u8]) -> Result<Option<(GatewayPrefix<u16>, &[u8])>, PrefixError> {
    match gb::parse::<u16>(apdu)? {
        Some((prefix, payload))
            if crate::wport::is_virtual_wport(prefix.physical_device_address) =>
        {
            Ok(Some((prefix, payload)))
        }
        Some((prefix, _)) => Err(PrefixError::UnsupportedAddress(u32::from(
            prefix.physical_device_address,
        ))),
        None => Ok(None),
    }
}

/// Encode an `0xE7` response prefix + APDU into a freshly allocated buffer.
#[cfg(feature = "gb-gateway-protocol")]
fn encode_prefixed_response(network_id: u8, physical_device_address: u16, apdu: &[u8]) -> Vec<u8> {
    let address_len = usize::from(<u16 as gb::PhysicalDeviceAddress>::be_len(
        &physical_device_address,
    ));
    let mut out = vec![0u8; 3 + address_len + apdu.len()];
    let n = gb::put_response(network_id, physical_device_address, apdu, &mut out)
        .expect("buffer sized for the gateway response prefix");
    out.truncate(n);
    out
}

/// Whether `apdu` is a Green Book 10.9 gateway-protocol telegram (a `0xE6`
/// request or `0xE7` response pre-fix).
///
/// Detection is independent of the `gb-gateway-protocol` feature: a telegram
/// with pre-fixed fields must never be interpreted as a plain xDLMS APDU by
/// the gateway's own Management LD (Green Book 10.9.2 requires discarding it).
fn is_gateway_apdu(apdu: &[u8]) -> bool {
    matches!(apdu.first().copied(), Some(0xE6) | Some(0xE7))
}

/// One HES telegram after optional Green Book 10.9 prefix handling.
#[derive(Debug, Clone, Copy)]
struct Route<'a> {
    /// Virtual wPort used to look up the live meter.
    virtual_wport: u16,
    /// COSEM APDU without the gateway-protocol prefix.
    apdu: &'a [u8],
    /// `(network_id, physical_address)` to echo in the `0xE7` response.
    prefix: Option<(u8, u16)>,
}

/// Decode the routing information of a HES frame.
///
/// Without `gb-gateway-protocol` the destination wPort of the WPDU selects the
/// meter. With the feature, a leading `0xE6` prefix overrides that: the
/// physical device address inside the prefix (virtual wPort) selects the meter
/// and the prefix is stripped before forwarding (Green Book 10.9.2/10.9.3).
/// `None` means the telegram uses an unsupported/malformed prefix and shall be
/// discarded.
fn route_hes_frame<'a>(frame: &Wrapper, apdu: &'a [u8]) -> Option<Route<'a>> {
    #[cfg(feature = "gb-gateway-protocol")]
    {
        match parse_gateway_prefix(apdu) {
            Ok(Some((prefix, payload))) => {
                if prefix.kind != PrefixKind::Request {
                    // A response (`0xE7`) addressed to the gateway is meaningless.
                    return None;
                }
                return Some(Route {
                    virtual_wport: prefix.physical_device_address,
                    apdu: payload,
                    prefix: Some((prefix.network_id, prefix.physical_device_address)),
                });
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("m2m-gateway: HES telegram discarded: {e}");
                return None;
            }
        }
    }
    if is_gateway_apdu(apdu) {
        // Only reachable when `gb-gateway-protocol` is disabled (with the
        // feature enabled `parse` above either routed or rejected it).
        eprintln!("m2m-gateway: HES telegram discarded: gb-gateway-protocol is disabled");
        return None;
    }
    Some(Route {
        virtual_wport: frame.destination_port(),
        apdu,
        prefix: None,
    })
}

/// Route one HES frame: the gateway's own Management LD (`wPort = 1`) is
/// served locally; every other frame is proxied to the meter owning its
/// destination wPort (or the virtual wPort from the GB 10.9 prefix).
#[allow(clippy::too_many_arguments)]
async fn dispatch_hes_frame(
    config: &HesConfig,
    registry: &Arc<Mutex<MeterRegistry>>,
    live: &LiveMeters,
    management: &SharedManagement,
    management_conn: &mut ManagementConn,
    sessions: &mut HashMap<u16, u16>,
    to_hes: &mpsc::Sender<Vec<u8>>,
    frame: &Wrapper,
    apdu: &[u8],
) -> bool {
    let Some(route) = route_hes_frame(frame, apdu) else {
        // Green Book 10.9.2: a telegram with unsupported pre-fixed fields is
        // simply discarded; keep the connection open.
        return true;
    };
    if route.prefix.is_none()
        && !is_gateway_apdu(apdu)
        && cfg!(feature = "management-ld")
        && frame.destination_port() == MANAGEMENT_WPORT
    {
        management::handle_frame(management_conn, management, *frame, route.apdu, to_hes).await
    } else {
        if forward_meter(live, route.virtual_wport).is_none() {
            let registered = registry
                .lock()
                .unwrap()
                .entry_for_virtual(route.virtual_wport)
                .is_some();
            if registered {
                if let Some(app_context) = aarq_application_context(route.apdu) {
                    let wpdu = reject_transient_wpdu(route, frame, app_context);
                    return to_hes.send(wpdu).await.is_ok();
                }
            }
            // Green Book 10.9.2 / 7.3.3.5: an unreachable or unknown address is
            // discarded; the transport stays open.
            eprintln!(
                "m2m-gateway: HES telegram discarded: unreachable virtual wPort {:#06x}",
                route.virtual_wport
            );
            return true;
        }
        forward_hes_frame(live, sessions, to_hes, frame, route, config.io_timeout).await
    }
}

/// The live meter route for a virtual wPort, if it is online.
fn forward_meter(live: &LiveMeters, virtual_wport: u16) -> Option<LiveMeter> {
    live.lock()
        .unwrap()
        .get(&virtual_wport)
        .cloned()
        .filter(|route| route.meter.alive.load(Ordering::Relaxed))
}

/// Forward one HES frame to the meter selected by [`Route::virtual_wport`].
///
/// Returns `false` when the meter is offline, no virtual wPort is free, or the
/// gateway could not hand `0x10` over to a Public HES session.
async fn forward_hes_frame(
    live: &LiveMeters,
    sessions: &mut HashMap<u16, u16>,
    to_hes: &mpsc::Sender<Vec<u8>>,
    frame: &Wrapper,
    route: Route<'_>,
    response_timeout: Duration,
) -> bool {
    let virtual_wport = route.virtual_wport;
    // The response WPDU mirrors the request: its source is the request
    // destination (which stays the virtual wPort in plain proxy mode).
    let hes_meter_wport = frame.destination_port();
    let hes_client_wport = frame.source_port();
    let prefix = route.prefix;

    let LiveMeter { meter, real_wport } = match forward_meter(live, virtual_wport) {
        Some(live_meter) => live_meter,
        None => return false,
    };
    // Any HES frame resets the keepalive idle timer.
    meter.touch();

    let owns_public_aa = hes_client_wport == CLIENT_WPORT;
    if owns_public_aa {
        // The HES uses `Public` (`0x10`), the same client SAP as the gateway's
        // short-lived Public AA. On the meter connection an AA is selected by
        // the client SAP (Green Book 10.3.6.2), so serialize with keepalive
        // probes and hand `0x10` over regardless of the target logical device.
        let guard = meter.public_control.lock().await;
        if !meter.alive.load(Ordering::Relaxed) {
            return false;
        }
        let ours = sessions.get(&virtual_wport).copied() == Some(CLIENT_WPORT);
        let session_exists = meter.sessions.lock().unwrap().contains_key(&CLIENT_WPORT);
        if session_exists && !ours {
            // Another proxied HES session owns `0x10` on this meter connection.
            return false;
        }
        if !ours {
            // Normally the gateway holds no Public AA between short probes, but
            // release one defensively if a probe left it open.
            if meter.public_aa_up.load(Ordering::Relaxed) {
                let before = meter.rlre_responses.load(Ordering::Relaxed);
                let rlrq = registration::release_request();
                if meter
                    .send_frame(build_wpdu(CLIENT_WPORT, meter.control_wport, &rlrq))
                    .await
                    .is_err()
                {
                    return false;
                }
                if !wait_rlre(&meter, before, response_timeout).await {
                    // Could not release the gateway's Public AA: do not give
                    // `0x10` to the HES.
                    return false;
                }
                meter.public_aa_up.store(false, Ordering::Relaxed);
            }
            meter.public_yielded.store(true, Ordering::Relaxed);
            if !session_exists {
                meter.sessions.lock().unwrap().insert(
                    CLIENT_WPORT,
                    SessionHandle {
                        hes_client_wport,
                        hes_meter_wport,
                        meter_wport: real_wport,
                        to_hes: to_hes.clone(),
                        prefix,
                    },
                );
            } else if let Some(session) = meter.sessions.lock().unwrap().get_mut(&CLIENT_WPORT) {
                session.hes_meter_wport = hes_meter_wport;
                session.meter_wport = real_wport;
                session.prefix = prefix;
            }
            sessions.insert(virtual_wport, CLIENT_WPORT);
        } else if let Some(session) = meter.sessions.lock().unwrap().get_mut(&CLIENT_WPORT) {
            session.hes_meter_wport = hes_meter_wport;
            session.meter_wport = real_wport;
            session.prefix = prefix;
        } else {
            meter.sessions.lock().unwrap().insert(
                CLIENT_WPORT,
                SessionHandle {
                    hes_client_wport,
                    hes_meter_wport,
                    meter_wport: real_wport,
                    to_hes: to_hes.clone(),
                    prefix,
                },
            );
        }
        drop(guard);
    } else {
        match sessions.get(&virtual_wport).copied() {
            Some(session_key) if session_key == hes_client_wport => {
                if let Some(session) = meter.sessions.lock().unwrap().get_mut(&session_key) {
                    session.hes_meter_wport = hes_meter_wport;
                    session.meter_wport = real_wport;
                    session.prefix = prefix;
                } else if meter
                    .reserve_session(
                        hes_client_wport,
                        hes_meter_wport,
                        real_wport,
                        to_hes.clone(),
                        prefix,
                    )
                    .is_none()
                {
                    return false;
                }
            }
            Some(old_key) => {
                // The HES changed its client wPort for this route: drop the
                // old session record and reserve the new client SAP.
                meter.sessions.lock().unwrap().remove(&old_key);
                match meter.reserve_session(
                    hes_client_wport,
                    hes_meter_wport,
                    real_wport,
                    to_hes.clone(),
                    prefix,
                ) {
                    Some(key) => {
                        sessions.insert(virtual_wport, key);
                    }
                    None => return false,
                }
            }
            None => match meter.reserve_session(
                hes_client_wport,
                hes_meter_wport,
                real_wport,
                to_hes.clone(),
                prefix,
            ) {
                Some(key) => {
                    sessions.insert(virtual_wport, key);
                }
                None => return false,
            },
        }
    }

    let ports = SessionPorts {
        hes_client_wport,
        hes_meter_wport,
        meter_wport: real_wport,
    };
    let (source, destination) = ports.to_meter();
    meter
        .send_frame(build_wpdu(source, destination, route.apdu))
        .await
        .is_ok()
}

/// Remove this HES link's sessions from the meter connections.
///
/// If a Public (`0x10`) session ends without the gateway having seen the final
/// `RLRE` (the HES closed the connection first), the meter may still hold that
/// association; release it with `RLRQ`. The gateway does not re-open its own
/// Public AA afterwards: the next liveness probe is a short-lived AA cycle.
async fn cleanup_sessions(
    live: &LiveMeters,
    sessions: &HashMap<u16, u16>,
    response_timeout: Duration,
) {
    let mut removed: Vec<(Arc<MeterHandle>, u16)> = Vec::new();
    {
        let live = live.lock().unwrap();
        for (virtual_wport, client_wport) in sessions {
            if let Some(route) = live.get(virtual_wport) {
                route.meter.sessions.lock().unwrap().remove(client_wport);
                removed.push((Arc::clone(&route.meter), *client_wport));
            }
        }
    }

    for (meter, client_wport) in removed {
        if client_wport != CLIENT_WPORT {
            continue;
        }
        // Serialize with the keepalive probe: `public_yielded` stays true until
        // the HES Public association is actually released.
        let _guard = meter.public_control.lock().await;
        if !meter.public_yielded.swap(false, Ordering::Relaxed) {
            continue;
        }
        let before = meter.rlre_responses.load(Ordering::Relaxed);
        let rlrq = registration::release_request();
        if meter
            .send_frame(build_wpdu(CLIENT_WPORT, meter.control_wport, &rlrq))
            .await
            .is_ok()
        {
            let _ = wait_rlre(&meter, before, response_timeout).await;
        }
        meter.public_aa_up.store(false, Ordering::Relaxed);
        meter.keepalive_now.notify_one();
    }
}

/// Pump meter → HES, routing each response by its destination wPort.
async fn meter_reader(
    mut read_half: OwnedReadHalf,
    meter: Arc<MeterHandle>,
    live: LiveMeters,
    hes_clients: SharedHesClients,
) {
    let mut buf = [0u8; crate::frame::MAX_APDU_LEN];
    loop {
        let (frame, len) = match read_wpdu(&mut read_half, &mut buf).await {
            Ok(value) => value,
            Err(_) => break,
        };
        meter.touch();
        meter
            .rx_bytes
            .fetch_add((WPDU_HEADER_LEN + len) as u64, Ordering::Relaxed);
        let destination = frame.destination_port();
        let source_wport = frame.source_port();
        let raw_apdu = &buf[..len];
        // Green Book 10.9.4.2: a push from the end device may carry a `0xE6`
        // prefix naming the HES. It is stripped before forwarding on the WAN.
        let (apdu, meter_push) = cfg_select! {
            feature = "gb-gateway-protocol" => match parse_gateway_prefix(raw_apdu) {
                Ok(Some((prefix, payload))) => match prefix.kind {
                    PrefixKind::Request => (payload, true),
                    PrefixKind::Response => {
                        eprintln!("m2m-gateway: meter telegram discarded: unexpected 0xE7 prefix");
                        continue;
                    }
                },
                Ok(None) => (raw_apdu, false),
                Err(e) => {
                    eprintln!("m2m-gateway: meter telegram discarded: {e}");
                    continue;
                }
            },
            _ => if is_gateway_apdu(raw_apdu) {
                eprintln!("m2m-gateway: meter telegram discarded: gb-gateway-protocol is disabled");
                continue;
            } else {
                (raw_apdu, false)
            },
        };
        let _ = meter_push;
        // Pre-established AA push: there is no HES session setup for 0x40, so
        // deliver the DataNotification to every connected HES (any HES).
        if destination == PUSH_CLIENT_WPORT && is_data_notification(apdu) {
            if let Some(virtual_wport) = push_virtual_wport(&live, &meter, source_wport) {
                let wpdu = build_wpdu(virtual_wport, PUSH_CLIENT_WPORT, apdu);
                // Deliver to one (any) connected HES connection so an HES with
                // several sockets does not receive duplicate DataNotifications.
                let senders = hes_clients.lock().unwrap().senders();
                for sender in senders {
                    if sender.try_send(wpdu.clone()).is_ok() {
                        break;
                    }
                }
            }
            continue;
        }
        let is_rlre = matches!(ACSEApdu::get(&mut Reader::new(apdu)), Ok(ACSEApdu::Rlre(_)));
        let is_rejected_aare = matches!(
            ACSEApdu::get(&mut Reader::new(apdu)),
            Ok(ACSEApdu::Aare(aare)) if aare.result != AssociationResult::Accepted
        );

        let target = meter
            .sessions
            .lock()
            .unwrap()
            .get(&destination)
            .map(|session| {
                (
                    session.hes_client_wport,
                    session.hes_meter_wport,
                    session.to_hes.clone(),
                    session.prefix,
                )
            });

        if let Some((hes_client_wport, hes_meter_wport, to_hes, _prefix)) = target {
            let ports = SessionPorts {
                hes_client_wport,
                hes_meter_wport,
                meter_wport: meter.control_wport,
            };
            let (source, destination) = ports.to_hes();
            let response_apdu: std::borrow::Cow<'_, [u8]> = cfg_select! {
                feature = "gb-gateway-protocol" => match (meter_push, _prefix) {
                    (false, Some((network_id, address))) => std::borrow::Cow::Owned(
                        encode_prefixed_response(network_id, address, apdu),
                    ),
                    _ => std::borrow::Cow::Borrowed(apdu),
                },
                _ => std::borrow::Cow::Borrowed(apdu),
            };
            let _ = to_hes
                .send(build_wpdu(source, destination, response_apdu.as_ref()))
                .await;

            // The association is gone (RLRE or rejected AARE): no active AA
            // remains for this client SAP, so later unsolicited meter frames
            // (e.g. DataNotification) must not be forwarded.
            if is_rlre || is_rejected_aare {
                if hes_client_wport == CLIENT_WPORT {
                    // `0x10` is free again. No Public AA restoration: the next
                    // keepalive probe is a short AA.
                    let _guard = meter.public_control.lock().await;
                    meter.sessions.lock().unwrap().remove(&hes_client_wport);
                    meter.public_yielded.store(false, Ordering::Relaxed);
                    meter.public_aa_up.store(false, Ordering::Relaxed);
                    drop(_guard);
                    meter.keepalive_now.notify_one();
                } else {
                    meter.sessions.lock().unwrap().remove(&hes_client_wport);
                }
            }
            continue;
        }

        // No active HES session for this destination: ignore the frame
        // (GB Fig. 89: DataNotification is only handled in ASSOCIATED state).
        // Only ACSE answers to the gateway's own short-lived Public AA probes
        // are counted here.
        if destination == CLIENT_WPORT {
            match ACSEApdu::get(&mut Reader::new(apdu)) {
                Ok(ACSEApdu::Aare(aare)) => {
                    meter.public_aare_accepted.store(
                        aare.result == AssociationResult::Accepted,
                        Ordering::Relaxed,
                    );
                    meter.public_responses.fetch_add(1, Ordering::Relaxed);
                }
                Ok(ACSEApdu::Rlre(_)) => {
                    meter.public_responses.fetch_add(1, Ordering::Relaxed);
                    meter.rlre_responses.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    meter.log_disconnect("transport closed");
    meter.alive.store(false, Ordering::Relaxed);
    close_sessions(&meter).await;
    remove_live(&live, &meter);
}

/// Whether `apdu` is a `DataNotification` APDU.
fn is_data_notification(apdu: &[u8]) -> bool {
    apdu.first().copied() == Some(DATA_NOTIFICATION_TAG)
}

/// Find the virtual wPort to put as WPDU source in a meter-initiated push.
/// Prefer the logical device matching the meter's real server wPort; fall back
/// to any logical device of the same physical meter.
fn push_virtual_wport(
    live: &LiveMeters,
    meter: &Arc<MeterHandle>,
    source_wport: u16,
) -> Option<u16> {
    let live = live.lock().unwrap();
    let mut fallback: Option<u16> = None;
    let mut matched: Option<u16> = None;
    for (&virtual_wport, route) in live.iter() {
        if !Arc::ptr_eq(&route.meter, meter) {
            continue;
        }
        fallback = Some(fallback.map_or(virtual_wport, |current| current.min(virtual_wport)));
        if route.real_wport == source_wport {
            matched = Some(matched.map_or(virtual_wport, |current| current.min(virtual_wport)));
        }
    }
    matched.or(fallback)
}

fn remove_live(live: &LiveMeters, meter: &Arc<MeterHandle>) {
    live.lock()
        .unwrap()
        .retain(|_, route| !Arc::ptr_eq(&route.meter, meter));
}

/// Ask every HES session of this meter to close (empty sentinel).
async fn close_sessions(meter: &MeterHandle) {
    let senders: Vec<mpsc::Sender<Vec<u8>>> = meter
        .sessions
        .lock()
        .unwrap()
        .values()
        .map(|session| session.to_hes.clone())
        .collect();
    for sender in senders {
        let _ = sender.send(Vec::new()).await;
    }
}

/// The application context of an incoming `AARQ`, if the APDU is one.
fn aarq_application_context(apdu: &[u8]) -> Option<ApplicationContextName> {
    match ACSEApdu::get(&mut Reader::new(apdu)) {
        Ok(ACSEApdu::Aarq(aarq)) => Some(aarq.application_context_name),
        _ => None,
    }
}

/// Reject an overloaded HES connection with `rejected-transient`.
///
/// The HES is a DLMS client, so the gateway waits briefly for the first `AARQ`
/// and answers it with an `AARE`. If the peer is not an `AARQ` or stays silent,
/// the connection is simply closed.
async fn reject_hes_overload(
    mut stream: TcpStream,
    _reject_permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let mut buf = [0u8; crate::frame::MAX_APDU_LEN];
    let (frame, len) = match timeout(HES_REJECT_TIMEOUT, read_wpdu(&mut stream, &mut buf)).await {
        Ok(Ok(value)) => value,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(()),
    };
    let Some(route) = route_hes_frame(&frame, &buf[..len]) else {
        return Ok(());
    };
    let Some(application_context) = aarq_application_context(route.apdu) else {
        return Ok(());
    };
    let wpdu = reject_transient_wpdu(route, &frame, application_context);
    stream.write_all(&wpdu).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Build the WPDU carrying `AARE rejected-transient` for an offline meter.
///
/// Mirrors the request WPDU addresses and, for a GB 10.9 request, wraps the
/// AARE in an `0xE7` prefix with the same network ID and physical address.
fn reject_transient_wpdu(
    _route: Route<'_>,
    frame: &Wrapper,
    application_context: ApplicationContextName,
) -> Vec<u8> {
    let aare = reject_transient_apdu(application_context);
    let apdu = cfg_select! {
        feature = "gb-gateway-protocol" => match _route.prefix {
            Some((network_id, address)) => {
                encode_prefixed_response(network_id, address, &aare)
            }
            None => aare,
        },
        _ => aare,
    };
    build_wpdu(frame.destination_port(), frame.source_port(), &apdu)
}

/// Build the `AARE` APDU with `rejected-transient` for an offline meter.
fn reject_transient_apdu(application_context: ApplicationContextName) -> Vec<u8> {
    let aare = AAREapdu {
        application_context_name: application_context,
        result: AssociationResult::RejectedTransient,
        result_source_diagnostic: AssociateSourceDiagnostic::ServiceProvider(
            AcseServiceProvider::NoReasonGiven,
        ),
        responding_ap_title: None,
        responding_ae_qualifier: None,
        responding_ap_invocation_id: None,
        responding_ae_invocation_id: None,
        responder_acse_requirements: None,
        mechanism_name: None,
        responding_authentication_value: None,
        user_information: None,
    };
    let mut buf = [0u8; 256];
    let n = aare
        .put(&mut ByteBuffer::new(&mut buf))
        .expect("an AARE fits in 256 bytes");
    buf[..n].to_vec()
}

/// Build an `AARE` with `rejected-transient` for an offline meter.
#[cfg_attr(not(test), allow(dead_code))]
fn reject_transient(
    application_context: ApplicationContextName,
    source: u16,
    destination: u16,
) -> Vec<u8> {
    let apdu = reject_transient_apdu(application_context);
    build_wpdu(source, destination, &apdu)
}

/// Write queued WPDUs to a socket until the channel is closed.
async fn writer_task(
    mut write_half: OwnedWriteHalf,
    mut rx: mpsc::Receiver<Vec<u8>>,
    shutdown: Arc<Notify>,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown.notified() => break,
            maybe = rx.recv() => match maybe {
                Some(bytes) => {
                    // An empty WPDU is the "close" sentinel from the meter side.
                    if bytes.is_empty() || write_half.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
    // Flush frames already queued before shutdown (e.g. `RLRQ` on a forced
    // disconnect) so the peer receives them before FIN. Bounded so a dead peer
    // with a full socket buffer cannot hold the writer task forever.
    let _ = timeout(Duration::from_millis(250), async {
        while let Ok(bytes) = rx.try_recv() {
            if bytes.is_empty() || write_half.write_all(&bytes).await.is_err() {
                break;
            }
        }
    })
    .await;
    let _ = write_half.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use server::WPDU_HEADER_LEN;

    #[cfg(feature = "gb-gateway-protocol")]
    fn encode_request(network_id: u8, physical_device_address: u16, apdu: &[u8]) -> Vec<u8> {
        let address_len = usize::from(<u16 as gb::PhysicalDeviceAddress>::be_len(
            &physical_device_address,
        ));
        let mut out = vec![0u8; 3 + address_len + apdu.len()];
        let n = gb::put_request(network_id, physical_device_address, apdu, &mut out)
            .expect("buffer sized for the gateway request prefix");
        out.truncate(n);
        out
    }

    #[test]
    fn reject_transient_builds_aare() {
        let wpdu = reject_transient(ApplicationContextName::LogicalNameNoCiphering, 0x80, 0x10);
        let (frame, len) = Wrapper::get(&mut Reader::new(&wpdu)).unwrap();
        assert_eq!(frame.source_port(), 0x80);
        assert_eq!(frame.destination_port(), 0x10);
        let apdu = &wpdu[WPDU_HEADER_LEN..WPDU_HEADER_LEN + len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(aare) => {
                assert_eq!(aare.result, AssociationResult::RejectedTransient);
            }
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    #[test]
    fn management_ld_never_handles_gateway_apdu() {
        assert!(is_gateway_apdu(&[0xE6, 0x00, 0x01, 0x80, 0x60]));
        assert!(is_gateway_apdu(&[0xE7, 0x00, 0x02, 0x00, 0x80, 0x61]));
        assert!(!is_gateway_apdu(&[0x60, 0x1D, 0xA1, 0x09]));
        #[cfg(not(feature = "gb-gateway-protocol"))]
        assert!(route_hes_frame(
            &Wrapper::new(0x10, MANAGEMENT_WPORT),
            &[0xE6, 0x00, 0x01, 0x80, 0x60, 0x1D]
        )
        .is_none());
    }

    #[cfg(feature = "gb-gateway-protocol")]
    #[test]
    fn routes_prefixed_request_by_prefix_address() {
        // Destination WPDU wPort is the gateway; the meter is named by the
        // 2-byte physical device address (virtual wPort) in the `0xE6` prefix.
        let frame = Wrapper::new(0x10, 0x01);
        let payload = [0xC0, 0x01, 0x00];
        let telegram = encode_request(0x00, 0x0091, &payload);

        let route = route_hes_frame(&frame, &telegram).unwrap();
        assert_eq!(route.virtual_wport, 0x0091);
        assert_eq!(route.apdu, &payload);
        assert_eq!(route.prefix, Some((0x00, 0x0091)));

        // Clients that trim the leading zero send L = 1 for low virtual wPorts.
        let short = [0xE6, 0x00, 0x01, 0x91, 0xC0, 0x01, 0x00];
        let route = route_hes_frame(&frame, &short).unwrap();
        assert_eq!(route.virtual_wport, 0x0091);
        assert_eq!(route.apdu, &payload);
        assert_eq!(route.prefix, Some((0x00, 0x0091)));

        // A plain APDU still routes by the WPDU destination wPort.
        let plain = [0x60, 0x1D, 0xA1, 0x09];
        let route = route_hes_frame(&Wrapper::new(0x10, 0x0080), &plain).unwrap();
        assert_eq!(route.virtual_wport, 0x0080);
        assert_eq!(route.apdu, &plain);
        assert_eq!(route.prefix, None);
    }

    #[cfg(feature = "gb-gateway-protocol")]
    #[test]
    fn discards_unsupported_prefixes() {
        let frame = Wrapper::new(0x10, 0x01);
        let response = encode_prefixed_response(0x00, 0x0080, &[0xC4, 0x01]);
        assert!(route_hes_frame(&frame, &response).is_none());
        // Non-virtual address (0x0010 is a meter wPort, not a virtual one).
        assert!(route_hes_frame(&frame, &[0xE6, 0x00, 0x02, 0x00, 0x10, 0x60]).is_none());
        assert!(route_hes_frame(&frame, &[0xE6, 0x00, 0x02]).is_none());
    }

    #[tokio::test]
    async fn data_notification_is_forwarded_only_with_active_hes_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (gateway_stream, _) = listener.accept().await.unwrap();
        let mut meter_peer = dialer.await.unwrap();
        let (read_half, _write_half) = gateway_stream.into_split();

        let ldn = Ldn::try_new(b"METER").unwrap();
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let meter = meter_handle(Arc::clone(&stats), ldn);
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        let reader = tokio::spawn(meter_reader(
            read_half,
            Arc::clone(&meter),
            live,
            Arc::new(Mutex::new(HesClients::default())),
        ));

        let notification = [0x0F, 0x01, 0x02, 0x03];
        // Push without an active HES association: ignored, no probe counters.
        meter_peer
            .write_all(&build_wpdu(0x0001, 0x10, &notification))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(meter.public_responses.load(Ordering::Relaxed), 0);

        let (to_hes, mut from_hes) = mpsc::channel::<Vec<u8>>(4);
        meter.sessions.lock().unwrap().insert(
            0x10,
            SessionHandle {
                hes_client_wport: 0x10,
                hes_meter_wport: 0x0080,
                meter_wport: 0x0001,
                to_hes,
                prefix: None,
            },
        );

        meter_peer
            .write_all(&build_wpdu(0x0001, 0x10, &notification))
            .await
            .unwrap();
        let forwarded = from_hes.recv().await.unwrap();
        let (frame, len) = Wrapper::get(&mut Reader::new(&forwarded)).unwrap();
        assert_eq!(frame.source_port(), 0x0080);
        assert_eq!(frame.destination_port(), 0x10);
        assert_eq!(
            &forwarded[WPDU_HEADER_LEN..WPDU_HEADER_LEN + len as usize],
            &notification
        );

        // An RLRE ends the association; subsequent pushes are ignored again.
        let rlre = [0x63, 0x03, 0x80, 0x01, 0x00];
        meter_peer
            .write_all(&build_wpdu(0x0001, 0x10, &rlre))
            .await
            .unwrap();
        let _ = from_hes.recv().await.unwrap();
        tokio::task::yield_now().await;
        assert!(meter.sessions.lock().unwrap().is_empty());

        meter_peer
            .write_all(&build_wpdu(0x0001, 0x10, &notification))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(from_hes.try_recv().is_err());
        assert_eq!(meter.public_responses.load(Ordering::Relaxed), 0);
        reader.abort();
    }

    #[tokio::test]
    async fn pre_established_push_is_sent_once_to_one_connected_hes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (gateway_stream, _) = listener.accept().await.unwrap();
        let mut meter_peer = dialer.await.unwrap();
        let (read_half, _write_half) = gateway_stream.into_split();

        let ldn = Ldn::try_new(b"METER").unwrap();
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let meter = meter_handle(Arc::clone(&stats), ldn);
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        live.lock().unwrap().insert(
            0x0080,
            LiveMeter {
                meter: Arc::clone(&meter),
                real_wport: 0x0001,
            },
        );
        let hes_clients: SharedHesClients = Arc::new(Mutex::new(HesClients::default()));
        let (to_hes_a, mut from_hes_a) = mpsc::channel::<Vec<u8>>(4);
        let (to_hes_b, mut from_hes_b) = mpsc::channel::<Vec<u8>>(4);
        hes_clients.lock().unwrap().register(to_hes_a);
        hes_clients.lock().unwrap().register(to_hes_b);
        let reader = tokio::spawn(meter_reader(
            read_half,
            Arc::clone(&meter),
            live,
            Arc::clone(&hes_clients),
        ));

        let notification = [0x0F, 0x01, 0xAA, 0xBB];
        meter_peer
            .write_all(&build_wpdu(0x0001, PUSH_CLIENT_WPORT, &notification))
            .await
            .unwrap();

        // Only one (any) HES connection receives the push: no duplicates when
        // the same HES has several connected sockets.
        let forwarded = from_hes_a.recv().await.unwrap();
        let (frame, len) = Wrapper::get(&mut Reader::new(&forwarded)).unwrap();
        assert_eq!(frame.source_port(), 0x0080);
        assert_eq!(frame.destination_port(), PUSH_CLIENT_WPORT);
        assert_eq!(
            &forwarded[WPDU_HEADER_LEN..WPDU_HEADER_LEN + len as usize],
            &notification
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(from_hes_b.try_recv().is_err());
        reader.abort();
    }

    #[tokio::test]
    async fn rejected_aare_removes_hes_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (gateway_stream, _) = listener.accept().await.unwrap();
        let mut meter_peer = dialer.await.unwrap();
        let (read_half, _write_half) = gateway_stream.into_split();

        let ldn = Ldn::try_new(b"METER").unwrap();
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let meter = meter_handle(Arc::clone(&stats), ldn);
        let (to_hes, mut from_hes) = mpsc::channel::<Vec<u8>>(4);
        meter.sessions.lock().unwrap().insert(
            0x20,
            SessionHandle {
                hes_client_wport: 0x20,
                hes_meter_wport: 0x0080,
                meter_wport: 0x0010,
                to_hes,
                prefix: None,
            },
        );
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        let reader = tokio::spawn(meter_reader(
            read_half,
            Arc::clone(&meter),
            live,
            Arc::new(Mutex::new(HesClients::default())),
        ));

        let aare = reject_transient_apdu(ApplicationContextName::LogicalNameNoCiphering);
        meter_peer
            .write_all(&build_wpdu(0x0010, 0x20, &aare))
            .await
            .unwrap();
        let _ = from_hes.recv().await.unwrap();
        tokio::task::yield_now().await;
        assert!(meter.sessions.lock().unwrap().is_empty());
        reader.abort();
    }

    #[cfg(feature = "gb-gateway-protocol")]
    #[tokio::test]
    async fn meter_response_is_prefixed_for_prefixed_hes_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (gateway_stream, _) = listener.accept().await.unwrap();
        let mut meter_peer = dialer.await.unwrap();
        let (read_half, _write_half) = gateway_stream.into_split();

        let ldn = Ldn::try_new(b"METER").unwrap();
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let meter = meter_handle(Arc::clone(&stats), ldn);
        let (to_hes, mut from_gateway) = mpsc::channel::<Vec<u8>>(4);
        meter.sessions.lock().unwrap().insert(
            0x10, // client wPort (client SAP) on the meter connection
            SessionHandle {
                hes_client_wport: 0x10,
                hes_meter_wport: 0x0080,
                meter_wport: 0x0001,
                to_hes,
                // Request carried physical address 0x0091 and WPDU dest 0x0080.
                prefix: Some((0x00, 0x0091)),
            },
        );
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        let reader = tokio::spawn(meter_reader(
            read_half,
            Arc::clone(&meter),
            live,
            Arc::new(Mutex::new(HesClients::default())),
        ));

        let payload = [0xC4, 0x01, 0xC1, 0x00, 0x01, 0x00];
        meter_peer
            .write_all(&build_wpdu(0x0001, 0x10, &payload))
            .await
            .unwrap();

        let response = from_gateway.recv().await.unwrap();
        let (frame, len) = Wrapper::get(&mut Reader::new(&response)).unwrap();
        assert_eq!(frame.source_port(), 0x0080);
        assert_eq!(frame.destination_port(), 0x10);
        let apdu = &response[WPDU_HEADER_LEN..WPDU_HEADER_LEN + len as usize];
        let (prefix, body) = parse_gateway_prefix(apdu).unwrap().unwrap();
        assert_eq!(prefix.kind, PrefixKind::Response);
        assert_eq!(prefix.network_id, 0x00);
        assert_eq!(prefix.physical_device_address, 0x0091);
        assert_eq!(body, &payload);
        reader.abort();
    }

    #[cfg(feature = "gb-gateway-protocol")]
    #[tokio::test]
    async fn hes_overload_replies_prefixed_rejected_transient() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let semaphore = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&semaphore).try_acquire_owned().unwrap();
            reject_hes_overload(stream, permit).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let aarq = crate::registration::public_aarq(crate::frame::MAX_APDU_LEN);
        let prefixed = encode_request(0x00, 0x0091, &aarq);
        client
            .write_all(&build_wpdu(0x10, 0x01, &prefixed))
            .await
            .unwrap();

        let mut buf = [0u8; crate::frame::MAX_APDU_LEN];
        let (frame, len) = read_wpdu(&mut client, &mut buf).await.unwrap();
        assert_eq!(frame.source_port(), 0x01);
        assert_eq!(frame.destination_port(), 0x10);
        let (prefix, body) = parse_gateway_prefix(&buf[..len]).unwrap().unwrap();
        assert_eq!(prefix.kind, PrefixKind::Response);
        assert_eq!(prefix.physical_device_address, 0x0091);
        match ACSEApdu::get(&mut Reader::new(body)).unwrap() {
            ACSEApdu::Aare(aare) => {
                assert_eq!(aare.result, AssociationResult::RejectedTransient);
            }
            other => panic!("expected AARE, got {other:?}"),
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn hes_overload_replies_rejected_transient() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let semaphore = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&semaphore).try_acquire_owned().unwrap();
            reject_hes_overload(stream, permit).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let aarq = crate::registration::public_aarq(crate::frame::MAX_APDU_LEN);
        client
            .write_all(&build_wpdu(0x10, 0x80, &aarq))
            .await
            .unwrap();

        let mut buf = [0u8; crate::frame::MAX_APDU_LEN];
        let (frame, len) = read_wpdu(&mut client, &mut buf).await.unwrap();
        assert_eq!(frame.source_port(), 0x80);
        assert_eq!(frame.destination_port(), 0x10);
        match ACSEApdu::get(&mut Reader::new(&buf[..len])).unwrap() {
            ACSEApdu::Aare(aare) => {
                assert_eq!(aare.result, AssociationResult::RejectedTransient);
            }
            other => panic!("expected AARE, got {other:?}"),
        }

        server.await.unwrap();
    }

    #[test]
    fn dashboard_rows_include_registered_meters() {
        let registry = Arc::new(Mutex::new(MeterRegistry::new()));
        let ldn = Ldn::try_new(b"METER").unwrap();
        registry.lock().unwrap().register(ldn, 1).unwrap();

        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let rows = collect_dashboard_rows(&registry, &live, &stats);

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ldn, ldn);
        assert!(!rows[0].connected);
        assert_eq!(rows[0].ip, None);
    }

    #[test]
    fn dashboard_rows_use_saved_traffic_when_offline() {
        let registry = Arc::new(Mutex::new(MeterRegistry::new()));
        let ldn = Ldn::try_new(b"METER").unwrap();
        registry.lock().unwrap().register(ldn, 1).unwrap();

        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        stats.lock().unwrap().record_traffic(
            ldn,
            Traffic {
                rx_bytes: 900,
                tx_bytes: 800,
            },
        );

        let rows = collect_dashboard_rows(&registry, &live, &stats);

        assert_eq!(rows.len(), 1);
        assert!(!rows[0].connected);
        assert_eq!(rows[0].rx_bytes, 900);
        assert_eq!(rows[0].tx_bytes, 800);
    }

    fn meter_handle_with_channel(
        stats: StatsPersistence,
        ldn: Ldn,
    ) -> (Arc<MeterHandle>, mpsc::Receiver<Vec<u8>>) {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&semaphore).try_acquire_owned().unwrap();
        let (tx, rx) = mpsc::channel(4);
        let meter = Arc::new(MeterHandle {
            control_wport: 1,
            max_apdu: crate::frame::MAX_APDU_LEN,
            _meter_permit: permit,
            peer: "127.0.0.1:1234".parse().unwrap(),
            stats_keys: vec![ldn],
            stats,
            rx_bytes: AtomicU64::new(900),
            tx_bytes: AtomicU64::new(800),
            disconnect_logged: AtomicBool::new(false),
            tx,
            sessions: Mutex::new(HashMap::new()),
            public_responses: AtomicU32::new(0),
            rlre_responses: AtomicU32::new(0),
            public_aare_accepted: AtomicBool::new(false),
            public_aa_up: AtomicBool::new(false),
            public_yielded: AtomicBool::new(false),
            public_control: tokio::sync::Mutex::new(()),
            keepalive_now: Arc::new(Notify::new()),
            last_traffic: Mutex::new(tokio::time::Instant::now()),
            max_sessions_per_meter: 1,
            shutdown: Arc::new(Notify::new()),
            alive: AtomicBool::new(true),
            reader: Mutex::new(None),
        });
        (meter, rx)
    }

    fn meter_handle(stats: StatsPersistence, ldn: Ldn) -> Arc<MeterHandle> {
        meter_handle_with_channel(stats, ldn).0
    }

    #[tokio::test]
    async fn forwarded_frame_preserves_hes_client_sap() {
        let ldn = Ldn::try_new(b"METER").unwrap();
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let (meter, mut meter_rx) = meter_handle_with_channel(Arc::clone(&stats), ldn);
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        live.lock().unwrap().insert(
            0x0080,
            LiveMeter {
                meter: Arc::clone(&meter),
                real_wport: 0x10,
            },
        );
        let mut sessions = HashMap::new();
        let (to_hes, _from_hes) = mpsc::channel::<Vec<u8>>(4);
        let frame = Wrapper::new(0x20, 0x0080);
        let payload = [0xC0, 0x01, 0x00];
        let route = Route {
            virtual_wport: 0x0080,
            apdu: &payload,
            prefix: None,
        };

        assert!(
            forward_hes_frame(
                &live,
                &mut sessions,
                &to_hes,
                &frame,
                route,
                Duration::from_millis(50),
            )
            .await
        );
        let forwarded = meter_rx.recv().await.unwrap();
        let (forwarded_frame, len) = Wrapper::get(&mut Reader::new(&forwarded)).unwrap();
        assert_eq!(forwarded_frame.source_port(), 0x20);
        assert_eq!(forwarded_frame.destination_port(), 0x10);
        let body = &forwarded[WPDU_HEADER_LEN..WPDU_HEADER_LEN + len as usize];
        assert_eq!(body, &payload);
        assert_eq!(sessions.get(&0x0080), Some(&0x20));
        assert_eq!(
            meter
                .sessions
                .lock()
                .unwrap()
                .get(&0x20)
                .unwrap()
                .hes_meter_wport,
            0x0080
        );
    }

    #[test]
    fn disconnect_preserves_traffic_for_dashboard() {
        let registry = Arc::new(Mutex::new(MeterRegistry::new()));
        let ldn = Ldn::try_new(b"METER").unwrap();
        registry.lock().unwrap().register(ldn, 1).unwrap();
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let meter = meter_handle(Arc::clone(&stats), ldn);

        meter.log_disconnect("test");

        assert_eq!(
            stats.lock().unwrap().traffic(&ldn),
            Traffic {
                rx_bytes: 900,
                tx_bytes: 800,
            }
        );
        let rows = collect_dashboard_rows(&registry, &live, &stats);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].connected);
        assert_eq!(rows[0].rx_bytes, 900);
        assert_eq!(rows[0].tx_bytes, 800);
    }

    #[tokio::test]
    async fn delete_meter_offline_removes_registry_and_store() {
        let ldn = Ldn::try_new(b"DEAD").unwrap();
        let registry = Arc::new(Mutex::new(MeterRegistry::new()));
        let entry = registry.lock().unwrap().register(ldn, 1).unwrap();
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        stats.lock().unwrap().record_connect(ldn);
        let store: RegistryPersistence =
            Arc::new(Mutex::new(Box::new(persist::MemoryStore::default())));
        store
            .lock()
            .unwrap()
            .append(&[StoredAssignment {
                ldn,
                virtual_wport: entry.virtual_wport,
            }])
            .unwrap();

        let result = delete_meter(ldn, &registry, &live, &store, &stats)
            .await
            .unwrap();

        assert_eq!(result.virtual_wport, entry.virtual_wport);
        assert!(!result.disconnected);
        assert!(!result.rlrq_sent);
        assert!(registry.lock().unwrap().entry_for_ldn(&ldn).is_none());
        assert!(store.lock().unwrap().load().unwrap().is_empty());
        assert_eq!(stats.lock().unwrap().counts(&ldn), 0);

        let missing = delete_meter(ldn, &registry, &live, &store, &stats).await;
        assert!(matches!(missing, Err(DeleteMeterError::NotFound)));
    }

    #[tokio::test]
    async fn delete_meter_connected_releases_with_rlrq_and_disconnects() {
        let ldn = Ldn::try_new(b"ALIVE").unwrap();
        let registry = Arc::new(Mutex::new(MeterRegistry::new()));
        let entry = registry.lock().unwrap().register(ldn, 1).unwrap();
        let stats: StatsPersistence = Arc::new(Mutex::new(StatsTable::new()));
        let (meter, mut meter_rx) = meter_handle_with_channel(Arc::clone(&stats), ldn);
        let (to_hes, _from_hes) = mpsc::channel::<Vec<u8>>(4);
        meter.sessions.lock().unwrap().insert(
            0x20,
            SessionHandle {
                hes_client_wport: 0x20,
                hes_meter_wport: 0x0080,
                meter_wport: 0x0010,
                to_hes,
                prefix: None,
            },
        );
        let live: LiveMeters = Arc::new(Mutex::new(HashMap::new()));
        live.lock().unwrap().insert(
            entry.virtual_wport,
            LiveMeter {
                meter: Arc::clone(&meter),
                real_wport: 0x0010,
            },
        );
        let store: RegistryPersistence =
            Arc::new(Mutex::new(Box::new(persist::MemoryStore::default())));
        store
            .lock()
            .unwrap()
            .append(&[StoredAssignment {
                ldn,
                virtual_wport: entry.virtual_wport,
            }])
            .unwrap();

        let result = delete_meter(ldn, &registry, &live, &store, &stats)
            .await
            .unwrap();

        assert!(result.disconnected);
        assert!(result.rlrq_sent);
        let rlrq = meter_rx.recv().await.unwrap();
        let (frame, len) = Wrapper::get(&mut Reader::new(&rlrq)).unwrap();
        assert_eq!(frame.source_port(), 0x20);
        assert_eq!(frame.destination_port(), 0x0010);
        let apdu = &rlrq[WPDU_HEADER_LEN..WPDU_HEADER_LEN + len as usize];
        assert!(matches!(
            ACSEApdu::get(&mut Reader::new(apdu)),
            Ok(ACSEApdu::Rlrq(_))
        ));
        assert!(meter.sessions.lock().unwrap().is_empty());
        assert!(live.lock().unwrap().is_empty());
        assert!(!meter.alive.load(Ordering::Relaxed));
        assert!(registry.lock().unwrap().entry_for_ldn(&ldn).is_none());
        assert!(store.lock().unwrap().load().unwrap().is_empty());
    }
}
