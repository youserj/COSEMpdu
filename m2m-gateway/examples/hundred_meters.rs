//! 100 independent DLMS/COSEM servers that dial the gateway in reverse.
//!
//! The example starts `m2m-gateway` in-process, then spawns 100 meters. Each
//! meter:
//!
//! - has its own `LogicalDevice`, `Pools`, `Session` and TCP connection;
//! - exposes the default server catalog with a **unique 16-octet LDN**;
//! - connects as a TCP client to the gateway's meter listener;
//! - serves the gateway's `AARQ`, LDN `GET`, `RLRQ` and periodic short-AA keepalive.
//!
//! The gateway also serves a browser dashboard on `http://127.0.0.1:10001/`
//! (override with `M2M_DASHBOARD_IP` / `M2M_DASHBOARD_PORT`).
//!
//! Run with:
//!
//! ```text
//! cargo run -p m2m-gateway --example hundred_meters
//! ```
//!
//! Stop with Ctrl+C. The gateway listeners use `GatewayConfig::default()`
//! (`127.0.0.1:4059` for meters, `:10000` for HES).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use cosempdu::data::Codec;
use dlms1::common_data_types::{OctetString, OctetStringSized};
use dlms1::ic::InterfaceClass;
use server::{
    AttrDesc, Channel, Dispatcher, LogicalDevice, Media, Pools, Session, TransportRef, MAN_ID,
    SERVER_SAP,
};
use tcp_channel::TcpChannel;
use tokio::net::TcpStream;

use m2m_gateway::GatewayConfig;

/// Number of simulated meters.
const METERS: u32 = 100;
/// Number of sessions each meter's `LogicalDevice` may hold.
const SESSIONS: usize = 3;
/// Idle read timeout on the meter side. Gateway keepalive must be shorter.
const METER_IDLE_TIMEOUT: Duration = Duration::from_secs(900);
/// Initial reconnect jitter: 0..=120 s.
const INITIAL_BACKOFF_MAX_SECS: u64 = 120;
/// Maximum reconnect backoff: 1 hour.
const MAX_BACKOFF_SECS: u64 = 3600;

/// Default ROM codec table for the built-in catalog (no application objects).
static CODECS: [&dyn Codec; server::DEFAULT_STATIC_ATTR_COUNT] =
    server::merge_codecs::<{ server::DEFAULT_STATIC_ATTR_COUNT }>(server::ATTRS, &[]);

/// Resolved object catalog for the built-in server objects.
static OBJECTS: [&'static dyn InterfaceClass; server::OBJECTS.len()] =
    server::merge_objects::<{ server::OBJECTS.len() }>(server::OBJECTS, &[]);

/// Resolved attribute table for the built-in catalog.
static ATTRS: [AttrDesc; server::ATTRS.len()] =
    server::merge_attrs::<{ server::ATTRS.len() }>(server::OBJECTS, &[], server::ATTRS, &[]);

/// Resolved method table for the built-in catalog.
static METHODS: [server::MethodDesc; server::METHOD_COUNT] =
    server::merge_methods::<{ server::METHOD_COUNT }>(server::OBJECTS, &[], server::METHODS, &[]);

type Device = LogicalDevice<SESSIONS>;
type DevicePools = Pools<SESSIONS, SESSIONS, SESSIONS>;

#[tokio::main]
async fn main() -> Result<()> {
    let mut config = GatewayConfig::default();
    config.config_path = std::env::var("M2M_CONFIG").ok().map(PathBuf::from);
    if let Some(path) = config.config_path.clone() {
        if let Err(e) = config.apply_file(&path) {
            eprintln!("m2m-gateway: config {}: {e}", path.display());
        }
    }
    if let Ok(value) = std::env::var("M2M_LISTEN_IP") {
        let ip = value.parse()?;
        config.meter.listen_ip = ip;
        config.hes.listen_ip = ip;
    }
    if let Ok(value) = std::env::var("M2M_METER_LISTEN_IP") {
        config.meter.listen_ip = value.parse()?;
    }
    if let Ok(value) = std::env::var("M2M_HES_LISTEN_IP") {
        config.hes.listen_ip = value.parse()?;
    }
    if let Ok(value) = std::env::var("M2M_METER_PORT") {
        config.meter.port = value.parse()?;
    }
    if let Ok(value) = std::env::var("M2M_HES_PORT") {
        config.hes.port = value.parse()?;
    }
    // Keep the test meter's idle timeout above the gateway keepalive interval.
    config.meter.keepalive_interval = Duration::from_secs(60);
    if let Ok(value) = std::env::var("M2M_KEEPALIVE_SECS") {
        config.meter.keepalive_interval = Duration::from_secs(value.parse()?);
    }
    if let Ok(value) = std::env::var("M2M_REGISTRY_PATH") {
        config.registry_path = value.into();
    }
    if let Ok(value) = std::env::var("M2M_REGISTRY_SLOTS") {
        config.registry_slots = value.parse()?;
    }
    if let Ok(value) = std::env::var("M2M_DASHBOARD_IP") {
        config.dashboard_ip = value
            .parse()
            .map_err(|e| anyhow!("invalid M2M_DASHBOARD_IP: {e}"))?;
    }
    if let Ok(value) = std::env::var("M2M_DASHBOARD_PORT") {
        config.dashboard_port = if value.is_empty() || value == "none" {
            None
        } else {
            let port: u16 = value.parse()?;
            if port == 0 {
                None
            } else {
                Some(port)
            }
        };
    }
    let meter_addr = SocketAddr::new(config.meter.listen_ip, config.meter.port);
    let dashboard = config
        .dashboard_port
        .map(|port| (config.dashboard_ip, port));

    let gateway = tokio::spawn(async move {
        if let Err(e) = m2m_gateway::run(config).await {
            eprintln!("gateway stopped: {e}");
        }
    });
    // Let the in-process gateway bind both listeners before the meter tasks race
    // to connect on startup.
    tokio::time::sleep(Duration::from_millis(200)).await;
    if let Some((ip, port)) = dashboard {
        println!("dashboard: http://{ip}:{port}/");
    }

    let mut meters = Vec::with_capacity(METERS as usize);
    for index in 0..METERS {
        meters.push(tokio::spawn(run_meter_forever(meter_addr, index)));
    }

    println!("{METERS} meters are connecting to the gateway at {meter_addr}; press Ctrl+C to stop");
    tokio::signal::ctrl_c().await?;

    for meter in &meters {
        meter.abort();
    }
    gateway.abort();
    Ok(())
}

async fn run_meter_forever(gateway: SocketAddr, index: u32) {
    let mut backoff = initial_backoff();
    let mut first_attempt = true;
    let mut ever_connected = false;
    let mut failed_once = false;
    loop {
        if !first_attempt {
            if ever_connected {
                eprintln!("meter {index}: reconnect in {}s", backoff.as_secs());
                tokio::time::sleep(backoff).await;
            } else {
                // Startup race: the gateway may not have bound its listeners yet.
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        first_attempt = false;

        match run_meter_once(gateway, index).await {
            Ok(()) => {
                // The TCP connection existed (then closed/timed out): use a fresh
                // 0..=120 s jitter for the next reconnect.
                ever_connected = true;
                backoff = initial_backoff();
                failed_once = false;
            }
            Err(e) => {
                eprintln!("meter {index}: {e:#}");
                if ever_connected {
                    if failed_once {
                        backoff = double_backoff(backoff);
                    } else {
                        failed_once = true;
                    }
                }
            }
        }
    }
}

async fn run_meter_once(gateway: SocketAddr, index: u32) -> Result<()> {
    let stream = TcpStream::connect(gateway).await?;
    let mut channel = TcpChannel::with_read_timeout(stream, METER_IDLE_TIMEOUT);

    let mut device = Box::new(make_device(index));
    let mut pools = Box::new(DevicePools::new());
    let mut connection_manager = Box::new(server::ConnectionManager::<SESSIONS>::new());
    let mut session = Box::new(Session::<SESSIONS>::new(Media::Tcp, TransportRef::Unbound));
    let mut dispatcher = Dispatcher::new(
        &mut *pools,
        &mut *connection_manager,
        std::slice::from_mut(&mut *device),
    )
    .map_err(|e| anyhow!("dispatcher: {e:?}"))?;

    println!("meter {index}: connected, LDN={}", ldn_hex(index));

    loop {
        let (received, apdu_len) = match channel.read(session.rx_mut()).await {
            Ok(value) => value,
            Err(e) if tcp_channel::is_peer_closed(&e) => {
                println!("meter {index}: gateway closed the connection");
                break;
            }
            Err(e) => {
                // Includes the idle read timeout: the meter reconnects with jitter.
                eprintln!("meter {index}: read: {e:?}");
                break;
            }
        };
        session.set_rx_len(apdu_len);

        let send = match dispatcher.bind_and_process(&mut session, received) {
            Ok(send) => send,
            Err(e) => {
                eprintln!("meter {index}: request: {e:?}");
                break;
            }
        };
        session.clear_rx();

        if send {
            if let Err(e) = channel.write(session.tx()).await {
                eprintln!("meter {index}: write: {e:?}");
                break;
            }
        }
    }

    Ok(())
}

fn initial_backoff() -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    Duration::from_secs(u64::from(nanos % (INITIAL_BACKOFF_MAX_SECS as u32 + 1)))
}

fn double_backoff(current: Duration) -> Duration {
    let next = current.as_secs().saturating_mul(2).max(1);
    Duration::from_secs(next.min(MAX_BACKOFF_SECS))
}

/// Build a meter with the default catalog and a unique LDN.
///
/// The mutable slots are owned by this meter (leaked for the process lifetime,
/// which is fine for an example): slot 0 is the LDN, slots 2/3 are the default
/// LLS secrets of the reader/configurator associations.
fn make_device(index: u32) -> Device {
    let ldn_bytes = ldn_bytes(index);
    let ldn: &'static mut dyn Codec = Box::leak(Box::new(OctetStringSized::<16>::new(&ldn_bytes)));
    let reader_secret: &'static mut dyn Codec =
        Box::leak(Box::new(OctetString::<16>::new(b"ABCDEFGH")));
    let configurator_secret: &'static mut dyn Codec =
        Box::leak(Box::new(OctetString::<16>::new(b"ABCDEFGH")));
    let mutable: &'static mut [Option<&'static mut dyn Codec>] = Box::leak(Box::new([
        Some(ldn),
        None,
        Some(reader_secret),
        Some(configurator_secret),
    ]));

    LogicalDevice::with_capacity(&OBJECTS, &ATTRS, &METHODS, &CODECS, mutable, SERVER_SAP)
}

fn ldn_bytes(index: u32) -> [u8; 16] {
    let mut ldn = [0u8; 16];
    ldn[..MAN_ID.len()].copy_from_slice(&MAN_ID);
    ldn[12..].copy_from_slice(&index.to_be_bytes());
    ldn
}

fn ldn_hex(index: u32) -> String {
    let mut out = String::with_capacity(32);
    for byte in ldn_bytes(index) {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}
