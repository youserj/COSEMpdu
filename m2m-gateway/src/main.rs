//! `m2m-gateway` binary: reads its configuration from the environment and runs
//! the gateway until the process is stopped.
//!
//! Environment variables:
//!
//! - `M2M_LISTEN_IP` — bind address for both listeners (default `0.0.0.0`);
//! - `M2M_METER_LISTEN_IP` — optional bind address override for the meter
//!   listener (e.g. the GSM/APN interface IP);
//! - `M2M_HES_LISTEN_IP` — optional bind address override for the HES listener
//!   (e.g. loopback or the LAN interface IP);
//! - `M2M_METER_PORT` — meter-facing TCP port, meters dial in (default `4059`);
//! - `M2M_HES_PORT` — HES-facing TCP port, the dispatch system dials in
//!   (default `10000`);
//! - `M2M_IO_TIMEOUT_MS` — response timeout for registration (default `120000`);
//! - `M2M_KEEPALIVE_TIMEOUT_MS` — response timeout for one keepalive probe
//!   (default `120000`);
//! - `M2M_KEEPALIVE_SECS` — keepalive interval on the open Public association
//!   (default `900`, i.e. 15 minutes);
//! - `M2M_KEEPALIVE_ATTEMPTS` — keepalive attempts per interval before the meter
//!   link is declared dead (default `3`);
//! - `M2M_MAX_LIVE_METERS` — maximum concurrent meter TCP connections
//!   (default `4096`);
//! - `M2M_MAX_HES_CONNECTIONS` — maximum concurrent HES TCP connections
//!   (default `64`);
//! - `M2M_MAX_SESSIONS_PER_METER` — maximum HES sessions proxied through one
//!   meter connection (default `8`);
//! - `M2M_SOCKET_BUFFER_BYTES` — requested `SO_RCVBUF`/`SO_SNDBUF` for accepted
//!   sockets (default `8192`);
//! - `M2M_REGISTRY_PATH` — base path for registry persistence (default
//!   `m2m-registry`);
//! - `M2M_REGISTRY_SLOTS` — fixed-slot count for the `nvm` backend (default
//!   `4096`);
//! - `M2M_CONFIG` — path to the `key=value` configuration file edited from the
//!   web dashboard (default `m2m-gateway.conf`);
//! - `M2M_DASHBOARD_IP` — dashboard bind address (default `127.0.0.1`);
//! - `M2M_DASHBOARD_PORT` — dashboard HTTP/WebSocket port (default `10001`;
//!   `none`/`0` disables the dashboard).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use m2m_gateway::{run, GatewayConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut config = GatewayConfig::default();
    config.config_path = Some(
        std::env::var("M2M_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("m2m-gateway.conf")),
    );
    if let Some(path) = config.config_path.clone() {
        if let Err(e) = config.apply_file(&path) {
            eprintln!("m2m-gateway: config {}: {e}", path.display());
        }
    }

    if let Ok(value) = std::env::var("M2M_LISTEN_IP") {
        let ip = value
            .parse()
            .with_context(|| format!("invalid M2M_LISTEN_IP: {value}"))?;
        config.meter.listen_ip = ip;
        config.hes.listen_ip = ip;
    }
    if let Ok(value) = std::env::var("M2M_METER_LISTEN_IP") {
        config.meter.listen_ip = value
            .parse()
            .with_context(|| format!("invalid M2M_METER_LISTEN_IP: {value}"))?;
    }
    if let Ok(value) = std::env::var("M2M_HES_LISTEN_IP") {
        config.hes.listen_ip = value
            .parse()
            .with_context(|| format!("invalid M2M_HES_LISTEN_IP: {value}"))?;
    }
    if let Ok(value) = std::env::var("M2M_METER_PORT") {
        config.meter.port = value.parse().context("invalid M2M_METER_PORT")?;
    }
    if let Ok(value) = std::env::var("M2M_HES_PORT") {
        config.hes.port = value.parse().context("invalid M2M_HES_PORT")?;
    }
    if let Ok(value) = std::env::var("M2M_IO_TIMEOUT_MS") {
        let timeout = Duration::from_millis(value.parse().context("invalid M2M_IO_TIMEOUT_MS")?);
        config.meter.io_timeout = timeout;
        config.hes.io_timeout = timeout;
    }
    if let Ok(value) = std::env::var("M2M_KEEPALIVE_TIMEOUT_MS") {
        config.meter.keepalive_timeout =
            Duration::from_millis(value.parse().context("invalid M2M_KEEPALIVE_TIMEOUT_MS")?);
    }
    if let Ok(value) = std::env::var("M2M_KEEPALIVE_SECS") {
        config.meter.keepalive_interval =
            Duration::from_secs(value.parse().context("invalid M2M_KEEPALIVE_SECS")?);
    }
    if let Ok(value) = std::env::var("M2M_KEEPALIVE_ATTEMPTS") {
        config.meter.keepalive_attempts =
            value.parse().context("invalid M2M_KEEPALIVE_ATTEMPTS")?;
    }
    if let Ok(value) = std::env::var("M2M_MAX_LIVE_METERS") {
        config.meter.max_live_meters = value.parse().context("invalid M2M_MAX_LIVE_METERS")?;
    }
    if let Ok(value) = std::env::var("M2M_MAX_HES_CONNECTIONS") {
        config.hes.max_hes_connections =
            value.parse().context("invalid M2M_MAX_HES_CONNECTIONS")?;
    }
    if let Ok(value) = std::env::var("M2M_MAX_SESSIONS_PER_METER") {
        config.meter.max_sessions_per_meter = value
            .parse()
            .context("invalid M2M_MAX_SESSIONS_PER_METER")?;
    }
    if let Ok(value) = std::env::var("M2M_SOCKET_BUFFER_BYTES") {
        let bytes = value.parse().context("invalid M2M_SOCKET_BUFFER_BYTES")?;
        config.meter.socket_buffer_bytes = bytes;
        config.hes.socket_buffer_bytes = bytes;
    }
    if let Ok(value) = std::env::var("M2M_REGISTRY_PATH") {
        config.registry_path = value.into();
    }
    if let Ok(value) = std::env::var("M2M_REGISTRY_SLOTS") {
        config.registry_slots = value.parse().context("invalid M2M_REGISTRY_SLOTS")?;
    }
    if let Ok(value) = std::env::var("M2M_DASHBOARD_IP") {
        config.dashboard_ip = value
            .parse()
            .with_context(|| format!("invalid M2M_DASHBOARD_IP: {value}"))?;
    }
    if let Ok(value) = std::env::var("M2M_DASHBOARD_PORT") {
        config.dashboard_port = if value.is_empty() || value == "none" {
            None
        } else {
            let port: u16 = value.parse().context("invalid M2M_DASHBOARD_PORT")?;
            if port == 0 {
                None
            } else {
                Some(port)
            }
        };
    }

    config.validate().context("invalid configuration")?;
    run(config).await.context("gateway stopped")?;
    Ok(())
}
