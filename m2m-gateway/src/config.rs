//! Gateway configuration.
//!
//! The gateway exposes **two** TCP listeners:
//!
//! - a **meter listener** (e.g. `0.0.0.0:4059`): meters dial it through the
//!   WAN (a "reverse connection" that survives NAT) and are registered by LDN;
//! - a **HES listener** (e.g. `0.0.0.0:10000`): the dispatch system connects
//!   here, addressing a meter by the virtual wPort in the WPDU.
//!
//! The role of a peer is therefore defined by the listener it arrived on — no
//! heuristic is needed.
//!
//! # TCP roles
//!
//! Green Book Ed.10, 10.3.6.7 allows the server to open the TCP connection when
//! it has no public IP; 7.4.3.5.1 defines the active/passive `OPEN` roles and
//! requires both sides to perform a passive opening at system initialisation.
//! The meter listener is therefore the gateway's passive TCP side; the DLMS
//! association on that connection is still opened by the gateway as a client.
//!
//! Blue Book 4.9.1 (TCP-UDP setup, class 41) and 4.9.2 (IPv4 setup, class 42)
//! describe the endpoint (`TCP-UDP_port`, `IP_address`, `inactivity_time_out`)
//! of a physical device, but they do not decide who opens the TCP connection;
//! that is Green Book behaviour, not a COSEM object.

use std::fmt;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::wport::VIRTUAL_WPORT_COUNT;

/// Persistence backend for the LDN → virtual wPort table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryBackend {
    /// PC/edge: snapshot file plus append-only journal.
    SnapshotJournal,
    /// Embedded: fixed-slot NVM with CRC and rotating slots.
    FixedSlot,
}

impl Default for RegistryBackend {
    fn default() -> Self {
        Self::SnapshotJournal
    }
}

/// Runtime configuration of the meter ("ПУ") listener.
///
/// All fields are `Copy`, so per-connection tasks can copy this config without
/// heap allocation.
#[derive(Debug, Clone, Copy)]
pub struct MeterConfig {
    /// Address the meter listener binds to.
    pub listen_ip: IpAddr,
    /// Meter-facing TCP port (meters dial in).
    pub port: u16,
    /// Per-read response timeout while registering (only responses are bounded;
    /// the listeners have no idle timeout).
    pub io_timeout: Duration,
    /// How long to wait for one keepalive probe response. This is separate from
    /// [`Self::io_timeout`] so communication delay can be tuned independently.
    pub keepalive_timeout: Duration,
    /// How often the gateway runs a short-lived Public AA probe
    /// (`AARQ → AARE → RLRQ → RLRE`) during idle time to hold the meter
    /// connection through NAT/WAN.
    pub keepalive_interval: Duration,
    /// How many keepalive attempts (each waiting [`Self::keepalive_timeout`])
    /// are made before the meter connection is declared dead and closed.
    pub keepalive_attempts: u8,
    /// Maximum APDU size accepted from a meter. Defaults to
    /// [`crate::frame::MAX_APDU_LEN`] (2048).
    pub max_apdu: usize,
    /// Requested `SO_RCVBUF`/`SO_SNDBUF` size for accepted meter sockets.
    pub socket_buffer_bytes: usize,
    /// Maximum number of concurrent meter TCP connections. Each connection
    /// holds one registration task and, after registration, its reader/writer/
    /// keepalive tasks.
    pub max_live_meters: usize,
    /// Maximum number of concurrent HES sessions proxied through one meter
    /// connection.
    pub max_sessions_per_meter: usize,
}

impl Default for MeterConfig {
    fn default() -> Self {
        Self {
            listen_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 4059,
            io_timeout: Duration::from_secs(120),
            keepalive_timeout: Duration::from_secs(120),
            keepalive_interval: Duration::from_secs(15 * 60),
            keepalive_attempts: 3,
            max_apdu: crate::frame::MAX_APDU_LEN,
            socket_buffer_bytes: 8 * 1024,
            max_live_meters: 4096,
            max_sessions_per_meter: 8,
        }
    }
}

/// Runtime configuration of the HES listener.
///
/// All fields are `Copy`, so per-connection tasks can copy this config without
/// heap allocation.
#[derive(Debug, Clone, Copy)]
pub struct HesConfig {
    /// Address the HES listener binds to.
    pub listen_ip: IpAddr,
    /// HES-facing TCP port (the dispatch system dials in).
    pub port: u16,
    /// Per-read / proxy response timeout (association release waits, HES first
    /// WPDU timeout).
    pub io_timeout: Duration,
    /// Requested `SO_RCVBUF`/`SO_SNDBUF` size for accepted HES sockets.
    pub socket_buffer_bytes: usize,
    /// Maximum number of concurrent HES TCP connections.
    pub max_hes_connections: usize,
}

impl Default for HesConfig {
    fn default() -> Self {
        Self {
            listen_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 10000,
            io_timeout: Duration::from_secs(120),
            socket_buffer_bytes: 8 * 1024,
            max_hes_connections: 64,
        }
    }
}

/// Runtime configuration of the gateway.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Meter ("ПУ") listener configuration.
    pub meter: MeterConfig,
    /// HES listener configuration.
    pub hes: HesConfig,
    /// Persistence backend for the LDN → virtual wPort table.
    pub registry_backend: RegistryBackend,
    /// Base path for registry persistence files.
    pub registry_path: PathBuf,
    /// Number of fixed slots for [`RegistryBackend::FixedSlot`].
    pub registry_slots: usize,
    /// Optional path of the `key=value` configuration file edited from the web
    /// dashboard. `None` disables saving gateway settings.
    pub config_path: Option<PathBuf>,
    /// Address the browser dashboard binds to. Loopback by default so the meter
    /// table is not exposed on the WAN interface.
    pub dashboard_ip: IpAddr,
    /// Optional TCP port for the browser dashboard (HTTP page + WebSocket).
    /// `None` disables the dashboard.
    pub dashboard_port: Option<u16>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            meter: MeterConfig::default(),
            hes: HesConfig::default(),
            registry_backend: RegistryBackend::default(),
            registry_path: PathBuf::from("m2m-registry"),
            registry_slots: 4096,
            config_path: None,
            dashboard_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            dashboard_port: Some(10001),
        }
    }
}

/// Configuration validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    SamePorts(u16),
    InvalidMaxApdu(usize),
    InvalidSocketBuffer(usize),
    InvalidRegistrySlots(usize),
    InvalidDashboardPort,
    DashboardPortConflict(u16),
    InvalidMaxLiveMeters(usize),
    InvalidMaxHesConnections(usize),
    InvalidMaxSessionsPerMeter(usize),
    ZeroKeepalive,
    ZeroKeepaliveTimeout,
    ZeroKeepaliveAttempts,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::SamePorts(p) => {
                write!(f, "meter and HES listeners share port {p}")
            }
            ConfigError::InvalidMaxApdu(n) => write!(f, "max APDU {n} is out of range"),
            ConfigError::InvalidSocketBuffer(n) => {
                write!(f, "socket buffer {n} must be greater than zero")
            }
            ConfigError::InvalidRegistrySlots(n) => {
                write!(f, "registry slots {n} must be greater than zero")
            }
            ConfigError::InvalidDashboardPort => {
                write!(f, "dashboard port must be non-zero (use None to disable)")
            }
            ConfigError::DashboardPortConflict(p) => {
                write!(f, "dashboard port {p} conflicts with a listener port")
            }
            ConfigError::InvalidMaxLiveMeters(n) => {
                write!(f, "max live meters {n} must be 1..={VIRTUAL_WPORT_COUNT}")
            }
            ConfigError::InvalidMaxHesConnections(n) => {
                write!(f, "max HES connections {n} must be at least 1")
            }
            ConfigError::InvalidMaxSessionsPerMeter(n) => {
                write!(
                    f,
                    "max sessions per meter {n} must be 1..={}",
                    VIRTUAL_WPORT_COUNT - 1
                )
            }
            ConfigError::ZeroKeepalive => write!(f, "keepalive interval must be non-zero"),
            ConfigError::ZeroKeepaliveTimeout => {
                write!(f, "keepalive timeout must be non-zero")
            }
            ConfigError::ZeroKeepaliveAttempts => {
                write!(f, "keepalive attempts must be at least 1")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl GatewayConfig {
    /// Apply the `listen_ip` / port settings from a `key=value` file.
    ///
    /// `listen_ip` sets the default bind address for both listeners; the
    /// optional `meter_listen_ip` / `hes_listen_ip` keys override it for the
    /// corresponding listener (so HES and meter interfaces can be separated).
    /// Unknown keys and comments are ignored; a missing file is not an error.
    pub fn apply_file(&mut self, path: &Path) -> io::Result<()> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };

        let mut listen_ip: Option<IpAddr> = None;
        let mut meter_listen_ip: Option<IpAddr> = None;
        let mut hes_listen_ip: Option<IpAddr> = None;
        let mut meter_port = self.meter.port;
        let mut hes_port = self.hes.port;
        let mut dashboard_ip = self.dashboard_ip;
        let mut dashboard_port = self.dashboard_port;

        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "listen_ip" => {
                    listen_ip = Some(value.parse().map_err(|_| invalid_line(index, key, value))?);
                }
                "meter_listen_ip" => {
                    meter_listen_ip =
                        Some(value.parse().map_err(|_| invalid_line(index, key, value))?);
                }
                "hes_listen_ip" => {
                    hes_listen_ip =
                        Some(value.parse().map_err(|_| invalid_line(index, key, value))?);
                }
                "meter_port" => {
                    meter_port = value.parse().map_err(|_| invalid_line(index, key, value))?;
                }
                "hes_port" => {
                    hes_port = value.parse().map_err(|_| invalid_line(index, key, value))?;
                }
                "dashboard_ip" => {
                    dashboard_ip = value.parse().map_err(|_| invalid_line(index, key, value))?;
                }
                "dashboard_port" => {
                    if value.is_empty() {
                        dashboard_port = None;
                    } else {
                        let port: u16 =
                            value.parse().map_err(|_| invalid_line(index, key, value))?;
                        dashboard_port = if port == 0 { None } else { Some(port) };
                    }
                }
                _ => {}
            }
        }

        let mut candidate = self.clone();
        candidate.meter.listen_ip = meter_listen_ip
            .or(listen_ip)
            .unwrap_or(self.meter.listen_ip);
        candidate.hes.listen_ip = hes_listen_ip.or(listen_ip).unwrap_or(self.hes.listen_ip);
        candidate.meter.port = meter_port;
        candidate.hes.port = hes_port;
        candidate.dashboard_ip = dashboard_ip;
        candidate.dashboard_port = dashboard_port;
        *self = candidate;
        Ok(())
    }

    /// Write the port settings to a `key=value` file atomically.
    pub fn write_ports(&self, path: &Path) -> io::Result<()> {
        let mut out = String::from("# m2m-gateway configuration\n");
        out.push_str(&format!("meter_listen_ip={}\n", self.meter.listen_ip));
        out.push_str(&format!("hes_listen_ip={}\n", self.hes.listen_ip));
        out.push_str(&format!("meter_port={}\n", self.meter.port));
        out.push_str(&format!("hes_port={}\n", self.hes.port));
        out.push_str(&format!("dashboard_ip={}\n", self.dashboard_ip));
        match self.dashboard_port {
            Some(port) => out.push_str(&format!("dashboard_port={port}\n")),
            None => out.push_str("dashboard_port=\n"),
        }

        let mut temp = path.as_os_str().to_os_string();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        fs::write(&temp, out)?;
        match fs::rename(&temp, path) {
            Ok(()) => Ok(()),
            Err(_) if path.exists() => {
                fs::remove_file(path)?;
                fs::rename(&temp, path)
            }
            Err(e) => Err(e),
        }
    }

    /// Validate the configuration before binding any listener.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.meter.port == self.hes.port {
            return Err(ConfigError::SamePorts(self.meter.port));
        }
        if self.meter.max_apdu == 0 || self.meter.max_apdu > crate::frame::MAX_APDU_LEN {
            return Err(ConfigError::InvalidMaxApdu(self.meter.max_apdu));
        }
        if self.meter.socket_buffer_bytes == 0 {
            return Err(ConfigError::InvalidSocketBuffer(
                self.meter.socket_buffer_bytes,
            ));
        }
        if self.hes.socket_buffer_bytes == 0 {
            return Err(ConfigError::InvalidSocketBuffer(
                self.hes.socket_buffer_bytes,
            ));
        }
        if self.registry_slots == 0 {
            return Err(ConfigError::InvalidRegistrySlots(self.registry_slots));
        }
        if let Some(port) = self.dashboard_port {
            if port == 0 {
                return Err(ConfigError::InvalidDashboardPort);
            }
            if port == self.meter.port || port == self.hes.port {
                return Err(ConfigError::DashboardPortConflict(port));
            }
        }
        if self.meter.max_live_meters == 0
            || self.meter.max_live_meters > VIRTUAL_WPORT_COUNT as usize
        {
            return Err(ConfigError::InvalidMaxLiveMeters(
                self.meter.max_live_meters,
            ));
        }
        if self.hes.max_hes_connections == 0 {
            return Err(ConfigError::InvalidMaxHesConnections(
                self.hes.max_hes_connections,
            ));
        }
        if self.meter.max_sessions_per_meter == 0
            || self.meter.max_sessions_per_meter > VIRTUAL_WPORT_COUNT as usize - 1
        {
            return Err(ConfigError::InvalidMaxSessionsPerMeter(
                self.meter.max_sessions_per_meter,
            ));
        }
        if self.meter.keepalive_interval.is_zero() {
            return Err(ConfigError::ZeroKeepalive);
        }
        if self.meter.keepalive_timeout.is_zero() {
            return Err(ConfigError::ZeroKeepaliveTimeout);
        }
        if self.meter.keepalive_attempts == 0 {
            return Err(ConfigError::ZeroKeepaliveAttempts);
        }
        Ok(())
    }
}

fn invalid_line(index: usize, key: &str, value: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("line {}: invalid {key}={value}", index + 1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("m2m-config-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn default_config_is_valid() {
        assert_eq!(GatewayConfig::default().validate(), Ok(()));
    }

    #[test]
    fn validates_fields() {
        let mut config = GatewayConfig::default();
        config.hes.port = config.meter.port;
        assert_eq!(
            config.validate(),
            Err(ConfigError::SamePorts(config.meter.port))
        );

        let mut config = GatewayConfig::default();
        config.meter.keepalive_interval = Duration::ZERO;
        assert_eq!(config.validate(), Err(ConfigError::ZeroKeepalive));

        let mut config = GatewayConfig::default();
        config.meter.keepalive_timeout = Duration::ZERO;
        assert_eq!(config.validate(), Err(ConfigError::ZeroKeepaliveTimeout));
    }

    #[test]
    fn validates_limits() {
        let mut config = GatewayConfig::default();
        config.meter.max_live_meters = 0;
        assert_eq!(config.validate(), Err(ConfigError::InvalidMaxLiveMeters(0)));

        let mut config = GatewayConfig::default();
        config.meter.max_live_meters = VIRTUAL_WPORT_COUNT as usize + 1;
        assert_eq!(
            config.validate(),
            Err(ConfigError::InvalidMaxLiveMeters(
                VIRTUAL_WPORT_COUNT as usize + 1
            ))
        );

        let mut config = GatewayConfig::default();
        config.hes.max_hes_connections = 0;
        assert_eq!(
            config.validate(),
            Err(ConfigError::InvalidMaxHesConnections(0))
        );

        let mut config = GatewayConfig::default();
        config.meter.max_sessions_per_meter = 0;
        assert_eq!(
            config.validate(),
            Err(ConfigError::InvalidMaxSessionsPerMeter(0))
        );

        let mut config = GatewayConfig::default();
        config.meter.socket_buffer_bytes = 0;
        assert_eq!(config.validate(), Err(ConfigError::InvalidSocketBuffer(0)));

        let mut config = GatewayConfig::default();
        config.registry_slots = 0;
        assert_eq!(config.validate(), Err(ConfigError::InvalidRegistrySlots(0)));
    }

    #[test]
    fn validates_dashboard_port() {
        let mut config = GatewayConfig::default();
        config.dashboard_port = Some(config.hes.port);
        assert_eq!(
            config.validate(),
            Err(ConfigError::DashboardPortConflict(config.hes.port))
        );

        let mut config = GatewayConfig::default();
        config.dashboard_port = Some(0);
        assert_eq!(config.validate(), Err(ConfigError::InvalidDashboardPort));

        let mut config = GatewayConfig::default();
        config.dashboard_port = None;
        assert_eq!(config.validate(), Ok(()));
    }

    #[test]
    fn config_file_roundtrip() {
        let path = temp_path("gateway.conf");
        let mut config = GatewayConfig::default();
        config.meter.listen_ip = "127.0.0.1".parse().unwrap();
        config.hes.listen_ip = "0.0.0.0".parse().unwrap();
        config.meter.port = 14059;
        config.hes.port = 14000;
        config.dashboard_ip = "127.0.0.1".parse().unwrap();
        config.dashboard_port = Some(11001);
        config.write_ports(&path).unwrap();

        let mut loaded = GatewayConfig::default();
        loaded.apply_file(&path).unwrap();
        assert_eq!(loaded.meter.listen_ip, config.meter.listen_ip);
        assert_eq!(loaded.hes.listen_ip, config.hes.listen_ip);
        assert_ne!(loaded.meter.listen_ip, loaded.hes.listen_ip);
        assert_eq!(loaded.meter.port, 14059);
        assert_eq!(loaded.hes.port, 14000);
        assert_eq!(loaded.dashboard_ip, config.dashboard_ip);
        assert_eq!(loaded.dashboard_port, Some(11001));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn listen_ip_is_common_default_and_specific_overrides_win() {
        let path = temp_path("gateway.conf");
        std::fs::write(&path, "listen_ip=0.0.0.0\nmeter_listen_ip=127.0.0.1\n").unwrap();
        let mut config = GatewayConfig::default();
        config.apply_file(&path).unwrap();
        assert_eq!(
            config.meter.listen_ip,
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(config.hes.listen_ip, "0.0.0.0".parse::<IpAddr>().unwrap());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn config_file_allows_disabled_dashboard_and_ignores_unknown_keys() {
        let path = temp_path("gateway.conf");
        std::fs::write(
            &path,
            "# comment\nmeter_port=1234\nunknown=value\ndashboard_port=\n",
        )
        .unwrap();

        let mut config = GatewayConfig::default();
        config.apply_file(&path).unwrap();
        assert_eq!(config.meter.port, 1234);
        assert_eq!(config.dashboard_port, None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn missing_config_file_is_ok() {
        let path = temp_path("missing.conf");
        let mut config = GatewayConfig::default();
        assert!(config.apply_file(&path).is_ok());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn invalid_config_line_is_rejected() {
        let path = temp_path("gateway.conf");
        std::fs::write(&path, "meter_port=not-a-port\n").unwrap();
        let mut config = GatewayConfig::default();
        assert!(config.apply_file(&path).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
