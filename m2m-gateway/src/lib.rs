//! Transparent, lightweight M2M gateway for AMI/ASKUE systems.
//!
//! # What it does
//!
//! The gateway sits between a dispatch system (HES/ASKUE) and field metering
//! devices (electricity meters) and lets the HES talk to the meters **without
//! changing the HES**: the HES keeps opening plain TCP connections, as if it
//! were talking to each meter directly.
//!
//! The gateway exposes two TCP listeners:
//!
//! - a **meter listener** (e.g. `:4059`) where meters dial in through the WAN
//!   (a "reverse connection" that survives NAT). The gateway opens a short-lived
//!   `Public` (`0x10`) association to the meter's Management Logical Device,
//!   reads the LDN as its registry identity (falling back to SAP assignment only
//!   when the LDN is absent, to expand multi-LD meters), releases the
//!   association (`RLRQ` → `RLRE`), and assigns virtual WPDU `wPort`s from the
//!   reserved `0x0080..=0xFFFE` range. The link is held by an idle short-AA probe
//!   (`AARQ → AARE → RLRQ → RLRE`, sent after 15 min of silence, 3 attempts of
//!   120 s by default; HES traffic suppresses it and resets the timer). If no
//!   attempt is answered the link is closed so the meter can reconnect;
//! - a **HES listener** (e.g. `:10000`) where the dispatch system dials in. Each
//!   WPDU names a logical device by its virtual wPort in the destination field;
//!   the gateway forwards the APDU after rewriting only the two wPort fields.
//!
//! The listener a peer connected to defines its role, so no silence/`peek`
//! heuristic is needed.
//!
//! Because the gateway's Public AA is short-lived, `0x10` is free between
//! probes; a HES association using `Public` (`0x10`) is only serialized with an
//! in-flight probe (and any leftover AA is released with `RLRQ`/`RLRE`). After
//! the HES `RLRE` the gateway does not reopen its own Public AA — the next
//! liveness probe is again a short-lived cycle.
//!
//! One HES may poll many meters (mixing meters by virtual wPort, possibly over
//! one connection) and several HES connections may share one meter.
//!
//! # Standards basis for the reverse connection
//!
//! Green Book Ed.10, 10.3.6.7 "Allowing COSEM servers to establish the TCP
//! connection" explicitly allows the server to open the TCP connection when it
//! has no public IP (the client cannot reach it). The `TCP-CONNECT` primitives
//! belong to the TCP connection manager, not to the application layer, so the
//! AA is still opened by the client. Green Book 7.4.3.5.1 defines the TCP
//! roles: one peer performs an active `OPEN`, the other a passive
//! `OPEN`/`LISTEN`; both sides perform a passive opening at system
//! initialisation. The gateway is therefore the passive TCP side on the meter
//! listener and the DLMS client on the resulting connection.
//!
//! # Layout
//!
//! - [`config`] — listeners, timeouts, wPorts;
//! - [`registry`] — the persistent LDN → meter assignment table;
//! - [`persist`] — snapshot+journal and fixed-slot NVM backends;
//! - [`registration`] — the `Public` (`0x10`) discovery handshake (SAP
//!   assignment or LDN);
//! - [`translate`] — WPDU address rewriting for one proxied session;
//! - [`frame`] — COSEM Wrapper framing over TCP;
//! - `server::gateway_protocol` — Green Book Ed.10, 10.9.2 `0xE6`/`0xE7`
//!   prefix (feature `gb-gateway-protocol`);
//! - [`gateway`] — the tokio runtime (listeners + data plane);
//! - `dashboard` — embedded browser page and WebSocket snapshot endpoint.
//!
//! # Name
//!
//! The crate is called `m2m-gateway` (library `m2m_gateway`); the original
//! working name was "m2mGateway". Alternatives considered: `askue-gateway`,
//! `meter-gateway`, `wan-gateway`.
//!
//! # Scope
//!
//! This is the transparent data plane plus the registration handshake. Protocol
//! hardening that is deployment-specific (TLS/`mTLS` on the WAN side, per-meter
//! credentials, metrics) is intentionally left to the surrounding application.

pub mod config;
pub mod frame;
pub mod gateway;
pub mod management;
pub mod persist;
pub mod registration;
pub mod registry;
pub mod stats;
pub mod translate;
pub mod wport;

mod dashboard;

pub use config::{ConfigError, GatewayConfig, HesConfig, MeterConfig, RegistryBackend};
pub use gateway::run;
pub use registration::{register, DiscoverySource, LogicalDevice, Registration, RegistrationError};
pub use registry::{Ldn, MeterEntry, MeterRegistry, RegistryError};
pub use translate::SessionPorts;
