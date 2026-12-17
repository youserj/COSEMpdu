//! Browser dashboard: one HTTP page plus a request-driven WebSocket snapshot.
//!
//! The listener serves three routes:
//!
//! - `GET /`        — the embedded [`INDEX_HTML`] page;
//! - `GET /healthz` — a plain `ok`;
//! - `GET /ws`      — a WebSocket that answers client commands:
//!   - `settings` — current gateway ports and configuration-file path;
//!   - `config?...` — validate and persist port settings;
//!   - `delete?ldn=<hex>` — remove an LDN from the registry (force-disconnects
//!     a live meter with `RLRQ`);
//!   - `snapshot?...` — filtered/sorted/paginated meter rows.
//!
//! All state is read from the live gateway structures; besides the
//! configuration file the dashboard can persist registry deletions.

use std::cmp::Ordering;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

use crate::config::GatewayConfig;
use crate::gateway::{
    collect_dashboard_rows, delete_meter, DashboardRow, DeletedMeter, LiveMeters,
    RegistryPersistence, StatsPersistence,
};
use crate::registry::{Ldn, MeterRegistry};

const INDEX_HTML: &str = include_str!("dashboard.html");
/// Upper bound for the HTTP request head we are willing to buffer.
const MAX_HTTP_HEAD: usize = 8 * 1024;
/// A slow local client must not hold a dashboard task forever.
const HTTP_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Default page size used when a client does not send `limit`.
const DEFAULT_LIMIT: usize = 20;

/// Shared handles used to build a dashboard snapshot and persist settings.
#[derive(Clone)]
pub(crate) struct DashboardState {
    registry: Arc<Mutex<MeterRegistry>>,
    live: LiveMeters,
    stats: StatsPersistence,
    store: RegistryPersistence,
    config: GatewayConfig,
    config_write: Arc<Mutex<()>>,
}

impl DashboardState {
    pub(crate) fn new(
        registry: Arc<Mutex<MeterRegistry>>,
        live: LiveMeters,
        stats: StatsPersistence,
        store: RegistryPersistence,
        config: GatewayConfig,
    ) -> Self {
        Self {
            registry,
            live,
            stats,
            store,
            config,
            config_write: Arc::new(Mutex::new(())),
        }
    }

    fn rows(&self) -> Vec<DashboardRow> {
        collect_dashboard_rows(&self.registry, &self.live, &self.stats)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateFilter {
    All,
    Connected,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortKey {
    State,
    Ldn,
    VirtualWport,
    Ip,
    Traffic,
    Connects,
}

/// One `snapshot?...` request.
struct SnapshotQuery {
    limit: usize,
    offset: usize,
    state: StateFilter,
    ldn: Option<String>,
    wport: Option<String>,
    ip: Option<String>,
    rx_min: Option<u64>,
    sort: SortKey,
    direction: i8,
}

impl Default for SnapshotQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_LIMIT,
            offset: 0,
            state: StateFilter::All,
            ldn: None,
            wport: None,
            ip: None,
            rx_min: None,
            sort: SortKey::Ldn,
            direction: 1,
        }
    }
}

impl SnapshotQuery {
    fn from_text(text: &str) -> Self {
        let mut query = Self::default();
        let Some(rest) = text.strip_prefix("snapshot") else {
            return query;
        };
        let Some(params) = rest.strip_prefix('?') else {
            return query;
        };
        for pair in params.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            let value = percent_decode(value);
            match key {
                "limit" => {
                    if let Ok(limit) = value.parse::<usize>() {
                        query.limit = limit.clamp(1, 1000);
                    }
                }
                "offset" => {
                    if let Ok(offset) = value.parse::<usize>() {
                        query.offset = offset;
                    }
                }
                "state" => {
                    query.state = match value.as_str() {
                        "connected" => StateFilter::Connected,
                        "disconnected" => StateFilter::Disconnected,
                        _ => StateFilter::All,
                    };
                }
                "ldn" => {
                    let value = value.trim().to_string();
                    query.ldn = (!value.is_empty()).then_some(value);
                }
                "wport" => {
                    let value = value
                        .trim()
                        .trim_start_matches("0x")
                        .trim_start_matches("0X")
                        .to_ascii_uppercase();
                    query.wport = (!value.is_empty()).then_some(value);
                }
                "ip" => {
                    let value = value.trim().to_string();
                    query.ip = (!value.is_empty()).then_some(value);
                }
                "rx" => {
                    if let Ok(min) = value.trim().parse::<u64>() {
                        query.rx_min = Some(min);
                    }
                }
                "sort" => {
                    query.sort = match value.as_str() {
                        "state" => SortKey::State,
                        "virtual_wport" | "wport" => SortKey::VirtualWport,
                        "ip" => SortKey::Ip,
                        "traffic" | "rx" => SortKey::Traffic,
                        "connects_24h" | "connects" => SortKey::Connects,
                        _ => SortKey::Ldn,
                    };
                }
                "dir" => {
                    query.direction = if value.eq_ignore_ascii_case("desc") {
                        -1
                    } else {
                        1
                    };
                }
                _ => {}
            }
        }
        query
    }
}

/// Bind the dashboard listener and serve until it fails.
pub(crate) async fn run(ip: IpAddr, port: u16, state: DashboardState) -> io::Result<()> {
    let listener = TcpListener::bind((ip, port)).await?;
    eprintln!("m2m-gateway: dashboard on {ip}:{port}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, state).await {
                eprintln!("m2m-gateway: dashboard {peer}: {e}");
            }
        });
    }
}

async fn handle(mut stream: TcpStream, state: DashboardState) -> io::Result<()> {
    let head = timeout(HTTP_HEAD_TIMEOUT, read_http_head(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP head timeout"))??;
    let request = HttpHead::parse(&head)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP request"))?;

    if request.is_websocket {
        if request.path != "/ws" {
            return write_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
            )
            .await;
        }
        let upgrade = PrefixedStream::new(head, stream);
        let ws = accept_hdr_async(upgrade, |_request: &Request, response: Response| {
            Ok(response)
        })
        .await
        .map_err(ws_error)?;
        serve_websocket(ws, state).await
    } else {
        let (status, content_type, body): (&str, &str, &[u8]) =
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/") | ("GET", "/index.html") => {
                    ("200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes())
                }
                ("GET", "/healthz") => ("200 OK", "text/plain; charset=utf-8", b"ok\n"),
                _ => ("404 Not Found", "text/plain; charset=utf-8", b"not found\n"),
            };
        write_response(&mut stream, status, content_type, body).await
    }
}

async fn serve_websocket<S>(
    mut ws: tokio_tungstenite::WebSocketStream<S>,
    state: DashboardState,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(message) = ws.next().await {
        match message.map_err(ws_error)? {
            Message::Text(text) => {
                let text = text.as_str().trim();
                if text.is_empty() {
                    continue;
                }
                if text == "settings" {
                    send_text(&mut ws, settings_json(&state)).await?;
                } else if text.starts_with("config") {
                    send_text(&mut ws, handle_config(&state, text)).await?;
                } else if text.starts_with("delete") {
                    send_text(&mut ws, handle_delete(&state, text).await).await?;
                } else {
                    let query = SnapshotQuery::from_text(text);
                    send_snapshot(&mut ws, &state, &query).await?;
                }
            }
            Message::Binary(_) => {
                send_snapshot(&mut ws, &state, &SnapshotQuery::default()).await?;
            }
            Message::Ping(payload) => {
                ws.send(Message::Pong(payload)).await.map_err(ws_error)?;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    Ok(())
}

async fn send_text<S>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    text: String,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ws.send(Message::Text(text.into())).await.map_err(ws_error)
}

async fn send_snapshot<S>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    state: &DashboardState,
    query: &SnapshotQuery,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_text(ws, snapshot_json(state, query)).await
}

fn snapshot_json(state: &DashboardState, query: &SnapshotQuery) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let (total, page) = apply_query(state.rows(), query);
    rows_json(&page, ts, total, query.offset, query.limit)
}

fn apply_query(rows: Vec<DashboardRow>, query: &SnapshotQuery) -> (usize, Vec<DashboardRow>) {
    let mut rows: Vec<DashboardRow> = rows
        .into_iter()
        .filter(|row| match query.state {
            StateFilter::All => true,
            StateFilter::Connected => row.connected,
            StateFilter::Disconnected => !row.connected,
        })
        .filter(|row| match &query.ldn {
            Some(needle) => {
                let needle = needle.to_ascii_uppercase();
                identifier_matches(&ldn_hex(&row.ldn), needle.as_str())
                    || ascii_ldn(row.ldn.as_slice())
                        .map(|text| identifier_matches(&text.to_ascii_uppercase(), needle.as_str()))
                        .unwrap_or(false)
            }
            None => true,
        })
        .filter(|row| match &query.wport {
            Some(needle) => identifier_matches(&format!("{:04X}", row.virtual_wport), needle),
            None => true,
        })
        .filter(|row| match &query.ip {
            Some(needle) => row
                .ip
                .map(|ip| ip.to_string().contains(needle.as_str()))
                .unwrap_or(false),
            None => true,
        })
        .filter(|row| query.rx_min.map(|min| row.rx_bytes >= min).unwrap_or(true))
        .collect();

    let total = rows.len();
    let key = query.sort;
    let direction = query.direction;
    rows.sort_by(|a, b| {
        let order = compare(a, b, key);
        let order = if order == Ordering::Equal {
            a.ldn.as_slice().cmp(b.ldn.as_slice())
        } else {
            order
        };
        if direction < 0 {
            order.reverse()
        } else {
            order
        }
    });

    let start = query.offset.min(total);
    let end = (start + query.limit).min(total);
    (total, rows[start..end].to_vec())
}

fn identifier_matches(value: &str, needle: &str) -> bool {
    value == needle || value.starts_with(needle) || value.ends_with(needle)
}

fn compare(a: &DashboardRow, b: &DashboardRow, key: SortKey) -> Ordering {
    match key {
        SortKey::State => a.connected.cmp(&b.connected),
        SortKey::Ldn => a.ldn.as_slice().cmp(b.ldn.as_slice()),
        SortKey::VirtualWport => a.virtual_wport.cmp(&b.virtual_wport),
        SortKey::Ip => a.ip.cmp(&b.ip),
        SortKey::Traffic => (a.rx_bytes + a.tx_bytes).cmp(&(b.rx_bytes + b.tx_bytes)),
        SortKey::Connects => a.connects_24h.cmp(&b.connects_24h),
    }
}

fn rows_json(rows: &[DashboardRow], ts: u64, total: usize, offset: usize, limit: usize) -> String {
    let shown = rows.len();
    let pages = if limit == 0 { 0 } else { total.div_ceil(limit) };
    let has_prev = offset > 0;
    let has_next = offset.saturating_add(shown) < total;

    let mut out = String::with_capacity(160 + rows.len() * 200);
    out.push_str("{\"type\":\"snapshot\",\"ts\":");
    out.push_str(&ts.to_string());
    out.push_str(",\"total\":");
    out.push_str(&total.to_string());
    out.push_str(",\"offset\":");
    out.push_str(&offset.to_string());
    out.push_str(",\"limit\":");
    out.push_str(&limit.to_string());
    out.push_str(",\"pages\":");
    out.push_str(&pages.to_string());
    out.push_str(",\"has_prev\":");
    out.push_str(if has_prev { "true" } else { "false" });
    out.push_str(",\"has_next\":");
    out.push_str(if has_next { "true" } else { "false" });
    out.push_str(",\"page_info\":\"");
    if shown == 0 {
        out.push_str("0 of ");
        out.push_str(&total.to_string());
    } else {
        out.push_str(&(offset + 1).to_string());
        out.push('–');
        out.push_str(&(offset + shown).to_string());
        out.push_str(" of ");
        out.push_str(&total.to_string());
    }
    out.push('"');
    out.push_str(",\"meters\":[");
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str("{\"ldn\":\"");
        push_hex(&mut out, row.ldn.as_slice());
        out.push_str("\",\"ldn_display\":");
        push_json_string(&mut out, &ldn_display(&row.ldn));
        out.push_str(",\"connected\":");
        out.push_str(if row.connected { "true" } else { "false" });
        out.push_str(",\"state\":\"");
        out.push_str(if row.connected {
            "connected"
        } else {
            "disconnected"
        });
        out.push_str("\",\"row_class\":\"");
        out.push_str(if row.connected { "on" } else { "off" });
        out.push_str("\",\"virtual_wport\":");
        out.push_str(&row.virtual_wport.to_string());
        out.push_str(",\"virtual_wport_hex\":\"");
        out.push_str(&format!("0x{:04X}", row.virtual_wport));
        out.push_str("\",\"ip\":");
        match row.ip {
            Some(ip) => {
                out.push('"');
                out.push_str(&ip.to_string());
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"ip_display\":\"");
        match row.ip {
            Some(ip) => out.push_str(&ip.to_string()),
            None => out.push('—'),
        }
        out.push('"');
        out.push_str(",\"rx_bytes\":");
        out.push_str(&row.rx_bytes.to_string());
        out.push_str(",\"tx_bytes\":");
        out.push_str(&row.tx_bytes.to_string());
        out.push_str(",\"traffic\":\"");
        out.push_str(&format_thousands(row.rx_bytes));
        out.push_str(" / ");
        out.push_str(&format_thousands(row.tx_bytes));
        out.push('"');
        out.push_str(",\"connects_24h\":");
        out.push_str(&row.connects_24h.to_string());
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn settings_json(state: &DashboardState) -> String {
    let config = &state.config;
    let mut out = String::from("{\"type\":\"settings\",\"meter_listen_ip\":");
    push_json_string(&mut out, &config.meter.listen_ip.to_string());
    out.push_str(",\"hes_listen_ip\":");
    push_json_string(&mut out, &config.hes.listen_ip.to_string());
    out.push_str(",\"meter_port\":");
    out.push_str(&config.meter.port.to_string());
    out.push_str(",\"hes_port\":");
    out.push_str(&config.hes.port.to_string());
    out.push_str(",\"dashboard_ip\":");
    push_json_string(&mut out, &config.dashboard_ip.to_string());
    out.push_str(",\"dashboard_port\":");
    match config.dashboard_port {
        Some(port) => out.push_str(&port.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(",\"config_path\":");
    match &config.config_path {
        Some(path) => push_json_string(&mut out, &path.display().to_string()),
        None => out.push_str("null"),
    }
    out.push('}');
    out
}

fn handle_config(state: &DashboardState, text: &str) -> String {
    let Some(params) = query_params(text) else {
        return config_error("missing configuration parameters");
    };
    let Some(path) = &state.config.config_path else {
        return config_error("configuration file is disabled");
    };

    let mut config = state.config.clone();
    for (key, value) in params {
        match key {
            "listen_ip" => match value.parse::<IpAddr>() {
                Ok(ip) => {
                    config.meter.listen_ip = ip;
                    config.hes.listen_ip = ip;
                }
                Err(_) => return config_error("invalid listen_ip"),
            },
            "meter_listen_ip" => match value.parse::<IpAddr>() {
                Ok(ip) => config.meter.listen_ip = ip,
                Err(_) => return config_error("invalid meter_listen_ip"),
            },
            "hes_listen_ip" => match value.parse::<IpAddr>() {
                Ok(ip) => config.hes.listen_ip = ip,
                Err(_) => return config_error("invalid hes_listen_ip"),
            },
            "meter_port" => match value.parse() {
                Ok(port) => config.meter.port = port,
                Err(_) => return config_error("invalid meter_port"),
            },
            "hes_port" => match value.parse() {
                Ok(port) => config.hes.port = port,
                Err(_) => return config_error("invalid hes_port"),
            },
            "dashboard_ip" => match value.parse() {
                Ok(ip) => config.dashboard_ip = ip,
                Err(_) => return config_error("invalid dashboard_ip"),
            },
            "dashboard_port" => {
                if value.is_empty() {
                    config.dashboard_port = None;
                } else {
                    match value.parse::<u16>() {
                        Ok(0) => config.dashboard_port = None,
                        Ok(port) => config.dashboard_port = Some(port),
                        Err(_) => return config_error("invalid dashboard_port"),
                    }
                }
            }
            _ => {}
        }
    }

    if let Err(e) = config.validate() {
        return config_error(&e.to_string());
    }
    let _guard = state.config_write.lock().unwrap();
    match config.write_ports(path) {
        Ok(()) => config_ok("saved; restart the gateway to apply"),
        Err(e) => config_error(&format!("write {}: {e}", path.display())),
    }
}

fn config_ok(message: &str) -> String {
    let mut out = String::from("{\"type\":\"config\",\"ok\":true,\"message\":");
    push_json_string(&mut out, message);
    out.push('}');
    out
}

fn config_error(message: &str) -> String {
    let mut out = String::from("{\"type\":\"config\",\"ok\":false,\"error\":");
    push_json_string(&mut out, message);
    out.push('}');
    out
}

async fn handle_delete(state: &DashboardState, text: &str) -> String {
    let Some(params) = query_params(text) else {
        return delete_error("missing ldn");
    };
    let mut ldn_text = None;
    for (key, value) in params {
        if key == "ldn" {
            ldn_text = Some(value);
        }
    }
    let Some(ldn_text) = ldn_text else {
        return delete_error("missing ldn");
    };
    let Some(ldn) = parse_ldn_hex(&ldn_text) else {
        return delete_error("invalid ldn (expected hex)");
    };

    match delete_meter(
        ldn,
        &state.registry,
        &state.live,
        &state.store,
        &state.stats,
    )
    .await
    {
        Ok(result) => delete_ok(&result),
        Err(e) => delete_error(&e.to_string()),
    }
}

fn delete_ok(result: &DeletedMeter) -> String {
    let mut out = String::from("{\"type\":\"delete\",\"ok\":true,\"ldn\":\"");
    push_hex(&mut out, result.ldn.as_slice());
    out.push_str("\",\"virtual_wport\":");
    out.push_str(&result.virtual_wport.to_string());
    out.push_str(",\"disconnected\":");
    out.push_str(if result.disconnected { "true" } else { "false" });
    out.push_str(",\"rlrq_sent\":");
    out.push_str(if result.rlrq_sent { "true" } else { "false" });
    out.push('}');
    out
}

fn delete_error(message: &str) -> String {
    let mut out = String::from("{\"type\":\"delete\",\"ok\":false,\"error\":");
    push_json_string(&mut out, message);
    out.push('}');
    out
}

fn parse_ldn_hex(value: &str) -> Option<Ldn> {
    let text = value.trim();
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 || bytes.len() / 2 > 16 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ldn::try_new(&out).ok()
}

fn query_params(text: &str) -> Option<Vec<(&str, String)>> {
    let (_, rest) = text.split_once('?')?;
    let mut params = Vec::new();
    for pair in rest.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        params.push((key, percent_decode(value)));
    }
    Some(params)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) =
                    (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
                {
                    out.push((hi << 4) | lo);
                    index += 3;
                    continue;
                }
                out.push(b'%');
                index += 1;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn ldn_hex(ldn: &Ldn) -> String {
    let mut out = String::with_capacity(ldn.as_slice().len() * 2);
    push_hex(&mut out, ldn.as_slice());
    out
}

/// Printable ASCII LDN (zero/space-padded) or `None` when hex should be shown.
/// The 4-byte minimum avoids treating short binary prefixes such as `KPZ` as
/// text when the rest of the LDN is a binary index.
///
/// Blue Book 4.1.8.2: an LDN starts with a 3-octet manufacturer ID followed by
/// up to 13 octets of device-specific data, so the human-readable form is not
/// guaranteed — the hex form remains the canonical one.
fn ascii_ldn(bytes: &[u8]) -> Option<String> {
    let mut end = bytes.len();
    while end > 0 && (bytes[end - 1] == 0 || bytes[end - 1] == b' ') {
        end -= 1;
    }
    let prefix = &bytes[..end];
    if prefix.len() < 4 {
        return None;
    }
    if !prefix.iter().all(|&byte| (0x20..=0x7e).contains(&byte)) {
        return None;
    }
    std::str::from_utf8(prefix).ok().map(str::to_string)
}

fn ldn_display(ldn: &Ldn) -> String {
    ascii_ldn(ldn.as_slice()).unwrap_or_else(|| ldn_hex(ldn))
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    use std::fmt::Write as _;
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
}

/// Group decimal digits with commas (`1234567` → `1,234,567`).
fn format_thousands(value: u64) -> String {
    let text = value.to_string();
    let mut out = String::with_capacity(text.len() + text.len() / 3);
    for (index, ch) in text.chars().enumerate() {
        if index > 0 && (text.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn ws_error(error: tokio_tungstenite::tungstenite::Error) -> io::Error {
    io::Error::other(error)
}

/// A parsed HTTP request line plus the headers we care about.
struct HttpHead {
    method: String,
    path: String,
    is_websocket: bool,
}

impl HttpHead {
    fn parse(head: &[u8]) -> Option<Self> {
        let end = head_end(head)?;
        let text = std::str::from_utf8(&head[..end]).ok()?;
        let mut lines = text.split("\r\n");
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.split('?').next()?.to_string();

        let mut upgrade = false;
        let mut connection_upgrade = false;
        for line in lines {
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket") {
                upgrade = true;
            }
            if name.eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            {
                connection_upgrade = true;
            }
        }

        Some(Self {
            method,
            path,
            is_websocket: upgrade && connection_upgrade,
        })
    }
}

async fn read_http_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        if head_end(&buf).is_some() {
            return Ok(buf);
        }
        if buf.len() >= MAX_HTTP_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request head is too large",
            ));
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before HTTP head",
            ));
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// A stream that first replays the HTTP head we already consumed, then reads
/// from the TCP socket. `accept_hdr_async` needs to parse the request itself.
struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.prefix.len() {
            let start = this.pos;
            let end = (start + buf.remaining()).min(this.prefix.len());
            buf.put_slice(&this.prefix[start..end]);
            this.pos = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::StatsTable;
    use std::collections::HashMap;

    fn empty_store() -> RegistryPersistence {
        Arc::new(Mutex::new(Box::new(crate::persist::MemoryStore::default())))
    }

    fn empty_state() -> DashboardState {
        DashboardState::new(
            Arc::new(Mutex::new(MeterRegistry::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(StatsTable::new())),
            empty_store(),
            GatewayConfig::default(),
        )
    }

    fn row(
        ldn: &[u8],
        connected: bool,
        virtual_wport: u16,
        ip: Option<&str>,
        rx_bytes: u64,
        tx_bytes: u64,
        connects_24h: u64,
    ) -> DashboardRow {
        DashboardRow {
            ldn: Ldn::try_new(ldn).unwrap(),
            virtual_wport,
            connected,
            ip: ip.map(|value| value.parse().unwrap()),
            rx_bytes,
            tx_bytes,
            connects_24h,
        }
    }

    #[test]
    fn parses_websocket_upgrade() {
        let head = b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\r\n";
        let parsed = HttpHead::parse(head).unwrap();
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.path, "/ws");
        assert!(parsed.is_websocket);
    }

    #[test]
    fn parses_snapshot_query() {
        let query = SnapshotQuery::from_text(
            "snapshot?limit=15&offset=30&state=connected&ldn=4b50&wport=0x00c7&ip=10.&rx=100&sort=traffic&dir=desc",
        );
        assert_eq!(query.limit, 15);
        assert_eq!(query.offset, 30);
        assert_eq!(query.state, StateFilter::Connected);
        assert_eq!(query.ldn.as_deref(), Some("4b50"));
        assert_eq!(query.wport.as_deref(), Some("00C7"));
        assert_eq!(query.ip.as_deref(), Some("10."));
        assert_eq!(query.rx_min, Some(100));
        assert_eq!(query.sort, SortKey::Traffic);
        assert_eq!(query.direction, -1);
    }

    #[test]
    fn default_snapshot_query_uses_20_rows() {
        let query = SnapshotQuery::from_text("snapshot");
        assert_eq!(query.limit, 20);
        assert_eq!(query.offset, 0);
        assert_eq!(query.sort, SortKey::Ldn);
    }

    #[test]
    fn filters_sorts_and_pages_rows() {
        let rows = vec![
            row(b"AAA", true, 0x0080, Some("10.0.0.1"), 100, 10, 1),
            row(b"BBB", false, 0x0081, None, 0, 0, 2),
            row(b"CCC", true, 0x0082, Some("10.0.0.2"), 500, 50, 3),
        ];
        let query = SnapshotQuery {
            limit: 1,
            offset: 1,
            state: StateFilter::Connected,
            ldn: None,
            wport: None,
            ip: None,
            rx_min: Some(50),
            sort: SortKey::Traffic,
            direction: 1,
        };
        let (total, page) = apply_query(rows, &query);

        assert_eq!(total, 2);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].ldn, Ldn::try_new(b"CCC").unwrap());
    }

    #[test]
    fn filters_by_ldn_wport_and_ip() {
        let rows = vec![
            row(b"\x4B\x50", true, 0x00C7, Some("10.20.0.5"), 1, 1, 1),
            row(b"\x4D\x4D", false, 0x0080, None, 0, 0, 0),
        ];
        let query = SnapshotQuery {
            ldn: Some("4B".into()),
            wport: Some("00C7".into()),
            ip: Some("10.20".into()),
            ..SnapshotQuery::default()
        };
        let (total, page) = apply_query(rows, &query);

        assert_eq!(total, 1);
        assert_eq!(page[0].virtual_wport, 0x00C7);
    }

    #[test]
    fn ldn_filter_matches_prefix_or_suffix_not_middle() {
        let mut first = [0u8; 16];
        first[..3].copy_from_slice(b"KPZ");
        first[15] = 1;
        let mut middle = [0u8; 16];
        middle[..3].copy_from_slice(b"KPZ");
        middle[15] = 0x10;

        let rows = vec![
            row(&first, true, 0x0080, Some("10.0.0.1"), 1, 1, 1),
            row(&middle, true, 0x0081, Some("10.0.0.2"), 1, 1, 1),
        ];
        let query = SnapshotQuery {
            ldn: Some("0001".into()),
            ..SnapshotQuery::default()
        };
        let (total, page) = apply_query(rows, &query);

        assert_eq!(total, 1);
        assert_eq!(page[0].virtual_wport, 0x0080);
    }

    #[test]
    fn ascii_ldn_is_displayed_and_filtered() {
        let rows = vec![row(b"METER0001", true, 0x0080, Some("10.0.0.1"), 1, 1, 1)];
        let query = SnapshotQuery {
            ldn: Some("meter".into()),
            ..SnapshotQuery::default()
        };
        let (total, page) = apply_query(rows, &query);

        assert_eq!(total, 1);
        let json = rows_json(&page, 0, 1, 0, 20);
        assert!(json.contains("\"ldn_display\":\"METER0001\""));
        assert!(json.contains("\"ldn\":\"4D4554455230303031\""));
    }

    #[test]
    fn renders_snapshot_json() {
        let ldn = Ldn::try_new(b"METER").unwrap();
        let rows = vec![DashboardRow {
            ldn,
            virtual_wport: 0x0080,
            connected: true,
            ip: Some("10.0.0.5".parse().unwrap()),
            rx_bytes: 4096,
            tx_bytes: 2048,
            connects_24h: 3,
        }];
        let json = rows_json(&rows, 42, 1, 0, 20);
        assert!(json.contains("\"type\":\"snapshot\""));
        assert!(json.contains("\"ts\":42"));
        assert!(json.contains("\"total\":1"));
        assert!(json.contains("\"offset\":0"));
        assert!(json.contains("\"limit\":20"));
        assert!(json.contains("\"pages\":1"));
        assert!(json.contains("\"has_prev\":false"));
        assert!(json.contains("\"has_next\":false"));
        assert!(json.contains("\"page_info\":\"1–1 of 1\""));
        assert!(json.contains("\"ldn\":\"4D45544552\""));
        assert!(json.contains("\"ldn_display\":\"METER\""));
        assert!(json.contains("\"virtual_wport\":128"));
        assert!(json.contains("\"virtual_wport_hex\":\"0x0080\""));
        assert!(json.contains("\"connected\":true"));
        assert!(json.contains("\"state\":\"connected\""));
        assert!(json.contains("\"row_class\":\"on\""));
        assert!(json.contains("\"ip\":\"10.0.0.5\""));
        assert!(json.contains("\"ip_display\":\"10.0.0.5\""));
        assert!(json.contains("\"rx_bytes\":4096"));
        assert!(json.contains("\"tx_bytes\":2048"));
        assert!(json.contains("\"traffic\":\"4,096 / 2,048\""));
        assert!(json.contains("\"connects_24h\":3"));
    }

    #[test]
    fn pager_metadata_reflects_offset() {
        let rows = vec![row(b"METER", false, 0x0080, None, 0, 0, 0)];
        let json = rows_json(&rows, 0, 100, 20, 20);
        assert!(json.contains("\"pages\":5"));
        assert!(json.contains("\"has_prev\":true"));
        assert!(json.contains("\"has_next\":true"));
        assert!(json.contains("\"page_info\":\"21–21 of 100\""));
        assert!(json.contains("\"ip_display\":\"—\""));
        assert!(json.contains("\"row_class\":\"off\""));
    }

    #[test]
    fn renders_settings_json() {
        let mut config = GatewayConfig::default();
        config.meter.port = 1234;
        config.config_path = Some("/tmp/gw.conf".into());
        let state = DashboardState::new(
            Arc::new(Mutex::new(MeterRegistry::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(StatsTable::new())),
            empty_store(),
            config,
        );
        let json = settings_json(&state);
        assert!(json.contains("\"type\":\"settings\""));
        assert!(json.contains("\"meter_port\":1234"));
        assert!(json.contains("/tmp/gw.conf"));
    }

    #[test]
    fn saves_gateway_ports() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("m2m-dashboard-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gateway.conf");

        let mut config = GatewayConfig::default();
        config.config_path = Some(path.clone());
        let state = DashboardState::new(
            Arc::new(Mutex::new(MeterRegistry::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(StatsTable::new())),
            empty_store(),
            config,
        );

        let response = handle_config(
            &state,
            "config?meter_listen_ip=127.0.0.1&hes_listen_ip=0.0.0.0&meter_port=1234&hes_port=1235&dashboard_ip=127.0.0.1&dashboard_port=1236",
        );
        assert!(response.contains("\"ok\":true"), "{response}");

        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("meter_listen_ip=127.0.0.1"));
        assert!(saved.contains("hes_listen_ip=0.0.0.0"));
        assert!(saved.contains("meter_port=1234"));
        assert!(saved.contains("hes_port=1235"));
        assert!(saved.contains("dashboard_port=1236"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_conflicting_ports() {
        let state = empty_state();
        let response = handle_config(&state, "config?meter_port=10000&hes_port=10000");
        assert!(response.contains("\"ok\":false"), "{response}");
    }

    async fn exchange_http(request: &'static [u8]) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = empty_state();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = handle(stream, state).await;
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    }

    #[tokio::test]
    async fn serves_index_and_health() {
        let index = exchange_http(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(index.starts_with("HTTP/1.1 200 OK"));
        assert!(index.contains("m2m-gateway"));
        assert!(index.contains("localhost:10001"));
        assert!(index.contains("RX / TX (bytes)"));
        assert!(index.contains("data-key=\"ldn\""));
        assert!(index.contains("bindSorting"));
        assert!(index.contains("data-tab=\"settings\""));
        assert!(index.contains("data-subtab=\"web\""));
        assert!(index.contains("data-subtab=\"gateway\""));
        assert!(index.contains("id=\"settings-web\""));
        assert!(index.contains("id=\"settings-gateway\""));
        assert!(index.contains("id=\"web-auto\""));
        assert!(!index.contains("id=\"auto\""));
        assert!(index.contains("id=\"reset-web\""));
        assert!(index.contains("id=\"config-path\""));
        assert!(index.contains("refresh-interval"));
        assert!(index.contains("filter-rx"));
        assert!(index.contains("<th><input id=\"filter-ldn\""));
        assert!(index.contains("page-size"));
        assert!(index.contains("setting-meter-port"));
        assert!(index.contains("delete?ldn="));

        let health = exchange_http(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.ends_with("ok\n"));
    }

    #[tokio::test]
    async fn delete_command_removes_registry_entry() {
        let ldn = Ldn::try_new(b"METER").unwrap();
        let registry = Arc::new(Mutex::new(MeterRegistry::new()));
        registry.lock().unwrap().register(ldn, 1).unwrap();
        let state = DashboardState::new(
            Arc::clone(&registry),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(StatsTable::new())),
            empty_store(),
            GatewayConfig::default(),
        );

        let response = handle_delete(&state, "delete?ldn=4D45544552").await;
        assert!(response.contains("\"type\":\"delete\""), "{response}");
        assert!(response.contains("\"ok\":true"), "{response}");
        assert!(response.contains("\"disconnected\":false"), "{response}");
        assert!(registry.lock().unwrap().entry_for_ldn(&ldn).is_none());

        let missing = handle_delete(&state, "delete?ldn=4D45544552").await;
        assert!(missing.contains("\"ok\":false"), "{missing}");
        let bad = handle_delete(&state, "delete?ldn=zz").await;
        assert!(bad.contains("\"ok\":false"), "{bad}");
    }

    #[tokio::test]
    async fn websocket_sends_snapshot() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = empty_state();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = handle(stream, state).await;
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://{addr}/ws");
        let (mut ws, _response) = tokio_tungstenite::client_async(url.as_str(), stream)
            .await
            .unwrap();
        ws.send(Message::Text("snapshot".into())).await.unwrap();
        let message = ws.next().await.unwrap().unwrap();
        let text = match message {
            Message::Text(text) => text.as_str().to_string(),
            other => panic!("unexpected message: {other:?}"),
        };
        assert!(text.contains("\"type\":\"snapshot\""));
        assert!(text.contains("\"meters\":[]"));
    }
}
