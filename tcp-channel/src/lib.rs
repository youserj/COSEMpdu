//! TCP transport (COSEM Wrapper framing) for **OS applications**.
//!
//! This crate is deliberately separate from the [`server`] crate.
//!
//! # Why a separate crate
//!
//! The core `server` crate is transport-agnostic and `no_std`-friendly: it owns
//! the state machines ([`server::Session`], [`server::LogicalDevice`],
//! [`server::Dispatcher`], [`server::Pools`]) and defines the transport traits
//! [`server::Channel`] / [`server::Listener`]. It never touches a socket, a
//! thread, a timer or an allocator.
//!
//! This crate implements those traits for the case that *does* need an operating
//! system:
//!
//! - a real TCP socket as the DLMS/COSEM physical input (COSEM Wrapper framing,
//!   Green Book 7.3.3 / 7.4.2.5);
//! - wall-clock read timeouts (an idle connection must be reaped);
//! - an asynchronous runtime (tokio) so one task can serve each connection.
//!
//! Typical users are desktop/PC tools, gateways and test harnesses — e.g.
//! `tcp-pc-server`. On a bare-metal MCU this crate is **not** used: implement
//! [`server::Channel`] over the HAL instead (embassy-net, smoltcp, a UART/DMA
//! ring buffer, ...). The server core does not change: it only sees
//! `read(buf) -> (frame, payload_len)` and `write(wpdu)`.
//!
//! # Wire format and errors
//!
//! [`TcpChannel::read`] consumes exactly one WPDU — the 8-byte COSEM Wrapper
//! header (`version`, `source wPort`, `destination wPort`, `data length`)
//! followed by `data length` APDU bytes — and returns the decoded
//! [`server::Wrapper`] plus the APDU length. The APDU is written to the start of
//! the caller's buffer (the header is overwritten).
//!
//! [`TcpChannel::write`] takes a complete WPDU (e.g. `session.tx()`), header
//! included.
//!
//! Errors use [`cosempdu::Error`] (the server's error type). Two situations are
//! worth distinguishing:
//!
//! - **peer closed** — [`is_peer_closed`] is `true` ([`PEER_CLOSED`]); this is a
//!   normal end of a session, not a protocol error;
//! - **read timeout** — the idle timeout fired ([`set_read_timeout`]); the
//!   connection must be closed (there is no release-specific timeout in Green
//!   Book — an idle connection is simply reaped).
//!
//! A `data length` larger than the receive buffer is a fatal transport error:
//! the rest of the frame is still in the stream, so the connection cannot be
//! resynchronised and is closed.
//!
//! # Example
//!
//! ```no_run
//! use server::{Channel, Listener, Media, Session, TransportRef};
//! # use tcp_channel::TcpListener;
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let mut listener = TcpListener::bind("127.0.0.1:4059").await?;
//! loop {
//!     let mut channel = listener.accept().await?;
//!     // one session per connection; the dispatcher attaches it on the first WPDU
//!     let mut session: Session = Session::new(Media::Tcp, TransportRef::Unbound);
//!     let (frame, len) = channel.read(session.rx_mut()).await?;
//!     session.set_rx_len(len);
//!     // ... dispatcher.bind_and_process(&mut session, frame) ...
//!     let _ = frame;
//! }
//! # }
//! ```

use std::time::Duration;

use cosempdu::buffer::Reader;
use cosempdu::error::Error as CosemError;
use server::{Channel, Listener, Wrapper};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};

/// Default idle read timeout: an OS connection without a complete WPDU is
/// closed after this period (Green Book defines no release-specific timeout;
/// the supporting connection is simply reaped when idle).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// Error message used for an orderly peer close ([`is_peer_closed`]).
pub const PEER_CLOSED: &str = "tcp peer closed";

/// Whether `error` means "the peer closed the connection" (a normal session end,
/// not a protocol error).
pub fn is_peer_closed(error: &CosemError) -> bool {
    matches!(error, CosemError::Message(message) if *message == PEER_CLOSED)
}

/// A TCP connection carrying COSEM WPDUs (OS sockets + tokio).
///
/// Implements [`server::Channel`] with `Frame = Wrapper`.
pub struct TcpChannel {
    stream: TcpStream,
    read_timeout: Duration,
}

impl TcpChannel {
    /// Wrap an accepted socket with the default idle timeout
    /// ([`DEFAULT_READ_TIMEOUT`]).
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            read_timeout: DEFAULT_READ_TIMEOUT,
        }
    }

    /// Wrap an accepted socket with an explicit idle timeout.
    pub fn with_read_timeout(stream: TcpStream, read_timeout: Duration) -> Self {
        Self {
            stream,
            read_timeout,
        }
    }

    /// Override the idle timeout (see [`DEFAULT_READ_TIMEOUT`]).
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read_timeout = timeout;
    }

    /// The remote address of the connection.
    pub fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.stream.peer_addr()
    }

    /// Read exactly `buf.len()` bytes with the idle timeout.
    async fn read_exact_timeout(&mut self, buf: &mut [u8]) -> Result<(), CosemError> {
        // `timeout` nests two results: the outer one is the deadline (`Elapsed`),
        // the inner one is the I/O error of `read_exact`.
        match tokio::time::timeout(self.read_timeout, self.stream.read_exact(buf)).await {
            Ok(Ok(_)) => Ok(()),
            // An orderly close by the peer: a normal end of a session.
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                Err(CosemError::Message(PEER_CLOSED))
            }
            Ok(Err(_)) => Err(CosemError::Message("tcp read failed")),
            Err(_) => Err(CosemError::Message("tcp read timeout")),
        }
    }
}

impl Channel for TcpChannel {
    type Frame = Wrapper;

    async fn read(&mut self, buf: &mut [u8]) -> Result<(Wrapper, usize), CosemError> {
        // The 8-byte Wrapper header goes straight into `buf`; the APDU
        // overwrites it afterwards. The caller always passes `Session::rx`
        // (`RX_BUF = MAX_APDU + transport overhead`).
        debug_assert!(buf.len() >= 8, "a WPDU header is 8 bytes");
        self.read_exact_timeout(&mut buf[..8]).await?;

        let (frame, apdu_len) = Wrapper::get(&mut Reader::new(&buf[..8]))?;
        let apdu_len = apdu_len as usize;
        // The WPDU `data length` is 16 bits and may exceed our receive buffer.
        // The rest of the frame is still in the stream, so the connection cannot
        // stay in sync — it is closed (draining would let one header make the
        // server read up to 64 KiB of garbage).
        if apdu_len > buf.len() {
            return Err(CosemError::ByteBufferError(
                cosempdu::buffer::Error::NotEnoughSpace { needed: apdu_len },
            ));
        }

        // The APDU goes to the start of `buf` (overwriting the header).
        self.read_exact_timeout(&mut buf[..apdu_len]).await?;
        Ok((frame, apdu_len))
    }

    async fn write(&mut self, data: &[u8]) -> Result<(), CosemError> {
        self.stream
            .write_all(data)
            .await
            .map_err(|_| CosemError::Message("tcp write failed"))
    }
}

/// A TCP acceptor over tokio (OS sockets).
///
/// Implements [`server::Listener`] with `Channel = TcpChannel`; the server id
/// (`server_SAP`) is chosen later by the first WPDU (see `Dispatcher`), so one
/// listener may serve several logical devices.
pub struct TcpListener {
    inner: TokioTcpListener,
}

impl TcpListener {
    /// Bind and listen on `addr` (e.g. `"127.0.0.1:4059"`).
    pub async fn bind(addr: &str) -> std::io::Result<Self> {
        Ok(Self {
            inner: TokioTcpListener::bind(addr).await?,
        })
    }

    /// The local address the listener is bound to (useful with port `0`).
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }
}

impl Listener for TcpListener {
    type Channel = TcpChannel;

    async fn accept(&mut self) -> Result<TcpChannel, CosemError> {
        let (stream, _) = self
            .inner
            .accept()
            .await
            .map_err(|_| CosemError::Message("tcp accept failed"))?;
        Ok(TcpChannel::new(stream))
    }
}

/// TCP connector for a server-initiated (reverse) connection
/// (the `TCP connection manager` role, Green Book Ed. 10, 4.8 / Figure 6).
///
/// Implements [`server::Connector`]: the destination comes from the server's
/// `Push setup` object (`send_destination_and_method.destination`). The
/// returned [`TcpChannel`] can be served by
/// `server::LogicalDevice::serve_push_connection`.
#[cfg(feature = "connection-manager")]
pub struct TcpConnector {
    read_timeout: Duration,
}

#[cfg(feature = "connection-manager")]
impl TcpConnector {
    /// Create a connection manager with the given idle read timeout for the resulting
    /// channel.
    pub fn new(read_timeout: Duration) -> Self {
        Self { read_timeout }
    }

    /// Create a connection manager with the default idle timeout.
    pub fn with_default_timeout() -> Self {
        Self {
            read_timeout: DEFAULT_READ_TIMEOUT,
        }
    }
}

#[cfg(feature = "connection-manager")]
impl server::Connector for TcpConnector {
    type Channel = TcpChannel;

    async fn connect(
        &mut self,
        destination: &server::ConnectionDestination,
    ) -> Result<TcpChannel, CosemError> {
        let addr = match *destination {
            server::ConnectionDestination::Ipv4 { address, port } => {
                std::net::SocketAddr::from((address, port))
            }
            server::ConnectionDestination::Ipv6 { address, port } => {
                std::net::SocketAddr::new(std::net::Ipv6Addr::from(address).into(), port)
            }
        };
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|_| CosemError::Message("tcp connect failed"))?;
        Ok(TcpChannel::with_read_timeout(stream, self.read_timeout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosempdu::buffer::ByteBuffer;
    use server::WPDU_HEADER_LEN;

    /// One WPDU round-trip over a real loopback socket: the header is decoded by
    /// `TcpChannel::read` and the echoed WPDU is read back by the client.
    #[tokio::test]
    async fn wpdu_roundtrip_over_loopback() {
        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut channel = listener.accept().await.unwrap();
            assert!(channel.peer_addr().is_ok());

            let mut buf = [0u8; 64];
            let (frame, len) = channel.read(&mut buf).await.unwrap();
            assert_eq!(frame.source_port(), 0x10);
            assert_eq!(frame.destination_port(), 1);
            assert_eq!(&buf[..len], &[0xAA, 0xBB, 0xCC]);

            // Echo the APDU back in a WPDU addressed to the client.
            let apdu = buf[..len].to_vec();
            let mut out = [0u8; 32];
            let n = {
                let mut b = ByteBuffer::new(&mut out);
                Wrapper::new(1, 0x10)
                    .put(&mut b, |b| b.write(&apdu))
                    .unwrap()
            };
            channel.write(&out[..n]).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut request = [0u8; 32];
        let n = {
            let mut b = ByteBuffer::new(&mut request);
            Wrapper::new(0x10, 1)
                .put(&mut b, |b| b.write(&[0xAA, 0xBB, 0xCC]))
                .unwrap()
        };
        client.write_all(&request[..n]).await.unwrap();

        let mut header = [0u8; WPDU_HEADER_LEN];
        client.read_exact(&mut header).await.unwrap();
        let (frame, len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        assert_eq!(frame.source_port(), 1);
        assert_eq!(frame.destination_port(), 0x10);
        let mut payload = vec![0u8; len as usize];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, [0xAA, 0xBB, 0xCC]);

        server.await.unwrap();
    }

    /// An orderly peer close is reported as [`PEER_CLOSED`], not as an I/O error.
    #[tokio::test]
    async fn peer_close_is_reported() {
        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut channel = listener.accept().await.unwrap();
            let mut buf = [0u8; 8];
            let error = channel.read(&mut buf).await.unwrap_err();
            assert!(is_peer_closed(&error), "got {error:?}");
        });

        let client = TcpStream::connect(addr).await.unwrap();
        drop(client);

        server.await.unwrap();
    }

    #[cfg(feature = "connection-manager")]
    #[tokio::test]
    async fn tcp_connector_dials_push_destination() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        use server::Connector as _;
        let mut manager = TcpConnector::new(Duration::from_secs(5));
        let destination = match addr {
            std::net::SocketAddr::V4(v4) => server::ConnectionDestination::Ipv4 {
                address: v4.ip().octets(),
                port: v4.port(),
            },
            std::net::SocketAddr::V6(_) => unreachable!("bound to IPv4 loopback"),
        };
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await.unwrap();
        });
        let channel = manager.connect(&destination).await.unwrap();
        accept.await.unwrap();
        drop(channel);
    }
}
