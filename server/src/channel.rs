//! Asynchronous transport channels (no_alloc).
//!
//! A channel moves a complete WPDU between the physical medium and the [`Session`] buffers.
//! A [`Channel`] is obtained either from a [`Listener`] (incoming connection) or
//! from a [`Connector`] (server-initiated outgoing connection).
//! Uses native `async fn in trait` (no `async-trait` crate, no
//! `alloc`) — static dispatch via generics.

#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
use cosempdu::error::Error;

/// Asynchronous communication channel: reads/writes a full WPDU (with framing).
///
/// `Frame` — metadata of the received frame (e.g. `Wrapper` for TCP/BLE;
/// for a future HDLC channel — its own frame type). This is the HDLC generalization point.
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
#[allow(async_fn_in_trait)]
pub trait Channel {
    /// Metadata of the received frame (addresses/routing; no payload length).
    type Frame;

    /// Read one WPDU: decode the frame metadata from the header, put the APDU into
    /// `buf`. Returns the metadata and the number of valid APDU bytes written to
    /// the start of `buf` — the frame itself carries no length.
    async fn read(&mut self, buf: &mut [u8]) -> Result<(Self::Frame, usize), Error>;

    /// Write `data` (WPDU) to the medium.
    async fn write(&mut self, data: &[u8]) -> Result<(), Error>;
}

/// Asynchronous connection acceptor (e.g. a TCP listener).
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
#[allow(async_fn_in_trait)]
pub trait Listener {
    type Channel: Channel;

    /// Accept one incoming connection and return its channel.
    async fn accept(&mut self) -> Result<Self::Channel, Error>;
}

/// Asynchronous connector for a server-initiated (reverse) connection.
///
/// Mirrors [`Listener`]: `Listener::accept` returns a [`Channel`] for an
/// incoming connection, `Connector::connect` — for an outgoing one.
///
/// Green Book Ed. 10, 4.8 / Figure 6: the generic communication profile
/// includes the `TCP connection manager` and the `media specific connection
/// manager`. The server core stays transport-agnostic: a `Push setup` object
/// provides the destination (`ip:port`), and a transport implementation (e.g.
/// `tcp-channel::TcpConnector`) opens the connection and returns a
/// [`Channel`].
#[cfg(feature = "connection-manager")]
#[allow(async_fn_in_trait)]
pub trait Connector {
    type Channel: Channel<Frame = crate::transport::Wrapper>;

    /// Open a connection to the resolved Push setup destination.
    async fn connect(
        &mut self,
        destination: &crate::ConnectionDestination,
    ) -> Result<Self::Channel, Error>;
}
