//! TCP example: one listener, three logical devices on one `server_SAP` range.
//!
//! A `PhysicalDevice` owns three logical devices (`server_SAP` 1, 2, 3) that
//! share one ROM catalog and one RAM pool. A single TCP connection is bound to
//! one logical device by the first WPDU's `destination wPort` (B2), so a client
//! addresses a logical device by opening a connection to its wPort. `Dispatcher`
//! does the routing; the OS transport comes from the `tcp-channel` crate.
//!
//! ```text
//! cargo run -p ex_ph_device --features tcp --example tcp-server
//! cargo run -p ex_ph_device --features tcp --example tcp-client
//! ```

use std::sync::Arc;

use anyhow::{anyhow, Result};
use ex_ph_device::{new, PhysicalDevice};
use server::{Channel, Listener, Media, Session, TransportRef};
use tcp_channel::{TcpChannel, TcpListener, PEER_CLOSED};
use tokio::sync::Mutex;

/// Listen address/port (standard DLMS/COSEM-over-TCP port 4059).
const BIND_ADDR: &str = "127.0.0.1:4059";

/// Session capacity of each logical device.
const MAX_SESSIONS: usize = 3;

/// Shared physical device behind a mutex (short critical sections only).
type SharedDevice = Arc<Mutex<PhysicalDevice<MAX_SESSIONS, 3, 3, 3>>>;

#[tokio::main]
async fn main() -> Result<()> {
    // One physical device per process (the RAM slots are `static`).
    let device: SharedDevice = Arc::new(Mutex::new(new()));

    println!(
        "physical device: {} logical devices",
        ex_ph_device::LOGICAL_DEVICE_COUNT
    );
    for logical_device in &device.lock().await.logical_devices {
        println!(
            "  logical device server_SAP = {}",
            logical_device.server_sap()
        );
    }

    let mut listener = TcpListener::bind(BIND_ADDR).await?;
    println!("tcp-server: listening on {BIND_ADDR}");

    loop {
        let channel = listener.accept().await.map_err(|e| anyhow!("{e:?}"))?;
        let device = Arc::clone(&device);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(device, channel).await {
                let message = format!("{e:#}");
                // A peer that closes the connection is a normal end of a demo session.
                if !message.contains(PEER_CLOSED) {
                    eprintln!("connection failed: {message}");
                }
            }
        });
    }
}

/// Serve one connection until it closes or times out.
async fn handle_connection(device: SharedDevice, mut channel: TcpChannel) -> Result<()> {
    // The session starts unbound: the dispatcher attaches it to the logical
    // device owning the first WPDU's destination wPort.
    let mut session: Session = Session::new(Media::Tcp, TransportRef::Unbound);

    let result = loop {
        if let Err(e) = request(&device, &mut session, &mut channel).await {
            break Err(e);
        }
    };

    // Release the transport slot / AA pool slots and unbind.
    device.lock().await.dispatcher().close(&mut session);
    result
}

/// Read a WPDU (no mutex), route/process it (short mutex, no I/O), write the
/// response (no mutex).
async fn request(
    device: &SharedDevice,
    session: &mut Session,
    channel: &mut TcpChannel,
) -> Result<()> {
    let (received, apdu_len) = channel
        .read(session.rx_mut())
        .await
        .map_err(|e| anyhow!("read: {e:?}"))?;
    session.set_rx_len(apdu_len);

    let result = {
        let mut guard = device.lock().await;
        guard.dispatcher().bind_and_process(session, received)
    };
    // Wipe the request plaintext before writing the response.
    session.clear_rx();
    let send = result.map_err(|e| anyhow!("request: {e:?}"))?;

    if send {
        channel
            .write(session.tx())
            .await
            .map_err(|e| anyhow!("write: {e:?}"))?;
    }
    Ok(())
}
