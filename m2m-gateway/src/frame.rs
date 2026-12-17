//! COSEM Wrapper (WPDU) framing helpers.
//!
//! A WPDU is an 8-byte header (`version`, `source wPort`, `destination wPort`,
//! `length`) followed by the xDLMS APDU. The gateway only rewrites the two
//! wPort fields and forwards the APDU untouched — that is what makes it
//! transparent.

use std::io;

use cosempdu::buffer::Reader;
use server::{Wrapper, WPDU_HEADER_LEN, WRAPPER_VERSION};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum APDU the gateway buffers. This is the gateway's own capability and
/// is deliberately independent of `server::MAX_APDU`: the gateway is a
/// transparent proxy and does not own a DLMS server session.
pub const MAX_APDU_LEN: usize = 2048;

/// Read exactly one WPDU, returning its addresses and the APDU length.
///
/// The payload is written to the start of `buf`; `buf.len()` must be at least
/// [`MAX_APDU_LEN`].
pub async fn read_wpdu<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> io::Result<(Wrapper, usize)> {
    let mut header = [0u8; WPDU_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let (frame, len) = Wrapper::get(&mut Reader::new(&header))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad wrapper header"))?;
    let len = len as usize;
    if len > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "APDU exceeds the receive buffer",
        ));
    }
    reader.read_exact(&mut buf[..len]).await?;
    Ok((frame, len))
}

/// Build a complete WPDU (header + APDU).
pub fn build_wpdu(source: u16, destination: u16, apdu: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WPDU_HEADER_LEN + apdu.len());
    out.extend_from_slice(&WRAPPER_VERSION.to_be_bytes());
    out.extend_from_slice(&source.to_be_bytes());
    out.extend_from_slice(&destination.to_be_bytes());
    out.extend_from_slice(&(apdu.len() as u16).to_be_bytes());
    out.extend_from_slice(apdu);
    out
}

/// Write one complete WPDU.
pub async fn write_wpdu<W: AsyncWrite + Unpin>(
    writer: &mut W,
    source: u16,
    destination: u16,
    apdu: &[u8],
) -> io::Result<()> {
    writer
        .write_all(&build_wpdu(source, destination, apdu))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_wpdu_has_header_and_payload() {
        let wpdu = build_wpdu(0x10, 0x01, &[0xC0, 0x01, 0x00]);
        assert_eq!(&wpdu[..2], &WRAPPER_VERSION.to_be_bytes());
        assert_eq!(&wpdu[2..4], &0x10u16.to_be_bytes());
        assert_eq!(&wpdu[4..6], &0x01u16.to_be_bytes());
        assert_eq!(&wpdu[6..8], &3u16.to_be_bytes());
        assert_eq!(&wpdu[8..], &[0xC0, 0x01, 0x00]);

        let (frame, len) = Wrapper::get(&mut Reader::new(&wpdu)).unwrap();
        assert_eq!(frame.source_port(), 0x10);
        assert_eq!(frame.destination_port(), 0x01);
        assert_eq!(len as usize, 3);
    }
}
