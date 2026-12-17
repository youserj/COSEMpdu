//! TCP client example for the `tcp-server` example: one connection per logical
//! device.
//!
//! A connection is bound to a single `server_SAP` by the first WPDU's
//! `destination wPort` (B2), so the client opens one connection per logical
//! device, associates (AARQ/AARE) and reads the shared static attributes.
//!
//! ```text
//! cargo run -p ex_ph_device --features tcp --example tcp-server
//! cargo run -p ex_ph_device --features tcp --example tcp-client
//! ```

use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;

use cosempdu::acse::{AARQapdu, ACSEApdu, ApplicationContextName, AssociationResult};
use cosempdu::apdu::{
    Conformance, CosemAttributeDescriptor, GetDataResult, GetRequest, GetResponse, ImplicitTagged,
    InitiateRequest, InvokeIdAndPriority,
};
use cosempdu::buffer::{ByteBuffer, Reader};
use server::Wrapper;

/// Server address/port (matches the `tcp-server` example).
const SERVER_ADDR: &str = "127.0.0.1:4059";

/// Client wPort (`client_SAP` 0x10 = public).
const CLIENT_WPORT: u16 = 0x10;

/// Proposed max PDU size.
const MAX_PDU: u16 = 1200;

/// Proposed conformance (GET/SET/ACTION, long GET, ...).
const CONF: Conformance = Conformance([0x00, 0x7E, 0x1F]);

fn main() -> Result<(), Box<dyn Error>> {
    // (server_SAP, class_id, OBIS, name) per logical device / shared attribute.
    let cases: [(u16, u16, [u8; 6], &str); 3] = [
        (1, 1, [0, 0, 96, 1, 0, 255], "serial"),
        (2, 3, [1, 0, 1, 8, 0, 255], "register"),
        (3, 3, [1, 0, 1, 8, 0, 255], "register"),
    ];

    for (server_sap, class_id, obis, name) in cases {
        let mut stream = TcpStream::connect(SERVER_ADDR)?;
        associate(&mut stream, server_sap)?;
        let value = get(&mut stream, server_sap, class_id, obis)?;
        println!("server_SAP {server_sap}: {name} = {value}");
    }
    Ok(())
}

/// AARQ → AARE: anonymous public association on `server_sap`.
fn associate(stream: &mut TcpStream, server_sap: u16) -> Result<(), Box<dyn Error>> {
    let init = InitiateRequest::new(CONF, MAX_PDU);
    let mut ui = [0u8; 64];
    let ui_len = init.put(&mut ByteBuffer::new(&mut ui))?;
    let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
    aarq.user_information = Some(&ui[..ui_len]);

    let response = exchange(stream, server_sap, |buf| aarq.put(buf))?;
    match ACSEApdu::get(&mut Reader::new(&response))? {
        ACSEApdu::Aare(aare) if aare.result == AssociationResult::Accepted => Ok(()),
        other => Err(format!("AARQ rejected: {other:?}").into()),
    }
}

/// GET attribute 2 of `class_id`/`obis`, formatted for printing.
fn get(
    stream: &mut TcpStream,
    server_sap: u16,
    class_id: u16,
    instance_id: [u8; 6],
) -> Result<String, Box<dyn Error>> {
    let descriptor = CosemAttributeDescriptor {
        class_id,
        instance_id,
        attribute_id: 2,
    };
    let invoke = InvokeIdAndPriority::from_bits(1, true, false);
    let response = exchange(stream, server_sap, |buf| {
        GetRequest::put_normal(invoke, descriptor, None, buf)
    })?;

    match GetResponse::get(&mut Reader::new(&response))? {
        GetResponse::Normal(normal) => match normal.result {
            GetDataResult::Data(mut value) => Ok(format_value(&mut value)),
            GetDataResult::DataAccessError(error) => {
                Err(format!("data-access-error: {error:?}").into())
            }
        },
        other => Err(format!("unexpected Get-Response: {other:?}").into()),
    }
}

/// Decode the simple A-XDR values used by the example (`octet-string` and
/// `double-long-unsigned`); anything else is printed as hex.
fn format_value(value: &mut Reader<'_>) -> String {
    let bytes = value.remaining_bytes();
    match bytes.first() {
        // octet-string [9], short-form length.
        Some(0x09) if bytes.len() >= 2 => {
            let len = (bytes[1] as usize).min(bytes.len() - 2);
            String::from_utf8_lossy(&bytes[2..2 + len]).into_owned()
        }
        // double-long-unsigned [6].
        Some(0x06) if bytes.len() >= 5 => {
            u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]).to_string()
        }
        _ => format!("{bytes:02X?}"),
    }
}

/// Send one WPDU and return the response APDU (without the WPDU header).
fn exchange<F>(
    stream: &mut TcpStream,
    server_sap: u16,
    encode: F,
) -> Result<Vec<u8>, Box<dyn Error>>
where
    F: FnOnce(&mut ByteBuffer<'_>) -> cosempdu::Result<usize>,
{
    let mut out = [0u8; 512];
    let n = {
        let mut buf = ByteBuffer::new(&mut out);
        Wrapper::new(CLIENT_WPORT, server_sap).put(&mut buf, encode)?
    };
    stream.write_all(&out[..n])?;

    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let (_, apdu_len) = Wrapper::get(&mut Reader::new(&header))?;
    let mut apdu = vec![0u8; apdu_len as usize];
    stream.read_exact(&mut apdu)?;
    Ok(apdu)
}
