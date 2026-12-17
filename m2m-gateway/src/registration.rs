//! Meter registration: the "reverse connection" handshake.
//!
//! The meter (a DLMS/COSEM **server**) has dialled the gateway and stays silent.
//! The gateway acts as a `Public` (`0x10`) DLMS **client** over that same
//! connection and performs a short association:
//!
//! 1. `AARQ` (LN, no ciphering, `Public`) → `AARE` to the Management LD;
//! 2. `GET` `0-0:42.0.0.255`, attr 2 (`logical device name`) → LDN (the
//!    registry identity);
//! 3. only if the LDN is absent: `GET` `0-0:41.0.0.255`, attr 2
//!    (`SAP assignment`) → the authoritative list of logical devices
//!    (wPort + LDN) for multi-LD meters.
//!
//! # Standards note
//!
//! The meter initiates only the TCP connection (Green Book Ed.10, 10.3.6.7
//! "Allowing COSEM servers to establish the TCP connection"). The DLMS/COSEM
//! application association is still opened by the client — this gateway — with
//! `AARQ`. The reverse TCP direction does not change the client/server roles at
//! the ACSE/xDLMS layer; the `TCP-CONNECT` primitives belong to the TCP
//! connection manager, not to the AL.
//!
//! The Public association is **released right after discovery** (short-lived
//! Public AA): the gateway does not hold `0x10` on the meter connection, so a
//! HES Public association can use it without a persistent conflict. Liveness
//! is checked by periodically repeating the short cycle `AARQ -> AARE ->
//! RLRQ -> RLRE` (see [`crate::config::MeterConfig::keepalive_interval`]).
//!
//! The Management LD's real wPort is learned from the `source wPort` of the
//! AARE WPDU. Data logical-device wPorts come from the SAP assignment (or equal
//! the Management LD wPort for a single-LD meter).
//!
//! # Blue Book structures
//!
//! - Blue Book 4.1.8.5 — the Management logical device is mandatory and must
//!   offer a public association; this is the `Public` (`0x10`) AA opened here.
//! - Blue Book 4.4.4 — Association LN (class 15) is the association object seen
//!   on both the gateway ↔ meter Public AA and the HES AA.
//! - Blue Book 4.4.5 — `SAP assignment` (class 17) is `asslist_type ::= array
//!   of structure { SAP: long-unsigned, logical_device_name: CHOICE }`; it is
//!   parsed below only when the LDN is unavailable.

use std::fmt;
use std::io;
use std::time::Duration;

use cosempdu::acse::{
    AARQapdu, ACSEApdu, ApplicationContextName, AssociationResult, RLRQapdu, ReleaseRequestReason,
};
use cosempdu::apdu::{
    Conformance, CosemAttributeDescriptor, GetDataResult, GetRequest, GetResponse, ImplicitTagged,
    InitiateRequest, InvokeIdAndPriority,
};
use cosempdu::axdr::{get_length, get_octet_string};
use cosempdu::buffer::{ByteBuffer, Reader};
use server::{client_sap, Wrapper, LDN_OBIS};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::config::MeterConfig;
use crate::frame::{read_wpdu, write_wpdu, MAX_APDU_LEN};
use crate::wport::{is_meter_wport, METER_WPORT_SINGLE};
use crate::Ldn;

/// `Data` interface class.
const LDN_CLASS_ID: u16 = 1;
/// `logical_device_name` attribute.
const LDN_ATTRIBUTE_ID: i8 = 2;
/// `SAP assignment` interface class.
const SAP_ASSIGNMENT_CLASS_ID: u16 = 17;
/// `SAP_assignment_list` attribute.
const SAP_ASSIGNMENT_ATTRIBUTE_ID: i8 = 2;
/// `0-0:41.0.0.255` — SAP assignment of the current physical device.
const SAP_ASSIGNMENT_OBIS: [u8; 6] = [0, 0, 41, 0, 0, 255];
/// xDLMS `data-notification` APDU tag (`[15] IMPLICIT`).
const DATA_NOTIFICATION_TAG: u8 = 15;

/// Scratch buffer for the Public `AARQ` (theoretical maximum is 31 bytes).
const AARQ_BUF_LEN: usize = 32;
/// Scratch buffer for the `InitiateRequest` (encoded maximum is 14 bytes).
const INITIATE_BUF_LEN: usize = 16;
/// Scratch buffer for a normal `GET` request (encoded maximum is 13 bytes).
const GET_REQUEST_BUF_LEN: usize = 16;
/// Scratch buffer for `RLRQ` with a normal reason and no user-information (5 bytes).
const RLRQ_BUF_LEN: usize = 5;

/// One logical device discovered through the Management Logical Device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalDevice {
    /// Logical Device Name.
    pub ldn: Ldn,
    /// Real server wPort of this logical device.
    pub wport: u16,
}

/// Which object discovery used to identify the meter (informational).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoverySource {
    /// `0-0:42.0.0.255`, attr 2 was read.
    Ldn,
    /// `0-0:41.0.0.255`, attr 2 was read because LDN was absent.
    SapAssignment,
}

/// Result of a successful registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// All logical devices exposed by the meter. The Management LD is used only
    /// for discovery; this list contains the addressable server wPorts.
    pub logical_devices: Vec<LogicalDevice>,
    /// Object used to identify the meter during discovery.
    pub discovery: DiscoverySource,
    /// The Management LD wPort on which the Public AA was established.
    pub control_wport: u16,
}

/// Registration failure.
#[derive(Debug)]
pub enum RegistrationError {
    Io(io::Error),
    Protocol(&'static str),
    /// The meter rejected the association.
    Rejected,
    /// The LDN attribute returned a data-access error.
    AccessDenied,
    /// No response within [`MeterConfig::io_timeout`].
    Timeout,
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistrationError::Io(e) => write!(f, "io: {e}"),
            RegistrationError::Protocol(m) => write!(f, "protocol: {m}"),
            RegistrationError::Rejected => write!(f, "association rejected by the meter"),
            RegistrationError::AccessDenied => write!(f, "LDN access denied"),
            RegistrationError::Timeout => write!(f, "registration timeout"),
        }
    }
}

impl std::error::Error for RegistrationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RegistrationError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RegistrationError {
    fn from(e: io::Error) -> Self {
        RegistrationError::Io(e)
    }
}

/// Run the `Public` registration handshake on an already accepted connection.
///
/// The Management Logical Device is always reachable at the fixed discovery
/// wPort `0x0001`. The LDN is read first as the registry identity; only when
/// it is absent is SAP assignment used to enumerate logical devices.
pub async fn register(
    stream: &mut TcpStream,
    config: &MeterConfig,
) -> Result<Registration, RegistrationError> {
    let client_wport = REGISTRATION_CLIENT_WPORT;
    let discovery_wport = METER_WPORT_SINGLE;
    let mut rx = [0u8; MAX_APDU_LEN];

    // 1) AARQ (Public, LN without ciphering) to the Management LD.
    let aarq = public_aarq(config.max_apdu);
    write_wpdu(stream, client_wport, discovery_wport, &aarq).await?;

    let (frame, len) = read_handshake_frame(stream, &mut rx, config.io_timeout).await?;
    // The meter is a server: its real Management LD wPort is the source of its
    // response and is used for all subsequent requests on this association.
    let control_wport: u16 = frame.source_port();
    match ACSEApdu::get(&mut Reader::new(&rx[..len]))
        .map_err(|_| RegistrationError::Protocol("decode aare"))?
    {
        ACSEApdu::Aare(aare) if aare.result == AssociationResult::Accepted => {}
        ACSEApdu::Aare(_) => return Err(RegistrationError::Rejected),
        _ => return Err(RegistrationError::Protocol("expected AARE")),
    }

    // 2) Identify the meter by LDN first. If it is present, it is the registry
    // identity and SAP assignment is not read. Only when LDN is absent does the
    // gateway ask for SAP assignment to enumerate multi-LD meters.
    let ldn_request = ldn_get_request();
    let ldn = parse_ldn_response(
        exchange_get(
            stream,
            client_wport,
            control_wport,
            &ldn_request,
            config.io_timeout,
            &mut rx,
        )
        .await?,
    );

    let (logical_devices, discovery) = match ldn {
        Some(ldn) => (
            vec![LogicalDevice {
                ldn,
                wport: control_wport,
            }],
            DiscoverySource::Ldn,
        ),
        None => {
            let sap_request = sap_assignment_get_request();
            let sap_devices = parse_sap_assignment_response(
                exchange_get(
                    stream,
                    client_wport,
                    control_wport,
                    &sap_request,
                    config.io_timeout,
                    &mut rx,
                )
                .await?,
            );
            match sap_devices {
                Some(devices) if !devices.is_empty() => (devices, DiscoverySource::SapAssignment),
                _ => {
                    return Err(RegistrationError::Protocol(
                        "meter exposes neither LDN nor SAP assignment",
                    ))
                }
            }
        }
    };

    // Release the short-lived Public association so client SAP 0x10 is free
    // for HES Public sessions while the meter is idle.
    let rlrq = release_request();
    write_wpdu(stream, client_wport, control_wport, &rlrq).await?;
    let (frame, len) = read_handshake_frame(stream, &mut rx, config.io_timeout).await?;
    match ACSEApdu::get(&mut Reader::new(&rx[..len]))
        .map_err(|_| RegistrationError::Protocol("decode rlre"))?
    {
        ACSEApdu::Rlre(_) => {}
        _ => return Err(RegistrationError::Protocol("expected RLRE after release")),
    }
    let _ = frame;

    Ok(Registration {
        logical_devices,
        discovery,
        control_wport,
    })
}

/// Encode a `GET` for the LDN (`0-0:42.0.0.255`, attr 2).
///
/// Used during registration, while the short-lived Public association is open.
pub fn ldn_get_request() -> Vec<u8> {
    attribute_get_request(LDN_CLASS_ID, LDN_OBIS.bytes, LDN_ATTRIBUTE_ID)
}

/// Encode a `GET` for the SAP assignment list (`0-0:41.0.0.255`, attr 2).
///
/// This is the authoritative source of logical devices for multi-LD meters.
pub fn sap_assignment_get_request() -> Vec<u8> {
    attribute_get_request(
        SAP_ASSIGNMENT_CLASS_ID,
        SAP_ASSIGNMENT_OBIS,
        SAP_ASSIGNMENT_ATTRIBUTE_ID,
    )
}

fn attribute_get_request(class_id: u16, instance_id: [u8; 6], attribute_id: i8) -> Vec<u8> {
    let descriptor = CosemAttributeDescriptor {
        class_id,
        instance_id,
        attribute_id,
    };
    let invoke = InvokeIdAndPriority::from_bits(1, true, false);
    let mut buf = [0u8; GET_REQUEST_BUF_LEN];
    let n = GetRequest::put_normal(invoke, descriptor, None, &mut ByteBuffer::new(&mut buf))
        .expect("the get-request fits in GET_REQUEST_BUF_LEN bytes");
    buf[..n].to_vec()
}

/// Encode a `Public` (`0x10`) AARQ with `LN without ciphering` and a proposed
/// `InitiateRequest`.
pub fn public_aarq(max_apdu: usize) -> Vec<u8> {
    let mut initiate_buf = [0u8; INITIATE_BUF_LEN];
    let initiate = InitiateRequest::new(Conformance([0x00, 0x7E, 0x1F]), max_apdu as u16);
    let initiate_len = initiate
        .put(&mut ByteBuffer::new(&mut initiate_buf))
        .expect("the initiate-request fits in INITIATE_BUF_LEN bytes");
    let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
    aarq.user_information = Some(&initiate_buf[..initiate_len]);
    let mut aarq_buf = [0u8; AARQ_BUF_LEN];
    let n = aarq
        .put(&mut ByteBuffer::new(&mut aarq_buf))
        .expect("the AARQ fits in AARQ_BUF_LEN bytes");
    aarq_buf[..n].to_vec()
}

/// Encode `RLRQ` (normal reason, no user-information).
pub fn release_request() -> Vec<u8> {
    let rlrq = RLRQapdu {
        reason: Some(ReleaseRequestReason::Normal),
        user_information: None,
    };
    let mut buf = [0u8; RLRQ_BUF_LEN];
    let n = rlrq
        .put(&mut ByteBuffer::new(&mut buf))
        .expect("the RLRQ fits in RLRQ_BUF_LEN bytes");
    buf[..n].to_vec()
}

async fn read_with_timeout(
    stream: &mut TcpStream,
    buf: &mut [u8],
    duration: Duration,
) -> Result<(Wrapper, usize), RegistrationError> {
    match timeout(duration, read_wpdu(stream, buf)).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(RegistrationError::Io(e)),
        Err(_) => Err(RegistrationError::Timeout),
    }
}

/// Send one `GET` and decode the response. The returned value borrows `rx`.
/// Read a handshake frame while ignoring unsolicited `DataNotification` APDUs.
///
/// Before registration there is no HES association to forward a push to, so it
/// is ignored (the meter may legally send it in a pre-established push AA as
/// soon as TCP is connected). The overall `duration` deadline is preserved.
async fn read_handshake_frame(
    stream: &mut TcpStream,
    buf: &mut [u8],
    duration: Duration,
) -> Result<(Wrapper, usize), RegistrationError> {
    let deadline = tokio::time::Instant::now() + duration;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(RegistrationError::Timeout);
        }
        let (frame, len) = read_with_timeout(stream, buf, remaining).await?;
        if buf.first().copied() == Some(DATA_NOTIFICATION_TAG) {
            continue;
        }
        return Ok((frame, len));
    }
}

async fn exchange_get<'a>(
    stream: &mut TcpStream,
    source: u16,
    destination: u16,
    request: &[u8],
    duration: Duration,
    rx: &'a mut [u8],
) -> Result<GetResponse<'a>, RegistrationError> {
    write_wpdu(stream, source, destination, request).await?;
    let (_, len) = read_handshake_frame(stream, rx, duration).await?;
    GetResponse::get(&mut Reader::new(&rx[..len]))
        .map_err(|_| RegistrationError::Protocol("decode get-response"))
}

fn parse_ldn_response(response: GetResponse<'_>) -> Option<Ldn> {
    match response {
        GetResponse::Normal(normal) => match normal.result {
            GetDataResult::Data(mut reader) => parse_ldn(&mut reader).ok(),
            GetDataResult::DataAccessError(_) => None,
        },
        _ => None,
    }
}

fn parse_ldn(reader: &mut Reader<'_>) -> Result<Ldn, &'static str> {
    let tag = reader.get_u8().map_err(|_| "missing LDN tag")?;
    if !matches!(tag, 0x09 | 0x0A | 0x0C) {
        return Err("LDN is not a string");
    }
    let bytes = get_octet_string(reader).map_err(|_| "malformed LDN")?;
    Ldn::try_new(bytes).map_err(|_| "LDN is longer than 16 octets")
}

fn parse_sap_assignment_response(response: GetResponse<'_>) -> Option<Vec<LogicalDevice>> {
    match response {
        GetResponse::Normal(normal) => match normal.result {
            GetDataResult::Data(mut reader) => parse_sap_assignment(&mut reader).ok(),
            GetDataResult::DataAccessError(_) => None,
        },
        _ => None,
    }
}

/// Parse `SAP_assignment_list ::= array of structure { SAP, logical_device_name }`.
fn parse_sap_assignment(reader: &mut Reader<'_>) -> Result<Vec<LogicalDevice>, &'static str> {
    let tag = reader.get_u8().map_err(|_| "missing SAP assignment tag")?;
    if tag != 0x01 {
        return Err("SAP assignment is not an array");
    }
    let count = get_length(reader).map_err(|_| "bad SAP assignment length")?;
    let mut devices = Vec::new();
    for _ in 0..count {
        let tag = reader.get_u8().map_err(|_| "missing SAP entry tag")?;
        if tag != 0x02 {
            return Err("SAP assignment entry is not a structure");
        }
        let fields = get_length(reader).map_err(|_| "bad SAP entry length")?;
        if fields != 2 {
            return Err("SAP assignment entry must have two fields");
        }
        let tag = reader.get_u8().map_err(|_| "missing SAP tag")?;
        if tag != 0x12 {
            return Err("SAP is not long-unsigned");
        }
        let sap = reader.get_u16().map_err(|_| "truncated SAP")?;
        let ldn = parse_ldn(reader)?;
        if is_meter_wport(sap) && !ldn.is_empty() {
            devices.push(LogicalDevice { ldn, wport: sap });
        }
    }
    Ok(devices)
}

/// The `Public` client wPort used for registration (re-exported for callers
/// that build their own handshake).
pub const REGISTRATION_CLIENT_WPORT: u16 = client_sap::PUBLIC as u16;

#[cfg(test)]
mod tests {
    use super::*;
    use cosempdu::acse::{AAREapdu, AcseServiceUser, AssociateSourceDiagnostic};
    use tokio::net::TcpListener;

    #[test]
    fn release_request_is_five_bytes() {
        assert_eq!(release_request(), [0x62, 0x03, 0x80, 0x01, 0x00]);
    }

    /// The registration client against a hand-rolled meter: AARQ -> AARE,
    /// GET LDN -> Get-Response-Normal. LDN is present, so SAP assignment is not
    /// read. The Public AA is not released.
    #[tokio::test]
    async fn ignores_data_notification_during_registration() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ldn = b"METER".to_vec();

        let meter = tokio::spawn({
            let ldn = ldn.clone();
            async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; MAX_APDU_LEN];

                let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
                // A push from a pre-established AA arrives before AARE: the
                // gateway must ignore it and keep waiting for the handshake.
                write_wpdu(&mut stream, 1, 0x10, &[0x0F, 0xAA])
                    .await
                    .unwrap();
                let aare = AAREapdu {
                    application_context_name: ApplicationContextName::LogicalNameNoCiphering,
                    result: AssociationResult::Accepted,
                    result_source_diagnostic: AssociateSourceDiagnostic::ServiceUser(
                        AcseServiceUser::Null,
                    ),
                    responding_ap_title: None,
                    responding_ae_qualifier: None,
                    responding_ap_invocation_id: None,
                    responding_ae_invocation_id: None,
                    responder_acse_requirements: None,
                    mechanism_name: None,
                    responding_authentication_value: None,
                    user_information: None,
                };
                let mut out = [0u8; 256];
                let n = aare.put(&mut ByteBuffer::new(&mut out)).unwrap();
                write_wpdu(&mut stream, 1, request.source_port(), &out[..n])
                    .await
                    .unwrap();

                let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
                // Another push before the GET response is ignored as well.
                write_wpdu(&mut stream, 1, 0x10, &[0x0F, 0xBB])
                    .await
                    .unwrap();
                let mut response = std::vec::Vec::new();
                response.extend_from_slice(&[0xC4, 0x01, 0x12, 0x00, 0x09, ldn.len() as u8]);
                response.extend_from_slice(&ldn);
                write_wpdu(&mut stream, 1, request.source_port(), &response)
                    .await
                    .unwrap();

                let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
                write_wpdu(
                    &mut stream,
                    1,
                    request.source_port(),
                    &[0x63, 0x03, 0x80, 0x01, 0x00],
                )
                .await
                .unwrap();
            }
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let config = MeterConfig::default();
        let registration = register(&mut stream, &config).await.unwrap();
        assert_eq!(
            registration.logical_devices,
            vec![LogicalDevice {
                ldn: Ldn::try_new(&ldn).unwrap(),
                wport: 1,
            }]
        );
        meter.await.unwrap();
    }

    #[tokio::test]
    async fn registers_against_a_fake_meter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ldn = b"TESTMETER".to_vec();

        let meter = tokio::spawn({
            let ldn = ldn.clone();
            async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; MAX_APDU_LEN];

                // Pass 1: AARQ -> AARE (accepted).
                let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
                let aare = AAREapdu {
                    application_context_name: ApplicationContextName::LogicalNameNoCiphering,
                    result: AssociationResult::Accepted,
                    result_source_diagnostic: AssociateSourceDiagnostic::ServiceUser(
                        AcseServiceUser::Null,
                    ),
                    responding_ap_title: None,
                    responding_ae_qualifier: None,
                    responding_ap_invocation_id: None,
                    responding_ae_invocation_id: None,
                    responder_acse_requirements: None,
                    mechanism_name: None,
                    responding_authentication_value: None,
                    user_information: None,
                };
                let mut out = [0u8; 256];
                let n = aare.put(&mut ByteBuffer::new(&mut out)).unwrap();
                write_wpdu(&mut stream, 1, request.source_port(), &out[..n])
                    .await
                    .unwrap();

                // GET LDN -> Get-Response-Normal carrying the LDN.
                let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
                let mut response = std::vec::Vec::new();
                response.extend_from_slice(&[0xC4, 0x01, 0x12, 0x00, 0x09, ldn.len() as u8]);
                response.extend_from_slice(&ldn);
                write_wpdu(&mut stream, 1, request.source_port(), &response)
                    .await
                    .unwrap();

                // Release the short-lived Public AA after discovery.
                let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
                write_wpdu(
                    &mut stream,
                    1,
                    request.source_port(),
                    &[0x63, 0x03, 0x80, 0x01, 0x00],
                )
                .await
                .unwrap();
            }
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let config = MeterConfig::default();
        let registration = register(&mut stream, &config).await.unwrap();
        assert_eq!(
            registration.logical_devices,
            vec![LogicalDevice {
                ldn: Ldn::try_new(&ldn).unwrap(),
                wport: 1,
            }]
        );
        assert_eq!(registration.discovery, DiscoverySource::Ldn);
        assert_eq!(registration.control_wport, 1);

        meter.await.unwrap();
    }

    #[test]
    fn sap_assignment_fixture_parses() {
        let mut bytes = std::vec::Vec::new();
        bytes.extend_from_slice(&[0xC4, 0x01, 0x12, 0x00, 0x01, 0x02]);
        bytes.extend_from_slice(&[0x02, 0x02, 0x12, 0x00, 0x10, 0x0A, 0x06]);
        bytes.extend_from_slice(b"METERA");
        bytes.extend_from_slice(&[0x02, 0x02, 0x12, 0x00, 0x11, 0x09, 0x06]);
        bytes.extend_from_slice(b"METERB");
        let response = GetResponse::get(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(
            parse_sap_assignment_response(response),
            Some(vec![
                LogicalDevice {
                    ldn: Ldn::try_new(b"METERA").unwrap(),
                    wport: 0x0010,
                },
                LogicalDevice {
                    ldn: Ldn::try_new(b"METERB").unwrap(),
                    wport: 0x0011,
                },
            ])
        );
    }

    /// SAP assignment is authoritative for multi-LD meters; the Management LD
    /// may legitimately have no LDN object of its own.
    #[tokio::test]
    async fn registers_multiple_logical_devices_from_sap_assignment() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let meter = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; MAX_APDU_LEN];

            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            let aare = AAREapdu {
                application_context_name: ApplicationContextName::LogicalNameNoCiphering,
                result: AssociationResult::Accepted,
                result_source_diagnostic: AssociateSourceDiagnostic::ServiceUser(
                    AcseServiceUser::Null,
                ),
                responding_ap_title: None,
                responding_ae_qualifier: None,
                responding_ap_invocation_id: None,
                responding_ae_invocation_id: None,
                responder_acse_requirements: None,
                mechanism_name: None,
                responding_authentication_value: None,
                user_information: None,
            };
            let mut out = [0u8; 256];
            let n = aare.put(&mut ByteBuffer::new(&mut out)).unwrap();
            write_wpdu(&mut stream, 1, request.source_port(), &out[..n])
                .await
                .unwrap();

            // LDN is read first; it is absent, so SAP assignment is used.
            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            write_wpdu(
                &mut stream,
                1,
                request.source_port(),
                &[0xC4, 0x01, 0x12, 0x01, 0x01],
            )
            .await
            .unwrap();

            // SAP assignment then expands the meter into multiple LDs.
            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            let mut response = std::vec::Vec::new();
            // Get-Response-Normal, invoke 1, data: array of two structures.
            response.extend_from_slice(&[0xC4, 0x01, 0x12, 0x00, 0x01, 0x02]);
            // { SAP 0x0010, visible-string "METERA" }
            response.extend_from_slice(&[0x02, 0x02, 0x12, 0x00, 0x10, 0x0A, 0x06]);
            response.extend_from_slice(b"METERA");
            // { SAP 0x0011, octet-string "METERB" }
            response.extend_from_slice(&[0x02, 0x02, 0x12, 0x00, 0x11, 0x09, 0x06]);
            response.extend_from_slice(b"METERB");
            write_wpdu(&mut stream, 1, request.source_port(), &response)
                .await
                .unwrap();

            // Release the short-lived Public AA after discovery.
            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            write_wpdu(
                &mut stream,
                1,
                request.source_port(),
                &[0x63, 0x03, 0x80, 0x01, 0x00],
            )
            .await
            .unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let config = MeterConfig::default();
        let registration = register(&mut stream, &config).await.unwrap();
        assert_eq!(registration.discovery, DiscoverySource::SapAssignment);
        assert_eq!(registration.control_wport, 1);
        assert_eq!(
            registration.logical_devices,
            vec![
                LogicalDevice {
                    ldn: Ldn::try_new(b"METERA").unwrap(),
                    wport: 0x0010,
                },
                LogicalDevice {
                    ldn: Ldn::try_new(b"METERB").unwrap(),
                    wport: 0x0011,
                },
            ]
        );

        meter.await.unwrap();
    }

    #[tokio::test]
    async fn falls_back_to_sap_when_ldn_is_absent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let meter = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; MAX_APDU_LEN];

            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            let aare = AAREapdu {
                application_context_name: ApplicationContextName::LogicalNameNoCiphering,
                result: AssociationResult::Accepted,
                result_source_diagnostic: AssociateSourceDiagnostic::ServiceUser(
                    AcseServiceUser::Null,
                ),
                responding_ap_title: None,
                responding_ae_qualifier: None,
                responding_ap_invocation_id: None,
                responding_ae_invocation_id: None,
                responder_acse_requirements: None,
                mechanism_name: None,
                responding_authentication_value: None,
                user_information: None,
            };
            let mut out = [0u8; 256];
            let n = aare.put(&mut ByteBuffer::new(&mut out)).unwrap();
            write_wpdu(&mut stream, 1, request.source_port(), &out[..n])
                .await
                .unwrap();

            // LDN -> object-unavailable.
            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            write_wpdu(
                &mut stream,
                1,
                request.source_port(),
                &[0xC4, 0x01, 0x12, 0x01, 0x01],
            )
            .await
            .unwrap();

            // SAP assignment -> one logical device.
            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            let mut response = std::vec::Vec::new();
            response.extend_from_slice(&[0xC4, 0x01, 0x12, 0x00, 0x01, 0x01]);
            response.extend_from_slice(&[0x02, 0x02, 0x12, 0x00, 0x10, 0x09, 0x06]);
            response.extend_from_slice(b"METERA");
            write_wpdu(&mut stream, 1, request.source_port(), &response)
                .await
                .unwrap();

            // Release the short-lived Public AA after discovery.
            let (request, _) = read_wpdu(&mut stream, &mut buf).await.unwrap();
            write_wpdu(
                &mut stream,
                1,
                request.source_port(),
                &[0x63, 0x03, 0x80, 0x01, 0x00],
            )
            .await
            .unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let config = MeterConfig::default();
        let registration = register(&mut stream, &config).await.unwrap();
        assert_eq!(registration.discovery, DiscoverySource::SapAssignment);
        assert_eq!(
            registration.logical_devices,
            vec![LogicalDevice {
                ldn: Ldn::try_new(b"METERA").unwrap(),
                wport: 0x0010,
            }]
        );

        meter.await.unwrap();
    }
}
