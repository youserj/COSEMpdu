//! Server-initiated reverse connection configured by a `Push setup` object.
//!
//! In the M2M gateway topology the COSEM server (meter) opens the TCP
//! connection to the gateway, while the gateway remains the DLMS client and
//! sends `AARQ` (Green Book 10.3.6.7, `doc/pushsetup_gateway_address.md`). The
//! TCP connection settings are read from the server's `Push setup` object
//! (class 40, Blue Book 5.4.10):
//!
//! - `send_destination_and_method.destination` — gateway `ip:port`
//!   ([`ConnectionDestination`]);
//! - `port_reference` — logical name of the local `TCP-UDP setup` object
//!   (optional);
//! - `randomisation_start_interval`, `number_of_retries`, `repetition_delay` —
//!   connection attempt timing;
//! - `push_client_SAP` — the client SAP of the pre-established push AA.
//!
//! The physical connection is made by a transport [`Connector`]
//! (`tcp-channel::TcpConnector` for OS sockets). The server core stays
//! transport-agnostic; [`PhysicalDevice::serve_push_connection`] resolves the
//! configuration, asks the connector for a channel, attaches the connection
//! through the device-level [`crate::ConnectionManager`] and serves it with the
//! normal DLMS/COSEM state machine.

use core::fmt;
use core::mem::MaybeUninit;

use cosempdu::buffer::{ByteBuffer, Reader};
use cosempdu::data::{Arena, Codec, Data};
use dlms1::ic::push_setup::{
    message_type, transport_service, ATTR_NUMBER_OF_RETRIES, ATTR_PORT_REFERENCE,
    ATTR_PUSH_CLIENT_SAP, ATTR_RANDOMISATION_START_INTERVAL, ATTR_REPETITION_DELAY,
    ATTR_SEND_DESTINATION_AND_METHOD,
};
use dlms1::ic::{ClassId, SendDestinationAndMethod};
use dlms1::obis::ObisCode;

use crate::{Channel, Connector, Error, LogicalDevice, Media, PhysicalDevice, RomKind, Wrapper};

/// Default pre-established push client SAP (project decision; differs from the
/// confirmed Public `0x10`).
pub const DEFAULT_PUSH_CLIENT_SAP: i8 = 0x40;

/// Stack buffer for one encoded `Push setup` attribute value. The connection
/// planning attributes are small (the largest is
/// `send_destination_and_method`: structure + enum + up to 19-byte destination
/// + enum, well under 64 bytes).
const ATTR_BUF_LEN: usize = 64;

/// Project-specific destination address decoded from
/// `Push setup.send_destination_and_method.destination`.
///
/// The Blue Book leaves the `destination` encoding to the transport service.
/// This project uses a versioned `ip:port` format:
///
/// ```text
/// IPv4: 0x01 || ipv4[4] || port[2]      // 7 bytes, big-endian
/// IPv6: 0x02 || ipv6[16] || port[2]     // 19 bytes, big-endian
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionDestination {
    Ipv4 { address: [u8; 4], port: u16 },
    Ipv6 { address: [u8; 16], port: u16 },
}

impl ConnectionDestination {
    /// Type tag of an IPv4 destination.
    pub const IPV4_TAG: u8 = 0x01;
    /// Type tag of an IPv6 destination.
    pub const IPV6_TAG: u8 = 0x02;

    /// Parse the vendor `destination` octet-string.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes.first().copied()? {
            Self::IPV4_TAG if bytes.len() == 7 => {
                let mut address = [0u8; 4];
                address.copy_from_slice(&bytes[1..5]);
                let port = u16::from_be_bytes([bytes[5], bytes[6]]);
                Some(ConnectionDestination::Ipv4 { address, port })
            }
            Self::IPV6_TAG if bytes.len() == 19 => {
                let mut address = [0u8; 16];
                address.copy_from_slice(&bytes[1..17]);
                let port = u16::from_be_bytes([bytes[17], bytes[18]]);
                Some(ConnectionDestination::Ipv6 { address, port })
            }
            _ => None,
        }
    }

    /// Encode into the vendor `destination` format. Returns the number of bytes
    /// written, or `None` if `out` is too small.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        match self {
            ConnectionDestination::Ipv4 { address, port } => {
                if out.len() < 7 {
                    return None;
                }
                out[0] = Self::IPV4_TAG;
                out[1..5].copy_from_slice(address);
                out[5..7].copy_from_slice(&port.to_be_bytes());
                Some(7)
            }
            ConnectionDestination::Ipv6 { address, port } => {
                if out.len() < 19 {
                    return None;
                }
                out[0] = Self::IPV6_TAG;
                out[1..17].copy_from_slice(address);
                out[17..19].copy_from_slice(&port.to_be_bytes());
                Some(19)
            }
        }
    }

    /// The TCP/UDP port.
    pub const fn port(&self) -> u16 {
        match self {
            ConnectionDestination::Ipv4 { port, .. } | ConnectionDestination::Ipv6 { port, .. } => {
                *port
            }
        }
    }
}

/// Errors resolving the `Push setup` connection configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushSetupError {
    /// No `Push setup` object in the catalog (or the requested OBIS is absent).
    NotFound,
    /// The object at the requested OBIS is not a `Push setup` (class 40).
    WrongClass,
    /// A required attribute descriptor is missing from the attribute table.
    MissingAttribute(i8),
    /// The attribute descriptor exists but its value is not stored (no slot or
    /// `Computed`).
    UnavailableAttribute(i8),
    /// A stored attribute value has an unexpected type or shape.
    InvalidAttribute(i8),
    /// `send_destination_and_method` could not be decoded.
    InvalidSendDestinationAndMethod,
    /// The transport service is not supported by the TCP connection manager.
    UnsupportedTransportService(u8),
    /// The destination is not in the project `ip:port` format.
    InvalidDestination,
    /// `port_reference` is neither empty nor a 6-byte OBIS code.
    InvalidPortReference,
    /// Underlying A-XDR codec error (e.g. the value did not fit the stack buffer).
    Codec(cosempdu::Error),
}

impl fmt::Display for PushSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PushSetupError::NotFound => write!(f, "Push setup object not found"),
            PushSetupError::WrongClass => write!(f, "object is not a Push setup (class 40)"),
            PushSetupError::MissingAttribute(id) => {
                write!(f, "Push setup attribute {id} is missing")
            }
            PushSetupError::UnavailableAttribute(id) => {
                write!(f, "Push setup attribute {id} has no stored value")
            }
            PushSetupError::InvalidAttribute(id) => {
                write!(f, "Push setup attribute {id} has an invalid value")
            }
            PushSetupError::InvalidSendDestinationAndMethod => {
                write!(f, "invalid Push setup send_destination_and_method")
            }
            PushSetupError::UnsupportedTransportService(v) => {
                write!(f, "unsupported transport_service {v}")
            }
            PushSetupError::InvalidDestination => write!(f, "invalid Push setup destination"),
            PushSetupError::InvalidPortReference => write!(f, "invalid Push setup port_reference"),
            PushSetupError::Codec(e) => write!(f, "{e}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PushSetupError {}

impl From<cosempdu::Error> for PushSetupError {
    fn from(e: cosempdu::Error) -> Self {
        PushSetupError::Codec(e)
    }
}

/// Resolved `Push setup` settings used to initiate a TCP connection to the
/// gateway (the `TCP connection manager` configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushSetupConfig {
    /// OBIS of the resolved `Push setup` object.
    pub obis: ObisCode,
    /// Destination (gateway `ip:port`).
    pub destination: ConnectionDestination,
    /// `send_destination_and_method.transport_service`.
    pub transport_service: u8,
    /// `send_destination_and_method.message`.
    pub message_type: u8,
    /// `port_reference` as a logical name, if present and non-empty.
    pub port_reference: Option<ObisCode>,
    /// `push_client_SAP` (client SAP of the pre-established push AA).
    pub push_client_sap: i8,
    /// `randomisation_start_interval`, seconds.
    pub randomisation_start_interval: u16,
    /// `number_of_retries`.
    pub number_of_retries: u8,
    /// `repetition_delay`, seconds.
    pub repetition_delay: u16,
}

impl PushSetupConfig {
    /// Randomised first-attempt delay in seconds, uniformly in
    /// `0..=randomisation_start_interval` (Blue Book 5.4.10).
    pub fn initial_delay_secs(&self, random: u16) -> u16 {
        let span = u32::from(self.randomisation_start_interval) + 1;
        (u32::from(random) % span) as u16
    }

    /// Delay between unsuccessful connection attempts, seconds.
    pub const fn retry_delay_secs(&self) -> u16 {
        self.repetition_delay
    }

    /// Maximum number of retries after an unsuccessful attempt.
    pub const fn max_retries(&self) -> u8 {
        self.number_of_retries
    }
}

impl<const N: usize> LogicalDevice<N> {
    /// Resolve the `Push setup` configuration for the default Push setup object
    /// (`0.0.25.9.0.255`), or the first `Push setup` object in the catalog.
    #[cfg(feature = "connection-manager")]
    pub fn push_setup_config(&self) -> Result<PushSetupConfig, PushSetupError> {
        let index = match self.object_index(&ObisCode::PUSH_SETUP) {
            Some(index) if self.objects[index as usize].class_id() == ClassId::PushSetup => index,
            _ => self
                .objects
                .iter()
                .position(|o| o.class_id() == ClassId::PushSetup)
                .ok_or(PushSetupError::NotFound)? as u16,
        };
        self.push_setup_config_for(index)
    }

    /// Resolve the `Push setup` configuration for the object at an explicit OBIS.
    #[cfg(feature = "connection-manager")]
    pub fn push_setup_config_at(&self, obis: ObisCode) -> Result<PushSetupConfig, PushSetupError> {
        let index = self.object_index(&obis).ok_or(PushSetupError::NotFound)?;
        if self.objects[index as usize].class_id() != ClassId::PushSetup {
            return Err(PushSetupError::WrongClass);
        }
        self.push_setup_config_for(index)
    }

    #[cfg(feature = "connection-manager")]
    fn push_setup_config_for(&self, index: u16) -> Result<PushSetupConfig, PushSetupError> {
        let obis = self.objects[index as usize].obis();

        let (transport, message, destination) =
            self.with_attr_data(index, ATTR_SEND_DESTINATION_AND_METHOD, |data| {
                let dm = data
                    .recast::<SendDestinationAndMethod<'_>>()
                    .map_err(|_| PushSetupError::InvalidSendDestinationAndMethod)?;
                let destination = ConnectionDestination::parse(dm.destination)
                    .ok_or(PushSetupError::InvalidDestination)?;
                Ok((dm.transport_service, dm.message, destination))
            })?;

        if transport != transport_service::TCP && transport != transport_service::DLMS_GATEWAY {
            return Err(PushSetupError::UnsupportedTransportService(transport));
        }
        // Only A-XDR encoded xDLMS APDUs are meaningful for the DLMS connection
        // manager (v0: 2, v1/v2: 4). Reject XML/manufacturer-specific encodings.
        if message != message_type::A_XDR && message != message_type::A_XDR_V0 {
            return Err(PushSetupError::InvalidSendDestinationAndMethod);
        }

        let port_reference = self.push_setup_port_reference(index)?;
        let push_client_sap = match self.attr(index, ATTR_PUSH_CLIENT_SAP) {
            None => DEFAULT_PUSH_CLIENT_SAP,
            Some(_) => self.with_attr_data(index, ATTR_PUSH_CLIENT_SAP, |data| {
                data.as_integer()
                    .ok_or(PushSetupError::InvalidAttribute(ATTR_PUSH_CLIENT_SAP))
            })?,
        };
        let randomisation_start_interval =
            self.optional_long_unsigned(index, ATTR_RANDOMISATION_START_INTERVAL)?;
        let number_of_retries = self.optional_unsigned(index, ATTR_NUMBER_OF_RETRIES)?;
        let repetition_delay = self.optional_long_unsigned(index, ATTR_REPETITION_DELAY)?;

        Ok(PushSetupConfig {
            obis,
            destination,
            transport_service: transport,
            message_type: message,
            port_reference,
            push_client_sap,
            randomisation_start_interval,
            number_of_retries,
            repetition_delay,
        })
    }

    #[cfg(feature = "connection-manager")]
    fn push_setup_port_reference(&self, index: u16) -> Result<Option<ObisCode>, PushSetupError> {
        if self.attr(index, ATTR_PORT_REFERENCE).is_none() {
            return Ok(None);
        }
        self.with_attr_data(index, ATTR_PORT_REFERENCE, |data| {
            let bytes = data
                .as_octet_string()
                .ok_or(PushSetupError::InvalidPortReference)?;
            if bytes.is_empty() {
                return Ok(None);
            }
            if bytes.len() != 6 {
                return Err(PushSetupError::InvalidPortReference);
            }
            Ok(Some(ObisCode::from_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
            ])))
        })
    }

    #[cfg(feature = "connection-manager")]
    fn optional_long_unsigned(&self, index: u16, attr_id: i8) -> Result<u16, PushSetupError> {
        if self.attr(index, attr_id).is_none() {
            return Ok(0);
        }
        self.with_attr_data(index, attr_id, |data| {
            data.as_long_unsigned()
                .ok_or(PushSetupError::InvalidAttribute(attr_id))
        })
    }

    #[cfg(feature = "connection-manager")]
    fn optional_unsigned(&self, index: u16, attr_id: i8) -> Result<u8, PushSetupError> {
        if self.attr(index, attr_id).is_none() {
            return Ok(0);
        }
        self.with_attr_data(index, attr_id, |data| {
            data.as_unsigned()
                .ok_or(PushSetupError::InvalidAttribute(attr_id))
        })
    }

    /// Encode one stored attribute value into `out` and pass its decoded
    /// [`Data`] to `f`.
    #[cfg(feature = "connection-manager")]
    fn with_attr_data<R>(
        &self,
        index: u16,
        attr_id: i8,
        f: impl FnOnce(Data<'_>) -> Result<R, PushSetupError>,
    ) -> Result<R, PushSetupError> {
        let desc = self
            .attr(index, attr_id)
            .ok_or(PushSetupError::MissingAttribute(attr_id))?;
        let codec: &dyn Codec = match desc.kind {
            RomKind::Static(slot) => self
                .codecs
                .get(slot as usize)
                .copied()
                .ok_or(PushSetupError::UnavailableAttribute(attr_id))?,
            RomKind::Dynamic(slot) | RomKind::Persistent(slot) => self
                .mutable
                .get(slot as usize)
                .and_then(|c| c.as_deref())
                .ok_or(PushSetupError::UnavailableAttribute(attr_id))?,
            RomKind::Computed => return Err(PushSetupError::UnavailableAttribute(attr_id)),
        };
        let mut bytes = [0u8; ATTR_BUF_LEN];
        let n = {
            let mut buf = ByteBuffer::new(&mut bytes);
            codec.put(&mut buf).map_err(PushSetupError::Codec)?;
            buf.pos()
        };
        let mut reader = Reader::new(&bytes[..n]);
        let mut storage: [MaybeUninit<Data<'_>>; 16] = [MaybeUninit::uninit(); 16];
        let mut arena = Arena::new(&mut storage);
        let data = Data::get(&mut reader, &mut arena).map_err(PushSetupError::Codec)?;
        f(data)
    }
}

#[cfg(feature = "connection-manager")]
impl<const M: usize, const N: usize, const D: usize, const BT: usize, const H: usize>
    PhysicalDevice<M, N, D, BT, H>
{
    /// Establish a connection to the destination configured in a logical
    /// device's `Push setup` object through the [`Connector`] and serve it as a
    /// normal DLMS/COSEM connection (the remote gateway is the DLMS client and
    /// sends `AARQ`).
    ///
    /// The physical connection (and its transport slot) belongs to the
    /// device-level [`crate::ConnectionManager`]; WPDUs are routed to the owning
    /// logical device by the [`crate::Dispatcher`].
    ///
    /// This is one connection attempt; the caller applies the retry schedule
    /// from [`PushSetupConfig`] (`initial_delay_secs`, `max_retries`,
    /// `retry_delay_secs`).
    #[cfg(feature = "connection-manager")]
    pub async fn serve_push_connection<C>(&mut self, connector: &mut C) -> Result<(), Error>
    where
        C: Connector,
        C::Channel: crate::Channel<Frame = Wrapper>,
    {
        let (server_sap, destination) = self
            .logical_devices
            .iter()
            .find_map(|device| {
                device
                    .push_setup_config()
                    .ok()
                    .map(|config| (device.server_sap(), config.destination))
            })
            .ok_or(Error::PushSetup(PushSetupError::NotFound))?;

        let mut channel = connector.connect(&destination).await?;
        let mut session = self
            .connection_manager
            .on_connect::<{ crate::ASSOC_SLOTS }>(server_sap, Media::Tcp)?;

        let result = loop {
            let (received, apdu_len) = match channel.read(session.rx_mut()).await {
                Ok(value) => value,
                Err(e) => break Err(Error::from(e)),
            };
            session.set_rx_len(apdu_len);
            let send = self.dispatcher().bind_and_process(&mut session, received);
            session.clear_rx();
            match send {
                Ok(true) => {
                    if let Err(e) = channel.write(session.tx()).await {
                        break Err(Error::from(e));
                    }
                }
                Ok(false) => {}
                Err(e) => break Err(e),
            }
        };

        self.dispatcher().close(&mut session);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosempdu::buffer::ByteBuffer;
    use cosempdu::data::{Codec, Data};
    use dlms1::common_data_types::{Integer, LongUnsigned, OctetStringSized, Unsigned};
    use dlms1::ic::push_setup::PushSetup;
    use dlms1::ic::{AttributeAccessMode, AttributeKey, InterfaceClass};
    use dlms1::obis::ObisCode;

    use crate::{AttrDesc, AttrKind, AttrSpec, SERVER_SAP};

    /// Codec that only encodes a fixed `Data` value (sufficient for reading
    /// Push setup attributes in these tests).
    struct FixedData(Data<'static>);

    impl Codec for FixedData {
        fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
            self.0.put(buf)
        }

        fn assign(&mut self, _data: &Data<'_>) -> cosempdu::Result<()> {
            Err(cosempdu::Error::Message("read-only test codec"))
        }
    }

    static PUSH_SETUP_OBJ: PushSetup = PushSetup::new(ObisCode::PUSH_SETUP);
    static OBJECT_PAIRS: [(&dyn InterfaceClass, ObisCode); 1] =
        [(&PUSH_SETUP_OBJ, PUSH_SETUP_OBJ.obis)];
    static OBJECTS: [&'static dyn InterfaceClass; 1] =
        crate::merge_objects::<1>(&[], &OBJECT_PAIRS);

    static SEND: FixedData = FixedData(Data::Structure(&[
        Data::Enum(0),
        Data::OctetString(&[0x01, 127, 0, 0, 1, 0x0F, 0xDB]),
        Data::Enum(4),
    ]));
    static RANDOM: LongUnsigned = LongUnsigned(120);
    static RETRIES: Unsigned = Unsigned(3);
    static DELAY: LongUnsigned = LongUnsigned(30);
    static SAP: Integer = Integer(64);
    static PORT_REF: OctetStringSized<6> = OctetStringSized([0, 0, 25, 0, 0, 255]);

    static ATTR_SPECS: [AttrSpec; 6] = [
        AttrSpec {
            key: AttributeKey::new(ObisCode::PUSH_SETUP, ATTR_SEND_DESTINATION_AND_METHOD),
            access: RO_TEST,
            kind: AttrKind::Static(&SEND),
        },
        AttrSpec {
            key: AttributeKey::new(ObisCode::PUSH_SETUP, ATTR_RANDOMISATION_START_INTERVAL),
            access: RO_TEST,
            kind: AttrKind::Static(&RANDOM),
        },
        AttrSpec {
            key: AttributeKey::new(ObisCode::PUSH_SETUP, ATTR_NUMBER_OF_RETRIES),
            access: RO_TEST,
            kind: AttrKind::Static(&RETRIES),
        },
        AttrSpec {
            key: AttributeKey::new(ObisCode::PUSH_SETUP, ATTR_REPETITION_DELAY),
            access: RO_TEST,
            kind: AttrKind::Static(&DELAY),
        },
        AttrSpec {
            key: AttributeKey::new(ObisCode::PUSH_SETUP, ATTR_PUSH_CLIENT_SAP),
            access: RO_TEST,
            kind: AttrKind::Static(&SAP),
        },
        AttrSpec {
            key: AttributeKey::new(ObisCode::PUSH_SETUP, ATTR_PORT_REFERENCE),
            access: RO_TEST,
            kind: AttrKind::Static(&PORT_REF),
        },
    ];
    const RO_TEST: crate::Access = crate::Access::new(
        AttributeAccessMode::ReadOnly,
        AttributeAccessMode::ReadOnly,
        AttributeAccessMode::ReadOnly,
    );
    static ROM_ATTRS: [AttrDesc; 6] = crate::merge_attrs::<6>(&[], &OBJECT_PAIRS, &[], &ATTR_SPECS);
    static CODECS: [&dyn Codec; 6] = crate::merge_codecs::<6>(&[], &ATTR_SPECS);
    static EMPTY_METHODS: [crate::MethodDesc; 0] = [];
    static mut MUTABLE: [Option<&'static mut dyn Codec>; 0] = [];

    fn device() -> LogicalDevice<1> {
        // SAFETY: the test module is single-threaded per test and `MUTABLE` is
        // empty (no stored values are ever mutated through it).
        let mutable = unsafe { &mut *core::ptr::addr_of_mut!(MUTABLE) };
        LogicalDevice::<1>::with_capacity(
            &OBJECTS,
            &ROM_ATTRS,
            &EMPTY_METHODS,
            &CODECS,
            mutable,
            SERVER_SAP,
        )
    }

    #[test]
    fn resolves_push_setup_config() {
        let device = device();
        let config = device.push_setup_config().unwrap();
        assert_eq!(config.obis, ObisCode::PUSH_SETUP);
        assert_eq!(
            config.destination,
            ConnectionDestination::Ipv4 {
                address: [127, 0, 0, 1],
                port: 4059,
            }
        );
        assert_eq!(config.transport_service, transport_service::TCP);
        assert_eq!(config.message_type, message_type::A_XDR);
        assert_eq!(config.push_client_sap, 64);
        assert_eq!(config.randomisation_start_interval, 120);
        assert_eq!(config.number_of_retries, 3);
        assert_eq!(config.repetition_delay, 30);
        assert_eq!(
            config.port_reference,
            Some(ObisCode::new(0, 0, 25, 0, 0, 255))
        );
        assert_eq!(config.initial_delay_secs(60), 60);
        assert_eq!(config.initial_delay_secs(120), 120);
        assert_eq!(config.initial_delay_secs(121), 0);
        assert_eq!(config.initial_delay_secs(122), 1);
        assert_eq!(config.retry_delay_secs(), 30);
        assert_eq!(config.max_retries(), 3);
    }

    #[test]
    fn connection_destination_roundtrip() {
        let ipv4 = ConnectionDestination::Ipv4 {
            address: [192, 168, 1, 10],
            port: 4059,
        };
        let mut buf = [0u8; 19];
        let n = ipv4.encode(&mut buf).unwrap();
        assert_eq!(n, 7);
        assert_eq!(ConnectionDestination::parse(&buf[..n]), Some(ipv4));

        let ipv6 = ConnectionDestination::Ipv6 {
            address: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 1234,
        };
        let n = ipv6.encode(&mut buf).unwrap();
        assert_eq!(n, 19);
        assert_eq!(ConnectionDestination::parse(&buf[..n]), Some(ipv6));

        assert!(ConnectionDestination::parse(&[]).is_none());
        assert!(ConnectionDestination::parse(&[0x01, 127, 0, 0, 1]).is_none());
        assert!(ConnectionDestination::parse(&[0x03; 7]).is_none());
    }

    #[test]
    fn missing_push_setup_is_reported() {
        static EMPTY_OBJECTS: [&'static dyn InterfaceClass; 0] = [];
        static EMPTY_ATTRS: [AttrDesc; 0] = [];
        static EMPTY_METHODS: [crate::MethodDesc; 0] = [];
        static EMPTY_CODECS: [&'static dyn Codec; 0] = [];
        static mut EMPTY_MUTABLE: [Option<&'static mut dyn Codec>; 0] = [];
        // SAFETY: empty mutable slice unique to this test.
        let mutable = unsafe { &mut *core::ptr::addr_of_mut!(EMPTY_MUTABLE) };
        let device = LogicalDevice::<1>::with_capacity(
            &EMPTY_OBJECTS,
            &EMPTY_ATTRS,
            &EMPTY_METHODS,
            &EMPTY_CODECS,
            mutable,
            SERVER_SAP,
        );
        assert_eq!(device.push_setup_config(), Err(PushSetupError::NotFound));
        assert_eq!(
            device.push_setup_config_at(ObisCode::new(1, 0, 1, 8, 0, 255)),
            Err(PushSetupError::NotFound)
        );
    }
}
