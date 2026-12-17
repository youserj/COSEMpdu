//! COSEM interface class "Push setup" (class_id 40, version 1).
//!
//! Blue Book Ed. 14, 5.4.10. The class carries the list of attributes to push,
//! the destination and transport method, communication windows and retry
//! settings. In the M2M gateway topology the `TCP connection manager` of the
//! server reads `send_destination_and_method.destination` (and the timing
//! attributes) to establish the reverse TCP connection to the gateway; see
//! `doc/pushsetup_gateway_address.md`.

use cosempdu::data::{Data, FromStructure};

use crate::error::{Error, Result};
use crate::ic::{
    AttributeInfo, AttributeKey, AttributeType, ClassId, Classifier, CommonDataType,
    InterfaceClass, MethodKey, Validator, V1,
};
use crate::obis::ObisCode;

/// Attribute 1 — `logical_name` (octet-string, universal).
pub const ATTR_LOGICAL_NAME: i8 = 1;
/// Attribute 2 — `push_object_list` (`array` of `push_object_definition`).
pub const ATTR_PUSH_OBJECT_LIST: i8 = 2;
/// Attribute 3 — `send_destination_and_method` (`structure`).
pub const ATTR_SEND_DESTINATION_AND_METHOD: i8 = 3;
/// Attribute 4 — `communication_window` (`array`).
pub const ATTR_COMMUNICATION_WINDOW: i8 = 4;
/// Attribute 5 — `randomisation_start_interval` (`long-unsigned`, seconds).
pub const ATTR_RANDOMISATION_START_INTERVAL: i8 = 5;
/// Attribute 6 — `number_of_retries` (`unsigned`).
pub const ATTR_NUMBER_OF_RETRIES: i8 = 6;
/// Attribute 7 — `repetition_delay` (`long-unsigned`, seconds).
pub const ATTR_REPETITION_DELAY: i8 = 7;
/// Attribute 8 — `port_reference` (`octet-string`).
pub const ATTR_PORT_REFERENCE: i8 = 8;
/// Attribute 9 — `push_client_SAP` (`integer`).
pub const ATTR_PUSH_CLIENT_SAP: i8 = 9;
/// Attribute 10 — `push_protection_parameters` (`array`).
pub const ATTR_PUSH_PROTECTION_PARAMETERS: i8 = 10;

/// Method 1 — `push(data)` (`data ::= integer(0)`).
pub const METHOD_PUSH: i8 = 1;

/// `transport_service_type` values (Blue Book Ed. 14, 4.4.8.2).
pub mod transport_service {
    /// TCP.
    pub const TCP: u8 = 0;
    /// UDP.
    pub const UDP: u8 = 1;
    /// SMS.
    pub const SMS: u8 = 4;
    /// HDLC.
    pub const HDLC: u8 = 5;
    /// DLMS gateway.
    pub const DLMS_GATEWAY: u8 = 8;
}

/// `message_type` values (Blue Book Ed. 14, 4.4.8.2).
pub mod message_type {
    /// A-XDR encoded xDLMS APDU (Push setup v0).
    pub const A_XDR_V0: u8 = 2;
    /// XML encoded xDLMS APDU (Push setup v0).
    pub const XML_V0: u8 = 3;
    /// A-XDR encoded xDLMS APDU (Push setup v1/v2).
    pub const A_XDR: u8 = 4;
    /// XML encoded xDLMS APDU (Push setup v1/v2).
    pub const XML: u8 = 5;
}

/// `send_destination_and_method ::= structure { transport_service, destination, message }`.
///
/// Borrows `destination` from the decoded A-XDR buffer. Its encoding depends on
/// the transport service (Blue Book 4.4.8.2); the interpretation is transport
/// specific and lives outside the COSEM interface class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendDestinationAndMethod<'a> {
    /// Transport service type (see [`transport_service`]).
    pub transport_service: u8,
    /// Encoded destination octet-string.
    pub destination: &'a [u8],
    /// Message encoding (see [`message_type`]).
    pub message: u8,
}

impl<'a> FromStructure<'a> for SendDestinationAndMethod<'a> {
    fn from_structure(fields: &'a [Data<'a>]) -> cosempdu::Result<Self> {
        if fields.len() != 3 {
            return Err(cosempdu::Error::Message(
                "send_destination_and_method must be a structure of three fields",
            ));
        }
        let transport_service = fields[0].as_enum().ok_or(cosempdu::Error::Message(
            "field 0 must be a transport_service enum",
        ))?;
        let destination = fields[1].as_octet_string().ok_or(cosempdu::Error::Message(
            "field 1 must be a destination octet-string",
        ))?;
        let message = fields[2].as_enum().ok_or(cosempdu::Error::Message(
            "field 2 must be a message_type enum",
        ))?;
        Ok(SendDestinationAndMethod {
            transport_service,
            destination,
            message,
        })
    }
}

/// Validates `push_object_list` (array of `push_object_definition` structures).
#[derive(Debug)]
pub struct PushObjectListValidator;

impl Validator for PushObjectListValidator {
    fn validate(&self, data: &Data<'_>) -> Result<()> {
        let items = data
            .as_array()
            .ok_or(Error::Codec(cosempdu::Error::Message(
                "push_object_list must be an array",
            )))?;
        for item in items {
            let fields = item
                .as_structure()
                .ok_or(Error::Codec(cosempdu::Error::Message(
                    "push_object_definition must be a structure",
                )))?;
            if fields.len() != 5 {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "push_object_definition must have five fields",
                )));
            }
            if fields[0].as_long_unsigned().is_none() {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "push_object_definition.class_id must be long-unsigned",
                )));
            }
            let name_is_string = matches!(
                fields[1],
                Data::OctetString(_) | Data::VisibleString(_) | Data::Utf8String(_)
            );
            if !name_is_string {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "push_object_definition.logical_name must be a string",
                )));
            }
            if fields[2].as_integer().is_none() {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "push_object_definition.attribute_index must be integer",
                )));
            }
            if fields[3].as_long_unsigned().is_none() {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "push_object_definition.data_index must be long-unsigned",
                )));
            }
            let restriction =
                fields[4]
                    .as_structure()
                    .ok_or(Error::Codec(cosempdu::Error::Message(
                        "push_object_definition.restriction must be a structure",
                    )))?;
            if restriction.len() != 2 || restriction[0].as_enum().is_none() {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "restriction_element must be a structure { enum, CHOICE }",
                )));
            }
        }
        Ok(())
    }
}

/// Validator instance for `push_object_list`.
pub const PUSH_OBJECT_LIST_VALIDATOR: &dyn Validator = &PushObjectListValidator;

/// Validates `send_destination_and_method`.
#[derive(Debug)]
pub struct SendDestinationAndMethodValidator;

impl Validator for SendDestinationAndMethodValidator {
    fn validate(&self, data: &Data<'_>) -> Result<()> {
        data.recast::<SendDestinationAndMethod<'_>>()
            .map_err(Error::from)
            .map(|_| ())
    }
}

/// Validator instance for `send_destination_and_method`.
pub const SEND_DESTINATION_AND_METHOD_VALIDATOR: &dyn Validator =
    &SendDestinationAndMethodValidator;

/// Validates `communication_window` (array of `{ start_time, end_time }`).
#[derive(Debug)]
pub struct CommunicationWindowValidator;

impl Validator for CommunicationWindowValidator {
    fn validate(&self, data: &Data<'_>) -> Result<()> {
        let items = data
            .as_array()
            .ok_or(Error::Codec(cosempdu::Error::Message(
                "communication_window must be an array",
            )))?;
        for item in items {
            let fields = item
                .as_structure()
                .ok_or(Error::Codec(cosempdu::Error::Message(
                    "window_element must be a structure",
                )))?;
            if fields.len() != 2
                || fields[0].as_octet_string().is_none()
                || fields[1].as_octet_string().is_none()
            {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "window_element must be a structure of two octet-strings",
                )));
            }
        }
        Ok(())
    }
}

/// Validator instance for `communication_window`.
pub const COMMUNICATION_WINDOW_VALIDATOR: &dyn Validator = &CommunicationWindowValidator;

/// Validates `push_protection_parameters` (array of protection parameter entries).
#[derive(Debug)]
pub struct PushProtectionParametersValidator;

impl Validator for PushProtectionParametersValidator {
    fn validate(&self, data: &Data<'_>) -> Result<()> {
        let items = data
            .as_array()
            .ok_or(Error::Codec(cosempdu::Error::Message(
                "push_protection_parameters must be an array",
            )))?;
        for item in items {
            let fields = item
                .as_structure()
                .ok_or(Error::Codec(cosempdu::Error::Message(
                    "protection_parameters_element must be a structure",
                )))?;
            if fields.len() != 2
                || fields[0].as_enum().is_none()
                || fields[1].as_structure().is_none()
            {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "protection_parameters_element must be a structure { enum, structure }",
                )));
            }
        }
        Ok(())
    }
}

/// Validator instance for `push_protection_parameters`.
pub const PUSH_PROTECTION_PARAMETERS_VALIDATOR: &dyn Validator = &PushProtectionParametersValidator;

/// COSEM interface class "Push setup" (class_id 40): a static object descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushSetup {
    pub obis: ObisCode,
}

impl PushSetup {
    pub const fn new(obis: ObisCode) -> Self {
        PushSetup { obis }
    }

    /// Key of the `push_object_list` attribute.
    pub const fn push_object_list(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_PUSH_OBJECT_LIST)
    }

    /// Key of the `send_destination_and_method` attribute.
    pub const fn send_destination_and_method(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_SEND_DESTINATION_AND_METHOD)
    }

    /// Key of the `communication_window` attribute.
    pub const fn communication_window(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_COMMUNICATION_WINDOW)
    }

    /// Key of the `randomisation_start_interval` attribute.
    pub const fn randomisation_start_interval(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_RANDOMISATION_START_INTERVAL)
    }

    /// Key of the `number_of_retries` attribute.
    pub const fn number_of_retries(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_NUMBER_OF_RETRIES)
    }

    /// Key of the `repetition_delay` attribute.
    pub const fn repetition_delay(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_REPETITION_DELAY)
    }

    /// Key of the `port_reference` attribute.
    pub const fn port_reference(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_PORT_REFERENCE)
    }

    /// Key of the `push_client_SAP` attribute.
    pub const fn push_client_sap(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_PUSH_CLIENT_SAP)
    }

    /// Key of the `push_protection_parameters` attribute.
    pub const fn push_protection_parameters(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_PUSH_PROTECTION_PARAMETERS)
    }

    /// Key of the `push` method (method 1).
    pub const fn push(&self) -> MethodKey {
        MethodKey::new(self.obis, METHOD_PUSH)
    }
}

impl InterfaceClass for PushSetup {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn class_id(&self) -> ClassId {
        ClassId::PushSetup
    }

    fn version(&self) -> u8 {
        V1
    }

    fn obis(&self) -> ObisCode {
        self.obis
    }

    fn attributes(&self) -> &'static [AttributeInfo] {
        &[
            // 2. push_object_list
            AttributeInfo {
                data_type: AttributeType::Validator(PUSH_OBJECT_LIST_VALIDATOR),
                min: None,
                max: None,
                default: None,
                classifier: Classifier::Static,
            },
            // 3. send_destination_and_method
            AttributeInfo {
                data_type: AttributeType::Validator(SEND_DESTINATION_AND_METHOD_VALIDATOR),
                min: None,
                max: None,
                default: None,
                classifier: Classifier::Static,
            },
            // 4. communication_window
            AttributeInfo {
                data_type: AttributeType::Validator(COMMUNICATION_WINDOW_VALIDATOR),
                min: None,
                max: None,
                default: None,
                classifier: Classifier::Static,
            },
            // 5. randomisation_start_interval
            AttributeInfo {
                data_type: AttributeType::Common(CommonDataType::LongUnsigned),
                min: None,
                max: None,
                default: Some(Data::LongUnsigned(0)),
                classifier: Classifier::Static,
            },
            // 6. number_of_retries
            AttributeInfo {
                data_type: AttributeType::Common(CommonDataType::Unsigned),
                min: None,
                max: None,
                default: Some(Data::Unsigned(0)),
                classifier: Classifier::Static,
            },
            // 7. repetition_delay
            AttributeInfo {
                data_type: AttributeType::Common(CommonDataType::LongUnsigned),
                min: None,
                max: None,
                default: Some(Data::LongUnsigned(0)),
                classifier: Classifier::Static,
            },
            // 8. port_reference
            AttributeInfo {
                data_type: AttributeType::Common(CommonDataType::OctetString),
                min: None,
                max: None,
                default: None,
                classifier: Classifier::Static,
            },
            // 9. push_client_SAP
            AttributeInfo {
                data_type: AttributeType::Common(CommonDataType::Integer),
                min: None,
                max: None,
                default: None,
                classifier: Classifier::Static,
            },
            // 10. push_protection_parameters
            AttributeInfo {
                data_type: AttributeType::Validator(PUSH_PROTECTION_PARAMETERS_VALIDATOR),
                min: None,
                max: None,
                default: None,
                classifier: Classifier::Static,
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ic::AttributeType;

    fn destination_and_method() -> Data<'static> {
        Data::Structure(&[
            Data::Enum(transport_service::TCP),
            Data::OctetString(&[0x01, 127, 0, 0, 1, 0x0F, 0xDB]),
            Data::Enum(message_type::A_XDR),
        ])
    }

    #[test]
    fn descriptor() {
        let obj = PushSetup::new(ObisCode::PUSH_SETUP);
        assert_eq!(obj.class_id(), ClassId::PushSetup);
        assert_eq!(obj.version(), V1);
        assert_eq!(obj.obis(), ObisCode::new(0, 0, 25, 9, 0, 255));
        assert_eq!(obj.attributes().len(), 9);
        assert_eq!(obj.attr_key(2).map(|k| k.attribute_id), Some(2));
        assert_eq!(obj.attr_key(10).map(|k| k.attribute_id), Some(10));
        assert_eq!(obj.attr_key(11), None);
        assert_eq!(obj.push().method_id, METHOD_PUSH);
        assert!(matches!(
            obj.attributes()[0].data_type,
            AttributeType::Validator(_)
        ));
    }

    #[test]
    fn parses_send_destination_and_method() {
        let dm = destination_and_method()
            .recast::<SendDestinationAndMethod<'_>>()
            .unwrap();
        assert_eq!(dm.transport_service, transport_service::TCP);
        assert_eq!(dm.message, message_type::A_XDR);
        assert_eq!(dm.destination, &[0x01, 127, 0, 0, 1, 0x0F, 0xDB]);
    }

    #[test]
    fn validators_accept_and_reject() {
        SEND_DESTINATION_AND_METHOD_VALIDATOR
            .validate(&destination_and_method())
            .unwrap();
        assert!(SEND_DESTINATION_AND_METHOD_VALIDATOR
            .validate(&Data::Structure(&[Data::Enum(0)]))
            .is_err());

        PUSH_OBJECT_LIST_VALIDATOR
            .validate(&Data::Array(&[]))
            .unwrap();
        let item = Data::Structure(&[
            Data::LongUnsigned(1),
            Data::OctetString(&[0, 0, 42, 0, 0, 255]),
            Data::Integer(2),
            Data::LongUnsigned(0),
            Data::Structure(&[Data::Enum(0), Data::NullData]),
        ]);
        PUSH_OBJECT_LIST_VALIDATOR
            .validate(&Data::Array(&[item]))
            .unwrap();
        let bad = Data::Structure(&[
            Data::LongUnsigned(1),
            Data::OctetString(&[0, 0, 42, 0, 0, 255]),
            Data::Integer(2),
            Data::LongUnsigned(0),
        ]);
        assert!(PUSH_OBJECT_LIST_VALIDATOR
            .validate(&Data::Array(&[bad]))
            .is_err());

        COMMUNICATION_WINDOW_VALIDATOR
            .validate(&Data::Array(&[]))
            .unwrap();
        let window = Data::Structure(&[
            Data::OctetString(&[0xFF; 12]),
            Data::OctetString(&[0xFF; 12]),
        ]);
        COMMUNICATION_WINDOW_VALIDATOR
            .validate(&Data::Array(&[window]))
            .unwrap();

        PUSH_PROTECTION_PARAMETERS_VALIDATOR
            .validate(&Data::Array(&[]))
            .unwrap();
        let protection =
            Data::Structure(&[Data::Enum(0), Data::Structure(&[Data::OctetString(&[])])]);
        PUSH_PROTECTION_PARAMETERS_VALIDATOR
            .validate(&Data::Array(&[protection]))
            .unwrap();
    }
}
