//! COSEM interface class "SAP assignment" (class_id 17, version 0).

use cosempdu::data::Data;

use crate::error::{Error, Result};
use crate::ic::{
    AttributeInfo, AttributeKey, AttributeType, ClassId, Classifier, InterfaceClass, Validator, V0,
};
use crate::obis::ObisCode;

/// Attribute 1 — `logical_name` (octet-string).
pub const ATTR_LOGICAL_NAME: i8 = 1;
/// Attribute 2 — `SAP_assignment_list` (`asslist_type`).
pub const ATTR_SAP_ASSIGNMENT_LIST: i8 = 2;

/// Validates `SAP_assignment_list`:
/// `array of structure { SAP: long-unsigned, logical_device_name: string }`.
#[derive(Debug)]
pub struct SapAssignmentListValidator;

impl Validator for SapAssignmentListValidator {
    fn validate(&self, data: &Data<'_>) -> Result<()> {
        let items = data
            .as_array()
            .ok_or(Error::Codec(cosempdu::Error::Message(
                "SAP_assignment_list must be an array",
            )))?;
        for item in items {
            let fields = item
                .as_structure()
                .ok_or(Error::Codec(cosempdu::Error::Message(
                    "SAP assignment element must be a structure",
                )))?;
            if fields.len() != 2 {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "SAP assignment element must have two fields",
                )));
            }
            if fields[0].as_long_unsigned().is_none() {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "SAP must be long-unsigned",
                )));
            }
            let name_is_string = matches!(
                fields[1],
                Data::OctetString(_) | Data::VisibleString(_) | Data::Utf8String(_)
            );
            if !name_is_string {
                return Err(Error::Codec(cosempdu::Error::Message(
                    "logical_device_name must be a string",
                )));
            }
        }
        Ok(())
    }
}

/// Validator instance for `SAP_assignment_list` (as a trait object).
pub const SAP_ASSIGNMENT_LIST_VALIDATOR: &dyn Validator = &SapAssignmentListValidator;

/// COSEM interface class "SAP assignment" (class_id 17): a static object
/// descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SapAssignment {
    pub obis: ObisCode,
}

impl SapAssignment {
    pub const fn new(obis: ObisCode) -> Self {
        SapAssignment { obis }
    }

    /// Key of the `SAP_assignment_list` attribute.
    pub const fn sap_assignment_list(&self) -> AttributeKey {
        AttributeKey::new(self.obis, ATTR_SAP_ASSIGNMENT_LIST)
    }
}

impl InterfaceClass for SapAssignment {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn class_id(&self) -> ClassId {
        ClassId::SapAssignment
    }

    fn version(&self) -> u8 {
        V0
    }

    fn obis(&self) -> ObisCode {
        self.obis
    }

    fn attributes(&self) -> &'static [AttributeInfo] {
        &[AttributeInfo {
            data_type: AttributeType::Validator(SAP_ASSIGNMENT_LIST_VALIDATOR),
            min: None,
            max: None,
            default: None,
            classifier: Classifier::Dynamic,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ic::AttributeType;

    fn valid_list() -> Data<'static> {
        Data::Array(&[
            Data::Structure(&[Data::LongUnsigned(0x0080), Data::OctetString(b"METER0001")]),
            Data::Structure(&[Data::LongUnsigned(0x0081), Data::VisibleString("METER0002")]),
        ])
    }

    #[test]
    fn descriptor() {
        let obj = SapAssignment::new(ObisCode::SAP_ASSIGNMENT);
        assert_eq!(obj.class_id(), ClassId::SapAssignment);
        assert_eq!(obj.version(), V0);
        assert_eq!(obj.obis(), ObisCode::new(0, 0, 41, 0, 0, 255));
        let attrs = obj.attributes();
        assert_eq!(attrs.len(), 1);
        assert!(matches!(attrs[0].data_type, AttributeType::Validator(_)));
        assert_eq!(
            obj.sap_assignment_list().attribute_id,
            ATTR_SAP_ASSIGNMENT_LIST
        );
        assert_eq!(ATTR_LOGICAL_NAME, 1);
    }

    #[test]
    fn validator_accepts_valid_list() {
        SAP_ASSIGNMENT_LIST_VALIDATOR
            .validate(&valid_list())
            .unwrap();
        SAP_ASSIGNMENT_LIST_VALIDATOR
            .validate(&Data::Array(&[]))
            .unwrap();
    }

    #[test]
    fn validator_rejects_malformed_list() {
        // Not an array.
        assert!(SAP_ASSIGNMENT_LIST_VALIDATOR
            .validate(&Data::LongUnsigned(1))
            .is_err());
        // Element is not a structure.
        assert!(SAP_ASSIGNMENT_LIST_VALIDATOR
            .validate(&Data::Array(&[Data::LongUnsigned(0x0080)]))
            .is_err());
        // Wrong field count.
        assert!(SAP_ASSIGNMENT_LIST_VALIDATOR
            .validate(&Data::Array(&[Data::Structure(&[Data::LongUnsigned(
                0x0080
            )])]))
            .is_err());
        // SAP is not long-unsigned.
        assert!(SAP_ASSIGNMENT_LIST_VALIDATOR
            .validate(&Data::Array(&[Data::Structure(&[
                Data::Unsigned(1),
                Data::OctetString(b"METER0001")
            ])]))
            .is_err());
        // Name is not a string.
        assert!(SAP_ASSIGNMENT_LIST_VALIDATOR
            .validate(&Data::Array(&[Data::Structure(&[
                Data::LongUnsigned(0x0080),
                Data::LongUnsigned(1)
            ])]))
            .is_err());
    }
}
