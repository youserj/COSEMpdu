//! Minimal DLMS/COSEM server (attribute registry + object catalog).
//!
//! Attributes are described by the ROM [`AttrDesc`] descriptor table (key = OBIS +
//! attribute number, [`Access`] rights, value storage kind
//! [`AttrKind`]). Values are stored separately: read-only in `static` (ROM),
//! mutable in RAM slots. The COSEM object catalog ([`InterfaceClass`])
//! is stored as a `static` slice for validating `class_id` + OBIS. No heap
//! is used (no-heap, ready for `no_std`).
//!
//! Connections are served by [`Session`] — a value with `rx`/`tx` buffers that
//! belongs to the caller (the connection task or [`LogicalDevice::serve`]), not
//! to the server. So channel I/O does not require `&mut LogicalDevice`: a
//! `Session` is obtained from the device-level [`ConnectionManager`], and
//! [`LogicalDevice::process_request`] processes an
//! already-read WPDU from `session.rx`.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(test)]
extern crate std;

use core::fmt;

use cosempdu::acse::{ApplicationContextName, MechanismName};
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::apdu::{
    ActionRequest, ActionRequestNormal, ActionResponse, ActionResponseWithOptionalDataWrite,
    ActionResult, CosemMethodDescriptor, ExceptionResponse, GetRequest, GetRequestNormal,
    ServiceError_, SetRequest, SetRequestNormal, SetResponse, StateError,
};
use cosempdu::apdu::{Conformance, ConformanceBits};
use cosempdu::apdu::{
    CosemAttributeDescriptor, DataAccessResult, DataBlockG, DataBlockGResult, GetDataResultWrite,
    GetResponse, ImplicitTagged, InvokeIdAndPriority, DLMS_VERSION_NUMBER,
};
use cosempdu::axdr::put_length;
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::buffer::ArrayBuffer;
use cosempdu::buffer::{ByteBuffer, Reader};
use cosempdu::data::{Arena, Codec, Data};
use cosempdu::stream::{StreamDecoder, StreamSink};
use dlms1::ic::association_ln::{
    write_object_list as encode_object_list, AssociationStatus, ObjectListElementInfo,
    ObjectListSink, ObjectListSource, ATTR_APPLICATION_CONTEXT_NAME, ATTR_ASSOCIATED_PARTNERS_ID,
    ATTR_ASSOCIATION_STATUS, ATTR_AUTHENTICATION_MECHANISM_NAME, ATTR_LOGICAL_NAME,
    ATTR_OBJECT_LIST, ATTR_SECURITY_SETUP_REFERENCE, ATTR_XDLMS_CONTEXT_INFO,
};
#[cfg(any(feature = "tcp", feature = "ble"))]
use dlms1::ic::association_ln::{
    ATTR_SECRET, METHOD_CHANGE_HLS_SECRET, METHOD_REPLY_TO_HLS_AUTHENTICATION,
};
#[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
use dlms1::ic::security_setup::{security_policy as security_policy_bits, ATTR_SECURITY_POLICY};
use dlms1::ic::security_setup::{
    ATTR_CLIENT_SYSTEM_TITLE, ATTR_SECURITY_SUITE, ATTR_SERVER_SYSTEM_TITLE,
};
#[cfg(any(feature = "tcp", feature = "ble"))]
use dlms1::ic::security_setup::{METHOD_KEY_TRANSFER, METHOD_SECURITY_ACTIVATE};
#[cfg(feature = "hls-gmac")]
use dlms1::ic::SecuritySetup;
#[cfg(any(feature = "tcp", feature = "ble"))]
use dlms1::ic::SecuritySuite;
use dlms1::ic::{
    AssociatedPartners, AssociationLn, AttributeAccessMode, AttributeKey, ClassId,
    ContextNameStructure, DataObject, InterfaceClass, MechanismNameStructure, MethodAccessMode,
    MethodKey, XdlmsContextInfoValue,
};
use dlms1::obis::ObisCode;
#[cfg(feature = "hls-gmac")]
use dlms1::Enum;
use dlms1::{BitString, LongUnsigned, OctetString, OctetStringSized, Unsigned};
#[cfg(any(feature = "tcp", feature = "ble"))]
use methods::{action_result, ActionOutcome, ACTION_RETURN_MAX};

#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::acse::{
    AARQapdu, ACSEApdu, AcseServiceProvider, AcseServiceUser, AssociateSourceDiagnostic,
    AssociationResult, BerTagged, RLREapdu, ReleaseResponseReason, SystemTitle,
};

#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
use cosempdu::acse::AAREapdu;
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::acse::AuthenticationValue;
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::apdu::{
    confirmed_service_error_tag, ConfirmedServiceError, Initiate, InitiateRequest,
    InitiateResponse, SnServiceError,
};
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::ber::with_content;
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::buffer::WriteBuf;
#[cfg(any(feature = "tcp", feature = "ble"))]
use cosempdu::x680::{Class, Tag, UniversalTag};

mod channel;
#[cfg(any(feature = "tcp", feature = "ble"))]
mod ciphered_initiate;
#[cfg(feature = "connection-manager")]
mod connection_manager;
#[cfg(feature = "hls-gmac")]
mod crypto;
#[cfg(any(feature = "tcp", feature = "ble"))]
mod dispatcher;
#[cfg(feature = "gateway-protocol")]
pub mod gateway_protocol;
#[cfg(any(feature = "tcp", feature = "ble"))]
mod methods;
mod once;
#[cfg(any(feature = "tcp", feature = "ble"))]
mod open_service;
#[cfg(any(feature = "tcp", feature = "ble"))]
mod release_service;
mod session;
mod transport;
mod wipe;

pub use once::OnceCell;
pub use session::{
    AssociationState, DedicatedKey, DedicatedKeyState, GetBlock, Settings, State, NO_SLOT,
};

#[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
pub use session::CallingAeQualifier;

#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub use session::{
    association, association_insert, association_mut, association_release, associations_active,
    Associations, Session, ASSOC_SLOTS, DEFAULT_MAX_PDU, NO_SERVER_SAP, RX_BUF, TX_BUF,
};

pub use transport::ConnectionManager;
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub use transport::{Media, TransportRef, MAX_APDU, TRANSPORT_OVERHEAD};

#[cfg(any(feature = "tcp", feature = "ble"))]
pub use transport::WPDU_HEADER_LEN;

#[cfg(feature = "optical")]
pub use transport::{HdlcPool, HdlcState};

#[cfg(any(feature = "tcp", feature = "ble"))]
pub use transport::{Wrapper, WrapperPool, WRAPPER_VERSION};

#[cfg(any(feature = "tcp", feature = "ble"))]
pub use dispatcher::Dispatcher;

#[cfg(feature = "connection-manager")]
pub use channel::Connector;
#[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
pub use channel::{Channel, Listener};
#[cfg(feature = "connection-manager")]
pub use connection_manager::{
    ConnectionDestination, PushSetupConfig, PushSetupError, DEFAULT_PUSH_CLIENT_SAP,
};
#[cfg(feature = "connection-manager")]
pub use dlms1::ic::{PushSetup, SendDestinationAndMethod};

/// Manufacturer ID (3 octets).
pub const MAN_ID: [u8; 3] = *b"KPZ";

/// OBIS of the device logical name (LDN).
pub const LDN_OBIS: ObisCode = ObisCode::new(0, 0, 42, 0, 0, 255);

/// Device logical-name object (Data, class_id 1).
pub static LDN_OBJ: DataObject = DataObject::new(LDN_OBIS);

/// The server's server_SAP (shared by all associations).
pub const SERVER_SAP: u16 = 1;

/// Standard `client_SAP` (Service Access Point) values for the client access
/// levels (Blue Book).
///
/// `HLS` (High Level Security, `0x40`) is not used yet — it is planned as a
/// separate `feature` (authenticated/encrypted sessions).
pub mod client_sap {
    /// Public client.
    pub const PUBLIC: u8 = 0x10;
    /// Reader.
    pub const READER: u8 = 0x20;
    /// Configurator.
    pub const CONFIGURATOR: u8 = 0x30;
}

/// Conformance flags supported by this build (the server side of the
/// negotiation with the client's `proposed-conformance`, Green Book 9.4.6.1,
/// Table 77).
///
/// A bit is set only when the server implements the corresponding
/// service/option. `general_protection` here reflects the **build capability**;
/// [`offered_conformance`] additionally gates it on the AA ciphering.
const SERVER_CONFORMANCE_BITS: ConformanceBits = ConformanceBits {
    // `general-glo` / `general-ded` ciphering (Green Book 9.2.7.2.4.7).
    general_protection: cfg!(feature = "hls-gmac"),
    // TODO(gbt, low priority): general block transfer (Green Book 9.4.6.13)
    // as an optional `gbt` Cargo feature; then this bit becomes
    // `cfg!(feature = "gbt")`. GBT is block-oriented, so it does NOT require a
    // 64 KiB buffer: one block fits `rx`/`tx`, the procedure state is a window
    // + BN/BNA (Table 88), and the reassembled APDU is capped by a configurable
    // `GBT_MAX_APDU`, not by the u16 maximum. Start with outgoing GET responses
    // (windowed encoders already exist). For ciphered AAs either add streaming
    // AES-GCM (protection is applied to the whole APDU before fragmentation) or
    // keep GBT off. Current mechanism: service-specific bit 11, see
    // `doc/block_transfer.md`.
    general_block_transfer: false,
    // SN-referencing only.
    read: false,
    write: false,
    unconfirmed_write: false,
    // Not implemented.
    delta_value_encoding: false,
    attribute0_supported_with_set: false,
    priority_mgmt_supported: false,
    // `logical_name` (attribute 0) is readable for every visible object.
    attribute0_supported_with_get: true,
    // `Get-Response-With-Datablock` / `Get-Request-Next` (Cargo feature).
    block_transfer_with_get_or_read: cfg!(feature = "block_transfer_with_get_or_read"),
    // SET/ACTION block transfer and list/multiple-reference requests are not
    // implemented (`RequestError::NotSupported`), so they are not advertised.
    block_transfer_with_set_or_write: false,
    block_transfer_with_action: false,
    multiple_references: false,
    information_report: false,
    data_notification: false,
    access: false,
    parameterized_access: false,
    get: true,
    set: true,
    selective_access: false,
    event_notification: false,
    action: true,
};

/// The server's supported conformance block (compile-time capabilities).
///
/// Reported in `xDLMS_context_info` (attr 5) of a **non-active** Association LN
/// association: Blue Book 5.4.5 defines `conformance` as "supported by the
/// server". An active AA reports its negotiated [`Settings::conformance`]
/// instead.
pub const SERVER_CONFORMANCE: Conformance = Conformance::from_bits(SERVER_CONFORMANCE_BITS);

/// Conformance offered to a concrete AA during its establishment (AARQ): the
/// build capabilities intersected with what the AA can actually use.
///
/// `general_protection` is advertised only on a ciphered AA. A negotiated
/// conformance is fixed for the lifetime of the AA (Green Book 9.1.4.7), so this
/// value must not depend on mutable runtime state.
pub fn offered_conformance(conformances: &Conformances, settings: &Settings) -> Conformance {
    let level = ClientLevel::from_sap(settings.client_sap).unwrap_or(ClientLevel::Public);
    let table = conformances.get(level, settings.state.authenticated());
    // Intersect the derived table with the build capabilities, gating
    // `general_protection` on the AA ciphering (the only runtime-dependent bit).
    let mut bits = SERVER_CONFORMANCE_BITS;
    bits.general_protection &= settings.is_ciphered();
    Conformance::from_bits(bits).intersection(table)
}

/// Per-AA conformance derived from the attribute/method registry.
///
/// Two per-level rows: `unauthenticated` and `authenticated`; each entry is the
/// full [`Conformance`] the AA can actually use (from `Access`/`MethodAccess`).
/// Computed by [`offered_conformance_table`] (compile-time capable) and stored in
/// [`LogicalDevice`], so AARQ negotiation only indexes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conformances {
    /// AA did not request authentication (sender-acse-requirements bit 0 = 0).
    unauthenticated: [Conformance; ClientLevel::COUNT],
    /// AA requested authentication (sender-acse-requirements bit 0 = 1).
    authenticated: [Conformance; ClientLevel::COUNT],
}

impl Conformances {
    /// No services (any level/authentication).
    pub const NONE: Self = Self {
        unauthenticated: [Conformance([0; 3]); ClientLevel::COUNT],
        authenticated: [Conformance([0; 3]); ClientLevel::COUNT],
    };

    /// All build capabilities for every level/authentication (no derivation).
    pub const ALL: Self = Self {
        unauthenticated: [SERVER_CONFORMANCE; ClientLevel::COUNT],
        authenticated: [SERVER_CONFORMANCE; ClientLevel::COUNT],
    };

    /// Conformance of `(level, authenticated)`.
    pub const fn get(self, level: ClientLevel, authenticated: bool) -> Conformance {
        if authenticated {
            self.authenticated[level.index()]
        } else {
            self.unauthenticated[level.index()]
        }
    }
}

/// Compute the per-AA [`Conformances`] from the resolved attribute and method
/// registries (compile-time capable; called once when a [`LogicalDevice`] is
/// built).
///
/// A service is offered only if the AA level (and authentication) can use it:
/// `get` if some attribute is readable, `set` if some attribute is writable,
/// `action` if some method is callable.
pub const fn offered_conformance_table(attrs: &[AttrDesc], methods: &[MethodDesc]) -> Conformances {
    Conformances {
        unauthenticated: conformance_row(attrs, methods, false),
        authenticated: conformance_row(attrs, methods, true),
    }
}

/// One row of [`Conformances`]: the per-level conformance for a fixed
/// authentication state.
const fn conformance_row(
    attrs: &[AttrDesc],
    methods: &[MethodDesc],
    authenticated: bool,
) -> [Conformance; ClientLevel::COUNT] {
    let mut row = [SERVER_CONFORMANCE; ClientLevel::COUNT];
    let mut l = 0;
    while l < ClientLevel::COUNT {
        let level = ClientLevel::ALL[l];
        let mut bits = SERVER_CONFORMANCE_BITS;
        let mut has_get = false;
        let mut has_set = false;
        let mut has_action = false;
        let mut i = 0;
        while i < attrs.len() {
            let access = attrs[i].access.get(level);
            if access.can_read(authenticated) {
                has_get = true;
            }
            if access.can_write(authenticated) {
                has_set = true;
            }
            i += 1;
        }
        let mut m = 0;
        while m < methods.len() {
            if methods[m].access.get(level).can_call(authenticated) {
                has_action = true;
            }
            m += 1;
        }
        bits.get &= has_get;
        bits.set &= has_set;
        bits.action &= has_action;
        // Attribute 0 (`logical_name`) and block transfer need GET.
        bits.attribute0_supported_with_get &= bits.get;
        bits.attribute0_supported_with_set &= bits.set;
        bits.block_transfer_with_get_or_read &= bits.get;
        row[l] = Conformance::from_bits(bits);
        l += 1;
    }
    row
}

/// Ensure [`offered_conformance_table`] stays `const`-evaluable (compile-time
/// table construction).
const _: Conformances = offered_conformance_table(&[], &[]);

/// OBIS of the Association LN associations (public/reader/configurator): `0.0.40.0.n.255`.
pub const ASSOC_LN_PUBLIC_OBIS: ObisCode = ObisCode::new(0, 0, 40, 0, 1, 255);
pub const ASSOC_LN_READER_OBIS: ObisCode = ObisCode::new(0, 0, 40, 0, 2, 255);
pub const ASSOC_LN_CONFIGURATOR_OBIS: ObisCode = ObisCode::new(0, 0, 40, 0, 3, 255);

/// OBIS of the base Association LN association (`0.0.40.0.0.255`) — the current
/// association (pseudo-instance 0).
pub const ASSOC_LN_BASE_OBIS: ObisCode = ObisCode::new(0, 0, 40, 0, 0, 255);

/// Association LN associations (class_id 15) — one per client_SAP level.
/// `ASSOC_LN_BASE` (`0.0.40.0.0.255`) — the current association (alias, not real).
///
/// The instance carries its `client_SAP`: `associated_partners_id` (attr 3) is
/// computed from it ([`ComputedKind::AssociatedPartners`]), so no value is stored.
pub static ASSOC_LN_BASE: AssociationLn = AssociationLn::new(ASSOC_LN_BASE_OBIS);

/// Application context of an association without ciphering (public/reader).
const DEFAULT_APP_CONTEXT: ApplicationContextName = ApplicationContextName::LogicalNameNoCiphering;
/// Application context of the default configurator association: ciphering when the
/// crypto backend is compiled in (it references a Security setup, attr 9), else plain LN.
const CONFIGURATOR_APP_CONTEXT: ApplicationContextName = if cfg!(feature = "hls-gmac") {
    ApplicationContextName::LogicalNameCiphering
} else {
    ApplicationContextName::LogicalNameNoCiphering
};

pub static ASSOC_LN_PUBLIC: AssociationLn = AssociationLn::with_client_sap_context(
    ASSOC_LN_PUBLIC_OBIS,
    client_sap::PUBLIC,
    DEFAULT_APP_CONTEXT,
);
pub static ASSOC_LN_READER: AssociationLn = AssociationLn::with_client_sap_context(
    ASSOC_LN_READER_OBIS,
    client_sap::READER,
    DEFAULT_APP_CONTEXT,
);
pub static ASSOC_LN_CONFIGURATOR: AssociationLn = AssociationLn::with_client_sap_context(
    ASSOC_LN_CONFIGURATOR_OBIS,
    client_sap::CONFIGURATOR,
    CONFIGURATOR_APP_CONTEXT,
);

/// Whether the attribute registry has `security_setup_reference` (attr 9) for `obis`.
const fn has_security_setup_reference(attrs: &[AttrSpec], obis: ObisCode) -> bool {
    let mut i = 0;
    while i < attrs.len() {
        if attrs[i].key.attribute_id == ATTR_SECURITY_SETUP_REFERENCE
            && obis_eq(attrs[i].key.obis, obis)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether the attribute registry has `authentication_mechanism_name` (attr 6) for `obis`.
const fn has_authentication_mechanism_name(attrs: &[AttrSpec], obis: ObisCode) -> bool {
    let mut i = 0;
    while i < attrs.len() {
        if attrs[i].key.attribute_id == ATTR_AUTHENTICATION_MECHANISM_NAME
            && obis_eq(attrs[i].key.obis, obis)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Every Association LN must expose `authentication_mechanism_name` (attr 6,
/// mandatory in the IC — Blue Book 5.4.7): `process_aarq` validates the proposed
/// mechanism against it, and without the attribute the check would be skipped.
/// Compile-time guard for the default catalog (custom catalogs are checked in
/// [`LogicalDevice::with_capacity`]).
const fn assert_association_has_authentication_mechanism(attrs: &[AttrSpec], obis: ObisCode) {
    assert!(
        has_authentication_mechanism_name(attrs, obis),
        "an Association LN must have authentication_mechanism_name (attr 6)"
    );
}

/// A ciphering application context requires the association to reference a
/// Security setup (attr 9). Compile-time guard for the default catalog (custom
/// catalogs must uphold the same rule).
const fn assert_ciphering_has_security_setup(
    context: ApplicationContextName,
    obis: ObisCode,
    attrs: &[AttrSpec],
) {
    if matches!(
        context,
        ApplicationContextName::LogicalNameCiphering | ApplicationContextName::ShortNameCiphering
    ) {
        assert!(
            has_security_setup_reference(attrs, obis),
            "a ciphering Association LN must have security_setup_reference (attr 9)"
        );
    }
}

/// Whether the registry has the `Invocation counter` (attr 2) for setup `instance`.
const fn has_invocation_counter(attrs: &[AttrSpec], instance: u8) -> bool {
    let counter = invocation_counter_obis(0, instance);
    let mut i = 0;
    while i < attrs.len() {
        if attrs[i].key.attribute_id == 2 && obis_eq(attrs[i].key.obis, counter) {
            return true;
        }
        i += 1;
    }
    false
}

/// Every Security setup in the default registry must have its `Invocation
/// counter` object (`0-b-43-1-e-255`): the client reads it to resynchronise
/// after reconnects (Blue Book 6.2.36). Compile-time guard for the default
/// catalog (custom catalogs are checked in [`LogicalDevice::with_capacity`]).
const fn assert_security_setups_have_invocation_counters(attrs: &[AttrSpec]) {
    let mut i = 0;
    while i < attrs.len() {
        if attrs[i].key.attribute_id == ATTR_SECURITY_SUITE {
            if let Some(instance) = security_setup_instance(attrs[i].key.obis) {
                assert!(
                    has_invocation_counter(attrs, instance),
                    "a Security setup must have an Invocation counter object (0-b-43-1-e-255)"
                );
            }
        }
        i += 1;
    }
}

const _: () = {
    assert_ciphering_has_security_setup(DEFAULT_APP_CONTEXT, ASSOC_LN_PUBLIC_OBIS, ATTRS);
    assert_ciphering_has_security_setup(DEFAULT_APP_CONTEXT, ASSOC_LN_READER_OBIS, ATTRS);
    assert_ciphering_has_security_setup(
        CONFIGURATOR_APP_CONTEXT,
        ASSOC_LN_CONFIGURATOR_OBIS,
        ATTRS,
    );
    assert_association_has_authentication_mechanism(ATTRS, ASSOC_LN_PUBLIC_OBIS);
    assert_association_has_authentication_mechanism(ATTRS, ASSOC_LN_READER_OBIS);
    assert_association_has_authentication_mechanism(ATTRS, ASSOC_LN_CONFIGURATOR_OBIS);
    assert_security_setups_have_invocation_counters(ATTRS);
};

/// Instance number (`e`) of the default Security setup. All security-related
/// objects of the same association share it (Blue Book 6.2.36): the Security
/// setup is `0.0.43.0.e.255` and the `Invocation counter` is `0-b-43-1-e-255`.
pub const SECURITY_SETUP_INSTANCE: u8 = 1;

/// OBIS of the Security setup object (class_id 64): `0.0.43.0.e.255` (e = 1, 2, …).
pub const SECURITY_SETUP_OBIS: ObisCode = ObisCode::new(0, 0, 43, 0, SECURITY_SETUP_INSTANCE, 255);

/// Maximum number of Security setup instances a server holds (one RAM slot per
/// catalog Security setup object). About 80 bytes per slot (keys + GUEK
/// counters); raise this constant if a device needs more setups.
pub const MAX_SECURITY_SETUPS: usize = 4;

/// Instance number (`e`) of a Security setup OBIS `0-0-43-0-e-255`, or `None`
/// when `obis` is not in that shape.
pub const fn security_setup_instance(obis: ObisCode) -> Option<u8> {
    let b = obis.bytes;
    if b[0] == 0 && b[1] == 0 && b[2] == 43 && b[3] == 0 && b[4] != 0 && b[5] == 255 {
        Some(b[4])
    } else {
        None
    }
}

/// OBIS of the `Invocation counter` Data object for setup instance `e` on
/// channel `b`: `0-b-43-1-e-255` (Blue Book Ed. 14, 6.2.36).
pub const fn invocation_counter_obis(channel: u8, instance: u8) -> ObisCode {
    ObisCode::new(0, channel, 43, 1, instance, 255)
}

/// Whether `obis` is an `Invocation counter` object `0-b-43-1-e-255`.
pub const fn is_invocation_counter_obis(obis: ObisCode) -> bool {
    let b = obis.bytes;
    b[0] == 0 && b[2] == 43 && b[3] == 1 && b[4] != 0 && b[5] == 255
}

/// OBIS of the standard GUEK `Invocation counter` Data object (Blue Book Ed. 14,
/// 6.2.36: `0-b-43-1-e-255`, here `b = 0` and `e = SECURITY_SETUP_INSTANCE`).
/// It holds the invocation counter element of the IV **received from the
/// client** on that channel, i.e. the server's lowest acceptable client IC
/// (`SecuritySetupState::glo_client_ic`), persisted for replay protection and
/// client resynchronisation.
///
/// BB: "Invocation counter objects hold the invocation counter element of the
/// initialization vector"; the value in group `b` identifies the client's
/// communication channel ("the same client may use different communication
/// channels … the invocation counter on the different channels may be different").
pub const INVOCATION_COUNTER_OBIS: ObisCode = invocation_counter_obis(0, SECURITY_SETUP_INSTANCE);

/// Security setup object (class_id 64) — stores `security_suite` (attr 3) and
/// `server_system_title` (attr 5).
///
/// **Not** gated by `hls-gmac`: the configurator association always references it
/// (`security_setup_reference`, attr 9) and its `security_suite` attribute is
/// used to size the dedicated key regardless of the crypto backend. Only the
/// paired `INVOCATION_COUNTER_OBJ` is ciphering-specific (it exists with
/// `hls-gmac`, same instance `e = SECURITY_SETUP_INSTANCE`).
#[cfg(feature = "hls-gmac")]
pub static SECURITY_SETUP_OBJ: SecuritySetup = SecuritySetup::new(SECURITY_SETUP_OBIS);

/// GUEK `Invocation counter` object (Blue Book 6.2.36): `0.0.43.1.e.255`.
/// Registered in the default catalog together with the Security setup when
/// ciphering is enabled; its value is computed from `SecuritySetupState::glo_client_ic`.
#[cfg(feature = "hls-gmac")]
pub static INVOCATION_COUNTER_OBJ: DataObject = DataObject::new(INVOCATION_COUNTER_OBIS);

/// `security_setup_reference` (attr 9) of the configurator association: Security
/// setup OBIS as a 6-byte octet-string. Only HLS/ciphering needs it.
#[cfg(feature = "hls-gmac")]
pub static SECURITY_SETUP_REF: OctetStringSized<6> = OctetStringSized(SECURITY_SETUP_OBIS.bytes);

/// Default Security setup `security_suite` (attr 3): AES-GCM-128 (0).
#[cfg(feature = "hls-gmac")]
pub static SECURITY_SUITE_VALUE: Enum = Enum(0);

/// `authentication_mechanism_name` (attr 6) mechanism ids of the default
/// associations (`mechanism_name_type` last arc): `0` — lowest level security
/// (no authentication), `1` — LLS, `2`…`7` — HLS variants. The public
/// association is anonymous; LLS belongs to the reader; the configurator uses
/// HLS with the standardized GMAC mechanism (`5`).
pub const AUTH_MECH_PUBLIC: u8 = MechanismName::LowestLevelSecurity as u8;
pub const AUTH_MECH_READER: u8 = MechanismName::LowLevelSecurity as u8;
pub const AUTH_MECH_CONFIGURATOR: u8 = MechanismName::HighLevelSecurityGmac as u8;

/// `authentication_mechanism_name` (attr 6) of the associations:
/// `{ 2 16 756 5 8 2 <id> }`.
pub static ASSOC_AUTH_MECH_PUBLIC: MechanismNameStructure =
    MechanismNameStructure::new(AUTH_MECH_PUBLIC);
pub static ASSOC_AUTH_MECH_READER: MechanismNameStructure =
    MechanismNameStructure::new(AUTH_MECH_READER);
pub static ASSOC_AUTH_MECH_CONFIGURATOR: MechanismNameStructure =
    MechanismNameStructure::new(AUTH_MECH_CONFIGURATOR);

/// Default COSEM object catalog. The `(object, OBIS)` pairs are only for
/// compile-time sorting and do not make it into the runtime catalog.
///
/// The security group — `Security setup` (`0.0.43.0.1.255`) and its
/// `Invocation counter` (`0.0.43.1.1.255`), plus the configurator's
/// `security_setup_reference` and `key_transfer` — is included only with
/// `hls-gmac` (ciphering backend). LLS (reader) and anonymous (public)
/// associations do not reference it, so a non-ciphering build omits it.
pub const OBJECTS: &[(&'static dyn InterfaceClass, ObisCode)] = &[
    (&ASSOC_LN_BASE, ASSOC_LN_BASE.obis),
    (&ASSOC_LN_PUBLIC, ASSOC_LN_PUBLIC.obis),
    (&ASSOC_LN_READER, ASSOC_LN_READER.obis),
    (&ASSOC_LN_CONFIGURATOR, ASSOC_LN_CONFIGURATOR.obis),
    (&LDN_OBJ, LDN_OBJ.obis),
    #[cfg(feature = "hls-gmac")]
    (&SECURITY_SETUP_OBJ, SECURITY_SETUP_OBJ.obis),
    #[cfg(feature = "hls-gmac")]
    (&INVOCATION_COUNTER_OBJ, INVOCATION_COUNTER_OBJ.obis),
];

/// Lexicographic OBIS comparison (6 bytes); equivalent to `Ord` derive on
/// [`ObisCode`] (derive is not `const`).
const fn obis_lt(a: ObisCode, b: ObisCode) -> bool {
    let mut i = 0;
    while i < 6 {
        if a.bytes[i] != b.bytes[i] {
            return a.bytes[i] < b.bytes[i];
        }
        i += 1;
    }
    false
}

/// Merge the default object catalog with the application objects, sort
/// by OBIS and return only the objects (compile-time; OBIS is dropped).
///
/// `TOTAL` is given explicitly (= `defaults.len() + app.len()`): const
/// generic arithmetic in an array length (`[_; N + M]`) is unstable on stable.
pub const fn merge_objects<const TOTAL: usize>(
    defaults: &[(&'static dyn InterfaceClass, ObisCode)],
    app: &[(&'static dyn InterfaceClass, ObisCode)],
) -> [&'static dyn InterfaceClass; TOTAL] {
    if defaults.len() + app.len() != TOTAL {
        panic!("merge_objects: TOTAL must equal defaults.len() + app.len()");
    }
    // First pair — used to initialize the array (defaults may be empty).
    let first = if defaults.len() > 0 {
        defaults[0]
    } else {
        app[0]
    };
    let mut pairs: [(&'static dyn InterfaceClass, ObisCode); TOTAL] = [first; TOTAL];
    let mut i = 0;
    while i < defaults.len() {
        pairs[i] = defaults[i];
        i += 1;
    }
    let mut j = 0;
    while j < app.len() {
        pairs[defaults.len() + j] = app[j];
        j += 1;
    }

    // Insertion sort by OBIS.
    let mut k = 1;
    while k < TOTAL {
        let mut m = k;
        while m > 0 && obis_lt(pairs[m].1, pairs[m - 1].1) {
            let t = pairs[m - 1];
            pairs[m - 1] = pairs[m];
            pairs[m] = t;
            m -= 1;
        }
        k += 1;
    }

    // Drop the OBIS: what remains is sorted pointers.
    let mut out: [&'static dyn InterfaceClass; TOTAL] = [pairs[0].0; TOTAL];
    let mut n = 0;
    while n < TOTAL {
        out[n] = pairs[n].0;
        n += 1;
    }
    out
}

/// Build the `(object, OBIS)` pair list for [`merge_objects`]. OBIS is read
/// from each object's public `.obis` field, so the pairs cannot diverge
/// from the object's real OBIS.
#[macro_export]
macro_rules! objects {
    ($($obj:ident),* $(,)?) => {
        [$((&$obj, $obj.obis)),*]
    };
}

/// Storage for the base LDN (mutable; initialized by [`init_ldn_base`]).
static LDN_BASE: OnceCell<OctetStringSized<16>> = OnceCell::new();

/// Initialize the base LDN with the default value
/// (3 bytes of [`MAN_ID`] + 13 zeros) and return a mutable reference.
pub fn init_ldn_base() -> &'static mut OctetStringSized<16> {
    LDN_BASE.init(OctetStringSized([
        MAN_ID[0], MAN_ID[1], MAN_ID[2], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]))
}

/// Default LLS secrets (attr 7) of the LLS associations (mutable; initialized
/// in [`init_mutable_defaults`] with the standard password [`DEFAULT_LLS_SECRET`]).
static ASSOC_SECRET_READER: OnceCell<OctetString<16>> = OnceCell::new();
static ASSOC_SECRET_CONFIGURATOR: OnceCell<OctetString<16>> = OnceCell::new();

/// Security setup `security_policy` (attr 2) RAM slot — a `Persistent` value
/// changed only through the `security_activate` method (default policy `0`).
#[cfg(feature = "hls-gmac")]
static SECURITY_SETUP_POLICY: OnceCell<Enum> = OnceCell::new();

/// Default LLS password (the standard DLMS ABCDEFGH).
const DEFAULT_LLS_SECRET: &[u8] = b"ABCDEFGH";

/// Initialize the reader association's LLS secret with the default value.
fn init_assoc_secret_reader() -> &'static mut OctetString<16> {
    ASSOC_SECRET_READER.init(OctetString::new(DEFAULT_LLS_SECRET))
}

/// Initialize the configurator association's LLS secret with the default value.
fn init_assoc_secret_configurator() -> &'static mut OctetString<16> {
    ASSOC_SECRET_CONFIGURATOR.init(OctetString::new(DEFAULT_LLS_SECRET))
}

/// Initialize the Security setup `security_policy` slot (default `0`).
#[cfg(feature = "hls-gmac")]
fn init_security_policy() -> &'static mut Enum {
    SECURITY_SETUP_POLICY.init(Enum(0))
}

/// Initialize the default RAM slots in `mutable`: slot 0 — base LDN
/// ([`init_ldn_base`]), slot 1 — Security setup `security_policy` (attr 2),
/// slots 2–3 — the LLS secrets of the reader/configurator associations (attr 7).
/// The public association is anonymous, so it has no secret.
///
/// The Security setup `server_system_title` (attr 5) has no slot: it is derived
/// from the LDN (`MAN_ID` + its last 5 octets). The `mutable` array must contain
/// at least 4 slots.
pub fn init_mutable_defaults(mutable: &mut [Option<&'static mut dyn Codec>]) {
    mutable[0] = Some(init_ldn_base());
    #[cfg(feature = "hls-gmac")]
    {
        mutable[1] = Some(init_security_policy());
    }
    mutable[2] = Some(init_assoc_secret_reader());
    mutable[3] = Some(init_assoc_secret_configurator());
}

/// Convert the session's dedicated key into an octet-string (`cyphering_info`).
fn dedicated_key_to_octet_string(key: Option<DedicatedKey>) -> OctetString<32> {
    match key {
        None => OctetString::new(&[]),
        #[cfg(feature = "aes128")]
        Some(DedicatedKey::Aes128(k)) => OctetString::new(&k),
        #[cfg(feature = "aes256")]
        Some(DedicatedKey::Aes256(k)) => OctetString::new(&k),
    }
}

/// Build the `xDLMS_context_info` value (Association LN, attr 5).
///
/// `max_receive_pdu_size` is the server's receive capability on the connection's
/// medium; `max_send_pdu_size` — the negotiated send size (or the server's send
/// capability when no negotiation took place). `dlms_version_number` is a
/// server constant; the caller supplies the association-dependent `conformance`
/// and `cyphering_info`.
fn xdlms_context_info(
    conformance: Conformance,
    max_receive_pdu_size: u16,
    max_send_pdu_size: u16,
    cyphering_info: OctetString<32>,
) -> XdlmsContextInfoValue {
    XdlmsContextInfoValue {
        conformance: BitString {
            bytes: conformance.0,
            bit_len: 24,
        },
        max_receive_pdu_size: LongUnsigned(max_receive_pdu_size),
        max_send_pdu_size: LongUnsigned(max_send_pdu_size),
        dlms_version_number: Unsigned(DLMS_VERSION_NUMBER),
        cyphering_info,
    }
}

/// `max_send_pdu_size` reported in `xDLMS_context_info`: the negotiated value
/// ([`Settings::tx_max`], capped by the client's max receive PDU) or, when no
/// negotiation took place (`tx_max == 0`), the server's own send capability.
const fn negotiated_send_pdu(ctx: &Settings) -> u16 {
    if ctx.tx_max == 0 {
        ctx.max_send_pdu()
    } else {
        ctx.tx_max
    }
}

/// `xDLMS_context_info` for a non-current Association LN association
/// (public/reader/configurator): there is no negotiated session, so the value
/// uses the server's proposed conformance, the connection's PDU capability for
/// both directions and no dedicated key.
fn default_xdlms_context_info(ctx: &Settings, conformance: Conformance) -> XdlmsContextInfoValue {
    XdlmsContextInfoValue {
        conformance: BitString {
            bytes: conformance.0,
            bit_len: 24,
        },
        max_receive_pdu_size: LongUnsigned(ctx.max_receive_pdu()),
        max_send_pdu_size: LongUnsigned(ctx.max_send_pdu()),
        dlms_version_number: Unsigned(DLMS_VERSION_NUMBER),
        cyphering_info: OctetString::new(&[]),
    }
}

/// Map the session state to the `association_status` value (Association LN, attr 8).
fn association_status(state: AssociationState) -> AssociationStatus {
    match state {
        AssociationState::Idle | AssociationState::Disconnecting => {
            AssociationStatus::NonAssociated
        }
        AssociationState::Associating => AssociationStatus::AssociationPending,
        AssociationState::Associated => AssociationStatus::Associated,
    }
}

/// Access mode advertised in `object_list`; `None` means "not listed".
fn access_mode(access: Access, sap: u8) -> Option<AttributeAccessMode> {
    match access.for_sap(sap) {
        Some(AttributeAccessMode::NoAccess) | None => None,
        Some(mode) => Some(mode),
    }
}

/// Longest `CtoS`/`StoC` supported by the HLS scratch (Green Book: 8…64 octets).
/// Must match `crypto::HLS_CHALLENGE_MAX`.
#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
const HLS_CHALLENGE_MAX: usize = 64;

/// HLS challenge (CtoS or StoC): up to [`HLS_CHALLENGE_MAX`] octets.
///
/// Keeps the buffer and its length together (same shape as the `DLMS1`
/// `buf`/`len` string types), so callers use [`Self::as_slice`] instead of
/// slicing `buf[..len]` by hand.
#[derive(Clone, Copy)]
#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
struct HlsChallenge {
    buf: [u8; HLS_CHALLENGE_MAX],
    len: u8,
}

#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
impl HlsChallenge {
    const fn empty() -> Self {
        Self {
            buf: [0u8; HLS_CHALLENGE_MAX],
            len: 0,
        }
    }

    /// Copy up to `HLS_CHALLENGE_MAX` bytes into the challenge.
    fn set(&mut self, bytes: &[u8]) {
        let len = bytes.len().min(HLS_CHALLENGE_MAX);
        self.buf[..len].copy_from_slice(&bytes[..len]);
        self.len = len as u8;
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Securely wipe the challenge bytes.
    fn wipe(&mut self) {
        crate::wipe::secure_wipe(&mut self.buf);
        self.len = 0;
    }
}

/// Transient HLS-handshake state (CtoS/StoC/mechanism/certificate).
///
/// Lives in the [`HlsPool`], indexed by [`Settings::hls_slot`]. The slot is
/// released after pass 3/4, on RLRQ and on disconnect. Concurrent HLS AAs that
/// share one Security setup's GUEK are serialized by the per-setup owner
/// (`SecuritySetupState::guek_owner`); different setups can run concurrently.
#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
struct HlsHandshake {
    /// Negotiated HLS mechanism id (`HighLevelSecurityGmac` / `...Ecdsa`).
    mechanism: u8,
    /// Client challenge (CtoS) from `calling-authentication-value` (AARQ, pass 1).
    ctos: HlsChallenge,
    /// Server challenge (StoC) sent in `responding-authentication-value` (pass 2).
    stoc: HlsChallenge,
    /// Lowest acceptable GUEK client IC at handshake start (after the AARQ was
    /// deciphered). Pass 3 compares the challenge IC against this **snapshot**:
    /// when the challenge is carried by a protected frame, the outer frame is
    /// deciphered first and already advances `client_glo_ic` past the value the
    /// client used for `f(StoC)` (Green Book 9.2.3.3.7.3).
    #[cfg(feature = "hls-gmac")]
    client_ic: u32,
    /// Client certificate (calling-AE-qualifier) — ECDSA only.
    #[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
    qualifier: CallingAeQualifier,
}

#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
impl HlsHandshake {
    fn empty_with(mechanism: u8) -> Self {
        Self {
            mechanism,
            ctos: HlsChallenge::empty(),
            stoc: HlsChallenge::empty(),
            #[cfg(feature = "hls-gmac")]
            client_ic: 0,
            #[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
            qualifier: CallingAeQualifier::None,
        }
    }

    /// Securely wipe the transient challenge state.
    fn wipe(&mut self) {
        self.ctos.wipe();
        self.stoc.wipe();
    }
}

// ---------------------------------------------------------------------------
// Shared cold-state pools (`Pools`)
// ---------------------------------------------------------------------------
//
// Several logical servers on one physical input (TCP port / bus) share these
// pools: they are a device-wide RAM budget, not a per-server one. The slot
// indices stored in `Settings` (`dedicated_slot`/`block_slot`/`hls_slot`) are
// opaque handles valid only for the `Pools` instance that produced them, so the
// application must pass the *same* `Pools` to every server and keep it alive
// longer than any `Settings` that references it.
//
// Each pool is a separate type: a function receives only the pool it needs
// (see `BlockPool` for `handle_get`, `HlsPool` for the handshake), so the
// compiler catches accidental cross-pool use and the HLS pool can be compiled
// out entirely. `Pools` is just the shared owner passed at the entry points.

/// Pool of dedicated-key states (the key + its IC pair), one slot per AA that
/// uses a dedicated key (`ded-*` / `general-ded-*`).
///
/// AAs without a dedicated key do not pay for the key material in `Settings`.
pub struct DedicatedPool<const D: usize> {
    slots: [Option<DedicatedKeyState>; D],
}

impl<const D: usize> DedicatedPool<D> {
    pub const fn new() -> Self {
        Self { slots: [None; D] }
    }

    /// The dedicated key recorded for `ctx`'s AA (pool lookup).
    fn key(&self, ctx: &Settings) -> Option<DedicatedKey> {
        self.slots
            .get(ctx.dedicated_slot as usize)
            .and_then(|s| s.as_ref())
            .map(|s| s.key)
    }

    #[cfg(all(feature = "hls-gmac", any(feature = "tcp", feature = "ble")))]
    fn state(&self, ctx: &Settings) -> Option<&DedicatedKeyState> {
        self.slots.get(ctx.dedicated_slot as usize)?.as_ref()
    }

    #[cfg(all(feature = "hls-gmac", any(feature = "tcp", feature = "ble")))]
    fn state_mut(&mut self, ctx: &Settings) -> Option<&mut DedicatedKeyState> {
        self.slots.get_mut(ctx.dedicated_slot as usize)?.as_mut()
    }

    /// Allocate a slot for a freshly established dedicated key (`None` if full).
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn alloc(&mut self, key: DedicatedKey) -> Option<u8> {
        pool_alloc(&mut self.slots, DedicatedKeyState::new(key))
    }

    pub(crate) fn free(&mut self, slot: u8) {
        if let Some(state) = self.slots.get_mut(slot as usize).and_then(|s| s.as_mut()) {
            state.key.wipe();
        }
        pool_free(&mut self.slots, slot);
    }
}

/// Pool of in-progress `get-response-with-datablock` transfers, indexed by
/// [`Settings::block_slot`]. If the pool is exhausted, the request gets
/// `temporary-failure` instead of aborting the connection.
pub struct BlockPool<const BT: usize> {
    slots: [Option<GetBlock>; BT],
}

impl<const BT: usize> BlockPool<BT> {
    pub const fn new() -> Self {
        Self { slots: [None; BT] }
    }

    /// Current block-transfer state for `ctx`'s AA (pool lookup).
    fn state(&self, ctx: &Settings) -> Option<GetBlock> {
        self.slots.get(ctx.block_slot as usize).and_then(|s| *s)
    }

    /// Whether **any** AA of this device (not only `ctx`'s) is transferring
    /// `descriptor` with `get-response-with-datablock`.
    ///
    /// The pool is device-wide, so a SET from another association could otherwise
    /// change a value that is being read block by block. The descriptor is
    /// compared as received by GET, i.e. the base Association LN alias
    /// (`0.0.40.0.0.255`) is not normalised: no writable attribute of the default
    /// catalog is block-transferred through that alias, so this is sufficient.
    #[cfg_attr(not(any(feature = "tcp", feature = "ble")), allow(dead_code))]
    fn is_in_flight(&self, descriptor: CosemAttributeDescriptor) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|block| block.descriptor == descriptor)
    }

    /// Start a block transfer for `ctx`, allocating a pool slot (`false` if full).
    fn start(&mut self, ctx: &mut Settings, state: GetBlock) -> bool {
        match pool_alloc(&mut self.slots, state) {
            Some(i) => {
                ctx.block_slot = i;
                true
            }
            None => {
                ctx.block_slot = NO_SLOT;
                false
            }
        }
    }

    /// Update the existing block-transfer slot for `ctx`.
    fn update(&mut self, ctx: &Settings, state: GetBlock) {
        if let Some(slot) = self.slots.get_mut(ctx.block_slot as usize) {
            *slot = Some(state);
        }
    }

    fn free(&mut self, slot: u8) {
        pool_free(&mut self.slots, slot);
    }

    /// Clear the block transfer for `ctx`.
    fn clear(&mut self, ctx: &mut Settings) {
        self.free(ctx.block_slot);
        ctx.block_slot = NO_SLOT;
    }
}

/// Pool of in-progress HLS handshakes, indexed by [`Settings::hls_slot`].
///
/// NOTE: the pool removes the *HLS* serialization, but AAs that share one
/// Security setup's GUEK are serialized by the per-setup owner
/// (`SecuritySetupState::guek_owner`). Different setups (distinct GUEK) can run
/// concurrently; concurrency on one setup requires a dedicated key per AA.
#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
pub struct HlsPool<const H: usize> {
    slots: [Option<HlsHandshake>; H],
}

#[cfg(all(
    any(feature = "tcp", feature = "ble"),
    any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
))]
impl<const H: usize> HlsPool<H> {
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; H],
        }
    }

    pub(crate) fn state(&self, settings: &Settings) -> Option<&HlsHandshake> {
        self.slots.get(settings.hls_slot as usize)?.as_ref()
    }

    fn state_mut(&mut self, settings: &Settings) -> Option<&mut HlsHandshake> {
        self.slots.get_mut(settings.hls_slot as usize)?.as_mut()
    }

    fn has_free(&self) -> bool {
        self.slots.iter().any(|slot| slot.is_none())
    }

    /// Allocate (or reuse) the handshake state for `settings`'s AA.
    fn start(&mut self, settings: &mut Settings, mechanism: u8) -> bool {
        if settings.hls_slot != NO_SLOT {
            if let Some(slot) = self.slots.get_mut(settings.hls_slot as usize) {
                if let Some(existing) = slot.as_mut() {
                    existing.wipe();
                }
                *slot = Some(HlsHandshake::empty_with(mechanism));
                return true;
            }
            settings.hls_slot = NO_SLOT;
        }
        match pool_alloc(&mut self.slots, HlsHandshake::empty_with(mechanism)) {
            Some(i) => {
                settings.hls_slot = i;
                true
            }
            None => false,
        }
    }

    fn free(&mut self, slot: u8) {
        if let Some(handshake) = self.slots.get_mut(slot as usize).and_then(|s| s.as_mut()) {
            handshake.wipe();
        }
        pool_free(&mut self.slots, slot);
    }

    pub(crate) fn clear(&mut self, settings: &mut Settings) {
        self.free(settings.hls_slot);
        settings.hls_slot = NO_SLOT;
    }
}

/// Device-wide cold-state pools shared by all [`LogicalDevice`] instances.
///
/// `D` — dedicated-key slots; `BT` — concurrent datablock transfers;
/// `H` — concurrent HLS handshakes. The depth is a device-wide budget (one
/// instance per device), independent of each server's connection limit `N`.
///
/// Source of cryptographically strong random bytes (Green Book 9.2.3.5).
///
/// A plain function pointer: zero-sized and `Copy`, so the same source can be
/// installed once on [`Pools`] and shared by every logical device of a physical
/// device. It is the common interface for both desktop (OS entropy) and embedded
/// (hardware TRNG) implementations.
///
/// Returns `false` if no random bytes could be produced (TRNG error/test failure,
/// OS entropy unavailable). The server then fails closed: an HLS association is
/// rejected instead of being authenticated with predictable challenges.
///
/// A stateful implementation keeps its state in a `static` (guarded by
/// `critical-section` if it can be accessed from several contexts).
pub type Rng = fn(&mut [u8]) -> bool;

/// TODO(view): подумать потом про вью из срезов (`PoolsView<'_>` с тремя
/// `&mut [Option<T>]`) вместо трёх const-параметров — уберёт cfg-заглушку `H`.
pub struct Pools<const D: usize, const BT: usize, const H: usize> {
    pub dedicated: DedicatedPool<D>,
    pub blocks: BlockPool<BT>,
    #[cfg(all(
        any(feature = "tcp", feature = "ble"),
        any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
    ))]
    pub hls: HlsPool<H>,
    /// Keeps `H` used in builds without the HLS feature (see the `TODO(view)`).
    #[cfg(not(all(
        any(feature = "tcp", feature = "ble"),
        any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
    )))]
    _unused_hls: [(); H],
    /// Cryptographic random source; `None` → HLS is refused (fail-closed).
    rng: Option<Rng>,
}

impl<const D: usize, const BT: usize, const H: usize> Pools<D, BT, H> {
    pub const fn new() -> Self {
        Self {
            dedicated: DedicatedPool::new(),
            blocks: BlockPool::new(),
            #[cfg(all(
                any(feature = "tcp", feature = "ble"),
                any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
            ))]
            hls: HlsPool::new(),
            #[cfg(not(all(
                any(feature = "tcp", feature = "ble"),
                any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
            )))]
            _unused_hls: [(); H],
            rng: None,
        }
    }

    /// Install the cryptographic random source (before serving).
    ///
    /// Required for HLS (`hls-gmac` / ECDSA): without it, those associations are
    /// rejected instead of being authenticated with a predictable `StoC`
    /// (Green Book 9.2.3.5).
    pub fn set_rng(&mut self, rng: Rng) {
        self.rng = Some(rng);
    }

    /// The installed random source, if any.
    pub fn rng(&self) -> Option<Rng> {
        self.rng
    }

    /// Free all pool slots of one AA (RLRQ / disconnect).
    pub fn release_association(&mut self, s: &Settings) {
        self.dedicated.free(s.dedicated_slot);
        self.blocks.free(s.block_slot);
        #[cfg(all(
            any(feature = "tcp", feature = "ble"),
            any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384")
        ))]
        self.hls.free(s.hls_slot);
    }
}

/// A physical device: several [`LogicalDevice`]s on one physical input.
///
/// A physical DLMS/COSEM device may contain more than one logical device. Each
/// logical device has its own COSEM object model, its own `server_SAP`
/// (`destination wPort`) and its own `Security setup` / keys, while the physical
/// device shares one transport input, one media [`ConnectionManager`] and one
/// RAM budget for the cold-state pools ([`Pools`]: dedicated keys, block
/// transfers, HLS handshakes).
///
/// `M` — number of logical devices (their `server_SAP` values must be unique);
/// `N` — maximum number of concurrent transport connections of the physical
/// device (and the `LogicalDevice` session-capacity parameter); `D`/`BT`/`H` —
/// the shared pool depths. The application builds the array of
/// [`LogicalDevice`]s, the [`Pools`] and the [`ConnectionManager`] (the
/// catalogs are application-specific), then routes WPDUs with
/// `PhysicalDevice::dispatcher` (feature `tcp`/`ble`).
pub struct PhysicalDevice<
    const M: usize,
    const N: usize = 3,
    const D: usize = 3,
    const BT: usize = 3,
    const H: usize = 3,
> {
    /// The logical devices of this physical device.
    pub logical_devices: [LogicalDevice<N>; M],
    /// Device-wide cold-state pools shared by all logical devices.
    pub pools: Pools<D, BT, H>,
    /// Media-level connection manager (transport slots and HDLC address).
    pub connection_manager: ConnectionManager<N>,
}

impl<const M: usize, const N: usize, const D: usize, const BT: usize, const H: usize>
    PhysicalDevice<M, N, D, BT, H>
{
    /// The logical device owning `sap`, if any.
    pub fn logical_device(&self, sap: u16) -> Option<&LogicalDevice<N>> {
        self.logical_devices
            .iter()
            .find(|device| device.server_sap() == sap)
    }

    /// The logical device owning `sap`, if any.
    pub fn logical_device_mut(&mut self, sap: u16) -> Option<&mut LogicalDevice<N>> {
        self.logical_devices
            .iter_mut()
            .find(|device| device.server_sap() == sap)
    }
}

#[cfg(any(feature = "tcp", feature = "ble"))]
impl<const M: usize, const N: usize, const D: usize, const BT: usize, const H: usize>
    PhysicalDevice<M, N, D, BT, H>
{
    /// Dispatcher over the logical devices and the shared pools (routes a WPDU
    /// by its `destination wPort`).
    ///
    /// # Panics
    ///
    /// If two logical devices advertise the same `server_SAP` (ambiguous routing).
    pub fn dispatcher(&mut self) -> Dispatcher<'_, N, D, BT, H> {
        Dispatcher::new(
            &mut self.pools,
            &mut self.connection_manager,
            &mut self.logical_devices,
        )
        .expect("the logical devices have unique server_SAP values")
    }
}

/// Logical-device errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Object (OBIS) or attribute not found.
    NotFound,
    /// Attribute is not writable (Static/Dynamic).
    ReadOnly,
    /// COSEM PDU encoder/decoder error.
    Codec(cosempdu::Error),

    // ---------------------------------------------------------------------
    // Transport layer (used when an optical/tcp/ble channel is enabled)
    // ---------------------------------------------------------------------
    /// No free transport slot (channel pool is full).
    NoSlot,
    /// The frame belongs to another server (destination wPort / HDLC address).
    ForeignAddress,
    /// The session is already attached to a different server.
    AlreadyBound,
    /// Two servers advertise the same `server_SAP` (ambiguous routing).
    DuplicateServerSap,
    /// Non-volatile storage (NVM) failure.
    Storage(&'static str),
    /// The invocation counter of an encryption key is exhausted (`2^32`): further
    /// encryption must fail and the key must be re-established, which resets the
    /// counter to 0 (Green Book 9.2.3.3.7.3).
    CounterExhausted,
    /// `Push setup` configuration for a server-initiated connection is missing
    /// or invalid.
    #[cfg(feature = "connection-manager")]
    PushSetup(PushSetupError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound => write!(f, "object/attribute not found"),
            Error::ReadOnly => write!(f, "attribute is read-only"),
            Error::Codec(e) => write!(f, "{e}"),
            Error::NoSlot => write!(f, "no free transport slot"),
            Error::ForeignAddress => write!(f, "frame belongs to another server"),
            Error::AlreadyBound => write!(f, "session is already attached"),
            Error::DuplicateServerSap => write!(f, "two servers share one server_SAP"),
            Error::Storage(m) => write!(f, "nvm: {m}"),
            Error::CounterExhausted => write!(f, "invocation counter exhausted"),
            #[cfg(feature = "connection-manager")]
            Error::PushSetup(e) => write!(f, "push setup: {e}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

impl From<cosempdu::Error> for Error {
    fn from(e: cosempdu::Error) -> Self {
        Error::Codec(e)
    }
}

impl From<cosempdu::buffer::Error> for Error {
    fn from(e: cosempdu::buffer::Error) -> Self {
        Error::Codec(e.into())
    }
}

/// Generate [`ClientLevel`] and its `COUNT`/`ALL`/`from_sap`/`sap` helpers from a
/// single list, so the enum and the [`Access`] array length cannot diverge.
macro_rules! client_levels {
    ($($level:ident => $sap:ident),+ $(,)?) => {
        /// Client access level (`client_SAP`), used as an index into [`Access`].
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ClientLevel {
            $($level),+
        }

        impl ClientLevel {
            /// Number of levels — the [`Access`] array length.
            pub const COUNT: usize = [$(Self::$level),+].len();

            /// All levels in enum (index) order.
            pub const ALL: &'static [Self] = &[$(Self::$level),+];

            /// 0-based slot in [`Access`] (the `#[repr(u8)]` discriminants are
            /// sequential from 0).
            pub const fn index(self) -> usize {
                self as usize
            }

            /// The level for a `client_SAP` (`None` for unknown SAPs).
            pub const fn from_sap(sap: u8) -> Option<Self> {
                Some(match sap {
                    $(client_sap::$sap => Self::$level,)+
                    _ => return None,
                })
            }

            /// The `client_SAP` value of this level.
            pub const fn sap(self) -> u8 {
                match self {
                    $(Self::$level => client_sap::$sap,)+
                }
            }
        }
    };
}

client_levels! {
    Public => PUBLIC,
    Reader => READER,
    Configurator => CONFIGURATOR,
}

/// Per-client-level policy — one value per [`ClientLevel`].
///
/// `T` is [`AttributeAccessMode`] for attributes (the default) or
/// [`MethodAccessMode`] for methods ([`MethodAccess`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access<T = AttributeAccessMode>([T; ClientLevel::COUNT]);

impl<T: Copy> Access<T> {
    /// Build from the three level values (public, reader, configurator).
    ///
    /// The argument count is fixed by the current [`ClientLevel::COUNT`]; adding
    /// a level makes this constructor fail to compile until it is updated.
    pub const fn new(public: T, reader: T, configurator: T) -> Self {
        Self([public, reader, configurator])
    }

    /// Value for a client level.
    pub const fn get(&self, level: ClientLevel) -> T {
        self.0[level.index()]
    }

    /// Value for a given client_SAP (`None` for unknown SAPs).
    pub const fn for_sap(&self, sap: u8) -> Option<T> {
        match ClientLevel::from_sap(sap) {
            Some(level) => Some(self.get(level)),
            None => None,
        }
    }

    /// Iterate the policy of every [`ClientLevel`] in index order.
    pub fn iter(&self) -> impl Iterator<Item = (ClientLevel, T)> + '_ {
        ClientLevel::ALL
            .iter()
            .copied()
            .map(move |level| (level, self.get(level)))
    }
}

/// Object method invocation rights — per level (client_SAP).
///
/// Methods are not tied to attributes: method access is checked separately
/// (Action-Request dispatch).
pub type MethodAccess = Access<MethodAccessMode>;

impl Access<AttributeAccessMode> {
    /// Whether reading (GET) is allowed for the context.
    pub fn can_read(self, settings: &Settings) -> bool {
        matches!(self.for_sap(settings.client_sap), Some(m) if m.can_read(settings.state.authenticated()))
    }

    /// Whether writing (SET) is allowed for the context.
    pub fn can_write(self, settings: &Settings) -> bool {
        matches!(self.for_sap(settings.client_sap), Some(m) if m.can_write(settings.state.authenticated()))
    }
}

impl Access<MethodAccessMode> {
    /// Whether method invocation (ACTION) is allowed for the context.
    pub fn can_call(self, settings: &Settings) -> bool {
        matches!(self.for_sap(settings.client_sap), Some(m) if m.can_call(settings.state.authenticated()))
    }
}

/// Compile-time method spec: object OBIS + method number + per-level rights.
/// Resolved to [`MethodDesc`] by [`merge_methods`] (OBIS → object index).
///
/// Handlers are separate functions ([`crate::methods`]); the ROM registry
/// ([`MethodDesc`]) stores the key and the access rights, and the dispatch
/// `match` in `LogicalDevice::handle_action` picks the handler.
#[derive(Clone, Copy)]
pub struct MethodSpec {
    /// Compile-time method reference (object OBIS + method id), e.g.
    /// `AssociationLn::new(obis).change_hls_secret()`.
    pub key: MethodKey,
    pub access: MethodAccess,
}

/// Resolved method key in the ROM registry: object index in the catalog +
/// method number.
///
/// OBIS is not stored (it is already in the object) — like [`AttrKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MethodDescKey {
    /// Object index in the OBIS-sorted catalog.
    pub object: u16,
    /// Method number (method_id) — ASN.1 `Integer8`, as on the wire.
    pub method_id: i8,
}

/// Object method descriptor: key + per-level rights (a method-registry entry).
#[derive(Clone, Copy)]
pub struct MethodDesc {
    /// Method key (object index + method number).
    pub key: MethodDescKey,
    /// Method invocation rights per level.
    pub access: MethodAccess,
}

/// Whether a method is visible to a client level in `object_list`.
const fn method_visible(access: MethodAccess, sap: u8) -> bool {
    matches!(access.for_sap(sap), Some(m) if !matches!(m, MethodAccessMode::NoAccess))
}

/// Whether the dispatch of [`LogicalDevice::handle_action`] has a handler for
/// `(class_id, method_id)`.
///
/// Kept next to the dispatch so that the ROM registry ([`METHODS`]) and the
/// handlers ([`crate::methods`]) cannot drift silently — see the
/// `every_registry_method_has_handler` test.
#[cfg(any(feature = "tcp", feature = "ble"))]
const fn has_handler(class_id: ClassId, method_id: i8) -> bool {
    matches!(
        (class_id, method_id),
        (ClassId::AssociationLn, METHOD_CHANGE_HLS_SECRET)
            | (ClassId::AssociationLn, METHOD_REPLY_TO_HLS_AUTHENTICATION)
            | (ClassId::SecuritySetup, METHOD_KEY_TRANSFER)
            | (ClassId::SecuritySetup, METHOD_SECURITY_ACTIVATE)
    )
}

/// How an attribute value is stored and changed.
///
/// Attribute descriptors live in ROM (a `static` array sorted by
/// key). RAM keeps only the mutable-pointer table
/// (`&mut dyn Codec`), indexed by the `u16` slot from [`AttrKind`].
#[derive(Clone, Copy)]
pub enum AttrKind {
    /// Read-only value: the pointer sits right in the ROM descriptor.
    Static(&'static dyn Codec),
    /// Changed only by the server (`update`): slot index in the RAM table.
    Dynamic(u16),
    /// Changed externally via SET (NVM): slot index in the RAM table.
    Persistent(u16),
    /// Not stored; computed on GET (marker, the value is built in `lookup_value`).
    Computed,
}

impl core::fmt::Debug for AttrKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AttrKind::Static(_) => write!(f, "Static(dyn Codec)"),
            AttrKind::Dynamic(slot) => write!(f, "Dynamic({slot})"),
            AttrKind::Persistent(slot) => write!(f, "Persistent({slot})"),
            AttrKind::Computed => write!(f, "Computed"),
        }
    }
}

/// Value storage kind in the ROM descriptor (all variants are a `u16` slot).
///
/// `Static` points into the ROM codec array, `Dynamic`/`Persistent` into the RAM
/// mutable-pointer array. More compact than [`AttrKind`]: no fat-ptr for Static.
#[derive(Debug, Clone, Copy)]
pub enum RomKind {
    /// Read-only value: slot in the ROM codec array.
    Static(u16),
    /// Changed only by the server: slot in the RAM array.
    Dynamic(u16),
    /// Changed externally via SET (NVM): slot in the RAM array.
    Persistent(u16),
    /// Not stored; computed on GET (marker).
    Computed,
}

/// Attribute key in the ROM registry: object index in the catalog + attribute number.
///
/// OBIS is not stored — it is already in the object; here only the which-object
/// (index in the sorted catalog) + which-attribute link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttrKey {
    /// Object index in the OBIS-sorted catalog.
    pub object: u16,
    /// Attribute number (attribute-id) — ASN.1 `Integer8`, as on the wire.
    pub attribute_id: i8,
}

/// Attribute spec for [`merge_attrs`] (compile-time input): OBIS key +
/// rights + storage kind. OBIS is resolved to the object index and does not reach ROM.
#[derive(Debug, Clone, Copy)]
pub struct AttrSpec {
    /// Attribute key (OBIS + attribute number).
    pub key: AttributeKey,
    /// Access rights (read/write per level).
    pub access: Access,
    /// Value storage kind.
    pub kind: AttrKind,
}

/// ROM descriptor of one attribute: key + access rights + storage kind.
///
/// The descriptor array must be sorted by [`AttrDesc::key`]
/// (a compile-time invariant) — binary search relies on it.
#[derive(Debug, Clone, Copy)]
pub struct AttrDesc {
    /// Attribute key (object index + attribute number).
    pub key: AttrKey,
    /// Access rights (read/write per level).
    pub access: Access,
    /// Value storage kind.
    pub kind: RomKind,
}

/// Read-only for all client_SAP levels.
const RO: Access = Access::new(
    AttributeAccessMode::ReadOnly,
    AttributeAccessMode::ReadOnly,
    AttributeAccessMode::ReadOnly,
);

/// `secret` (attr 7) of an association: read-only for its own client level
/// after authentication; the value is changed through the Association LN
/// method `change_HLS_secret` (method 2), not SET. All other levels have no
/// access.
const READER_SECRET_ACCESS: Access = Access::new(
    AttributeAccessMode::NoAccess,
    AttributeAccessMode::AuthenticatedReadOnly,
    AttributeAccessMode::NoAccess,
);
const CONFIGURATOR_SECRET_ACCESS: Access = Access::new(
    AttributeAccessMode::NoAccess,
    AttributeAccessMode::NoAccess,
    AttributeAccessMode::AuthenticatedReadOnly,
);

/// Default LDN attribute descriptor (value, attr 2):
/// read-only for all levels, slot 0.
pub const LDN_ATTR_DESC: AttrSpec = AttrSpec {
    key: DataObject::new(LDN_OBIS).value(),
    access: RO,
    kind: AttrKind::Dynamic(0),
};

/// `associated_partners_id` (attr 3) of the public association (Computed on the fly).
pub const ASSOC_LN_PUBLIC_ATTR_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_PUBLIC_OBIS).associated_partners_id(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `associated_partners_id` (attr 3) of the reader association (Computed on the fly).
pub const ASSOC_LN_READER_ATTR_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_READER_OBIS).associated_partners_id(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `associated_partners_id` (attr 3) of the configurator association (Computed on the fly).
pub const ASSOC_LN_CONFIGURATOR_ATTR_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).associated_partners_id(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `authentication_mechanism_name` (attr 6) of the public association (Static, read-only): LLS.
pub const ASSOC_LN_PUBLIC_AUTH_MECH_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_PUBLIC_OBIS).authentication_mechanism_name(),
    access: RO,
    kind: AttrKind::Static(&ASSOC_AUTH_MECH_PUBLIC),
};

/// `authentication_mechanism_name` (attr 6) of the reader association (Static, read-only): LLS.
pub const ASSOC_LN_READER_AUTH_MECH_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_READER_OBIS).authentication_mechanism_name(),
    access: RO,
    kind: AttrKind::Static(&ASSOC_AUTH_MECH_READER),
};

/// `authentication_mechanism_name` (attr 6) of the configurator association
/// (Static, read-only): HLS.
pub const ASSOC_LN_CONFIGURATOR_AUTH_MECH_DESC: AttrSpec = AttrSpec {
    key: AttributeKey::new(
        ASSOC_LN_CONFIGURATOR_OBIS,
        ATTR_AUTHENTICATION_MECHANISM_NAME,
    ),
    access: RO,
    kind: AttrKind::Static(&ASSOC_AUTH_MECH_CONFIGURATOR),
};

/// `secret` (attr 7) of the reader association (Persistent, slot 2; read-only for
/// the reader's own level after authentication; SET only via method 2).
pub const ASSOC_LN_READER_SECRET_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_READER_OBIS).secret(),
    access: READER_SECRET_ACCESS,
    kind: AttrKind::Persistent(2),
};

/// `secret` (attr 7) of the configurator association (Persistent, slot 3;
/// read-only for the configurator's own level after authentication; SET only
/// via method 2).
pub const ASSOC_LN_CONFIGURATOR_SECRET_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).secret(),
    access: CONFIGURATOR_SECRET_ACCESS,
    kind: AttrKind::Persistent(3),
};

/// `security_setup_reference` (attr 9) of the configurator association (Static, read-only):
/// the Security setup object's OBIS (`0.0.43.0.1.255`). Only HLS/ciphering needs
/// it; LLS and anonymous associations have no such reference.
#[cfg(feature = "hls-gmac")]
pub const ASSOC_LN_CONFIGURATOR_SECURITY_SETUP_REF_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).security_setup_reference(),
    access: RO,
    kind: AttrKind::Static(&SECURITY_SETUP_REF),
};

/// Access ceiling of a shared object (Security setup): it is reachable only by
/// the association that references it via `security_setup_reference` (attr 9).
/// There is exactly one association per client level, so the reference is
/// expressed as the per-level ceiling — the configurator is the referencing one,
/// public/reader have no access.
#[cfg(feature = "hls-gmac")]
const SHARED_READ: Access = Access::new(
    AttributeAccessMode::NoAccess,
    AttributeAccessMode::NoAccess,
    AttributeAccessMode::ReadOnly,
);

/// `security_policy` (attr 2) of Security setup: default `0` (no crypto
/// protection required). A `Persistent` RAM slot (index 1), changed only through
/// the `security_activate` method (Blue Book 6.2.36): the attribute itself is
/// read-only, so a client cannot SET it directly.
#[cfg(feature = "hls-gmac")]
pub const SECURITY_SETUP_POLICY_DESC: AttrSpec = AttrSpec {
    key: SecuritySetup::new(SECURITY_SETUP_OBIS).security_policy(),
    access: SHARED_READ,
    kind: AttrKind::Persistent(1),
};

/// `security_suite` (attr 3) Security setup (Static, read-only, shared).
#[cfg(feature = "hls-gmac")]
pub const SECURITY_SETUP_SUITE_DESC: AttrSpec = AttrSpec {
    key: SecuritySetup::new(SECURITY_SETUP_OBIS).security_suite(),
    access: SHARED_READ,
    kind: AttrKind::Static(&SECURITY_SUITE_VALUE),
};

/// `server_system_title` (attr 5) of Security setup: `MAN_ID` + last 5 octets
/// of the LDN (Computed, octet-string).
#[cfg(feature = "hls-gmac")]
pub const SECURITY_SETUP_SYSTEM_TITLE_DESC: AttrSpec = AttrSpec {
    key: SecuritySetup::new(SECURITY_SETUP_OBIS).server_system_title(),
    access: SHARED_READ,
    kind: AttrKind::Computed,
};

/// GUEK `Invocation counter` (Blue Book 6.2.36) — the counter received from the
/// client (Computed, `double-long-unsigned`, readable by every level).
#[cfg(feature = "hls-gmac")]
pub const INVOCATION_COUNTER_DESC: AttrSpec = AttrSpec {
    key: AttributeKey::new(INVOCATION_COUNTER_OBIS, 2),
    access: RO,
    kind: AttrKind::Computed,
};

/// `client_system_title` (attr 4) of Security setup: the client system title
/// used by the current association (Computed, octet-string).
#[cfg(feature = "hls-gmac")]
pub const SECURITY_SETUP_CLIENT_TITLE_DESC: AttrSpec = AttrSpec {
    key: SecuritySetup::new(SECURITY_SETUP_OBIS).client_system_title(),
    access: SHARED_READ,
    kind: AttrKind::Computed,
};

/// `xDLMS_context_info` (attr 5) of the public association (Computed — on the fly).
pub const ASSOC_LN_PUBLIC_XDLMS_CONTEXT_INFO_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_PUBLIC_OBIS).xdlms_context_info(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `xDLMS_context_info` (attr 5) of the reader association (Computed — on the fly).
pub const ASSOC_LN_READER_XDLMS_CONTEXT_INFO_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_READER_OBIS).xdlms_context_info(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `xDLMS_context_info` (attr 5) of the configurator association (Computed — on the fly).
pub const ASSOC_LN_CONFIGURATOR_XDLMS_CONTEXT_INFO_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).xdlms_context_info(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `xDLMS_context_info` (attr 5) of the base association (`0.0.40.0.0.255`) —
/// always available (alias of the current association).
pub const ASSOC_LN_BASE_XDLMS_CONTEXT_INFO_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_BASE_OBIS).xdlms_context_info(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `association_status` (attr 8) of the public association (Computed — on the fly).
pub const ASSOC_LN_PUBLIC_ASSOCIATION_STATUS_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_PUBLIC_OBIS).association_status(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `association_status` (attr 8) of the reader association (Computed — on the fly).
pub const ASSOC_LN_READER_ASSOCIATION_STATUS_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_READER_OBIS).association_status(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `association_status` (attr 8) of the configurator association (Computed — on the fly).
pub const ASSOC_LN_CONFIGURATOR_ASSOCIATION_STATUS_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).association_status(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `association_status` (attr 8) of the base association (`0.0.40.0.0.255`) —
/// always available (alias of the current association).
pub const ASSOC_LN_BASE_ASSOCIATION_STATUS_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_BASE_OBIS).association_status(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `object_list` (attr 2) of the public association (Computed — on the fly).
pub const ASSOC_LN_PUBLIC_OBJECT_LIST_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_PUBLIC_OBIS).object_list(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `object_list` (attr 2) of the reader association (Computed — on the fly).
pub const ASSOC_LN_READER_OBJECT_LIST_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_READER_OBIS).object_list(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `object_list` (attr 2) of the configurator association (Computed — on the fly).
pub const ASSOC_LN_CONFIGURATOR_OBJECT_LIST_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).object_list(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `object_list` (attr 2) of the base association (`0.0.40.0.0.255`) —
/// always available (alias of the current association).
pub const ASSOC_LN_BASE_OBJECT_LIST_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_BASE_OBIS).object_list(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `application_context_name` (attr 4) of the public association (Computed).
pub const ASSOC_LN_PUBLIC_APPLICATION_CONTEXT_NAME_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_PUBLIC_OBIS).application_context_name(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `application_context_name` (attr 4) of the reader association (Computed).
pub const ASSOC_LN_READER_APPLICATION_CONTEXT_NAME_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_READER_OBIS).application_context_name(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `application_context_name` (attr 4) of the configurator association (Computed).
pub const ASSOC_LN_CONFIGURATOR_APPLICATION_CONTEXT_NAME_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).application_context_name(),
    access: RO,
    kind: AttrKind::Computed,
};

/// `application_context_name` (attr 4) of the base association (Computed).
pub const ASSOC_LN_BASE_APPLICATION_CONTEXT_NAME_DESC: AttrSpec = AttrSpec {
    key: AssociationLn::new(ASSOC_LN_BASE_OBIS).application_context_name(),
    access: RO,
    kind: AttrKind::Computed,
};

/// Default attribute registry.
pub const ATTRS: &[AttrSpec] = &[
    LDN_ATTR_DESC,
    ASSOC_LN_PUBLIC_ATTR_DESC,
    ASSOC_LN_READER_ATTR_DESC,
    ASSOC_LN_CONFIGURATOR_ATTR_DESC,
    ASSOC_LN_PUBLIC_AUTH_MECH_DESC,
    ASSOC_LN_READER_AUTH_MECH_DESC,
    ASSOC_LN_CONFIGURATOR_AUTH_MECH_DESC,
    ASSOC_LN_READER_SECRET_DESC,
    ASSOC_LN_CONFIGURATOR_SECRET_DESC,
    #[cfg(feature = "hls-gmac")]
    ASSOC_LN_CONFIGURATOR_SECURITY_SETUP_REF_DESC,
    ASSOC_LN_BASE_OBJECT_LIST_DESC,
    ASSOC_LN_PUBLIC_OBJECT_LIST_DESC,
    ASSOC_LN_READER_OBJECT_LIST_DESC,
    ASSOC_LN_CONFIGURATOR_OBJECT_LIST_DESC,
    ASSOC_LN_BASE_APPLICATION_CONTEXT_NAME_DESC,
    ASSOC_LN_PUBLIC_APPLICATION_CONTEXT_NAME_DESC,
    ASSOC_LN_READER_APPLICATION_CONTEXT_NAME_DESC,
    ASSOC_LN_CONFIGURATOR_APPLICATION_CONTEXT_NAME_DESC,
    ASSOC_LN_BASE_XDLMS_CONTEXT_INFO_DESC,
    ASSOC_LN_PUBLIC_XDLMS_CONTEXT_INFO_DESC,
    ASSOC_LN_READER_XDLMS_CONTEXT_INFO_DESC,
    ASSOC_LN_CONFIGURATOR_XDLMS_CONTEXT_INFO_DESC,
    ASSOC_LN_BASE_ASSOCIATION_STATUS_DESC,
    ASSOC_LN_PUBLIC_ASSOCIATION_STATUS_DESC,
    ASSOC_LN_READER_ASSOCIATION_STATUS_DESC,
    ASSOC_LN_CONFIGURATOR_ASSOCIATION_STATUS_DESC,
    #[cfg(feature = "hls-gmac")]
    SECURITY_SETUP_POLICY_DESC,
    #[cfg(feature = "hls-gmac")]
    SECURITY_SETUP_SUITE_DESC,
    #[cfg(feature = "hls-gmac")]
    SECURITY_SETUP_SYSTEM_TITLE_DESC,
    #[cfg(feature = "hls-gmac")]
    SECURITY_SETUP_CLIENT_TITLE_DESC,
    #[cfg(feature = "hls-gmac")]
    INVOCATION_COUNTER_DESC,
];

/// Number of `Static` attributes in `specs` — the `TOTAL` for
/// [`merge_codecs`]. Counts at compile time over the (possibly feature-gated)
/// catalog, so no hardcoded sizes are needed.
pub const fn static_attr_count(specs: &[AttrSpec]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < specs.len() {
        if matches!(specs[i].kind, AttrKind::Static(_)) {
            n += 1;
        }
        i += 1;
    }
    n
}

/// `Static` attribute count of the default catalog (for `merge_codecs::<TOTAL>`).
pub const DEFAULT_STATIC_ATTR_COUNT: usize = static_attr_count(ATTRS);

/// `change_HLS_secret` (Association LN method 2) rights: only the owning
/// association, after authentication.
const READER_METHOD_ACCESS: MethodAccess = MethodAccess::new(
    MethodAccessMode::NoAccess,
    MethodAccessMode::AuthenticatedAccess,
    MethodAccessMode::NoAccess,
);
const CONFIGURATOR_METHOD_ACCESS: MethodAccess = MethodAccess::new(
    MethodAccessMode::NoAccess,
    MethodAccessMode::NoAccess,
    MethodAccessMode::AuthenticatedAccess,
);

/// `reply_to_HLS_authentication` (Association LN method 1) rights: the HLS
/// client calls it *before* it is authenticated (pass 3), so plain `Access` — the
/// handler additionally requires the `Associating` state of the current AA.
const CONFIGURATOR_HLS_ACCESS: MethodAccess = MethodAccess::new(
    MethodAccessMode::NoAccess,
    MethodAccessMode::NoAccess,
    MethodAccessMode::Access,
);

/// Default method registry: `change_HLS_secret` on the reader and configurator
/// associations (public is anonymous and has no secret), and `key_transfer` on
/// the referenced Security setup (configurator only). Resolve it with
/// [`merge_methods`] against the same object catalog.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        key: AssociationLn::new(ASSOC_LN_READER_OBIS).change_hls_secret(),
        access: READER_METHOD_ACCESS,
    },
    MethodSpec {
        key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).change_hls_secret(),
        access: CONFIGURATOR_METHOD_ACCESS,
    },
    #[cfg(feature = "hls-gmac")]
    MethodSpec {
        key: SecuritySetup::new(SECURITY_SETUP_OBIS).key_transfer(),
        access: CONFIGURATOR_METHOD_ACCESS,
    },
    #[cfg(feature = "hls-gmac")]
    MethodSpec {
        key: SecuritySetup::new(SECURITY_SETUP_OBIS).security_activate(),
        access: CONFIGURATOR_METHOD_ACCESS,
    },
    MethodSpec {
        key: AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).reply_to_hls_authentication(),
        access: CONFIGURATOR_HLS_ACCESS,
    },
];

/// Number of entries in [`METHODS`] (for `merge_methods::<METHOD_COUNT>`).
pub const METHOD_COUNT: usize = METHODS.len();

/// Lexicographic key comparison (object index + attribute number);
/// equivalent to `Ord` derive on [`AttrKey`] (derive is not `const`).
const fn attr_key_lt(a: AttrKey, b: AttrKey) -> bool {
    a.object < b.object || (a.object == b.object && a.attribute_id < b.attribute_id)
}

/// OBIS equality (6 bytes).
const fn obis_eq(a: ObisCode, b: ObisCode) -> bool {
    let mut i = 0;
    while i < 6 {
        if a.bytes[i] != b.bytes[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Object index in the OBIS-sorted catalog: the number of objects with a smaller OBIS.
/// Panics at compile time if OBIS is not found in the catalog.
const fn object_rank(
    obis: ObisCode,
    defaults: &[(&'static dyn InterfaceClass, ObisCode)],
    app: &[(&'static dyn InterfaceClass, ObisCode)],
) -> u16 {
    let mut rank = 0u16;
    let mut found = false;
    let mut i = 0;
    while i < defaults.len() {
        if obis_lt(defaults[i].1, obis) {
            rank += 1;
        }
        if obis_eq(defaults[i].1, obis) {
            found = true;
        }
        i += 1;
    }
    let mut j = 0;
    while j < app.len() {
        if obis_lt(app[j].1, obis) {
            rank += 1;
        }
        if obis_eq(app[j].1, obis) {
            found = true;
        }
        j += 1;
    }
    if !found {
        panic!("merge_attrs: attribute OBIS is not in the object catalog");
    }
    rank
}

/// Transient resolved attribute (compile-time only): the key already has the
/// object index, `kind` — still with the codec for Static.
#[derive(Clone, Copy)]
struct ResolvedAttr {
    key: AttrKey,
    access: Access,
    kind: AttrKind,
}

/// Resolve an attribute spec: OBIS → object index (transiently).
const fn resolve_spec(
    spec: AttrSpec,
    defaults: &[(&'static dyn InterfaceClass, ObisCode)],
    app: &[(&'static dyn InterfaceClass, ObisCode)],
) -> ResolvedAttr {
    ResolvedAttr {
        key: AttrKey {
            object: object_rank(spec.key.obis, defaults, app),
            attribute_id: spec.key.attribute_id,
        },
        access: spec.access,
        kind: spec.kind,
    }
}

/// Merge the default attributes with the application attributes: resolve OBIS to
/// the object index, replace the Static codec with a slot and sort (compile-time).
///
/// `TOTAL` is given explicitly (= `default_attrs.len() + app_attrs.len()`). Static slots
/// are numbered in spec order and point into the array from [`merge_codecs`].
pub const fn merge_attrs<const TOTAL: usize>(
    defaults: &[(&'static dyn InterfaceClass, ObisCode)],
    app: &[(&'static dyn InterfaceClass, ObisCode)],
    default_attrs: &[AttrSpec],
    app_attrs: &[AttrSpec],
) -> [AttrDesc; TOTAL] {
    if default_attrs.len() + app_attrs.len() != TOTAL {
        panic!("merge_attrs: TOTAL must equal default_attrs.len() + app_attrs.len()");
    }

    // 1) Resolve specs (order: defaults, then app).
    let first_resolved = if default_attrs.len() > 0 {
        resolve_spec(default_attrs[0], defaults, app)
    } else {
        resolve_spec(app_attrs[0], defaults, app)
    };
    let mut resolved: [ResolvedAttr; TOTAL] = [first_resolved; TOTAL];
    let mut i = 0;
    while i < default_attrs.len() {
        resolved[i] = resolve_spec(default_attrs[i], defaults, app);
        i += 1;
    }
    let mut j = 0;
    while j < app_attrs.len() {
        resolved[default_attrs.len() + j] = resolve_spec(app_attrs[j], defaults, app);
        j += 1;
    }

    // 2) AttrKind → RomKind: the Static codec is replaced with a slot (in spec order).
    let first_kind = match resolved[0].kind {
        AttrKind::Static(_) => RomKind::Static(0),
        AttrKind::Dynamic(s) => RomKind::Dynamic(s),
        AttrKind::Persistent(s) => RomKind::Persistent(s),
        AttrKind::Computed => RomKind::Computed,
    };
    let mut out: [AttrDesc; TOTAL] = [AttrDesc {
        key: resolved[0].key,
        access: resolved[0].access,
        kind: first_kind,
    }; TOTAL];
    let mut static_slot = 0u16;
    let mut n = 0;
    while n < TOTAL {
        let r = resolved[n];
        let kind = match r.kind {
            AttrKind::Static(_) => {
                let s = static_slot;
                static_slot += 1;
                RomKind::Static(s)
            }
            AttrKind::Dynamic(s) => RomKind::Dynamic(s),
            AttrKind::Persistent(s) => RomKind::Persistent(s),
            AttrKind::Computed => RomKind::Computed,
        };
        out[n] = AttrDesc {
            key: r.key,
            access: r.access,
            kind,
        };
        n += 1;
    }

    // 3) Insertion sort by key.
    let mut k = 1;
    while k < TOTAL {
        let mut m = k;
        while m > 0 && attr_key_lt(out[m].key, out[m - 1].key) {
            let t = out[m - 1];
            out[m - 1] = out[m];
            out[m] = t;
            m -= 1;
        }
        k += 1;
    }
    out
}

/// Lexicographic method-key comparison (object index + method number).
const fn method_key_lt(a: MethodDescKey, b: MethodDescKey) -> bool {
    if a.object != b.object {
        return a.object < b.object;
    }
    a.method_id < b.method_id
}

/// Resolve a method spec: OBIS → object index (transiently).
const fn resolve_method(
    spec: MethodSpec,
    defaults: &[(&'static dyn InterfaceClass, ObisCode)],
    app: &[(&'static dyn InterfaceClass, ObisCode)],
) -> MethodDesc {
    MethodDesc {
        key: MethodDescKey {
            object: object_rank(spec.key.obis, defaults, app),
            method_id: spec.key.method_id,
        },
        access: spec.access,
    }
}

/// Merge the default methods with the application methods: resolve OBIS to the
/// object index and sort by `(object, method_id)` (compile-time).
///
/// `TOTAL` is given explicitly (= `default_methods.len() + app_methods.len()`).
pub const fn merge_methods<const TOTAL: usize>(
    defaults: &[(&'static dyn InterfaceClass, ObisCode)],
    app: &[(&'static dyn InterfaceClass, ObisCode)],
    default_methods: &[MethodSpec],
    app_methods: &[MethodSpec],
) -> [MethodDesc; TOTAL] {
    if default_methods.len() + app_methods.len() != TOTAL {
        panic!("merge_methods: TOTAL must equal default_methods.len() + app_methods.len()");
    }

    // 1) Resolve specs (order: defaults, then app).
    let first = if default_methods.len() > 0 {
        resolve_method(default_methods[0], defaults, app)
    } else {
        resolve_method(app_methods[0], defaults, app)
    };
    let mut out: [MethodDesc; TOTAL] = [first; TOTAL];
    let mut i = 0;
    while i < default_methods.len() {
        out[i] = resolve_method(default_methods[i], defaults, app);
        i += 1;
    }
    let mut j = 0;
    while j < app_methods.len() {
        out[default_methods.len() + j] = resolve_method(app_methods[j], defaults, app);
        j += 1;
    }

    // 2) Insertion sort by key.
    let mut k = 1;
    while k < TOTAL {
        let mut m = k;
        while m > 0 && method_key_lt(out[m].key, out[m - 1].key) {
            let t = out[m - 1];
            out[m - 1] = out[m];
            out[m] = t;
            m -= 1;
        }
        k += 1;
    }
    out
}

/// First Static codec (to initialize the array in [`merge_codecs`]).
const fn first_static_codec(
    default_attrs: &[AttrSpec],
    app_attrs: &[AttrSpec],
) -> &'static dyn Codec {
    let mut i = 0;
    while i < default_attrs.len() {
        match default_attrs[i].kind {
            AttrKind::Static(c) => return c,
            _ => {}
        }
        i += 1;
    }
    let mut j = 0;
    while j < app_attrs.len() {
        match app_attrs[j].kind {
            AttrKind::Static(c) => return c,
            _ => {}
        }
        j += 1;
    }
    panic!("merge_codecs: no static codec found");
}

/// Collect the ROM codec array for Static attributes (in spec order —
/// the [`RomKind::Static`] slots from [`merge_attrs`] point to these positions).
///
/// `STATIC_TOTAL` must be > 0; for a server without Static attributes pass `&[]`.
pub const fn merge_codecs<const STATIC_TOTAL: usize>(
    default_attrs: &[AttrSpec],
    app_attrs: &[AttrSpec],
) -> [&'static dyn Codec; STATIC_TOTAL] {
    let first = first_static_codec(default_attrs, app_attrs);
    let mut out: [&'static dyn Codec; STATIC_TOTAL] = [first; STATIC_TOTAL];
    let mut s = 0usize;
    let mut i = 0;
    while i < default_attrs.len() {
        match default_attrs[i].kind {
            AttrKind::Static(c) => {
                out[s] = c;
                s += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let mut j = 0;
    while j < app_attrs.len() {
        match app_attrs[j].kind {
            AttrKind::Static(c) => {
                out[s] = c;
                s += 1;
            }
            _ => {}
        }
        j += 1;
    }
    out
}

/// Non-volatile memory backend (flash/EEPROM) for `Persistent` attributes.
///
/// The `server` crate is hardware-agnostic — the implementation is provided by
/// the application. `Send + Sync` is required because `LogicalDevice` may be held
/// behind a shared reference (e.g. by `ComputedCodec`); use a `Mutex`/
/// `critical-section` wrapper for backends with interior mutability that are not
/// automatically `Sync`.
pub trait Nvm: Send + Sync {
    fn load(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), Error>;
    fn save(&mut self, offset: usize, buf: &[u8]) -> Result<(), Error>;
    fn commit(&mut self) -> Result<(), Error>;
}

/// NVM backend for `Persistent` attributes and the base offset of its
/// fixed-size records (attached via [`LogicalDevice::set_nvm_persistent`]).
///
/// Each persistent RAM slot has a [`Self::slot_len`]-byte record at
/// `offset + slot * slot_len`; the unused tail is zero padding. A fixed stride
/// keeps the layout deterministic without a heap and lets a byte-addressed
/// backend (e.g. the PC fast store) address each record directly.
struct PersistentRegion {
    nvm: &'static mut dyn Nvm,
    offset: usize,
    slot_len: usize,
}

/// Magic of a persisted attribute record (`"ATR1"`).
const NVM_ATTR_MAGIC: [u8; 4] = *b"ATR1";
/// Record header: magic (4) + encoded length (u16 BE) + CRC-32 of the payload (4).
const NVM_ATTR_HEADER: usize = 10;
/// Arena slots used to decode one persisted value (nested structures/arrays).
/// Persisted configuration values are small and flat in practice; a value that
/// needs more nesting than this is left at its factory default.
const NVM_ATTR_ARENA: usize = 32;
/// Width of the dirty bitmap: `NVM_DIRTY_WORDS * 64` slots (256). A persistent
/// slot index `>= NVM_DIRTY_BITS` forces a full rewrite on
/// [`LogicalDevice::flush_persistent`].
const NVM_DIRTY_WORDS: usize = 4;
const NVM_DIRTY_BITS: usize = NVM_DIRTY_WORDS * 64;

/// CRC-32 (IEEE, reflected) — detects torn/partial persistent records so a
/// corrupted value falls back to the factory default instead of decoding to
/// garbage.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// One attached NVM backend and the base offset of its records.
///
/// The counters (hot) and the keys (cold) are attached separately: IC is
/// rewritten on every protected APDU / HLS step, while keys change only on
/// `key_transfer`. Two independent regions keep the frequent IC erases away
/// from the key sector (flash wear and power-loss isolation).
#[cfg(feature = "hls-gmac")]
struct NvmRegion {
    nvm: &'static mut dyn Nvm,
    offset: usize,
}

/// Magic of the persisted GUEK invocation-counter record (`"KIC1"`).
#[cfg(feature = "hls-gmac")]
const NVM_IC_MAGIC: [u8; 4] = *b"KIC1";
/// Record layout: magic (4) + server counter (u32 BE) + client counter (u32 BE).
#[cfg(feature = "hls-gmac")]
const NVM_IC_LEN: usize = 12;

/// Magic of the persisted Security-setup key record (`"KEY1"`).
#[cfg(feature = "hls-gmac")]
const NVM_KEY_MAGIC: [u8; 4] = *b"KEY1";
/// Record layout: magic (4) + `KEK` (16) + `GUEK` (16) + `GBEK` (16) + `GAK` (16).
#[cfg(feature = "hls-gmac")]
const NVM_KEY_LEN: usize = 4 + 4 * 16;

/// How far ahead the **server** GUEK invocation counter is reserved in NVM.
///
/// Each reservation writes `next + SERVER_IC_RESERVE_WINDOW` (never reusing an
/// IV on reboot, when the counter starts at the reserved value), so the hot
/// counter record is written about once per window instead of once per
/// protected APDU. The client's IC is persisted at the same cadence, giving a
/// bounded replay window; call [`LogicalDevice::persist_invocation_counters`] on
/// graceful shutdown for exact values.
#[cfg(feature = "hls-gmac")]
pub const SERVER_IC_RESERVE_WINDOW: u32 = 1024;

/// Global symmetric keys of the Security setup (security material).
///
/// Not exposed as attributes (Blue Book v1 manages them by methods). For the HLS
/// GMAC mechanism `guek` is the GCM block-cipher key `EK` and `gak` is the
/// authentication key `AK` (Green Book Table 43). All keys are 16 bytes for
/// security suites 0/1; suite 2 (AES-256) is not supported yet.
///
/// TODO: persist via [`Nvm`] (they must survive a reboot), and support one key
/// set per Security setup object — now a single device-wide set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityKeys {
    /// Master key (KEK): wraps the keys transferred by `key_transfer`.
    pub kek: [u8; 16],
    /// Global unicast encryption key (GUEK).
    pub guek: [u8; 16],
    /// Global broadcast encryption key (GBEK).
    pub gbek: [u8; 16],
    /// Global authentication key (GAK).
    pub gak: [u8; 16],
}

impl SecurityKeys {
    pub const fn new() -> Self {
        Self {
            kek: [0; 16],
            guek: [0; 16],
            gbek: [0; 16],
            gak: [0; 16],
        }
    }

    /// Securely wipe the key material in place.
    pub(crate) fn wipe(&mut self) {
        crate::wipe::secure_wipe(&mut self.kek);
        crate::wipe::secure_wipe(&mut self.guek);
        crate::wipe::secure_wipe(&mut self.gbek);
        crate::wipe::secure_wipe(&mut self.gak);
    }
}

/// RAM state of one Security setup instance: the provisioned key material plus
/// the invocation counters bound to the global key (GUEK/GAK).
///
/// The counters are **per encryption key**, not per association (Green Book
/// 9.2.3.3.7.3): they advance across AAs and are reset only when the key is
/// (re)established. Keeping them next to the keys they belong to makes that
/// lifetime explicit, and lets a future multi-setup server keep one slot per
/// `security_setup_reference`.
#[derive(Debug, Clone, Copy)]
struct SecuritySetupState {
    /// Catalog OBIS of this setup (`0.0.43.0.e.255`); `None` for an
    /// unprovisioned slot.
    #[cfg_attr(not(any(feature = "tcp", feature = "ble")), allow(dead_code))]
    obis: Option<ObisCode>,
    /// `KEK`/`GUEK`/`GBEK`/`GAK`.
    keys: SecurityKeys,
    /// Lowest acceptable **client** invocation counter for incoming `glo-*`
    /// APDUs (GUEK decryption). Exposed as the standard "Invocation counter"
    /// object `0-b-43-1-e-255`.
    #[cfg(feature = "hls-gmac")]
    glo_client_ic: u32,
    /// Outgoing **server** invocation counter for `glo-*` responses and the AARE
    /// `glo-initiateResponse` (GUEK encryption). Persisted, not exposed.
    #[cfg(feature = "hls-gmac")]
    glo_server_ic: u32,
    /// Highest server IC reserved in NVM (high-water mark). The hot record is
    /// written only when `glo_server_ic` overtakes this value, and on reboot the
    /// counter starts here (skipping forward, never reusing an IV).
    #[cfg(feature = "hls-gmac")]
    glo_server_reserved: u32,
    /// Connection that currently has an AA using **this setup's** GUEK, if any.
    /// The GUEK counters are per Security setup, so the owner is per slot:
    /// different setups can be used concurrently, one setup is serialized.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    guek_owner: Option<GuekOwner>,
}

impl SecuritySetupState {
    /// An empty slot (no catalog object, zero keys and counters).
    const UNPROVISIONED: Self = Self {
        obis: None,
        keys: SecurityKeys::new(),
        #[cfg(feature = "hls-gmac")]
        glo_client_ic: 0,
        #[cfg(feature = "hls-gmac")]
        glo_server_ic: 0,
        #[cfg(feature = "hls-gmac")]
        glo_server_reserved: 0,
        #[cfg(any(feature = "tcp", feature = "ble"))]
        guek_owner: None,
    };

    const fn new(obis: ObisCode) -> Self {
        Self {
            obis: Some(obis),
            keys: SecurityKeys::new(),
            #[cfg(feature = "hls-gmac")]
            glo_client_ic: 0,
            #[cfg(feature = "hls-gmac")]
            glo_server_ic: 0,
            #[cfg(feature = "hls-gmac")]
            glo_server_reserved: 0,
            #[cfg(any(feature = "tcp", feature = "ble"))]
            guek_owner: None,
        }
    }
}

/// RAM state of the device's Security setup instances.
///
/// `S` — number of Security setup objects. Today a device has exactly one
/// provisioned slot (`S = 1`); the array keeps room for several setups, each
/// addressed by the association's `security_setup_reference` (attr 9).
struct SecuritySetups<const S: usize = MAX_SECURITY_SETUPS> {
    slots: [SecuritySetupState; S],
}

impl<const S: usize> SecuritySetups<S> {
    /// All slots unprovisioned.
    fn empty() -> Self {
        Self {
            slots: [SecuritySetupState::UNPROVISIONED; S],
        }
    }

    /// Provision the next free slot for the setup at `obis`; returns its slot
    /// index, or `None` if all slots are used or `obis` is already provisioned.
    fn provision(&mut self, obis: ObisCode) -> Option<usize> {
        if self.slots.iter().any(|s| s.obis == Some(obis)) {
            return None;
        }
        let idx = self.slots.iter().position(|s| s.obis.is_none())?;
        self.slots[idx] = SecuritySetupState::new(obis);
        Some(idx)
    }

    /// The device-wide setup (default slot 0).
    fn primary(&self) -> &SecuritySetupState {
        &self.slots[0]
    }

    fn primary_mut(&mut self) -> &mut SecuritySetupState {
        &mut self.slots[0]
    }

    /// Slot index of the setup with catalog OBIS `obis`, if provisioned.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn resolve(&self, obis: &ObisCode) -> Option<usize> {
        self.slots.iter().position(|s| s.obis == Some(*obis))
    }

    /// Slot of the setup matching an `Invocation counter` object
    /// `0-b-43-1-e-255` (same instance `e` as its Security setup).
    #[cfg(feature = "hls-gmac")]
    fn invocation_counter_slot(&self, obis: &ObisCode) -> Option<usize> {
        if !is_invocation_counter_obis(*obis) {
            return None;
        }
        let instance = obis.bytes[4];
        self.slots
            .iter()
            .position(|s| s.obis.and_then(security_setup_instance) == Some(instance))
    }

    /// Whether installing `keys` in `slot` would duplicate another provisioned
    /// setup's non-zero GUEK or GAK — which would collide their IV counters
    /// (one counter per key, Green Book 9.2.3.3.7.3).
    #[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
    fn has_conflicting_guek(&self, slot: usize, keys: &SecurityKeys) -> bool {
        const ZERO: [u8; 16] = [0; 16];
        self.slots.iter().enumerate().any(|(i, other)| {
            i != slot
                && other.obis.is_some()
                && ((keys.guek != ZERO && keys.guek == other.keys.guek)
                    || (keys.gak != ZERO && keys.gak == other.keys.gak))
        })
    }

    #[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
    fn get(&self, slot: usize) -> &SecuritySetupState {
        &self.slots[slot]
    }

    #[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
    fn get_mut(&mut self, slot: usize) -> &mut SecuritySetupState {
        &mut self.slots[slot]
    }

    /// Current GUEK owner of `slot`, if any.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn guek_owner(&self, slot: usize) -> Option<GuekOwner> {
        self.slots[slot].guek_owner
    }

    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn set_guek_owner(&mut self, slot: usize, owner: Option<GuekOwner>) {
        self.slots[slot].guek_owner = owner;
    }
}

/// GUEK owner of one Security setup (see [`SecuritySetupState::guek_owner`]).
///
/// The GUEK invocation counters are per Security setup, so at most one AA per
/// setup may use GUEK at a time. Even with the per-connection HLS pool
/// (`Pools::hls`), two HLS AAs that share a setup's GUEK cannot proceed
/// concurrently; different setups (distinct GUEK) can. Concurrency on one setup
/// requires a dedicated key per AA.
#[cfg(any(feature = "tcp", feature = "ble"))]
#[derive(Debug, Clone, Copy)]
struct GuekOwner {
    /// Client address (wPort / HDLC address) that owns GUEK, for release on RLRQ.
    addr: u16,
    /// Connection identity (the address of its `Associations` array).
    conn: usize,
}

/// COSEM server: object catalog + attribute registry + the proposed
/// capability negotiation (conformance).
///
/// `N` — concurrent sessions per server. The cold-state pools (dedicated keys,
/// block transfers, HLS handshakes) are **not** per server: they live in the
/// device-wide [`Pools`], shared by all logical devices (see [`LogicalDevice::process_request`]).
pub struct LogicalDevice<const N: usize = 3> {
    /// ROM: object catalog sorted by OBIS (for binary search).
    objects: &'static [&'static dyn InterfaceClass],
    /// ROM: sorted attribute catalog (key + rights + storage kind).
    attrs: &'static [AttrDesc],
    /// ROM: sorted method registry (key + rights); see [`merge_methods`].
    methods: &'static [MethodDesc],
    /// Derived per-AA service capabilities (see [`Conformances`]); built from the
    /// attribute/method registries at construction time. Read by AARQ negotiation
    /// (`offered_conformance`), which exists only with `tcp`/`ble`.
    #[cfg_attr(not(any(feature = "tcp", feature = "ble")), allow(dead_code))]
    conformances: Conformances,
    /// ROM: codec array for Static attributes (slot from [`RomKind::Static`]).
    codecs: &'static [&'static dyn Codec],
    /// RAM: mutable-value slots (index — the `u16` slot from [`RomKind`]).
    mutable: &'static mut [Option<&'static mut dyn Codec>],
    /// RAM: provisioned security material and the invocation counters bound to
    /// it (see [`SecuritySetupState`]). Runtime key changes go through the
    /// `key_transfer` method; initial provisioning / NVM restore via
    /// [`LogicalDevice::set_security_keys`] / [`LogicalDevice::load_security_keys`].
    security: SecuritySetups,
    /// **Hot** NVM region: GUEK invocation counters. Written on every protected
    /// APDU / HLS step, so it should be a separate flash region/device from the
    /// keys. Attached via [`Self::set_nvm_ic`]; each setup has a
    /// [`NVM_IC_LEN`]-byte record at `offset + slot * NVM_IC_LEN`.
    #[cfg(feature = "hls-gmac")]
    nvm_ic: Option<NvmRegion>,
    /// **Cold** NVM region: Security-setup key material. Written only on
    /// provisioning / `key_transfer`. Attached via [`Self::set_nvm_keys`]; each
    /// setup has a [`NVM_KEY_LEN`]-byte record at `offset + slot * NVM_KEY_LEN`.
    #[cfg(feature = "hls-gmac")]
    nvm_keys: Option<NvmRegion>,
    /// NVM backend for `Persistent` attributes (attached via
    /// [`Self::set_nvm_persistent`]). Each persistent RAM slot has a
    /// [`PersistentRegion::slot_len`]-byte record at `offset + slot * slot_len`.
    nvm_attrs: Option<PersistentRegion>,
    /// Dirty bitmap of persistent RAM slots changed since the last
    /// [`Self::flush_persistent`] (bit = slot index, for slots
    /// `< NVM_DIRTY_BITS` = 256).
    attrs_dirty: [u64; NVM_DIRTY_WORDS],
    /// A persistent slot index `>= NVM_DIRTY_BITS` changed: the next flush
    /// rewrites every persistent slot. `false` in the common case.
    attrs_dirty_all: bool,
    /// This server's `server_SAP` (the `destination wPort` a client must address).
    /// Several logical servers on one physical input have distinct SAPs.
    server_sap: u16,
}

/// Attribute value for GET: either a reference to a stored value or a computed
/// attribute (`xDLMS_context_info` / `association_status`, Association LN
/// attrs 5 and 8).
pub enum GetValue<'a> {
    /// Stored value (Static/Dynamic/Persistent).
    Codec(&'a dyn Codec),
    /// Computed value — resolved to a [`ComputedKind`], encoded per request.
    Computed(ComputedKind),
}

/// Which computed attribute to encode. Values are (re)encoded on demand
/// (strategy 1: re-encode from the start, then copy the requested window), so
/// no owned value is materialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputedKind {
    /// `xDLMS_context_info` of the current association (negotiated params).
    XdlmsContextInfo,
    /// `xDLMS_context_info` of a foreign association (server defaults).
    DefaultXdlmsContextInfo,
    /// `association_status` of the current association (from the session state).
    AssociationStatus,
    /// `association_status` of a foreign association (non-associated).
    DefaultAssociationStatus,
    /// Association LN `object_list` for the given client_SAP.
    ObjectList(u8),
    /// `associated_partners_id` (attr 3): `{ client_SAP, server_SAP = 1 }` of the
    /// association instance.
    AssociatedPartners(u8),
    /// Attribute 1 (`logical_name`) of a catalog object (octet-string).
    LogicalName(ObisCode),
    /// Association LN `application_context_name` (attr 4).
    ApplicationContext(ApplicationContextName),
    /// Security setup `client_system_title` (attr 4): the current association's
    /// client system title from the AARQ (octet-string; empty if unknown).
    ClientSystemTitle,
    /// Security setup `server_system_title` (attr 5): `MAN_ID` + last 5 octets
    /// of the LDN value (octet-string).
    ServerSystemTitle,
    /// GUEK `Invocation counter`: lowest acceptable client IC for incoming
    /// APDUs. The OBIS selects the setup instance (`0-b-43-1-e-255`, Blue Book
    /// 6.2.36).
    #[cfg(feature = "hls-gmac")]
    ClientGloInvocationCounter(ObisCode),
}

/// Scratch big enough for the small computed values (`xDLMS_context_info` is
/// 19 B, `association_status` — 2 B).
const COMPUTED_SCRATCH: usize = 64;

/// Length of the dedicated key in bytes (for the `xDLMS_context_info` length).
const fn dedicated_key_len(key: Option<DedicatedKey>) -> usize {
    match key {
        None => 0,
        #[cfg(feature = "aes128")]
        Some(DedicatedKey::Aes128(_)) => 16,
        #[cfg(feature = "aes256")]
        Some(DedicatedKey::Aes256(_)) => 32,
    }
}

/// Take a free slot in `pool`, storing `value`; returns the slot index.
fn pool_alloc<T>(pool: &mut [Option<T>], value: T) -> Option<u8> {
    let idx = pool.iter().position(|s| s.is_none())?;
    pool[idx] = Some(value);
    Some(idx as u8)
}

/// Free a pool slot (`NO_SLOT` / out-of-range is a no-op).
fn pool_free<T>(pool: &mut [Option<T>], idx: u8) {
    if idx != NO_SLOT {
        if let Some(slot) = pool.get_mut(idx as usize) {
            *slot = None;
        }
    }
}

/// A-XDR length-prefix size for `value` (matches `cosempdu::axdr::put_length`).
const fn length_prefix_len(value: usize) -> usize {
    if value <= 0x7F {
        1
    } else {
        let bits = 64 - (value as u64).leading_zeros();
        1 + ((bits + 7) / 8) as usize
    }
}

/// Byte sink used by the `object_list` encoder: the same encoder both measures
/// the full length and copies a block window, so offsets stay consistent.
/// Counts bytes (for the full encoded length).
struct CountingSink {
    len: usize,
}

impl ObjectListSink for CountingSink {
    fn write(&mut self, bytes: &[u8]) -> cosempdu::Result<()> {
        self.len += bytes.len();
        Ok(())
    }
}

/// Writes straight into a `ByteBuffer` (normal response path).
struct BufferSink<'a, 'b> {
    out: &'a mut ByteBuffer<'b>,
}

impl ObjectListSink for BufferSink<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> cosempdu::Result<()> {
        self.out.write(bytes)?;
        Ok(())
    }
}

/// Copies only the window `[offset, offset + max)` (strategy 1 block path).
struct WindowSink<'a, 'b> {
    out: &'a mut ByteBuffer<'b>,
    offset: usize,
    end: usize,
    seen: usize,
}

impl ObjectListSink for WindowSink<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> cosempdu::Result<()> {
        let start = self.seen;
        let end = start + bytes.len();
        let lo = start.max(self.offset);
        let hi = end.min(self.end);
        if lo < hi {
            self.out.write(&bytes[lo - start..hi - start])?;
        }
        self.seen = end;
        Ok(())
    }
}

/// `Codec` adapter: lets `GetResponse::put_normal` encode a computed value.
struct ComputedCodec<'a, const N: usize, const D: usize> {
    server: &'a LogicalDevice<N>,
    kind: ComputedKind,
    ctx: &'a Settings,
    dedicated: &'a DedicatedPool<D>,
}

impl<const N: usize, const D: usize> Codec for ComputedCodec<'_, N, D> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        self.server
            .computed_put(self.kind, self.ctx, buf, self.dedicated)
    }

    fn assign(&mut self, _: &Data<'_>) -> cosempdu::Result<()> {
        Err(cosempdu::Error::Message("attribute is read-only"))
    }
}

impl Codec for GetValue<'_> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        match self {
            GetValue::Codec(c) => c.put(buf),
            // A computed value needs the session context; it is encoded by
            // `handle_get`, not through this adapter.
            GetValue::Computed(_) => Err(cosempdu::Error::Message(
                "computed value must be encoded via handle_get",
            )),
        }
    }

    fn assign(&mut self, _: &Data<'_>) -> cosempdu::Result<()> {
        Err(cosempdu::Error::Message("attribute is read-only"))
    }
}

/// `object_list` source for a given client_SAP (Association LN v1).
///
/// The A-XDR layout is owned by `DLMS1::ic::association_ln::write_object_list`;
/// here only the data is supplied.
struct DeviceObjectList<'a, const N: usize> {
    server: &'a LogicalDevice<N>,
    /// Client_SAP the list is rendered for (per-level access rights).
    sap: u8,
}

impl<const N: usize> ObjectListSource for DeviceObjectList<'_, N> {
    fn object_count(&self) -> usize {
        (0..self.server.objects.len())
            .filter(|&index| self.visible(index))
            .count()
    }

    fn element(&self, index: usize) -> ObjectListElementInfo {
        let index = self
            .catalog_index(index)
            .expect("object_list element index out of range");
        let obj = self.server.objects[index];
        ObjectListElementInfo {
            class_id: obj.class_id(),
            version: obj.version(),
            logical_name: obj.obis(),
        }
    }

    fn attribute_count(&self, index: usize) -> usize {
        let Some(index) = self.catalog_index(index) else {
            return 0;
        };
        1 + self
            .server
            .object_attrs(index as u16)
            .filter(|d| access_mode(d.access, self.sap).is_some())
            .count()
    }

    fn attribute(&self, index: usize, item: usize) -> (i8, AttributeAccessMode) {
        if item == 0 {
            // Attribute 1 (`logical_name`) is always readable and is not in ATTRS.
            return (ATTR_LOGICAL_NAME, AttributeAccessMode::ReadOnly);
        }
        let Some(index) = self.catalog_index(index) else {
            return (0, AttributeAccessMode::NoAccess);
        };
        let mut remaining = item - 1;
        for desc in self.server.object_attrs(index as u16) {
            if let Some(mode) = access_mode(desc.access, self.sap) {
                if remaining == 0 {
                    return (desc.key.attribute_id, mode);
                }
                remaining -= 1;
            }
        }
        // Contract: `item < attribute_count(index)`.
        (0, AttributeAccessMode::NoAccess)
    }

    fn method_count(&self, index: usize) -> usize {
        let Some(index) = self.catalog_index(index) else {
            return 0;
        };
        self.methods_for(index)
            .iter()
            .filter(|d| method_visible(d.access, self.sap))
            .count()
    }

    fn method(&self, index: usize, item: usize) -> (i8, MethodAccessMode) {
        let Some(index) = self.catalog_index(index) else {
            return (0, MethodAccessMode::NoAccess);
        };
        self.methods_for(index)
            .iter()
            .filter(|d| method_visible(d.access, self.sap))
            .nth(item)
            .map(|d| {
                (
                    d.key.method_id,
                    d.access
                        .for_sap(self.sap)
                        .unwrap_or(MethodAccessMode::NoAccess),
                )
            })
            .unwrap_or((0, MethodAccessMode::NoAccess))
    }
}

impl<const N: usize> DeviceObjectList<'_, N> {
    /// Whether the catalog object at `index` exposes anything to this client level
    /// (see [`LogicalDevice::object_visible`]).
    fn visible(&self, index: usize) -> bool {
        self.server.object_visible(index as u16, self.sap)
    }

    /// Catalog index of the `visible`-th listed object, `None` when the caller
    /// violates the `item < object_count()` contract.
    fn catalog_index(&self, visible: usize) -> Option<usize> {
        let mut seen = 0;
        for index in 0..self.server.objects.len() {
            if self.visible(index) {
                if seen == visible {
                    return Some(index);
                }
                seen += 1;
            }
        }
        None
    }

    /// Registry entries of the object at catalog `index` (sorted by method number).
    fn methods_for(&self, index: usize) -> &[MethodDesc] {
        self.server.methods_of(index as u16)
    }
}

/// Error of [`LogicalDevice::find_object`]: the OBIS is absent from the catalog or the
/// object has a different `class_id`. Converted to the service-specific error
/// type at the call site (`DataAccessResult` / `ActionResult`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FindObjectError {
    ObjectUnavailable,
    ObjectClassInconsistent,
}

impl From<FindObjectError> for DataAccessResult {
    fn from(error: FindObjectError) -> Self {
        match error {
            FindObjectError::ObjectUnavailable => DataAccessResult::ObjectUnavailable,
            FindObjectError::ObjectClassInconsistent => DataAccessResult::ObjectClassInconsistent,
        }
    }
}

#[cfg(any(feature = "tcp", feature = "ble"))]
impl From<FindObjectError> for ActionResult {
    fn from(error: FindObjectError) -> Self {
        match error {
            FindObjectError::ObjectUnavailable => ActionResult::ObjectUnavailable,
            FindObjectError::ObjectClassInconsistent => ActionResult::ObjectClassInconsistent,
        }
    }
}

impl<const N: usize> LogicalDevice<N> {
    /// Create a server with a COSEM object catalog, a ROM attribute table,
    /// RAM slots for mutable values and `N` sessions.
    ///
    /// `server_sap` — this server's `destination wPort` (distinct for several
    /// logical servers on one physical input).
    pub fn with_capacity(
        objects: &'static [&'static dyn InterfaceClass],
        attrs: &'static [AttrDesc],
        methods: &'static [MethodDesc],
        codecs: &'static [&'static dyn Codec],
        mutable: &'static mut [Option<&'static mut dyn Codec>],
        server_sap: u16,
    ) -> Self {
        // Association LN invariants for custom catalogs (the compile-time guards
        // above cover the default one):
        // - `authentication_mechanism_name` (attr 6) is mandatory (Blue Book 5.4.7);
        //   `process_aarq` validates the proposed mechanism against it;
        // - a ciphering association must reference a Security setup (attr 9).
        #[cfg(debug_assertions)]
        {
            for (index, object) in objects.iter().enumerate() {
                let Some(assoc) = object.as_any().downcast_ref::<AssociationLn>() else {
                    continue;
                };
                let has = |attribute_id: i8| {
                    attrs
                        .iter()
                        .any(|d| d.key.object == index as u16 && d.key.attribute_id == attribute_id)
                };
                // The base alias (`0.0.40.0.0.255`) has no `client_SAP` and no
                // attributes of its own: no AA is established from it.
                if assoc.client_sap().is_some() {
                    debug_assert!(
                        has(ATTR_AUTHENTICATION_MECHANISM_NAME),
                        "an Association LN must have authentication_mechanism_name (attr 6)"
                    );
                }
                if matches!(
                    assoc.application_context(),
                    ApplicationContextName::LogicalNameCiphering
                        | ApplicationContextName::ShortNameCiphering
                ) {
                    debug_assert!(
                        has(ATTR_SECURITY_SETUP_REFERENCE),
                        "a ciphering Association LN must have security_setup_reference (attr 9)"
                    );
                }
            }
        }
        // One RAM slot per catalog Security setup (the target of an AA's
        // `security_setup_reference`). Without any Security setup object, keep the
        // device-wide default so single-setup provisioning still works.
        let mut security = SecuritySetups::empty();
        let mut setup_count = 0usize;
        for object in objects {
            if object.class_id() != ClassId::SecuritySetup {
                continue;
            }
            let obis = object.obis();
            debug_assert!(
                security_setup_instance(obis).is_some(),
                "Security setup OBIS must be 0-0-43-0-e-255"
            );
            debug_assert!(
                setup_count < MAX_SECURITY_SETUPS,
                "too many Security setup objects: raise MAX_SECURITY_SETUPS"
            );
            let slot = security.provision(obis);
            debug_assert!(slot.is_some(), "duplicate Security setup OBIS");
            setup_count += 1;
        }
        if setup_count == 0 {
            security.provision(SECURITY_SETUP_OBIS);
        }
        // The instance number `e` selects the `Invocation counter` object
        // `0-b-43-1-e-255`, so it must be unique across setups.
        #[cfg(debug_assertions)]
        for i in 0..MAX_SECURITY_SETUPS {
            let Some(instance) = security.slots[i].obis.and_then(security_setup_instance) else {
                continue;
            };
            for other in &security.slots[i + 1..] {
                debug_assert!(
                    other.obis.and_then(security_setup_instance) != Some(instance),
                    "duplicate Security setup instance number (E)"
                );
            }
        }
        LogicalDevice {
            objects,
            attrs,
            methods,
            conformances: offered_conformance_table(attrs, methods),
            codecs,
            mutable,
            security,
            #[cfg(feature = "hls-gmac")]
            nvm_ic: None,
            #[cfg(feature = "hls-gmac")]
            nvm_keys: None,
            nvm_attrs: None,
            attrs_dirty: [0; NVM_DIRTY_WORDS],
            attrs_dirty_all: false,
            server_sap,
        }
    }

    /// This server's `server_SAP` (`destination wPort` in a WPDU).
    pub fn server_sap(&self) -> u16 {
        self.server_sap
    }

    /// Binary search of a method descriptor by key `(object index, number)`.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn method(&self, object: u16, method_id: i8) -> Option<MethodDesc> {
        let key = MethodDescKey { object, method_id };
        self.methods
            .binary_search_by_key(&key, |d| d.key)
            .ok()
            .map(|i| self.methods[i])
    }

    /// Current security keys of the primary Security setup (security material).
    pub fn security_keys(&self) -> SecurityKeys {
        self.security.primary().keys
    }

    /// Replace the primary Security setup's keys — initial provisioning, NVM
    /// restore at startup, or tests. Runtime changes go through the `key_transfer`
    /// method (which also persists to NVM).
    pub fn set_security_keys(&mut self, mut keys: SecurityKeys) {
        // A new key starts a new invocation-counter sequence on both ends
        // (9.2.3.3.7.3) — but only if the key really changed: re-provisioning the
        // same value must not rewind the counters (IV reuse).
        #[cfg(feature = "hls-gmac")]
        let glo_rekeyed = {
            let slot = self.security.primary_mut();
            let rekeyed = keys.guek != slot.keys.guek || keys.gak != slot.keys.gak;
            slot.keys = keys;
            if rekeyed {
                slot.glo_client_ic = 0;
                slot.glo_server_ic = 0;
                slot.glo_server_reserved = 0;
            }
            rekeyed
        };
        #[cfg(not(feature = "hls-gmac"))]
        {
            self.security.primary_mut().keys = keys;
        }
        #[cfg(feature = "hls-gmac")]
        self.save_security_keys(0);
        #[cfg(feature = "hls-gmac")]
        if glo_rekeyed {
            let _ = self.save_invocation_counters(0);
        }
        // The caller's copy is no longer needed: do not leave key material on the
        // stack.
        keys.wipe();
    }

    /// Attach the **hot** NVM backend for the GUEK invocation counters (written
    /// on every protected APDU / HLS step). Each provisioned setup gets a
    /// [`NVM_IC_LEN`]-byte record at `offset + slot * NVM_IC_LEN` (room for
    /// `MAX_SECURITY_SETUPS` slots). Call [`Self::load_invocation_counters`] once
    /// at startup, before serving.
    ///
    /// Keep it on a different flash region/device from [`Self::set_nvm_keys`]:
    /// the counters are rewritten frequently, the keys rarely.
    #[cfg(feature = "hls-gmac")]
    pub fn set_nvm_ic(&mut self, nvm: &'static mut dyn Nvm, offset: usize) {
        self.nvm_ic = Some(NvmRegion { nvm, offset });
    }

    /// Attach the **cold** NVM backend for the Security-setup key material
    /// (written only on provisioning / `key_transfer`). Each provisioned setup
    /// gets a [`NVM_KEY_LEN`]-byte record at `offset + slot * NVM_KEY_LEN`. Call
    /// [`Self::load_security_keys`] once at startup — after the
    /// [`Self::set_security_keys`] defaults, before
    /// [`Self::load_invocation_counters`].
    ///
    /// Without this call the keys stay RAM-only.
    #[cfg(feature = "hls-gmac")]
    pub fn set_nvm_keys(&mut self, nvm: &'static mut dyn Nvm, offset: usize) {
        self.nvm_keys = Some(NvmRegion { nvm, offset });
    }

    /// Restore the persisted GUEK invocation counters of every provisioned
    /// setup (server IV counter and lowest acceptable client counter). A
    /// blank/uninitialised record leaves the counters at 0.
    #[cfg(feature = "hls-gmac")]
    pub fn load_invocation_counters(&mut self) -> Result<(), Error> {
        let Some(region) = self.nvm_ic.as_mut() else {
            return Ok(());
        };
        let base = region.offset;
        for slot in 0..self.security.slots.len() {
            // Unprovisioned slots have no persistent record.
            if self.security.slots[slot].obis.is_none() {
                continue;
            }
            let mut rec = [0u8; NVM_IC_LEN];
            region.nvm.load(base + slot * NVM_IC_LEN, &mut rec)?;
            if rec[..4] == NVM_IC_MAGIC {
                let state = &mut self.security.slots[slot];
                let reserved = u32::from_be_bytes([rec[4], rec[5], rec[6], rec[7]]);
                // The persisted server value is a high-water mark: start there, so
                // no IV used before a crash is reused (GB 9.2.3.3.7.3).
                state.glo_server_ic = reserved;
                state.glo_server_reserved = reserved;
                state.glo_client_ic = u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]]);
            }
        }
        Ok(())
    }

    /// Persist the GUEK counters of `slot` to the **hot** region.
    ///
    /// The record stores the server **high-water mark** (`glo_server_reserved`) and
    /// the current client IC. It is written when the reservation is extended (see
    /// [`Self::next_glo_ic`]), on a key reset, and on
    /// [`Self::persist_invocation_counters`] — not on every protected APDU.
    /// The record is [`NVM_IC_LEN`] bytes at `offset + slot * NVM_IC_LEN`.
    /// No-op without [`Self::set_nvm_ic`]. Errors are ignored: a failed counter
    /// write must not break APDU processing; the next change retries.
    #[cfg(feature = "hls-gmac")]
    fn save_invocation_counters(&mut self, slot: usize) -> bool {
        let Some(region) = self.nvm_ic.as_mut() else {
            return true;
        };
        let state = &self.security.slots[slot];
        let mut rec = [0u8; NVM_IC_LEN];
        rec[..4].copy_from_slice(&NVM_IC_MAGIC);
        rec[4..8].copy_from_slice(&state.glo_server_reserved.to_be_bytes());
        rec[8..12].copy_from_slice(&state.glo_client_ic.to_be_bytes());
        let offset = region.offset + slot * NVM_IC_LEN;
        region.nvm.save(offset, &rec).is_ok() && region.nvm.commit().is_ok()
    }

    /// Persist the counters of every provisioned setup with their **exact**
    /// current values (client IC, and the server IC as the reservation mark).
    ///
    /// Call on graceful shutdown: the hot path batches writes via
    /// [`SERVER_IC_RESERVE_WINDOW`], so the persisted client IC may be a few
    /// frames behind until this runs.
    #[cfg(feature = "hls-gmac")]
    pub fn persist_invocation_counters(&mut self) {
        for slot in 0..self.security.slots.len() {
            if self.security.slots[slot].obis.is_none() {
                continue;
            }
            self.security.slots[slot].glo_server_reserved = self.security.slots[slot].glo_server_ic;
            let _ = self.save_invocation_counters(slot);
        }
    }

    /// Restore the persisted key material of every provisioned setup from the
    /// **cold** region. A blank/uninitialised record leaves the RAM keys
    /// untouched.
    ///
    /// The keys are assigned directly; the invocation counters are restored
    /// separately by [`Self::load_invocation_counters`] (call it afterwards).
    #[cfg(feature = "hls-gmac")]
    pub fn load_security_keys(&mut self) -> Result<(), Error> {
        let Some(region) = self.nvm_keys.as_mut() else {
            return Ok(());
        };
        let base = region.offset;
        for slot in 0..self.security.slots.len() {
            if self.security.slots[slot].obis.is_none() {
                continue;
            }
            let mut rec = [0u8; NVM_KEY_LEN];
            region.nvm.load(base + slot * NVM_KEY_LEN, &mut rec)?;
            if rec[..4] == NVM_KEY_MAGIC {
                let keys = &mut self.security.slots[slot].keys;
                keys.kek.copy_from_slice(&rec[4..20]);
                keys.guek.copy_from_slice(&rec[20..36]);
                keys.gbek.copy_from_slice(&rec[36..52]);
                keys.gak.copy_from_slice(&rec[52..68]);
            }
        }
        Ok(())
    }

    /// Persist the key material of `slot` to the **cold** region.
    ///
    /// The record is [`NVM_KEY_LEN`] bytes at `offset + slot * NVM_KEY_LEN`.
    /// No-op without [`Self::set_nvm_keys`]. Errors are ignored (best effort):
    /// the in-RAM keys are already committed.
    #[cfg(feature = "hls-gmac")]
    fn save_security_keys(&mut self, slot: usize) {
        let Some(region) = self.nvm_keys.as_mut() else {
            return;
        };
        let keys = &self.security.slots[slot].keys;
        let mut rec = [0u8; NVM_KEY_LEN];
        rec[..4].copy_from_slice(&NVM_KEY_MAGIC);
        rec[4..20].copy_from_slice(&keys.kek);
        rec[20..36].copy_from_slice(&keys.guek);
        rec[36..52].copy_from_slice(&keys.gbek);
        rec[52..68].copy_from_slice(&keys.gak);
        let offset = region.offset + slot * NVM_KEY_LEN;
        if region.nvm.save(offset, &rec).is_ok() {
            let _ = region.nvm.commit();
        }
    }

    /// Attach the NVM backend for `Persistent` attributes.
    ///
    /// Each persistent RAM slot gets a fixed `slot_len`-byte record at
    /// `offset + slot * slot_len`; `slot_len` must be at least
    /// [`NVM_ATTR_HEADER`] plus the largest encoded value of any persistent
    /// attribute (the tail is zero padding). Call [`Self::load_persistent`] once
    /// at startup, after the RAM defaults are installed, and
    /// [`Self::flush_persistent`] periodically / on graceful shutdown. Without
    /// this call persistent values stay RAM-only.
    pub fn set_nvm_persistent(
        &mut self,
        nvm: &'static mut dyn Nvm,
        offset: usize,
        slot_len: usize,
    ) {
        debug_assert!(
            slot_len >= NVM_ATTR_HEADER,
            "persistent slot_len must fit the record header"
        );
        self.nvm_attrs = Some(PersistentRegion {
            nvm,
            offset,
            slot_len,
        });
    }

    /// Restore every `Persistent` attribute from NVM into its RAM slot.
    ///
    /// A blank, mis-sized, magic-less or CRC-invalid record is skipped, so the
    /// attribute keeps its factory default (installed before this call).
    /// `scratch` is caller storage of at least the attached `slot_len`; it is
    /// reused for every record and not needed afterwards.
    pub fn load_persistent(&mut self, scratch: &mut [u8]) -> Result<(), Error> {
        let Some(region) = self.nvm_attrs.as_ref() else {
            return Ok(());
        };
        let slot_len = region.slot_len;
        let offset = region.offset;
        if slot_len < NVM_ATTR_HEADER || scratch.len() < slot_len {
            return Err(Error::Storage("persistent scratch too small"));
        }

        for slot in 0..self.mutable.len() {
            if !self.is_persistent_slot(slot) || self.mutable[slot].is_none() {
                continue;
            }
            {
                let Some(region) = self.nvm_attrs.as_mut() else {
                    return Ok(());
                };
                region
                    .nvm
                    .load(offset + slot * slot_len, &mut scratch[..slot_len])?;
            }

            let rec = &scratch[..slot_len];
            if rec[..4] != NVM_ATTR_MAGIC {
                continue;
            }
            let len = usize::from(u16::from_be_bytes([rec[4], rec[5]]));
            if NVM_ATTR_HEADER + len > slot_len {
                continue;
            }
            let stored_crc = u32::from_be_bytes([rec[6], rec[7], rec[8], rec[9]]);
            let payload = &rec[NVM_ATTR_HEADER..NVM_ATTR_HEADER + len];
            if crc32(payload) != stored_crc {
                continue;
            }

            let Some(codec) = self.mutable[slot].as_deref_mut() else {
                continue;
            };
            let mut reader = Reader::new(payload);
            let mut arena_storage = [core::mem::MaybeUninit::uninit(); NVM_ATTR_ARENA];
            let mut arena = Arena::new(&mut arena_storage);
            let Ok(value) = Data::get(&mut reader, &mut arena) else {
                continue;
            };
            // A shape mismatch (older firmware, garbage) is treated like a corrupt
            // record: keep the factory default instead of aborting the whole load.
            let _ = codec.assign(&value);
        }

        // Freshly restored values match NVM: nothing to flush.
        self.attrs_dirty = [0; NVM_DIRTY_WORDS];
        self.attrs_dirty_all = false;
        Ok(())
    }

    /// Persist the `Persistent` attributes changed since the last flush.
    ///
    /// Only dirty slots are encoded (into `scratch`, which must be at least the
    /// attached `slot_len`); all records are written, then a **single**
    /// [`Nvm::commit`] durably finalizes the batch. A no-op when nothing changed
    /// or no backend is attached. Errors leave the dirty bits set so the next
    /// call retries.
    pub fn flush_persistent(&mut self, scratch: &mut [u8]) -> Result<(), Error> {
        let Some(region) = self.nvm_attrs.as_ref() else {
            return Ok(());
        };
        let slot_len = region.slot_len;
        let offset = region.offset;
        if slot_len < NVM_ATTR_HEADER || scratch.len() < slot_len {
            return Err(Error::Storage("persistent scratch too small"));
        }
        if !self.any_persistent_dirty() {
            return Ok(());
        }

        let mut wrote = false;
        for slot in 0..self.mutable.len() {
            if !self.is_persistent_slot(slot) || !self.is_persistent_dirty(slot) {
                continue;
            }
            let Some(codec) = self.mutable[slot].as_deref() else {
                continue;
            };

            let len = {
                let mut b = ByteBuffer::new(&mut scratch[NVM_ATTR_HEADER..slot_len]);
                codec
                    .put(&mut b)
                    .map_err(|_| Error::Storage("persistent value too large"))?
            };
            let stored_crc = crc32(&scratch[NVM_ATTR_HEADER..NVM_ATTR_HEADER + len]);
            scratch[..4].copy_from_slice(&NVM_ATTR_MAGIC);
            scratch[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            scratch[6..10].copy_from_slice(&stored_crc.to_be_bytes());

            // Persist only the used prefix (header + payload): the record header
            // carries the length, so the padded tail need not be written (less
            // wear / write time on flash).
            let record_len = NVM_ATTR_HEADER + len;
            let Some(region) = self.nvm_attrs.as_mut() else {
                return Ok(());
            };
            region
                .nvm
                .save(offset + slot * slot_len, &scratch[..record_len])?;
            wrote = true;
        }

        if wrote {
            let Some(region) = self.nvm_attrs.as_mut() else {
                return Ok(());
            };
            region.nvm.commit()?;
            self.clear_persistent_dirty();
        }
        Ok(())
    }

    /// Whether the RAM `slot` backs any `Persistent` attribute.
    fn is_persistent_slot(&self, slot: usize) -> bool {
        self.attrs
            .iter()
            .any(|d| matches!(d.kind, RomKind::Persistent(s) if s as usize == slot))
    }

    /// Whether persistent `slot` changed since the last flush. A slot index
    /// outside the bitmap (`>= NVM_DIRTY_BITS`) is covered by `dirty_all`.
    fn is_persistent_dirty(&self, slot: usize) -> bool {
        if self.attrs_dirty_all {
            return true;
        }
        if slot >= NVM_DIRTY_BITS {
            return false;
        }
        self.attrs_dirty[slot / 64] & (1u64 << (slot % 64)) != 0
    }

    /// Whether any persistent slot is dirty.
    fn any_persistent_dirty(&self) -> bool {
        self.attrs_dirty_all || self.attrs_dirty.iter().any(|&word| word != 0)
    }

    /// Clear the whole dirty bitmap after a successful flush/load.
    fn clear_persistent_dirty(&mut self) {
        self.attrs_dirty = [0; NVM_DIRTY_WORDS];
        self.attrs_dirty_all = false;
    }

    /// Record that the persistent RAM `slot` changed (SET is the only writer of
    /// `Persistent` attributes). Slots beyond the bitmap force a full flush.
    fn mark_persistent_dirty(&mut self, slot: u16) {
        let slot = slot as usize;
        if slot < NVM_DIRTY_BITS {
            self.attrs_dirty[slot / 64] |= 1u64 << (slot % 64);
        } else {
            self.attrs_dirty_all = true;
        }
    }

    /// Current GUEK **server** (outgoing) invocation counter: the IV counter used
    /// for `glo-*` responses / the AARE `glo-initiateResponse`. Persisted, but not
    /// exposed as an object — the client learns it from the security header.
    #[cfg(feature = "hls-gmac")]
    pub fn server_invocation_counter(&self) -> u32 {
        self.security.primary().glo_server_ic
    }

    /// Current GUEK **client** (received) invocation counter: the lowest value the
    /// server still accepts (Green Book 9.2.3.3.7.3). Equals the standard
    /// "Invocation counter" object `0-b-43-1-e-255`.
    #[cfg(feature = "hls-gmac")]
    pub fn client_invocation_counter(&self) -> u32 {
        self.security.primary().glo_client_ic
    }

    /// Next server invocation counter value for GUEK (`glo-*` responses and the
    /// AARE `glo-initiateResponse`) of the given Security setup slot.
    ///
    /// `None` when the counter is exhausted (`u32::MAX`): Green Book 9.2.3.3.7.3 —
    /// further encryption must fail and the counter must **not** be incremented
    /// (wrapping would reuse the IV and break AES-GCM). Re-establish the key to
    /// reset the counter to 0.
    #[cfg(all(feature = "hls-gmac", any(feature = "tcp", feature = "ble")))]
    fn next_glo_ic(&mut self, slot: usize) -> Option<u32> {
        let next = {
            let state = self.security.get_mut(slot);
            let next = state.glo_server_ic.checked_add(1)?;
            state.glo_server_ic = next;
            next
        };
        // Reserve ahead *before* this IV is used: on a crash the counter restarts
        // at the reserved value, skipping forward instead of reusing the IV.
        if next > self.security.get(slot).glo_server_reserved {
            let reserved = next.saturating_add(SERVER_IC_RESERVE_WINDOW);
            self.security.get_mut(slot).glo_server_reserved = reserved;
            // The reservation must be durable *before* the IV is used; otherwise a
            // reboot could load an older mark and reuse it (GB 9.2.3.3.7.3).
            // Fail closed: do not hand out the IV if persistence failed.
            if !self.save_invocation_counters(slot) {
                return None;
            }
        }
        Some(next)
    }

    /// Object index in the OBIS-sorted catalog (binary search).
    fn object_index(&self, obis: &ObisCode) -> Option<u16> {
        self.objects
            .binary_search_by_key(obis, |o| o.obis())
            .ok()
            .map(|i| i as u16)
    }

    /// Find an object by OBIS, check its class and return `(index, object)`.
    ///
    /// `class_id` is the numeric class id taken straight from the request
    /// descriptor: the class is validated against the catalog object here, so the
    /// call sites need no separate `ClassId::from_u16` check (an unknown class id
    /// can never match and is reported as
    /// [`FindObjectError::ObjectClassInconsistent`]).
    ///
    /// The catalog is sorted by OBIS ([`merge_objects`]) — binary search.
    fn find_object(
        &self,
        class_id: u16,
        obis: &ObisCode,
    ) -> Result<(u16, &'static dyn InterfaceClass), FindObjectError> {
        let idx = self
            .objects
            .binary_search_by_key(obis, |o| o.obis())
            .ok()
            .ok_or(FindObjectError::ObjectUnavailable)?;
        let obj = self.objects[idx];
        if obj.class_id().as_u16() != class_id {
            return Err(FindObjectError::ObjectClassInconsistent);
        }
        Ok((idx as u16, obj))
    }

    /// Return all catalog objects of a concrete type `T` as an iterator
    /// ([`InterfaceClass`] descriptors are `Copy`). Empty if there are no such objects.
    pub fn get_objects<T: InterfaceClass + Copy>(&self) -> impl Iterator<Item = T> + '_ {
        self.objects
            .iter()
            .filter_map(|o| o.as_any().downcast_ref::<T>())
            .copied()
    }

    /// The server system title (`responding-AP-title`, Security setup attr 5):
    /// `MAN_ID` (3 octets) followed by the last 5 octets of the base LDN value
    /// (RAM slot 0). Falls back to `MAN_ID` + zeros when the LDN is absent.
    fn server_system_title_bytes(&self) -> [u8; 8] {
        let mut title = [0u8; 8];
        title[..3].copy_from_slice(&MAN_ID);
        if let Some(ldn) = self
            .mutable
            .get(0)
            .and_then(|slot| slot.as_deref())
            .and_then(|codec| codec.octet_string())
        {
            if ldn.len() >= 5 {
                title[3..].copy_from_slice(&ldn[ldn.len() - 5..]);
            }
        }
        title
    }

    /// Binary search of an attribute descriptor by key `(object index, number)`.
    fn attr(&self, object: u16, attribute_id: i8) -> Option<AttrDesc> {
        let key = AttrKey {
            object,
            attribute_id,
        };
        self.attrs
            .binary_search_by_key(&key, |d| d.key)
            .ok()
            .map(|i| self.attrs[i])
    }

    /// Attribute value by `(assoc_idx, attribute_id)` as `&dyn Codec` without
    /// access-checking — for internal resolution (Association LN service
    /// attributes, `security_setup_reference`, AARQ).
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn attr_codec(&self, assoc_idx: u8, attribute_id: i8) -> Option<&dyn Codec> {
        let desc = self.attr(assoc_idx as u16, attribute_id)?;
        match desc.kind {
            RomKind::Static(slot) => Some(self.codecs[slot as usize]),
            RomKind::Dynamic(slot) | RomKind::Persistent(slot) => {
                self.mutable.get(slot as usize).and_then(|c| c.as_deref())
            }
            RomKind::Computed => None,
        }
    }

    /// `security_suite` of the chosen association: reads `security_setup_reference`
    /// (attr 9) of the association, finds the Security setup object (class_id 64)
    /// in the catalog by it and reads its `security_suite` (attr 3).
    ///
    /// `None` if the reference is absent (e.g. an LLS association) or the chain
    /// does not resolve — the caller keeps the default `SecuritySuite::AesGcm128`.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn security_suite(&self, assoc_idx: u8) -> Option<SecuritySuite> {
        let obis = self.security_setup_reference(assoc_idx)?;
        let (idx, _) = self
            .find_object(ClassId::SecuritySetup.as_u16(), &obis)
            .ok()?;
        let value = self
            .attr_codec(idx as u8, ATTR_SECURITY_SUITE)?
            .enum_value()?;
        SecuritySuite::from_u8(value)
    }

    /// `security_policy` of the chosen association (Table 34 bitmask): reads the
    /// `security_policy` codec (attr 2) of the same Security setup as
    /// [`Self::security_suite`]. The default catalog stores it in the
    /// `Persistent` RAM slot 1 (changed only by the `security_activate` method);
    /// `0` when the chain does not resolve.
    #[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
    fn security_policy(&self, assoc_idx: u8) -> u8 {
        self.security_setup_reference(assoc_idx)
            .and_then(|obis| {
                self.find_object(ClassId::SecuritySetup.as_u16(), &obis)
                    .ok()
            })
            .and_then(|(idx, _)| self.attr_codec(idx as u8, ATTR_SECURITY_POLICY))
            .and_then(|codec| codec.enum_value())
            .unwrap_or(0)
    }

    /// Enforce the `InitiateRequest` protection rules (Green Book 9.1.4.4):
    ///
    /// - a `dedicated_key` in the InitiateRequest requires it to be
    ///   **authenticated and encrypted** with AES-GCM (GUEK + AK), i.e. `A=1`
    ///   and `E=1` — Annex 12.2 encodes it as `SC-AE = 0x30`;
    /// - the Security Setup `security_policy` (Table 34 bits 2/3) sets the minimum:
    ///   authenticated request → `A=1`, encrypted request → `E=1` for the
    ///   InitiateRequest.
    ///
    /// Returns the ACSE user diagnostic to reject with when violated.
    #[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
    fn check_initiate_protection(
        &self,
        settings: &Settings,
        initiate_sc: Option<u8>,
        dedicated_key_present: bool,
    ) -> Option<AcseServiceUser> {
        // Protection actually applied to the InitiateRequest (plain → none).
        let (auth, enc) = match initiate_sc {
            Some(sc) => (sc & 0x10 != 0, sc & 0x20 != 0),
            None => (false, false),
        };
        // Green Book 9.1.4.4 (and Annex 12.2, `SC-AE = 0x30`): when the
        // dedicated key is present the InitiateRequest "shall be authenticated
        // and encrypted" with GUEK (+ AK if in use). Some clients (e.g.
        // GXDLMSDirector/Gurux) send `A=0, E=1` (`SC=0x20`), which violates the
        // rule: the key is encrypted, but the AEAD tag is absent, so the key
        // transfer is not authenticated. Reject such an AA as non-conformant
        // instead of silently accepting a weaker protection.
        if dedicated_key_present && !(auth && enc) {
            return Some(AcseServiceUser::AuthenticationFailure);
        }
        // Minimum required by the security policy (Table 34 bits 2, 3).
        let policy = self.security_policy(settings.assoc_idx);
        if policy & security_policy_bits::AUTHENTICATED_REQUEST != 0 && !auth {
            return Some(AcseServiceUser::AuthenticationFailure);
        }
        if policy & security_policy_bits::ENCRYPTED_REQUEST != 0 && !enc {
            return Some(AcseServiceUser::AuthenticationFailure);
        }
        // Digital signing of the InitiateRequest is not implemented yet; a
        // policy that requires it fails closed.
        if policy & security_policy_bits::DIGITALLY_SIGNED_REQUEST != 0 {
            return Some(AcseServiceUser::AuthenticationFailure);
        }
        None
    }

    /// Handle a `Get-Request-Normal` and write the `Get-Response` into `buf`.
    ///
    /// `invoke` + `descriptor` — already-decoded owned fields (`Copy`), so
    /// the caller does not hold a borrow on the receive buffer. A data-access
    /// error goes into the `Get-Response` as `DataAccessError`, not aborting the
    /// processing.
    ///
    /// Computed values are written directly; if one does not fit into `buf`, the
    /// first block of a `get-response-with-datablock` is written and the transfer
    /// state is stored in the shared [`BlockPool`] (see [`Self::handle_get_next`]).
    /// `dedicated` is read-only: `xDLMS_context_info` reports the AA's dedicated key.
    pub fn handle_get<const D: usize, const BT: usize>(
        &mut self,
        invoke: InvokeIdAndPriority,
        descriptor: CosemAttributeDescriptor,
        ctx: &mut Settings,
        buf: &mut ByteBuffer<'_>,
        blocks: &mut BlockPool<BT>,
        dedicated: &DedicatedPool<D>,
    ) -> Result<usize, Error> {
        // A new GET supersedes any in-progress transfer for this AA.
        blocks.clear(ctx);
        match self.lookup_value(descriptor, ctx) {
            Ok(GetValue::Codec(codec)) => {
                let start = buf.pos();
                // Respect both the buffer and the negotiated `tx_max`: a response
                // longer than `available` must be block-transferred.
                let available = self.tx_available(ctx, buf);
                match GetResponse::put_normal(invoke, GetDataResultWrite::Data(codec), buf) {
                    Ok(n) if n <= available => Ok(n),
                    _ => {
                        // Does not fit: block-transfer if the codec has a windowed
                        // encoder; otherwise answer with a small DataAccessError (the
                        // request must not fail — that would abort the connection).
                        buf.set_pos(start)?;
                        match self.put_codec_block(invoke, codec, ctx, 0, buf)? {
                            Some((n, last)) => {
                                if last {
                                    Ok(n)
                                } else if blocks.start(
                                    ctx,
                                    GetBlock {
                                        descriptor,
                                        block_number: 0,
                                    },
                                ) {
                                    Ok(n)
                                } else {
                                    // No pool slot: the transfer cannot be tracked now.
                                    // `temporary-failure` tells the client to retry once
                                    // a slot frees (Green Book 9.4.6.3); the value itself
                                    // is fine (`other-reason` is for permanent cases).
                                    buf.set_pos(start)?;
                                    Ok(GetResponse::put_normal(
                                        invoke,
                                        GetDataResultWrite::DataAccessError(
                                            DataAccessResult::TemporaryFailure,
                                        ),
                                        buf,
                                    )?)
                                }
                            }
                            None => {
                                buf.set_pos(start)?;
                                Ok(GetResponse::put_normal(
                                    invoke,
                                    GetDataResultWrite::DataAccessError(
                                        DataAccessResult::OtherReason,
                                    ),
                                    buf,
                                )?)
                            }
                        }
                    }
                }
            }
            Ok(GetValue::Computed(kind)) => {
                // `get-response-normal`: tag + normal + invoke + data-choice.
                const NORMAL_HEADER: usize = 4;
                let total = self.computed_len(kind, ctx, dedicated)?;
                if self.tx_available(ctx, buf) >= NORMAL_HEADER + total {
                    let codec = ComputedCodec {
                        server: &*self,
                        kind,
                        ctx: &*ctx,
                        dedicated: &*dedicated,
                    };
                    Ok(GetResponse::put_normal(
                        invoke,
                        GetDataResultWrite::Data(&codec),
                        buf,
                    )?)
                } else {
                    // Same rule as the codec branch: never leave a first block
                    // that the server cannot track. Without a pool slot the
                    // transfer is refused with `temporary-failure` instead.
                    let start = buf.pos();
                    let (n, last) =
                        self.put_computed_block(invoke, kind, ctx, 0, buf, dedicated)?;
                    if last {
                        Ok(n)
                    } else if blocks.start(
                        ctx,
                        GetBlock {
                            descriptor,
                            block_number: 0,
                        },
                    ) {
                        Ok(n)
                    } else {
                        buf.set_pos(start)?;
                        Ok(GetResponse::put_normal(
                            invoke,
                            GetDataResultWrite::DataAccessError(DataAccessResult::TemporaryFailure),
                            buf,
                        )?)
                    }
                }
            }
            Err(code) => Ok(GetResponse::put_normal(
                invoke,
                GetDataResultWrite::DataAccessError(code),
                buf,
            )?),
        }
    }

    /// Handle a `Get-Request-Next`: write the next block of the in-progress
    /// `get-response-with-datablock` transfer stored in the shared [`BlockPool`].
    pub fn handle_get_next<const D: usize, const BT: usize>(
        &mut self,
        invoke: InvokeIdAndPriority,
        block_number: u32,
        ctx: &mut Settings,
        buf: &mut ByteBuffer<'_>,
        blocks: &mut BlockPool<BT>,
        dedicated: &DedicatedPool<D>,
    ) -> Result<usize, Error> {
        let Some(state) = blocks.state(ctx) else {
            // Green Book 9.4.6.3 case c: no long transfer in progress.
            return Ok(put_block_error(
                invoke,
                block_number,
                DataAccessResult::NoLongGetInProgress,
                buf,
            )?);
        };
        // The request confirms the block it received (not the desired next one).
        if block_number != state.block_number {
            // Case b: the confirmation does not match the last block sent — abort.
            blocks.clear(ctx);
            return Ok(put_block_error(
                invoke,
                block_number,
                DataAccessResult::LongGetAborted,
                buf,
            )?);
        }
        // The confirmed block is `block_number`; send block `block_number + 1`.
        let Some(next) = block_number.checked_add(1) else {
            blocks.clear(ctx);
            return Ok(put_block_error(
                invoke,
                block_number,
                DataAccessResult::LongGetAborted,
                buf,
            )?);
        };
        let kind = match self.lookup_value(state.descriptor, ctx) {
            Ok(GetValue::Computed(kind)) => kind,
            Ok(GetValue::Codec(codec)) => {
                // Plain value block transfer (its `put_block` supports it: the
                // initial block was only started because it returned `Some`).
                match self.put_codec_block(invoke, codec, ctx, next, buf)? {
                    Some((n, last)) => {
                        if last {
                            blocks.clear(ctx);
                        } else {
                            blocks.update(
                                ctx,
                                GetBlock {
                                    descriptor: state.descriptor,
                                    block_number: next,
                                },
                            );
                        }
                        return Ok(n);
                    }
                    None => {
                        blocks.clear(ctx);
                        return Ok(put_block_error(
                            invoke,
                            next,
                            DataAccessResult::LongGetAborted,
                            buf,
                        )?);
                    }
                }
            }
            _ => {
                blocks.clear(ctx);
                return Ok(put_block_error(
                    invoke,
                    next,
                    DataAccessResult::LongGetAborted,
                    buf,
                )?);
            }
        };
        let (n, last) = self.put_computed_block(invoke, kind, ctx, next, buf, dedicated)?;
        if last {
            blocks.clear(ctx);
        } else {
            blocks.update(
                ctx,
                GetBlock {
                    descriptor: state.descriptor,
                    block_number: next,
                },
            );
        }
        Ok(n)
    }

    /// Bytes available for the response APDU: the buffer remainder capped by the
    /// negotiated `tx_max` (0 means "use the buffer size").
    ///
    /// For a ciphered AA the plain response is wrapped into a glo/general-glo
    /// envelope inside the same `tx` buffer, so a conservative protection overhead
    /// is reserved — otherwise a datablock sized to the buffer would overflow once
    /// protected (`get-response-with-datablock` + ciphering).
    fn tx_available(&self, ctx: &Settings, buf: &ByteBuffer<'_>) -> usize {
        // tag + A-XDR length + security header (SC‖IC) + auth tag + general-glo
        // system-title octet string (worst case).
        #[cfg(any(feature = "tcp", feature = "ble"))]
        const CIPHER_OVERHEAD: usize = 1 + 2 + 5 + 12 + (1 + 8);

        let base = match ctx.tx_max {
            0 => buf.remaining(None),
            tx_max => buf.remaining(None).min(tx_max as usize),
        };
        #[cfg(any(feature = "tcp", feature = "ble"))]
        if ctx.is_ciphered() {
            return base.saturating_sub(CIPHER_OVERHEAD);
        }
        base
    }

    /// Max A-XDR payload of one datablock, honouring the buffer and `tx_max`.
    /// Finds the largest `cap` with `cap + length_prefix(cap) + FIXED <= available`.
    fn block_capacity(&self, ctx: &Settings, buf: &ByteBuffer<'_>) -> usize {
        const FIXED: usize = 9; // tag + variant + invoke + presence + block-no + choice
        let max_payload = self.tx_available(ctx, buf).saturating_sub(FIXED);
        // Leave one byte for the length prefix, then walk down until it fits.
        // (A fixed-point iteration can oscillate at the 0x7F/0xFF prefix boundaries.)
        let mut cap = max_payload.saturating_sub(1);
        while cap > 0 && cap + length_prefix_len(cap) > max_payload {
            cap -= 1;
        }
        cap
    }

    /// Full encoded length of a computed value.
    fn computed_len<const D: usize>(
        &self,
        kind: ComputedKind,
        ctx: &Settings,
        dedicated: &DedicatedPool<D>,
    ) -> Result<usize, Error> {
        Ok(match kind {
            ComputedKind::XdlmsContextInfo => 19 + dedicated_key_len(dedicated.key(ctx)),
            ComputedKind::DefaultXdlmsContextInfo => 19,
            ComputedKind::AssociationStatus | ComputedKind::DefaultAssociationStatus => 2,
            ComputedKind::LogicalName(_) => 8, // octet-string: tag + len(6) + 6
            // structure(7): 2 + six unsigned (2 each) + long-unsigned (3)
            ComputedKind::ApplicationContext(_) => 17,
            // structure(2): 2 + integer (2) + long-unsigned (3)
            ComputedKind::AssociatedPartners(_) => 7,
            ComputedKind::ObjectList(sap) => {
                let mut sink = CountingSink { len: 0 };
                self.write_object_list(sap, &mut sink)?;
                sink.len
            }
            // octet-string: tag + short length + bytes (the title is 8 bytes).
            ComputedKind::ClientSystemTitle => {
                let len = match ctx.system_title_c.as_ref() {
                    Some(title) => title.as_bytes().len(),
                    None => 0,
                };
                2 + len
            }
            // octet-string: tag + short length + 8 title octets.
            ComputedKind::ServerSystemTitle => 10,
            // double-long-unsigned: tag + 4 octets.
            #[cfg(feature = "hls-gmac")]
            ComputedKind::ClientGloInvocationCounter(_) => 5,
        })
    }

    /// Encode the full computed value into `buf`.
    fn computed_put<const D: usize>(
        &self,
        kind: ComputedKind,
        ctx: &Settings,
        buf: &mut ByteBuffer<'_>,
        dedicated: &DedicatedPool<D>,
    ) -> cosempdu::Result<usize> {
        match kind {
            ComputedKind::XdlmsContextInfo => xdlms_context_info(
                ctx.conformance,
                ctx.max_receive_pdu(),
                negotiated_send_pdu(ctx),
                dedicated_key_to_octet_string(dedicated.key(ctx)),
            )
            .put(buf),
            ComputedKind::DefaultXdlmsContextInfo => {
                default_xdlms_context_info(ctx, SERVER_CONFORMANCE).put(buf)
            }
            ComputedKind::AssociationStatus => association_status(ctx.state.assoc()).put(buf),
            ComputedKind::DefaultAssociationStatus => AssociationStatus::NonAssociated.put(buf),
            ComputedKind::LogicalName(obis) => Data::OctetString(&obis.bytes).put(buf),
            ComputedKind::ApplicationContext(app) => {
                ContextNameStructure::from_application_context(app).put(buf)
            }
            ComputedKind::AssociatedPartners(sap) => {
                AssociatedPartners::new(sap as i8, self.server_sap).put(buf)
            }
            ComputedKind::ObjectList(sap) => {
                let start = buf.pos();
                {
                    let mut sink = BufferSink { out: &mut *buf };
                    self.write_object_list(sap, &mut sink)?;
                }
                Ok(buf.pos() - start)
            }
            ComputedKind::ClientSystemTitle => {
                let bytes: &[u8] = match ctx.system_title_c.as_ref() {
                    Some(title) => title.as_bytes(),
                    None => &[],
                };
                Data::OctetString(bytes).put(buf)
            }
            ComputedKind::ServerSystemTitle => {
                let title = self.server_system_title_bytes();
                Data::OctetString(&title[..]).put(buf)
            }
            #[cfg(feature = "hls-gmac")]
            ComputedKind::ClientGloInvocationCounter(obis) => {
                let slot = self.security.invocation_counter_slot(&obis).unwrap_or(0);
                Data::DoubleLongUnsigned(self.security.slots[slot].glo_client_ic).put(buf)
            }
        }
    }

    /// Strategy 1: encode the value and copy the window `[offset, offset+max)`
    /// into `out`; returns the number of bytes copied.
    fn computed_put_range<const D: usize>(
        &self,
        kind: ComputedKind,
        ctx: &Settings,
        offset: usize,
        max: usize,
        out: &mut ByteBuffer<'_>,
        dedicated: &DedicatedPool<D>,
    ) -> Result<usize, Error> {
        match kind {
            ComputedKind::ObjectList(sap) => {
                let start = out.pos();
                {
                    let mut sink = WindowSink {
                        out: &mut *out,
                        offset,
                        end: offset.saturating_add(max),
                        seen: 0,
                    };
                    self.write_object_list(sap, &mut sink)?;
                }
                Ok(out.pos() - start)
            }
            // Small values: encode fully into a scratch, then copy the window.
            _ => {
                let mut storage = [0u8; COMPUTED_SCRATCH];
                let len = {
                    let mut b = ByteBuffer::new(&mut storage);
                    self.computed_put(kind, ctx, &mut b, dedicated)?
                };
                let end = core::cmp::min(offset.saturating_add(max), len);
                if offset >= end {
                    return Ok(0);
                }
                Ok(out.write(&storage[offset..end])?)
            }
        }
    }

    /// Write block `block_number` of a computed value as a
    /// `get-response-with-datablock`.
    ///
    /// The payload is written straight into `buf` (no payload scratch): reserve
    /// the block header, write the window, then fill the header in place.
    /// Returns `(bytes_written, last_block)`.
    fn put_computed_block<const D: usize>(
        &self,
        invoke: InvokeIdAndPriority,
        kind: ComputedKind,
        ctx: &Settings,
        block_number: u32,
        buf: &mut ByteBuffer<'_>,
        dedicated: &DedicatedPool<D>,
    ) -> Result<(usize, bool), Error> {
        let total = self.computed_len(kind, ctx, dedicated)?;
        let capacity = self.block_capacity(ctx, buf);
        if capacity == 0 {
            // Green Book 9.4.6.3 case a: the block cannot be provided.
            let n = put_block_error(
                invoke,
                block_number,
                DataAccessResult::DataBlockUnavailable,
                buf,
            )?;
            return Ok((n, true));
        }
        let offset = (block_number as usize).saturating_mul(capacity);
        if offset >= total {
            let n = put_block_error(
                invoke,
                block_number,
                DataAccessResult::DataBlockUnavailable,
                buf,
            )?;
            return Ok((n, true));
        }
        let written = core::cmp::min(capacity, total - offset);
        let last = offset + written >= total;

        const FIXED: usize = 9; // tag + variant + invoke + presence + block-no + choice
        let header_len = FIXED + length_prefix_len(written);
        let start = buf.pos();

        // Payload first (leaving room for the header), then the header in place.
        buf.set_pos(start + header_len)?;
        let payload_len = self.computed_put_range(kind, ctx, offset, written, buf, dedicated)?;
        if payload_len != written {
            return Err(Error::Codec(cosempdu::Error::Message(
                "computed block window size mismatch",
            )));
        }
        let end = buf.pos();

        buf.set_pos(start)?;
        buf.put_u8(<GetResponse as ImplicitTagged>::TAG)?;
        buf.put_u8(2)?; // with-datablock
        buf.put_u8(invoke.0)?;
        buf.put_u8(if last { 0xFF } else { 0x00 })?;
        buf.write(&block_number.to_be_bytes())?;
        buf.put_u8(0)?; // raw-data CHOICE
        put_length(buf, written)?;
        if buf.pos() != start + header_len {
            return Err(Error::Codec(cosempdu::Error::Message(
                "computed block header size mismatch",
            )));
        }
        buf.set_pos(end)?;
        Ok((end - start, last))
    }

    /// Write block `block_number` of a plain (non-computed) value as a
    /// `get-response-with-datablock`, using [`Codec::put_block`].
    ///
    /// `Ok(None)` — the codec has no windowed encoder (`put_block` returned `None`),
    /// so block transfer is impossible; the caller falls back to a small
    /// `DataAccessError` (the request/connection must not fail).
    fn put_codec_block(
        &self,
        invoke: InvokeIdAndPriority,
        codec: &dyn Codec,
        ctx: &Settings,
        block_number: u32,
        buf: &mut ByteBuffer<'_>,
    ) -> Result<Option<(usize, bool)>, Error> {
        let capacity = self.block_capacity(ctx, buf);
        if capacity == 0 {
            let n = put_block_error(
                invoke,
                block_number,
                DataAccessResult::DataBlockUnavailable,
                buf,
            )?;
            return Ok(Some((n, true)));
        }
        let offset = (block_number as usize).saturating_mul(capacity);

        const FIXED: usize = 9; // tag + variant + invoke + presence + block-no + choice
                                // Reserve the largest possible header so the payload can be written first.
        let reserved = FIXED + length_prefix_len(capacity);
        let start = buf.pos();
        if buf.set_pos(start + reserved).is_err() {
            let n = put_block_error(
                invoke,
                block_number,
                DataAccessResult::DataBlockUnavailable,
                buf,
            )?;
            return Ok(Some((n, true)));
        }

        let (written, last) = match codec.put_block(offset, capacity, buf) {
            Some(Ok(v)) => v,
            Some(Err(e)) => return Err(e.into()),
            None => return Ok(None),
        };

        if written == 0 || written > capacity {
            // Beyond the end of the value (or a broken codec): cannot provide the block.
            buf.set_pos(start)?;
            let n = put_block_error(
                invoke,
                block_number,
                DataAccessResult::DataBlockUnavailable,
                buf,
            )?;
            return Ok(Some((n, true)));
        }

        let header = FIXED + length_prefix_len(written);
        // The payload went to `start + reserved`; move it to `start + header` when
        // the reserved prefix was longer (only the last block can shrink it).
        if header < reserved {
            buf.shift(start + reserved, start + header, written)?;
        }
        let end = start + header + written;

        buf.set_pos(start)?;
        buf.put_u8(<GetResponse as ImplicitTagged>::TAG)?;
        buf.put_u8(2)?; // with-datablock
        buf.put_u8(invoke.0)?;
        buf.put_u8(if last { 0xFF } else { 0x00 })?;
        buf.write(&block_number.to_be_bytes())?;
        buf.put_u8(0)?; // raw-data CHOICE
        put_length(buf, written)?;
        debug_assert_eq!(buf.pos(), start + header);
        buf.set_pos(end)?;
        Ok(Some((end - start, last)))
    }

    /// Remote client_SAP of an Association LN object.
    ///
    /// The current association (and the base alias, which stands for it) reports the
    /// negotiated SAP; a foreign association — the one stored in its Association LN
    /// instance (`associated_partners_id`, attr 3 is computed from it).
    fn association_sap(&self, ctx: &Settings, obis: &ObisCode) -> u8 {
        if *obis == ASSOC_LN_BASE_OBIS || Some(*obis) == self.assoc_obis(ctx.assoc_idx) {
            return ctx.client_sap;
        }
        self.object_index(obis)
            .and_then(|idx| {
                self.objects[idx as usize]
                    .as_any()
                    .downcast_ref::<AssociationLn>()
            })
            .and_then(|assoc| assoc.client_sap())
            .unwrap_or(ctx.client_sap)
    }

    /// `application_context_name` (Association LN attr 4).
    ///
    /// The current/base association reports the negotiated context. A foreign
    /// association has no session, so it reports its **configured** context (stored
    /// on the [`AssociationLn`] instance — the pre-existing context it references).
    fn association_app_context(&self, ctx: &Settings, obis: &ObisCode) -> ApplicationContextName {
        if *obis == ASSOC_LN_BASE_OBIS || Some(*obis) == self.assoc_obis(ctx.assoc_idx) {
            return ctx.app_context;
        }
        let Some(index) = self.object_index(obis) else {
            return ApplicationContextName::LogicalNameNoCiphering;
        };
        self.objects
            .get(index as usize)
            .and_then(|obj| obj.as_any().downcast_ref::<AssociationLn>())
            .map(|assoc| assoc.application_context())
            .unwrap_or(ApplicationContextName::LogicalNameNoCiphering)
    }

    /// Registered attributes of the object at `index` (in attribute_id order).
    fn object_attrs(&self, index: u16) -> impl Iterator<Item = AttrDesc> + '_ {
        let start = self.attrs.partition_point(|d| d.key.object < index);
        self.attrs[start..]
            .iter()
            .take_while(move |d| d.key.object == index)
            .copied()
    }

    /// Encode Association LN `object_list` (v1) for the given client_SAP.
    ///
    /// Lists only the objects that expose anything to that level (see
    /// [`DeviceObjectList::visible`]).
    fn write_object_list<S: ObjectListSink>(&self, sap: u8, sink: &mut S) -> cosempdu::Result<()> {
        let source = DeviceObjectList { server: self, sap };
        encode_object_list(sink, &source)
    }

    /// OBIS of the association object by its catalog index (for computed attributes).
    fn assoc_obis(&self, assoc_idx: u8) -> Option<ObisCode> {
        self.objects.get(assoc_idx as usize).map(|o| o.obis())
    }

    /// Resolve the base alias `0.0.40.0.0.255` to the OBIS of the Association LN
    /// object selected during AARQ (`assoc_idx`), so that the attribute
    /// descriptors and access rights are those of the client's association
    /// (e.g. `associated_partners_id`). With no association selected
    /// (`assoc_idx == u8::MAX`) or for another class the OBIS is returned as is.
    ///
    /// Only the *lookup* address is rewritten: the caller decides what to report
    /// back (`logical_name` of the alias stays the alias).
    fn resolve_alias(&self, class_id: u16, obis: ObisCode, assoc_idx: u8) -> ObisCode {
        if class_id == ClassId::AssociationLn.as_u16() && obis == ASSOC_LN_BASE_OBIS {
            if let Some(real) = self.assoc_obis(assoc_idx) {
                return real;
            }
        }
        obis
    }

    /// `security_setup_reference` (attr 9) of the association at `assoc_idx`: the
    /// OBIS of the Security setup object it references.
    ///
    /// `None` when the association has no (readable) reference, e.g. an LLS one.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn security_setup_reference(&self, assoc_idx: u8) -> Option<ObisCode> {
        let bytes = self
            .attr_codec(assoc_idx, ATTR_SECURITY_SETUP_REFERENCE)?
            .octet_string()?;
        ObisCode::from_logical_name(bytes).ok()
    }

    /// Slot index of the Security setup referenced by the association at
    /// `assoc_idx`, when the reference resolves to a **provisioned** slot.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn resolve_security_slot(&self, assoc_idx: u8) -> Option<usize> {
        let obis = self.security_setup_reference(assoc_idx)?;
        self.security.resolve(&obis)
    }

    /// Slot used for the AA's GUEK state: the referenced setup when it resolves,
    /// else the device-wide primary slot. Ciphering AAs are required to resolve
    /// (checked in [`Self::process_aarq`]); the fallback keeps HLS/LLS AAs that
    /// have no `security_setup_reference` on the global keys as before.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn security_slot(&self, assoc_idx: u8) -> usize {
        self.resolve_security_slot(assoc_idx).unwrap_or(0)
    }

    /// The Association LN instance mapped to `client_address` (its `client_SAP`):
    /// catalog index and SAP. `None` for an unknown client address.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn assoc_for_client(&self, client_address: u16) -> Option<(u8, u8)> {
        self.objects.iter().enumerate().find_map(|(idx, obj)| {
            let assoc = obj.as_any().downcast_ref::<AssociationLn>()?;
            let sap = assoc.client_sap()?;
            (u16::from(sap) == client_address).then_some((idx as u8, sap))
        })
    }

    /// Whether the object at catalog `index` exposes anything to the client level
    /// `sap`: at least one attribute (other than the implicit `logical_name`) or
    /// method with a non-`NoAccess` mode.
    ///
    /// This is the single visibility rule: it decides both `object_list`
    /// membership and whether `logical_name` (attr 1) is readable.
    fn object_visible(&self, index: u16, sap: u8) -> bool {
        self.object_attrs(index)
            .any(|d| access_mode(d.access, sap).is_some())
            || self
                .methods_of(index)
                .iter()
                .any(|d| method_visible(d.access, sap))
    }

    /// Registry entries of the object at catalog `index` (sorted by method number).
    fn methods_of(&self, index: u16) -> &[MethodDesc] {
        let index = index as usize;
        let start = self
            .methods
            .partition_point(|d| (d.key.object as usize) < index);
        let rest = &self.methods[start..];
        let len = rest.partition_point(|d| d.key.object as usize == index);
        &rest[..len]
    }

    /// Parse the descriptor (`class_id` + OBIS + `attribute_id`) and find the value
    /// for GET (the class is checked by [`LogicalDevice::find_object`], then read access):
    /// a stored `&dyn Codec` or a computed [`GetValue::Computed`].
    fn lookup_value(
        &self,
        descriptor: CosemAttributeDescriptor,
        ctx: &Settings,
    ) -> Result<GetValue<'_>, DataAccessResult> {
        let requested = ObisCode::from_bytes(descriptor.instance_id);
        let attribute_id = descriptor.attribute_id;
        let obis = self.resolve_alias(descriptor.class_id, requested, ctx.assoc_idx);

        let (index, object) = self.find_object(descriptor.class_id, &obis)?;

        // Attribute 1 (`logical_name`) is implicit for every catalog object and
        // is readable at all levels — but only for objects this level can see at
        // all (the same rule as `object_list`). It must match the addressed
        // instance (the base alias stays the base alias).
        if attribute_id == ATTR_LOGICAL_NAME {
            if !self.object_visible(index, ctx.client_sap) {
                return Err(DataAccessResult::ScopeOfAccessViolated);
            }
            return Ok(GetValue::Computed(ComputedKind::LogicalName(requested)));
        }

        let desc = self
            .attr(index, attribute_id)
            .ok_or(DataAccessResult::ReadWriteDenied)?;
        if !desc.access.can_read(ctx) {
            return Err(DataAccessResult::ScopeOfAccessViolated);
        }
        match desc.kind {
            RomKind::Static(slot) => Ok(GetValue::Codec(self.codecs[slot as usize])),
            RomKind::Dynamic(slot) | RomKind::Persistent(slot) => self
                .mutable
                .get(slot as usize)
                .and_then(|c| c.as_deref())
                .map(GetValue::Codec)
                .ok_or(DataAccessResult::ReadWriteDenied),
            // Computed value (`xDLMS_context_info`): O(1) match. The current
            // association's OBIS (including the base alias, already resolved
            // above) uses the negotiated session parameters; any other
            // Association LN association (public/reader/configurator) has no
            // negotiated parameters and falls back to the server defaults.
            RomKind::Computed => match (object.class_id(), attribute_id, obis) {
                (ClassId::AssociationLn, ATTR_XDLMS_CONTEXT_INFO, o)
                    if Some(o) == self.assoc_obis(ctx.assoc_idx) =>
                {
                    Ok(GetValue::Computed(ComputedKind::XdlmsContextInfo))
                }
                (ClassId::AssociationLn, ATTR_XDLMS_CONTEXT_INFO, _) => {
                    Ok(GetValue::Computed(ComputedKind::DefaultXdlmsContextInfo))
                }
                (ClassId::AssociationLn, ATTR_ASSOCIATION_STATUS, o)
                    if Some(o) == self.assoc_obis(ctx.assoc_idx) =>
                {
                    Ok(GetValue::Computed(ComputedKind::AssociationStatus))
                }
                (ClassId::AssociationLn, ATTR_ASSOCIATION_STATUS, _) => {
                    Ok(GetValue::Computed(ComputedKind::DefaultAssociationStatus))
                }
                (ClassId::AssociationLn, ATTR_OBJECT_LIST, o) => Ok(GetValue::Computed(
                    ComputedKind::ObjectList(self.association_sap(ctx, &o)),
                )),
                (ClassId::AssociationLn, ATTR_ASSOCIATED_PARTNERS_ID, o) => Ok(GetValue::Computed(
                    ComputedKind::AssociatedPartners(self.association_sap(ctx, &o)),
                )),
                (ClassId::AssociationLn, ATTR_APPLICATION_CONTEXT_NAME, o) => {
                    Ok(GetValue::Computed(ComputedKind::ApplicationContext(
                        self.association_app_context(ctx, &o),
                    )))
                }
                (ClassId::SecuritySetup, ATTR_CLIENT_SYSTEM_TITLE, _) => {
                    Ok(GetValue::Computed(ComputedKind::ClientSystemTitle))
                }
                (ClassId::SecuritySetup, ATTR_SERVER_SYSTEM_TITLE, _) => {
                    Ok(GetValue::Computed(ComputedKind::ServerSystemTitle))
                }
                #[cfg(feature = "hls-gmac")]
                (ClassId::Data, 2, o) if is_invocation_counter_obis(o) => Ok(GetValue::Computed(
                    ComputedKind::ClientGloInvocationCounter(o),
                )),
                _ => Err(DataAccessResult::ReadWriteDenied),
            },
        }
    }

    /// Streaming (external) SET: begin receiving a segmented value that is
    /// decoded directly into the attribute. Returns a handle for feeding blocks.
    pub fn stream_set<'s>(
        &'s mut self,
        class_id: ClassId,
        key: AttributeKey,
        ctx: &Settings,
    ) -> Result<StreamingSet<'s>, DataAccessResult> {
        let obis = self.resolve_alias(class_id.as_u16(), key.obis, ctx.assoc_idx);
        let (index, _) = self.find_object(class_id.as_u16(), &obis)?;
        let desc = self
            .attr(index, key.attribute_id)
            .ok_or(DataAccessResult::ObjectUndefined)?;
        match desc.kind {
            RomKind::Persistent(slot) => {
                if !desc.access.can_write(ctx) {
                    return Err(DataAccessResult::ScopeOfAccessViolated);
                }
                // The SET is the only writer of a `Persistent` attribute: flag it
                // for the next batched `flush_persistent` (even if the decode below
                // fails, an extra rewrite of the same value is harmless).
                self.mark_persistent_dirty(slot);
                let codec = self
                    .mutable
                    .get_mut(slot as usize)
                    .and_then(|c| c.as_deref_mut())
                    .ok_or(DataAccessResult::ReadWriteDenied)?;
                let sink = codec
                    .stream_sink()
                    .ok_or_else(|| DataAccessResult::HardwareFault)?;
                Ok(StreamingSet {
                    decoder: StreamDecoder::new(sink),
                })
            }
            RomKind::Static(_) | RomKind::Dynamic(_) | RomKind::Computed => {
                Err(DataAccessResult::ReadWriteDenied)
            }
        }
    }

    /// Internal `Dynamic`-attribute update (no level or class_id checks).
    pub fn update(&mut self, key: AttributeKey, data: &Data<'_>) -> Result<(), Error> {
        let index = self.object_index(&key.obis).ok_or(Error::NotFound)?;
        let desc = self.attr(index, key.attribute_id).ok_or(Error::NotFound)?;
        match desc.kind {
            RomKind::Dynamic(slot) => {
                let codec = self
                    .mutable
                    .get_mut(slot as usize)
                    .and_then(|c| c.as_deref_mut())
                    .ok_or(Error::NotFound)?;
                codec.assign(data)?;
                Ok(())
            }
            RomKind::Static(_) | RomKind::Persistent(_) | RomKind::Computed => Err(Error::ReadOnly),
        }
    }

    /// Number of concurrent sessions configured for this logical device.
    ///
    /// The physical connection limit is enforced by the device-level
    /// [`ConnectionManager`].
    #[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Release the per-AA state of `session` (dedicated keys, block transfers,
    /// HLS handshakes) and, if this connection owned the global GUEK, free it (so
    /// the next client may associate). The transport slot is released by the
    /// device-level [`ConnectionManager`] (`Dispatcher::close`).
    /// `pools` must be the same shared instance the AA's slots were taken from.
    #[cfg(any(feature = "optical", feature = "tcp", feature = "ble"))]
    pub fn on_disconnect_session<
        const A: usize,
        const D: usize,
        const BT: usize,
        const H: usize,
    >(
        &mut self,
        session: &Session<A>,
        pools: &mut Pools<D, BT, H>,
    ) {
        // An unbound session never took any slots.
        if !session.is_bound() {
            return;
        }
        // Free the per-AA dedicated-key states, block transfers and HLS slots of
        // this connection.
        for s in session.associations.iter().flatten() {
            pools.release_association(s);
        }
        #[cfg(any(feature = "tcp", feature = "ble"))]
        {
            let conn = session.associations.as_ptr() as usize;
            for slot in 0..self.security.slots.len() {
                if self
                    .security
                    .guek_owner(slot)
                    .is_some_and(|o| o.conn == conn)
                {
                    self.security.set_guek_owner(slot, None);
                }
            }
        }
    }

    /// Process one already-read WPDU (AARQ, an xDLMS request or RLRQ) — `apdu` is
    /// the received APDU — and build the response WPDU right in `session.tx`.
    /// Performs no network I/O.
    ///
    /// `apdu` is mutable because the ciphering APDUs are decrypted in place; only
    /// these bytes are mutated (the caller passes `rx[..pos]`, see
    /// [`Session::parts`]).
    ///
    /// `Ok(false)` — nothing to send: the APDU is dropped, either because the WPDU
    /// is addressed to another wPort (Green Book 7.3.3.5 — the wrapper sublayer
    /// discards it, no response, no teardown) or because the request suppresses the
    /// response.
    ///
    /// The AA is picked by the frame's calling wPort (`client_SAP`): a connection
    /// carries up to one AA per client level (Green Book 10.3.6.2). An accepted AARQ
    /// takes a free slot, a completed RLRQ frees its slot.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    pub fn process_request<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        associations: &mut [Option<Settings>],
        apdu: &mut [u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        received: Wrapper,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<bool, Error> {
        // The client must address the WPDU to our wPort (our `server_SAP`): a message
        // with an invalid destination wPort (no AE bound to it in this device) is
        // discarded by the wrapper sublayer — no response, no teardown (Green Book
        // 7.3.3.5).
        if received.destination_port() != self.server_sap {
            return Ok(false);
        }
        // AAs sharing one connection are told apart by the calling wPort (Green Book
        // 10.3.6.2); here the client wPort is its client_SAP.
        let Ok(sap) = u8::try_from(received.source_port()) else {
            return Ok(false);
        };
        // Room for one more AA? This only matters when the AARQ arm is reached below
        // (it runs on a throw-away Idle context, i.e. this wPort has no AA yet): a
        // valid AARQ with no free slot must be rejected, not silently accepted and
        // then dropped. A connection carries at most one AA per client level, so with
        // the default three slots this can only trigger with a reduced `Session<A>`.
        // Computed before borrowing a slot, so the immutable and mutable borrows of
        // `associations` do not overlap.
        let has_free_slot = associations.iter().any(|slot| slot.is_none());

        // GUEK is exclusive: its invocation counters are global, so at most one
        // active AA per server may use it. `conn_id` identifies this connection
        // (the address of its association array) — `process_aarq` uses it to
        // attribute/compare the global [`GuekOwner`].
        let conn_id = associations.as_ptr() as usize;

        // No AA for this wPort yet: only an AARQ can create one. Dispatch from a
        // throw-away Idle context — anything else gets Table 89's "association is not
        // established" (or is discarded, like an RLRQ without an AA). The throw-away
        // Settings is initialised lazily, so an existing AA costs nothing extra.
        let mut fresh: Option<Settings> = None;
        let settings: &mut Settings = match association_mut(associations, sap) {
            Some(settings) => settings,
            None => fresh.insert(Settings::with_sap(sap)),
        };

        // LogicalDevice PDU capability of this connection: only the transport overhead is
        // stored (one byte); the actual PDU sizes are derived from the session
        // buffer lengths (`Settings::max_receive_pdu` / `max_send_pdu`). It is kept
        // in `Settings` because it is per-connection but needed by per-AA
        // computations (`server-max-receive-pdu-size` in the AARE and the computed
        // `xDLMS_context_info` attribute).
        let transport = TransportRef::Wrapper(received);
        settings.pdu_overhead = transport.pdu_overhead();

        // The response header goes first (with a length placeholder), the APDU is
        // encoded right after it.
        tx.clear();
        let len_pos = received.put_response_header(tx)?;
        // `apdu` is the received APDU (mutable: ciphering APDUs are decrypted in
        // place). The dispatcher writes the response into `tx`.
        let result = self.dispatch(
            settings,
            apdu,
            tx,
            received.source_port(),
            has_free_slot,
            conn_id,
            pools,
        );
        // TODO: подумать потом. После ciphering-APDU расшифрованный plaintext
        // остаётся в `rx` (clear_rx сбрасывает только `pos`, не байты). Для
        // чувствительных данных можно занулять APDU-регион после обработки;
        // пока намеренно не делаем (CPU-затраты).
        let state = settings.state.assoc();

        // An AARQ accepted just now takes a free slot; a completed RLRQ frees its own.
        match fresh {
            Some(fresh)
                if matches!(
                    state,
                    AssociationState::Associating | AssociationState::Associated
                ) =>
            {
                // The pre-dispatch `has_free_slot` check guarantees a slot here.
                let inserted = association_insert(associations, fresh);
                debug_assert!(inserted, "a free slot was verified before dispatch");
            }
            None if state == AssociationState::Disconnecting => {
                // Free the AA's dedicated-key state, block-transfer and HLS slots
                // before dropping its context.
                if let Some(s) = association(associations, sap) {
                    pools.release_association(s);
                }
                association_release(associations, sap);
                // Free this connection's GUEK owners (one per setup slot).
                for slot in 0..self.security.slots.len() {
                    if self
                        .security
                        .guek_owner(slot)
                        .is_some_and(|o| o.conn == conn_id && o.addr == u16::from(sap))
                    {
                        self.security.set_guek_owner(slot, None);
                    }
                }
            }
            _ => {}
        }

        let Some(apdu_len) = result? else {
            // Nothing to send: the APDU is dropped or its response is suppressed.
            return Ok(false);
        };
        // Patch the length: tx now holds the complete WPDU.
        tx.put_u16_at(apdu_len as u16, len_pos)?;
        Ok(true)
    }

    /// Medium-agnostic APDU dispatch: `apdu` holds the received APDU (as a
    /// mutable slice — the ciphering APDUs are decrypted in place), the response
    /// is encoded into `tx` at the current cursor (the transport header is
    /// already written by the caller).
    ///
    /// `can_associate` — whether a free association slot exists; a new AARQ is
    /// rejected (transient) when it does not, instead of being accepted and dropped.
    ///
    /// `Ok(Some(n))` — an `n`-byte APDU is in `tx` behind the header and is to be
    /// sent; `Ok(None)` — nothing to send: the APDU is dropped or its response is
    /// suppressed (an unconfirmed AA), the session goes on.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn dispatch<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        apdu: &mut [u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        client_address: u16,
        can_associate: bool,
        conn_id: usize,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<Option<usize>, Error> {
        // Dispatch by APDU tag (class, number, constructed) + state. An APDU whose
        // outer tag cannot even be read is "not well formed" (Table 89): answer with
        // an exception-response instead of tearing the connection down — the APDU is
        // length-delimited, so there is nothing to resynchronise.
        let tag = match Tag::get(&mut Reader::new(apdu)) {
            Ok(tag) => tag,
            Err(_) => {
                return Ok(build_exception_response(
                    tx,
                    StateError::ServiceUnknown,
                    ServiceError_::OperationNotPossible,
                ))
            }
        };
        // The response is written to tx; the return value decides whether it is sent.
        // `None` — no reply at all: the APDU is dropped (or the AA is unconfirmed).
        // Protection required by the Security setup policy: a *plain* xDLMS APDU
        // is rejected when the policy requires any protection (request bits
        // 2/3/4 or response bits 5/6/7). Protected APDUs are checked in
        // `process_protected`.
        //
        // Green Book 9.2.2.5 says an APDU shall be processed only if its
        // protection was verified and removed, and 9.2.7.2.2 requires rejecting
        // APDUs with less protection than the policy. Table 89 has no dedicated
        // "policy violation" row, so the nearest sanctioned one is used:
        // "protection not verified or removed" -> `deciphering-error`. This keeps
        // the reply indistinguishable from a real decipher failure (opaque to an
        // attacker) and matches the protected-APDU path below.
        #[cfg(feature = "hls-gmac")]
        let plain_needs_protection = self.security_policy(settings.assoc_idx) & 0xFC != 0;
        #[cfg(not(feature = "hls-gmac"))]
        let plain_needs_protection = false;
        // Per-object protection (encryption/signing) is an Association LN ver.3
        // concept; ver.1 expresses only "authenticated" via the
        // `Authenticated*` access modes (checked by `can_read`/`can_write`).
        // Here only the global security policy applies.
        let reject_unprotected = |tx: &mut ArrayBuffer<TX_BUF>| {
            build_exception_response(
                tx,
                StateError::ServiceNotAllowed,
                ServiceError_::DecipheringError,
            )
        };

        let apdu_len: Option<usize> = match (
            tag.class,
            tag.number,
            tag.constructed,
            settings.state.assoc(),
        ) {
            // ACSE: AARQ = [APPLICATION 0] IMPLICIT SEQUENCE.
            (Class::Application, 0, true, AssociationState::Idle) => self.process_aarq(
                settings,
                apdu,
                tx,
                client_address,
                can_associate,
                conn_id,
                pools,
            ),
            // AARQ for an already existing AA: Table 89 "Association is not established"
            // (9.4.4.2 allows this optional exception-response).
            (Class::Application, 0, true, _) => build_association_not_established(tx),
            // ACSE: RLRQ = [APPLICATION 2] IMPLICIT SEQUENCE.
            (Class::Application, 2, true, _) => self.handle_release(settings, apdu, tx),
            // Plain xDLMS service on a live AA. GET/SET require a fully
            // established AA; during HLS authentication (`Associating`, after
            // Pass 2) only ACTION (`reply_to_HLS_authentication`) is granted
            // (Green Book 9.2.2.2.2.4). The security policy gate applies only to
            // the *outer* APDU; the routing is shared with the decrypted inner
            // APDU (`route_service`).
            (Class::Private, 0 | 1 | 3, false, AssociationState::Associated)
            | (Class::Private, 3, false, AssociationState::Associating) => {
                if plain_needs_protection {
                    reject_unprotected(tx)
                } else {
                    self.route_service(settings, tag, apdu, tx, pools)?
                }
            }
            // Ciphered HLS pass 3 (ACTION) while the AA is still `Associating`
            // (service-specific glo-action-request, `0xCB`).
            #[cfg(feature = "hls-gmac")]
            (Class::Private, 11, false, AssociationState::Associating) => {
                self.process_protected(settings, apdu, tx, pools)?
            }
            // Ciphered GET/SET/ACTION on an established AA: service-specific
            // glo-ciphering ([200]/[201]/[203]) / ded-ciphering ([208]/[209]/[211]),
            // general-glo-ciphering [219] / general-ded-ciphering [220]. The inner
            // APDU is routed via `route_service` and the whole exchange is protected.
            #[cfg(feature = "hls-gmac")]
            (Class::Private, 8 | 9 | 11 | 16 | 17 | 19, false, AssociationState::Associated)
            | (Class::Private, 27 | 28, false, AssociationState::Associated) => {
                self.process_protected(settings, apdu, tx, pools)?
            }
            // GET/SET/ACTION (plain or ciphered) without an established association
            // → "Association is not established".
            (Class::Private, 0 | 1 | 3 | 8 | 9 | 11 | 16 | 17 | 19 | 27 | 28, false, _) => {
                build_association_not_established(tx)
            }
            // Table 89. Request is not well formed
            _ => build_exception_response(
                tx,
                StateError::ServiceUnknown,
                ServiceError_::OperationNotPossible,
            ),
        };

        Ok(apdu_len)
    }

    /// Route a **plain** (unprotected) xDLMS service APDU (GET/SET/ACTION) by its
    /// tag and the association state.
    ///
    /// Shared by the outer plain path in [`Self::dispatch`] and by
    /// [`Self::process_protected`] for the decrypted inner APDU: the protection
    /// envelope is handled *around* this routing, so the inner APDU never re-enters
    /// [`Self::dispatch`] and never re-runs the plain security-policy gate.
    ///
    /// A service absent from the negotiated conformance block is answered per
    /// Table 89 ("Request not supported with negotiated conformance"); a
    /// client-caused failure becomes an exception-response (see [`service_outcome`]).
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn route_service<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        tag: Tag,
        apdu: &mut [u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<Option<usize>, Error> {
        let n = match (
            tag.class,
            tag.number,
            tag.constructed,
            settings.state.assoc(),
        ) {
            (Class::Private, 0, false, AssociationState::Associated) => service_outcome(
                if settings.conformance.is_get() {
                    self.process_get(settings, apdu, tx, pools)
                } else {
                    Err(RequestError::NotSupported)
                },
                tx,
            )?,
            (Class::Private, 1, false, AssociationState::Associated) => service_outcome(
                if settings.conformance.is_set() {
                    self.process_set(settings, apdu, tx, pools)
                } else {
                    Err(RequestError::NotSupported)
                },
                tx,
            )?,
            // A plain ACTION on an established AA needs `action` in the negotiated
            // conformance; during HLS (Associating) it is HLS pass 3 — the only
            // allowed service, restricted further by `handle_action`.
            (Class::Private, 3, false, AssociationState::Associated) => service_outcome(
                if settings.conformance.is_action() {
                    self.process_action(settings, apdu, tx, pools)
                } else {
                    Err(RequestError::NotSupported)
                },
                tx,
            )?,
            (Class::Private, 3, false, AssociationState::Associating) => {
                service_outcome(self.process_action(settings, apdu, tx, pools), tx)?
            }
            // A plain GET/SET/ACTION outside the states above is
            // "association is not established".
            (Class::Private, 0 | 1 | 3, false, _) => build_association_not_established(tx),
            // Not a plain xDLMS service: a malformed/unsupported inner APDU.
            _ => build_exception_response(
                tx,
                StateError::ServiceUnknown,
                ServiceError_::OperationNotPossible,
            ),
        };
        Ok(n)
    }

    /// Handle a ciphered xDLMS APDU — service-specific glo/ded-ciphering
    /// (`glo-`/`ded-` `get/set/action-request`) or `general-glo-`/`general-ded-`
    /// `ciphering` APDUs (Green Book 9.2.7.2.4.6/.7):
    /// verify/decrypt in place, route the inner APDU (`route_service`) and protect
    /// the response with a fresh server invocation counter. Only security suite 0
    /// (AES-128) is supported; compression and the broadcast key-set bit are
    /// rejected.
    ///
    /// `apdu` is the received APDU; its payload is decrypted in place (RAM
    /// economy: no scratch buffer). Returns the protected response APDU length,
    /// or `None` to drop the frame (bad framing/tag, replay, unsupported
    /// protection, or no room for the envelope in `tx`).
    ///
    /// # Limitations / next steps
    ///
    /// - Only **security suite 0** (AES-128). Suite 2 (AES-256) and Compression
    ///   are not implemented; the broadcast `Key_Set` bit is rejected — such APDUs
    ///   are dropped.
    /// - **Dedicated-key ciphering** (`ded-*` / `general-ded-ciphering`): EK is
    ///   `Settings::dedicated_key` (AES-128), AK is the global GAK. AES-256
    ///   dedicated keys are not supported.
    /// - **Invocation counters** are per encryption key (Green Book 9.2.3.3.7.3):
    ///   `SecuritySetupState::glo_client_ic` / `glo_server_ic` for GUEK (monotonic
    ///   across AAs), and the per-AA pair in the `Pools::dedicated` pool for the
    ///   AA's dedicated key (restart at 0 with a new key). A failed IC check or a
    ///   bad tag is answered per Table 89 with an exception-response
    ///   (`invocation-counter-error` / `deciphering-error`), not silently dropped.
    /// - **IV of the response** uses the *server* system title (9.2.3.3.7.3, like
    ///   the HLS GMAC vectors in Table 43: each sender uses its own Sys-T).
    ///   Interop caveat: if a real client expects the *client* Sys-T in both
    ///   directions, change `iv_r` to `client_title`.
    /// - **Not yet verified end-to-end** with a real client: GXDLMSDirector
    ///   negotiates `LN without ciphering` (`…60 85 74 05 08 01 01`), so it never
    ///   sends protected APDUs. To exercise this path, switch the client to
    ///   `LN with ciphering` (`…08 01 03`) + security policy authenticated/encrypted.
    /// - **NVM persistence** of `glo_server_ic` / `glo_client_ic`: the pair is
    ///   written to the **hot** `Nvm` region attached with [`Self::set_nvm_ic`] and
    ///   restored by [`Self::load_invocation_counters`] (12-byte record). Without a
    ///   backend they are RAM-only. The dedicated-key pair lives in [`Settings`] and dies
    ///   with the AA. TODO: batch the writes for flash wear.
    /// - **One counter per key, not per client**: a single `glo_client_ic`
    ///   is shared by all clients using GUEK (same limitation as the single global
    ///   HLS scratch), so concurrent GUEK clients are not supported. This is now
    ///   **enforced**: at most one active AA per server may use GUEK — a second
    ///   GUEK AARQ is rejected `rejected-transient` (`acse-service-provider:
    ///   no-reason-given`). The lock is released on RLRQ and on
    ///   [`Self::on_disconnect_session`]. Strictly, the counter is per
    ///   (EK, sender system title).
    /// - **Block transfer + ciphering**: the envelope overhead is not yet subtracted from the
    ///   negotiated max PDU, so a datablock sized to fill `TX_BUF` may not fit
    ///   after wrapping and is dropped. Next step: reduce `Settings::max_send_pdu`
    ///   by the protection overhead when `settings.is_ciphered()`.
    #[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
    fn process_protected<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        apdu: &mut [u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<Option<usize>, Error> {
        use crate::crypto::{
            gcm_ctr_in_place, gcm_decrypt_in_place, gcm_encrypt_in_place, gmac_concat, Aes128,
            GMAC_TAG_LEN,
        };

        // Service-specific glo APDU tags (request -> response, Green Book 9.5).
        const GLO_GET_REQUEST: u8 = 0xC8;
        const GLO_SET_REQUEST: u8 = 0xC9;
        const GLO_ACTION_REQUEST: u8 = 0xCB;
        const GLO_GET_RESPONSE: u8 = 0xCC;
        const GLO_SET_RESPONSE: u8 = 0xCD;
        const GLO_ACTION_RESPONSE: u8 = 0xCF;
        const GENERAL_GLO: u8 = 0xDB;
        // Service-specific dedicated APDU tags (request -> response, 9.5).
        const DED_GET_REQUEST: u8 = 0xD0;
        const DED_SET_REQUEST: u8 = 0xD1;
        const DED_ACTION_REQUEST: u8 = 0xD3;
        const DED_GET_RESPONSE: u8 = 0xD4;
        const DED_SET_RESPONSE: u8 = 0xD5;
        const DED_ACTION_RESPONSE: u8 = 0xD7;
        const GENERAL_DED: u8 = 0xDC;
        // Security-control-byte bit masks (Table 37).
        const SC_COMPRESSION: u8 = 0x80;
        const SC_KEY_SET: u8 = 0x40;
        const SC_E: u8 = 0x20;
        const SC_A: u8 = 0x10;

        let req_tag = apdu[0];
        // Security setup whose GUEK keys/counters protect this AA (primary when
        // the AA has no `security_setup_reference`, e.g. HLS without one).
        let guek_slot = self.security_slot(settings.assoc_idx);
        // `general` — system-title in the framing; `dedicated` — EK is the
        // dedicated key (else GUEK); `resp_tag` — the response APDU type.
        let (general, dedicated, resp_tag) = match req_tag {
            GLO_GET_REQUEST => (false, false, GLO_GET_RESPONSE),
            GLO_SET_REQUEST => (false, false, GLO_SET_RESPONSE),
            GLO_ACTION_REQUEST => (false, false, GLO_ACTION_RESPONSE),
            GENERAL_GLO => (true, false, GENERAL_GLO),
            DED_GET_REQUEST => (false, true, DED_GET_RESPONSE),
            DED_SET_REQUEST => (false, true, DED_SET_RESPONSE),
            DED_ACTION_REQUEST => (false, true, DED_ACTION_RESPONSE),
            GENERAL_DED => (true, true, GENERAL_DED),
            _ => return Ok(None),
        };

        // Table 89 (LN referencing): a GET/SET/ACTION whose protection cannot be
        // verified or removed is answered with an exception-response, not silently
        // dropped.
        let decipher_error = |tx: &mut ArrayBuffer<TX_BUF>| {
            Ok(build_exception_response(
                tx,
                StateError::ServiceNotAllowed,
                ServiceError_::DecipheringError,
            ))
        };

        // The AA always carries the client system title for a ciphered context
        // (the IV fixed field, 9.2.3.3.7.3).
        let client_title = match settings.system_title_c.as_ref() {
            Some(t) => {
                let b = t.as_bytes();
                if b.len() != 8 {
                    return decipher_error(tx);
                }
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                a
            }
            None => return decipher_error(tx),
        };

        let (content_start, content_len, sender_title) =
            match parse_protected_framing(apdu, general) {
                Some(v) => v,
                None => return decipher_error(tx),
            };
        if content_len < 5 {
            return decipher_error(tx);
        }
        let content_end = content_start + content_len;
        let sender_title = sender_title.unwrap_or(client_title);

        // Security header: SC || IC.
        let sc = apdu[content_start];
        let icv = u32::from_be_bytes([
            apdu[content_start + 1],
            apdu[content_start + 2],
            apdu[content_start + 3],
            apdu[content_start + 4],
        ]);
        let e = sc & SC_E != 0;
        let a = sc & SC_A != 0;
        if sc & (SC_COMPRESSION | SC_KEY_SET) != 0 || sc & 0x0F != 0 {
            return decipher_error(tx);
        }

        // The AA's Security setup policy sets the minimum protection for every
        // xDLMS APDU (Green Book 9.2.2.4, 9.2.2.5, 9.2.7.2.2): less protection
        // than the policy is rejected. Table 89 has no dedicated "policy
        // violation" row, so we reply `deciphering-error` ("protection not
        // verified or removed"). Digital signing (bit 4) is not implemented yet,
        // so a policy requiring it fails closed.
        let policy = self.security_policy(settings.assoc_idx);
        if policy & security_policy_bits::AUTHENTICATED_REQUEST != 0 && !a {
            return decipher_error(tx);
        }
        if policy & security_policy_bits::ENCRYPTED_REQUEST != 0 && !e {
            return decipher_error(tx);
        }
        if policy & security_policy_bits::DIGITALLY_SIGNED_REQUEST != 0 {
            return decipher_error(tx);
        }

        let body_start = content_start + 5;
        let tag_len = if a { GMAC_TAG_LEN } else { 0 };
        if content_len - 5 < tag_len {
            return decipher_error(tx);
        }
        let body_len = content_len - 5 - tag_len;

        // EK = dedicated key (ded-*) or GUEK (glo-*); AK = GAK;
        // IV = sender Sys-T || IC; AAD = SC || AK.
        let ek = if dedicated {
            match pools
                .dedicated
                .state(settings)
                .and_then(|s| s.key.as_aes128())
            {
                Some(k) => Aes128::new(&k),
                // Dedicated ciphering without a usable (AES-128) key.
                None => return decipher_error(tx),
            }
        } else {
            Aes128::new(&self.security.get(guek_slot).keys.guek)
        };
        let ak = self.security.get(guek_slot).keys.gak;
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&sender_title);
        iv[8..].copy_from_slice(&icv.to_be_bytes());
        let mut aad = [0u8; 17];
        aad[0] = sc;
        aad[1..].copy_from_slice(&ak);

        // IC verification of the decryption function of the EK in use
        // (9.2.3.3.7.3): one counter per key — GUEK for glo, the AA's dedicated
        // key for ded. Table 89: reply with the lowest acceptable value. An IC
        // equal to the maximum is rejected (the counter cannot advance past it).
        let lowest_ic = if dedicated {
            match pools.dedicated.state(settings) {
                Some(s) => s.client_ic,
                None => return decipher_error(tx),
            }
        } else {
            self.security.get(guek_slot).glo_client_ic
        };
        if icv < lowest_ic || icv == u32::MAX {
            return Ok(build_exception_response(
                tx,
                StateError::ServiceNotAllowed,
                ServiceError_::InvocationCounterError(lowest_ic),
            ));
        }

        // Verify + decrypt in place.
        let ok = {
            let body = &mut apdu[body_start..content_end];
            let (payload, tag) = body.split_at_mut(body_len);
            let tag: &[u8] = tag;
            if e && a {
                gcm_decrypt_in_place(&ek, &iv, &aad, payload, tag)
            } else if e {
                gcm_ctr_in_place(&ek, &iv, payload);
                true
            } else if a {
                let t = gmac_concat(&ek, &iv, &aad, payload);
                let mut diff = 0u8;
                for i in 0..GMAC_TAG_LEN {
                    diff |= t[i] ^ tag[i];
                }
                diff == 0
            } else {
                true
            }
        };
        if !ok {
            return decipher_error(tx);
        }
        // `icv != u32::MAX` is guaranteed above, so this cannot overflow.
        if dedicated {
            match pools.dedicated.state_mut(settings) {
                Some(s) => s.client_ic = icv + 1,
                None => return decipher_error(tx),
            }
        } else {
            self.security.get_mut(guek_slot).glo_client_ic = icv + 1;
        }

        // Route the (now plaintext) inner APDU through the shared service router:
        // the protection policy was already checked above, and the inner APDU must
        // not re-enter `dispatch` (that would re-run the plain-APDU policy gate).
        let inner = &mut apdu[body_start..body_start + body_len];
        let inner_tag = match Tag::get(&mut Reader::new(inner)) {
            Ok(tag) => tag,
            Err(_) => {
                return Ok(build_exception_response(
                    tx,
                    StateError::ServiceUnknown,
                    ServiceError_::OperationNotPossible,
                ))
            }
        };
        let n = match self.route_service(settings, inner_tag, inner, tx, pools)? {
            Some(n) => n,
            None => return Ok(None),
        };

        // Protect the response: mirror the request's A/E, but strengthen it to
        // the policy minimum (bits 5/6). Response digital signing (bit 7) is not
        // supported: fail closed if the policy requires it.
        if policy & security_policy_bits::DIGITALLY_SIGNED_RESPONSE != 0 {
            return decipher_error(tx);
        }
        let mut a_resp = sc & SC_A != 0;
        let mut e_resp = sc & SC_E != 0;
        if policy & security_policy_bits::AUTHENTICATED_RESPONSE != 0 {
            a_resp = true;
        }
        if policy & security_policy_bits::ENCRYPTED_RESPONSE != 0 {
            e_resp = true;
        }
        let sc_resp = (sc & 0x0F) | if a_resp { SC_A } else { 0 } | if e_resp { SC_E } else { 0 };
        let tag_r_len = if a_resp { GMAC_TAG_LEN } else { 0 };
        let ciph_len = 5 + n + tag_r_len;
        // Outgoing counter of the EK in use (one per key, 9.2.3.3.7.3): GUEK on
        // `LogicalDevice`, the AA's dedicated key in `Settings`. Exhaustion is fatal for
        // this exchange (no IV reuse): fail instead of wrapping.
        let ic_resp = if dedicated {
            let state = pools
                .dedicated
                .state_mut(settings)
                .ok_or(Error::CounterExhausted)?;
            let next = state
                .server_ic
                .checked_add(1)
                .ok_or(Error::CounterExhausted)?;
            state.server_ic = next;
            next
        } else {
            self.next_glo_ic(guek_slot).ok_or(Error::CounterExhausted)?
        };
        let server_title = self.server_system_title_bytes();
        let mut iv_r = [0u8; 12];
        iv_r[..8].copy_from_slice(&server_title);
        iv_r[8..].copy_from_slice(&ic_resp.to_be_bytes());
        let mut aad_r = [0u8; 17];
        aad_r[0] = sc_resp;
        aad_r[1..].copy_from_slice(&ak);

        let hdr = WPDU_HEADER_LEN;
        let lc = axdr_len_size(ciph_len);
        let prefix = if general {
            1 + axdr_len_size(8) + 8 + lc + 5 // tag + title octet + len(ciph) + SH
        } else {
            1 + lc + 5 // tag + len(ciph) + SH
        };
        let total = prefix + n + tag_r_len;
        if hdr + total > TX_BUF {
            return Ok(None);
        }
        // Move the plain response right to make room for the envelope.
        tx.shift(hdr, hdr + prefix, n)?;

        {
            let buf = tx.as_bytes_mut();
            let auth: Option<[u8; GMAC_TAG_LEN]> = {
                let payload = &mut buf[hdr + prefix..hdr + prefix + n];
                if e_resp && a_resp {
                    let mut t = [0u8; GMAC_TAG_LEN];
                    gcm_encrypt_in_place(&ek, &iv_r, &aad_r, payload, &mut t);
                    Some(t)
                } else if e_resp {
                    gcm_ctr_in_place(&ek, &iv_r, payload);
                    None
                } else if a_resp {
                    Some(gmac_concat(&ek, &iv_r, &aad_r, payload))
                } else {
                    None
                }
            };
            if let Some(t) = auth {
                let off = hdr + prefix + n;
                buf[off..off + GMAC_TAG_LEN].copy_from_slice(&t);
            }
            // Envelope header.
            buf[hdr] = resp_tag;
            let mut p = hdr + 1;
            if general {
                p += write_axdr_len(&mut buf[p..], 8);
                buf[p..p + 8].copy_from_slice(&server_title);
                p += 8;
            }
            p += write_axdr_len(&mut buf[p..], ciph_len);
            buf[p] = sc_resp;
            buf[p + 1..p + 5].copy_from_slice(&ic_resp.to_be_bytes());
        }
        tx.set_pos(hdr + total)?;
        Ok(Some(total))
    }

    /// Get-Request (Normal or Next) → Get-Response in session.tx.
    ///
    /// `WithList` and non-empty `access_selection` are not implemented: they get
    /// a `DataAccessError` response instead of aborting the connection (an abort
    /// looks like a client timeout). A `access_selection` with selector `0`
    /// (no selector) is treated as absent.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn process_get<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        apdu: &[u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<usize, RequestError> {
        // 1) Decode the Get-Request into owned fields.
        let (invoke, descriptor, block_number, unsupported) = {
            let mut r = Reader::new(apdu);
            match GetRequest::get(&mut r).map_err(|_| RequestError::NotWellFormed)? {
                GetRequest::Normal(GetRequestNormal {
                    invoke,
                    descriptor,
                    access_selection,
                }) => {
                    let unsupported = matches!(access_selection, Some(s) if s.access_selector != 0);
                    (invoke, Some(descriptor), None, unsupported)
                }
                GetRequest::Next(next) => (next.invoke, None, Some(next.block_number), false),
                GetRequest::WithList(list) => (list.invoke, None, None, true),
            }
        };

        // 2) Get-Response (APDU) straight into tx, offset for the WPDU header.
        let mut buf = ByteBuffer::new(tx.as_bytes_mut());
        buf.set_pos(WPDU_HEADER_LEN).map_err(internal)?;
        let n = if unsupported {
            GetResponse::put_normal(
                invoke,
                GetDataResultWrite::DataAccessError(DataAccessResult::OtherReason),
                &mut buf,
            )
            .map_err(internal)?
        } else {
            match (descriptor, block_number) {
                (Some(descriptor), _) => self
                    .handle_get(
                        invoke,
                        descriptor,
                        settings,
                        &mut buf,
                        &mut pools.blocks,
                        &pools.dedicated,
                    )
                    .map_err(internal)?,
                (None, Some(block_number)) => self
                    .handle_get_next(
                        invoke,
                        block_number,
                        settings,
                        &mut buf,
                        &mut pools.blocks,
                        &pools.dedicated,
                    )
                    .map_err(internal)?,
                (None, None) => unreachable!(),
            }
        };
        tx.set_pos(WPDU_HEADER_LEN + n).map_err(internal)?;
        Ok(n)
    }

    /// Set-Request (Normal, without access_selection) → apply the value → Set-Response.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn process_set<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &Settings,
        apdu: &[u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<usize, RequestError> {
        // 1) Decode Set-Request::Normal and apply the value to the attribute.
        //    A data-access error does not abort processing; it goes into the Set-Response.
        let (invoke, result) = {
            let mut r = Reader::new(apdu);
            match SetRequest::get(&mut r).map_err(|_| RequestError::NotWellFormed)? {
                SetRequest::Normal(SetRequestNormal {
                    invoke,
                    descriptor,
                    access_selection: None,
                    value,
                }) => {
                    // A value being read with `get-response-with-datablock` must stay
                    // stable until the transfer completes: reject a SET of the same
                    // attribute as a temporary failure (the client retries after).
                    // The block pool is device-wide, so this covers a SET from *any*
                    // association, not only the one that started the transfer.
                    if pools.blocks.is_in_flight(descriptor) {
                        (invoke, DataAccessResult::TemporaryFailure)
                    } else {
                        let class_id = ClassId::from_u16(descriptor.class_id)
                            .ok_or(RequestError::NotSupported)?;
                        let obis = ObisCode::from_bytes(descriptor.instance_id);
                        let key = AttributeKey::new(obis, descriptor.attribute_id);

                        // Apply the value; on a Data-Access-Result return its code in the response.
                        let result = match self.stream_set(class_id, key, settings) {
                            Ok(mut s) => {
                                // A malformed value is the client's data.
                                let decoded = s
                                    .push(value.remaining_bytes())
                                    .and_then(|()| s.finish())
                                    .map_err(|_| RequestError::NotWellFormed);
                                decoded?;
                                DataAccessResult::Success
                            }
                            Err(code) => code,
                        };

                        (invoke, result)
                    }
                }
                // WithList / access_selection: not supported with this conformance.
                _ => return Err(RequestError::NotSupported),
            }
        };

        // 2) Set-Response (APDU) straight into tx (the WPDU-header offset was made in process_request).
        SetResponse::put_normal(invoke, result, tx).map_err(internal)
    }

    /// Action-Request (Normal, only) → Action-Response.
    ///
    /// Currently only the Association LN method `change_HLS_secret` (method 2)
    /// of the current association is implemented; batched/blockwise actions are
    /// not supported.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn process_action<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        apdu: &[u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<usize, RequestError> {
        let (invoke, outcome) = {
            let mut r = Reader::new(apdu);
            match ActionRequest::get(&mut r).map_err(|_| RequestError::NotWellFormed)? {
                ActionRequest::Normal(ActionRequestNormal {
                    invoke,
                    descriptor,
                    method_invocation_parameters,
                }) => {
                    let outcome = self.handle_action(
                        settings,
                        descriptor,
                        method_invocation_parameters,
                        pools,
                    );
                    (invoke, outcome)
                }
                // NextPblock / WithList: not supported.
                _ => return Err(RequestError::NotSupported),
            }
        };

        let result = action_result(&outcome);
        // A method return parameter (HLS pass 4) is an octet-string `data`.
        let return_data = match &outcome {
            Ok(Some(data)) => Some(OctetString::<ACTION_RETURN_MAX>::new(&data.buf[..data.len])),
            _ => None,
        };

        // Action-Response (APDU) straight into tx, offset for the WPDU header.
        let mut buf = ByteBuffer::new(tx.as_bytes_mut());
        buf.set_pos(WPDU_HEADER_LEN).map_err(internal)?;
        let return_parameters = return_data
            .as_ref()
            .map(|d| GetDataResultWrite::Data(d as &dyn Codec));
        let n = ActionResponse::put_normal(
            invoke,
            ActionResponseWithOptionalDataWrite {
                result,
                return_parameters,
            },
            &mut buf,
        )
        .map_err(internal)?;
        tx.set_pos(WPDU_HEADER_LEN + n).map_err(internal)?;
        Ok(n)
    }

    /// Dispatch an ACTION method.
    ///
    /// Resolves the object (the base alias is resolved to the current
    /// association, like GET), looks the method up in the ROM registry
    /// ([`merge_methods`]) and checks its [`MethodAccess`] — the access rights
    /// are declarative, per client level. The `match` below is only the handler
    /// dispatch (each handler is a separate function in [`crate::methods`]).
    ///
    /// Returns the [`ActionOutcome`] of the handler: there are no transport
    /// errors here, every failure is an `Action-Result` for the client.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn handle_action<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        descriptor: CosemMethodDescriptor,
        params: Option<Reader<'_>>,
        pools: &mut Pools<D, BT, H>,
    ) -> ActionOutcome {
        let requested = ObisCode::from_bytes(descriptor.instance_id);
        // The base alias resolves to the current association, like GET.
        let obis = self.resolve_alias(descriptor.class_id, requested, settings.assoc_idx);
        // The class is validated against the catalog object by `find_object`, so
        // an unknown `class_id` needs no separate check: it cannot match any
        // catalog object and comes back as `ObjectClassInconsistent`.
        let (index, object) = self.find_object(descriptor.class_id, &obis)?;
        let method_id = descriptor.method_id;

        let desc = self
            .method(index, method_id)
            .ok_or(ActionResult::ObjectUndefined)?;
        if !desc.access.can_call(settings) {
            return Err(ActionResult::ScopeOfAccessViolated);
        }

        // During HLS (Associating) only `reply_to_HLS_authentication` on the
        // current association is allowed; outside it that method is not callable.
        let is_reply = object.class_id() == ClassId::AssociationLn
            && method_id == METHOD_REPLY_TO_HLS_AUTHENTICATION;
        if settings.state.assoc() == AssociationState::Associating {
            if !is_reply || index as u8 != settings.assoc_idx {
                return Err(ActionResult::ScopeOfAccessViolated);
            }
        } else if is_reply {
            return Err(ActionResult::ScopeOfAccessViolated);
        }

        match (object.class_id(), method_id) {
            (ClassId::AssociationLn, METHOD_CHANGE_HLS_SECRET) => {
                self.change_hls_secret(settings, index, params)
            }
            (ClassId::AssociationLn, METHOD_REPLY_TO_HLS_AUTHENTICATION) => {
                self.reply_to_hls_authentication(settings, index, params, pools)
            }
            (ClassId::SecuritySetup, METHOD_KEY_TRANSFER) => {
                self.key_transfer(settings, index, params)
            }
            (ClassId::SecuritySetup, METHOD_SECURITY_ACTIVATE) => {
                self.security_activate(settings, index, params)
            }
            // A registry entry without a handler: a configuration defect, not a
            // client error. `has_handler` guarantees this is unreachable for a
            // consistent registry (checked by `every_registry_method_has_handler`).
            _ => {
                debug_assert!(!has_handler(object.class_id(), method_id));
                Err(ActionResult::HardwareFault)
            }
        }
    }

    /// Serve one xDLMS request: read a WPDU into session.rx, process
    /// ([`LogicalDevice::process_request`]) and send the response from session.tx.
    /// Association release frees the AA slot; the last one closes the connection.
    #[allow(dead_code)]
    #[cfg(any(feature = "tcp", feature = "ble"))]
    async fn handle_request<
        C: Channel<Frame = Wrapper>,
        const D: usize,
        const BT: usize,
        const H: usize,
    >(
        &mut self,
        session: &mut Session,
        channel: &mut C,
        pools: &mut Pools<D, BT, H>,
    ) -> Result<(), Error> {
        let (received, apdu_len) = channel.read(session.rx_mut()).await?;
        session.set_rx_len(apdu_len);

        let result = {
            let (associations, _transport_ref, rx, tx) = session.parts();
            self.process_request(associations, rx, tx, received, pools)
        };
        // Wipe the request plaintext before writing the response: a write error
        // (or a processing error) must not leave decrypted data behind.
        session.clear_rx();
        if result? {
            channel.write(session.tx()).await?;
        }
        Ok(())
    }
}

impl LogicalDevice<3> {
    /// Create a server with the default number of sessions (3).
    ///
    /// `server_sap` — this server's `destination wPort`.
    pub fn new(
        objects: &'static [&'static dyn InterfaceClass],
        attrs: &'static [AttrDesc],
        methods: &'static [MethodDesc],
        codecs: &'static [&'static dyn Codec],
        mutable: &'static mut [Option<&'static mut dyn Codec>],
        server_sap: u16,
    ) -> Self {
        Self::with_capacity(objects, attrs, methods, codecs, mutable, server_sap)
    }
}

/// Size of an A-XDR variable-length integer, in bytes (mirrors `put_length`).
#[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
fn axdr_len_size(value: usize) -> usize {
    if value <= 0x7F {
        1
    } else {
        let bits = 64 - (value as u64).leading_zeros();
        ((bits + 7) / 8) as usize + 1
    }
}

/// Write an A-XDR variable-length integer into `dst`, returning its size.
#[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
fn write_axdr_len(dst: &mut [u8], value: usize) -> usize {
    if value <= 0x7F {
        dst[0] = value as u8;
        1
    } else {
        let bits = 64 - (value as u64).leading_zeros();
        let n = ((bits + 7) / 8) as usize;
        dst[0] = 0x80 | n as u8;
        let be = (value as u64).to_be_bytes();
        dst[1..1 + n].copy_from_slice(&be[8 - n..]);
        1 + n
    }
}

/// Read an A-XDR variable-length integer from `buf[*pos..]`, advancing `pos`.
#[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
fn read_axdr_len(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *buf.get(*pos)?;
    *pos += 1;
    if first & 0x80 == 0 {
        return Some(first as usize);
    }
    let n = (first & 0x7F) as usize;
    if n == 0 || *pos + n > buf.len() {
        return None;
    }
    let mut v = 0usize;
    for &b in &buf[*pos..*pos + n] {
        v = (v << 8) | b as usize;
    }
    *pos += n;
    Some(v)
}

/// Locate the protected content (`SC || IC || …`) in a ciphered APDU —
/// Green Book 9.2.7.2.4.6/.7. Returns `(content_start, content_len, sender
/// system title)`. Service-specific glo APDUs are `<tag><len(ciphered)>…`;
/// `general-glo-ciphering` is `<tag><len(sysT)><sysT><len(ciphered)>…`.
#[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
fn parse_protected_framing(apdu: &[u8], general: bool) -> Option<(usize, usize, Option<[u8; 8]>)> {
    let mut pos = 1usize; // the APDU tag
    if general {
        let tlen = read_axdr_len(apdu, &mut pos)?;
        if tlen != 8 || pos + 8 > apdu.len() {
            return None;
        }
        let mut title = [0u8; 8];
        title.copy_from_slice(&apdu[pos..pos + 8]);
        pos += 8;
        let clen = read_axdr_len(apdu, &mut pos)?;
        if pos + clen > apdu.len() {
            return None;
        }
        Some((pos, clen, Some(title)))
    } else {
        let clen = read_axdr_len(apdu, &mut pos)?;
        if pos + clen > apdu.len() {
            return None;
        }
        Some((pos, clen, None))
    }
}

/// Why an xDLMS service could not produce its own response (Table 89).
#[cfg(any(feature = "tcp", feature = "ble"))]
#[derive(Debug)]
enum RequestError {
    /// The request APDU cannot be decoded — the client's fault: Table 89 row
    /// "Request is not well formed" → `exception-response (service-unknown,
    /// operation-not-possible)`; the association survives.
    NotWellFormed,
    /// The service or its variant is not implemented / not negotiated: Table 89 row
    /// "Request not supported with negotiated conformance" → `exception-response
    /// (service-not-allowed, service-not-supported)`.
    NotSupported,
    /// Our own failure (buffer, encoding, invariant): the reply cannot be built,
    /// so the session cannot go on.
    Internal(Error),
}

/// Classify a failure of our own encoding/invariants as fatal for the session.
#[cfg(any(feature = "tcp", feature = "ble"))]
fn internal<E: Into<Error>>(error: E) -> RequestError {
    RequestError::Internal(error.into())
}

/// Write a last-block `get-response-with-datablock` carrying a `Data-Access-Result`
/// (Green Book 9.4.6.3, error cases b/c). `block_number` is the number received
/// from the client.
fn put_block_error(
    invoke: InvokeIdAndPriority,
    block_number: u32,
    code: DataAccessResult,
    buf: &mut ByteBuffer<'_>,
) -> cosempdu::Result<usize> {
    let block = DataBlockG {
        last_block: true,
        block_number,
        result: DataBlockGResult::DataAccessError(code),
    };
    GetResponse::put_with_datablock(invoke, &block, buf)
}

/// Unknown/malformed APDU → error-response to the peer.
///
/// LN referencing — `ExceptionResponse` (service-unknown, operation-not-possible);
/// SN referencing — not used.
///
/// `None` — the response cannot be encoded (unreachable with `TX_BUF`: it is
/// ~10 bytes), so the APDU is dropped instead of tearing the session down.
#[cfg(any(feature = "tcp", feature = "ble"))]
fn build_exception_response(
    tx: &mut ArrayBuffer<TX_BUF>,
    state_error: StateError,
    service_error: ServiceError_,
) -> Option<usize> {
    let exc = ExceptionResponse {
        state_error,
        service_error,
    };
    match exc.put(tx) {
        Ok(n) => Some(n),
        Err(_) => {
            debug_assert!(false, "exception-response does not fit into tx");
            None
        }
    }
}

/// LN referencing — `ExceptionResponse` (service-not-allowed, operation-not-possible).
///
/// `None` — cannot encode (see [`build_exception_response`]).
#[cfg(any(feature = "tcp", feature = "ble"))]
fn build_association_not_established(tx: &mut ArrayBuffer<TX_BUF>) -> Option<usize> {
    build_exception_response(
        tx,
        StateError::ServiceNotAllowed,
        ServiceError_::OperationNotPossible,
    )
}

/// Turn a service outcome into "a response is in tx" / "the APDU is dropped",
/// answering client-caused failures with the Table 89 exception-response.
#[cfg(any(feature = "tcp", feature = "ble"))]
fn service_outcome(
    result: Result<usize, RequestError>,
    tx: &mut ArrayBuffer<TX_BUF>,
) -> Result<Option<usize>, Error> {
    let (state_error, service_error) = match result {
        Ok(n) => return Ok(Some(n)),
        // Table 89: "Request is not well formed".
        Err(RequestError::NotWellFormed) => (
            StateError::ServiceUnknown,
            ServiceError_::OperationNotPossible,
        ),
        // Table 89: "Request not supported with negotiated conformance".
        Err(RequestError::NotSupported) => (
            StateError::ServiceNotAllowed,
            ServiceError_::ServiceNotSupported,
        ),
        // Our own defect: the session cannot go on.
        Err(RequestError::Internal(error)) => return Err(error),
    };

    // Nothing was written to tx for a client-caused failure, but make the
    // position explicit: the exception-response replaces the service response.
    if tx.set_pos(WPDU_HEADER_LEN).is_err() {
        return Ok(None);
    }
    Ok(build_exception_response(tx, state_error, service_error))
}

/// Streaming SET handle: keeps the decoder over the attribute sink while
/// value blocks are being received.
pub struct StreamingSet<'s> {
    decoder: StreamDecoder<'s, dyn StreamSink + 's>,
}

impl<'s> StreamingSet<'s> {
    /// Feed the next chunk of the value's A-XDR bytes.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.decoder.push(bytes)?;
        Ok(())
    }

    /// Finish the stream; an error if the value is incomplete.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.decoder.finish()?;
        Ok(())
    }
}

#[cfg(test)]
mod secret_wipe_tests {
    use super::*;

    #[test]
    fn security_keys_wipe_zeroes_material() {
        let mut keys = SecurityKeys {
            kek: [1; 16],
            guek: [2; 16],
            gbek: [3; 16],
            gak: [4; 16],
        };
        keys.wipe();
        assert_eq!(keys, SecurityKeys::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosempdu::apdu::{
        CosemAttributeDescriptor, GetDataResult, GetResponseNormal, ImplicitTagged,
        InvokeIdAndPriority,
    };
    use cosempdu::buffer::Reader;
    use dlms1::common_data_types::{
        ArrayOwned, DateTime, DoubleLongUnsigned, OctetString, OctetStringSized, Unsigned,
    };
    use dlms1::ic::{
        AttributeAccessMode, Clock, DataObject, ExtendedRegister, ObjectDefinition, Register,
        RegisterActivation, RegisterAssignmentValue, ScalUnit,
    };

    /// Default rights: public/reader can read, configurator can read+write.
    const RW: Access = Access::new(
        AttributeAccessMode::ReadOnly,
        AttributeAccessMode::ReadOnly,
        AttributeAccessMode::ReadAndWrite,
    );

    static SERIAL_OBJ: DataObject = DataObject::new(ObisCode::new(0, 0, 96, 1, 0, 255));
    static REG_OBJ: Register = Register::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL);
    static CLOCK_OBJ: Clock = Clock::new(ObisCode::CLOCK);
    static RA_OBJ: RegisterActivation = RegisterActivation::new(ObisCode::new(0, 0, 96, 1, 1, 255));
    static OBJ_PAIRS: [(&dyn InterfaceClass, ObisCode); 4] =
        crate::objects![SERIAL_OBJ, REG_OBJ, CLOCK_OBJ, RA_OBJ];
    // Sorted by OBIS (binary search in LogicalDevice::find_object).
    static OBJECTS: &[&dyn InterfaceClass] = &crate::merge_objects::<4>(&[], &OBJ_PAIRS);

    static mut NO_MUT: [Option<&'static mut dyn Codec>; 0] = [];

    /// Placeholder attribute for the per-test static buffers; every slot is
    /// overwritten by [`fill_attrs`] before the server is built.
    const DUMMY_ATTR: AttrDesc = AttrDesc {
        key: AttrKey {
            object: 0,
            attribute_id: 0,
        },
        access: RO,
        kind: RomKind::Computed,
    };

    /// Placeholder codec for the tail of the per-test codec arrays (slots beyond
    /// the number of `Static` attributes are never referenced by a `RomKind`).
    static DUMMY_CODEC: DoubleLongUnsigned = DoubleLongUnsigned(0);

    /// Resolve specs into `out` (same length as `specs`): OBIS → catalog index,
    /// `Static` codec → slot, then sort by key. Production equivalent:
    /// [`crate::merge_attrs`] (a `const fn`); here the specs are runtime values.
    fn fill_attrs(specs: &[AttrSpec], out: &mut [AttrDesc]) {
        let mut static_slot = 0u16;
        for (slot, s) in specs.iter().enumerate() {
            let mut rank = 0u16;
            for pair in OBJ_PAIRS.iter() {
                if pair.1 < s.key.obis {
                    rank += 1;
                }
            }
            let kind = match s.kind {
                AttrKind::Static(_) => {
                    let n = static_slot;
                    static_slot += 1;
                    RomKind::Static(n)
                }
                AttrKind::Dynamic(n) => RomKind::Dynamic(n),
                AttrKind::Persistent(n) => RomKind::Persistent(n),
                AttrKind::Computed => RomKind::Computed,
            };
            out[slot] = AttrDesc {
                key: AttrKey {
                    object: rank,
                    attribute_id: s.key.attribute_id,
                },
                access: s.access,
                kind,
            };
        }
        out.sort_by_key(|d| (d.key.object, d.key.attribute_id));
    }

    /// Collect the `Static` codecs from `specs` into the head of `out`; the tail
    /// keeps the placeholder (only `RomKind::Static` slots reference a codec).
    fn fill_codecs(specs: &[AttrSpec], out: &mut [&'static dyn Codec]) {
        let mut slot = 0;
        for s in specs {
            if let AttrKind::Static(c) = s.kind {
                out[slot] = c;
                slot += 1;
            }
        }
    }

    /// Build a [`LogicalDevice`] over `$attrs` using per-expansion `static` storage.
    ///
    /// [`LogicalDevice`] stores its catalogs as `&'static`, so each test needs storage
    /// that outlives the server. A `static` declared inside the macro's block is
    /// unique per expansion, keeping parallel tests isolated — no heap needed.
    macro_rules! test_device {
        ($attrs:expr, $mutable:expr) => {{
            const N: usize = $attrs.len();
            static mut ATTR_BUF: [AttrDesc; N] = [DUMMY_ATTR; N];
            static mut CODEC_BUF: [&'static dyn Codec; N] = [&DUMMY_CODEC as &'static dyn Codec; N];
            // SAFETY: the buffers are private to this expansion and fully
            // written before the server is constructed; no other test aliases
            // them.
            unsafe {
                fill_attrs($attrs, &mut *core::ptr::addr_of_mut!(ATTR_BUF));
                fill_codecs($attrs, &mut *core::ptr::addr_of_mut!(CODEC_BUF));
                LogicalDevice::new(
                    OBJECTS,
                    &*core::ptr::addr_of!(ATTR_BUF),
                    &[],
                    &*core::ptr::addr_of!(CODEC_BUF),
                    $mutable,
                    SERVER_SAP,
                )
            }
        }};
    }

    /// Test helper: apply `Data` to an attribute via a streaming SET.
    fn set_data(
        server: &mut LogicalDevice,
        class_id: ClassId,
        key: AttributeKey,
        ctx: &Settings,
        data: &Data<'_>,
    ) -> Result<(), DataAccessResult> {
        let mut backing = [0u8; 128];
        let n = {
            let mut b = ByteBuffer::new(&mut backing);
            data.put(&mut b)
                .map_err(|_| DataAccessResult::HardwareFault)?
        };
        let mut s = server.stream_set(class_id, key, ctx)?;
        s.push(&backing[..n])
            .map_err(|_| DataAccessResult::TypeUnmatched)?;
        s.finish().map_err(|_| DataAccessResult::TypeUnmatched)
    }

    /// Build a `CosemAttributeDescriptor` from `class_id` + the attribute key.
    fn descriptor(class_id: ClassId, key: AttributeKey) -> CosemAttributeDescriptor {
        CosemAttributeDescriptor {
            class_id: class_id.as_u16(),
            instance_id: key.obis.bytes,
            attribute_id: key.attribute_id,
        }
    }

    /// Test helper: read an attribute and write its A-XDR into `buf`
    /// (a wrapper over `LogicalDevice::lookup_value` + `Codec::put`).
    fn put(
        server: &LogicalDevice,
        class_id: ClassId,
        key: AttributeKey,
        ctx: &Settings,
        buf: &mut ByteBuffer<'_>,
    ) -> Result<(), DataAccessResult> {
        server
            .lookup_value(descriptor(class_id, key), ctx)?
            .put(buf)
            .map_err(|_| DataAccessResult::HardwareFault)?;
        Ok(())
    }

    /// In-memory [`Nvm`] for persistence tests (heap is fine under `cfg(test)`).
    /// The backing bytes and the commit counter are shared via `Arc`, so a test
    /// can inspect the persisted image and reuse it for a second server.
    struct MemNvm {
        data: std::sync::Arc<std::sync::Mutex<std::vec::Vec<u8>>>,
        commits: std::sync::Arc<core::sync::atomic::AtomicUsize>,
    }

    impl Nvm for MemNvm {
        fn load(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), Error> {
            let data = self.data.lock().unwrap();
            let available = data.len().saturating_sub(offset).min(buf.len());
            if available > 0 {
                buf[..available].copy_from_slice(&data[offset..offset + available]);
            }
            buf[available..].fill(0xFF);
            Ok(())
        }

        fn save(&mut self, offset: usize, buf: &[u8]) -> Result<(), Error> {
            let mut data = self.data.lock().unwrap();
            if data.len() < offset + buf.len() {
                data.resize(offset + buf.len(), 0xFF);
            }
            data[offset..offset + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn commit(&mut self) -> Result<(), Error> {
            self.commits
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// Leak a [`MemNvm`] sharing `data`/`commits` as a `'static` backend.
    fn leak_nvm(
        data: &std::sync::Arc<std::sync::Mutex<std::vec::Vec<u8>>>,
        commits: &std::sync::Arc<core::sync::atomic::AtomicUsize>,
    ) -> &'static mut dyn Nvm {
        std::boxed::Box::leak(std::boxed::Box::new(MemNvm {
            data: std::sync::Arc::clone(data),
            commits: std::sync::Arc::clone(commits),
        }))
    }

    const PERSIST_SLOT_LEN: usize = 32;

    #[test]
    fn persistent_attributes_flush_and_reload() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(REG_OBJ.obis, 2),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut VALUE: DoubleLongUnsigned = DoubleLongUnsigned(7);
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        static mut VALUE2: DoubleLongUnsigned = DoubleLongUnsigned(7);
        static mut MUT2: [Option<&'static mut dyn Codec>; 1] = [None];

        let key = AttributeKey::new(REG_OBJ.obis, 2);
        let data = Arc::new(Mutex::new(std::vec::Vec::new()));
        let commits = Arc::new(AtomicUsize::new(0));

        let mut server = {
            unsafe {
                MUT[0] = Some(&mut *core::ptr::addr_of_mut!(VALUE));
            }
            test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT))
        };
        server.set_nvm_persistent(leak_nvm(&data, &commits), 0x100, PERSIST_SLOT_LEN);

        // A blank record keeps the factory default.
        let mut scratch = [0u8; PERSIST_SLOT_LEN];
        server.load_persistent(&mut scratch).unwrap();
        // SET marks the slot dirty; one flush writes it with a single commit.
        set_data(
            &mut server,
            ClassId::Register,
            key,
            &Settings::configurator(),
            &Data::DoubleLongUnsigned(42),
        )
        .unwrap();
        server.flush_persistent(&mut scratch).unwrap();
        assert_eq!(commits.load(Ordering::SeqCst), 1);
        // Nothing changed since: no further write/commit.
        server.flush_persistent(&mut scratch).unwrap();
        assert_eq!(commits.load(Ordering::SeqCst), 1);

        // A fresh server (factory default 7) restores the persisted 42.
        let mut server2 = {
            unsafe {
                MUT2[0] = Some(&mut *core::ptr::addr_of_mut!(VALUE2));
            }
            test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT2))
        };
        server2.set_nvm_persistent(leak_nvm(&data, &commits), 0x100, PERSIST_SLOT_LEN);
        server2.load_persistent(&mut scratch).unwrap();

        let mut buf = [0u8; 16];
        let mut b = ByteBuffer::new(&mut buf);
        put(
            &server2,
            ClassId::Register,
            key,
            &Settings::configurator(),
            &mut b,
        )
        .unwrap();
        assert_eq!(&b.as_bytes()[..b.pos()], &[0x06, 0, 0, 0, 42]);
    }

    #[test]
    fn persistent_attributes_reject_corrupt_record() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(REG_OBJ.obis, 2),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut VALUE: DoubleLongUnsigned = DoubleLongUnsigned(7);
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        static mut VALUE2: DoubleLongUnsigned = DoubleLongUnsigned(7);
        static mut MUT2: [Option<&'static mut dyn Codec>; 1] = [None];

        let key = AttributeKey::new(REG_OBJ.obis, 2);
        let data = Arc::new(Mutex::new(std::vec::Vec::new()));
        let commits = Arc::new(AtomicUsize::new(0));
        let mut scratch = [0u8; PERSIST_SLOT_LEN];

        let mut server = {
            unsafe {
                MUT[0] = Some(&mut *core::ptr::addr_of_mut!(VALUE));
            }
            test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT))
        };
        server.set_nvm_persistent(leak_nvm(&data, &commits), 0x100, PERSIST_SLOT_LEN);
        set_data(
            &mut server,
            ClassId::Register,
            key,
            &Settings::configurator(),
            &Data::DoubleLongUnsigned(42),
        )
        .unwrap();
        server.flush_persistent(&mut scratch).unwrap();
        assert_eq!(commits.load(Ordering::SeqCst), 1);

        // Flip a payload byte: the CRC must reject the record, so the fresh
        // server keeps its factory default instead of decoding garbage.
        {
            let mut image = data.lock().unwrap();
            image[0x100 + NVM_ATTR_HEADER] ^= 0xFF;
        }
        let mut server2 = {
            unsafe {
                MUT2[0] = Some(&mut *core::ptr::addr_of_mut!(VALUE2));
            }
            test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT2))
        };
        server2.set_nvm_persistent(leak_nvm(&data, &commits), 0x100, PERSIST_SLOT_LEN);
        server2.load_persistent(&mut scratch).unwrap();

        let mut buf = [0u8; 16];
        let mut b = ByteBuffer::new(&mut buf);
        put(
            &server2,
            ClassId::Register,
            key,
            &Settings::configurator(),
            &mut b,
        )
        .unwrap();
        assert_eq!(&b.as_bytes()[..b.pos()], &[0x06, 0, 0, 0, 7]);
    }

    #[test]
    fn persistent_dirty_bitmap_tracks_many_slots() {
        static EMPTY: [AttrSpec; 0] = [];
        let mut server = test_device!(&EMPTY, &mut *core::ptr::addr_of_mut!(NO_MUT));

        // Every tracked bit is independent across the 256-slot bitmap.
        for slot in [0u16, 63, 64, 100, 199, 200, 255] {
            assert!(!server.is_persistent_dirty(slot as usize));
            server.mark_persistent_dirty(slot);
            assert!(server.is_persistent_dirty(slot as usize), "slot {slot}");
            assert!(!server.attrs_dirty_all);
        }
        assert!(!server.is_persistent_dirty(1));
        assert!(server.any_persistent_dirty());

        // Outside the bitmap: fall back to a full rewrite.
        server.mark_persistent_dirty(256);
        assert!(server.attrs_dirty_all);
        assert!(server.is_persistent_dirty(1000));

        server.clear_persistent_dirty();
        assert!(!server.any_persistent_dirty());
        assert!(!server.is_persistent_dirty(0));
    }

    #[test]
    fn server_handles_get_request_normal() {
        static REG: DoubleLongUnsigned = DoubleLongUnsigned(42);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2),
            access: RW,
            kind: AttrKind::Static(&REG),
        }];

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(NO_MUT));

        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::Register.as_u16(),
            instance_id: REG_OBJ.obis().bytes,
            attribute_id: 2,
        };
        let mut tx = [0u8; 128];
        let tx_n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut Settings::public(),
                    &mut b,
                    &mut Pools::<3, 3, 3>::new().blocks,
                    &Pools::<3, 3, 3>::new().dedicated,
                )
                .unwrap()
        };

        let resp = {
            let mut r = Reader::new(&tx[..tx_n]);
            GetResponse::get(&mut r).unwrap()
        };

        match resp {
            GetResponse::Normal(GetResponseNormal {
                invoke,
                result: GetDataResult::Data(r),
            }) => {
                assert_eq!(invoke.invoke_id(), 1);
                let mut eb = [0u8; 16];
                let en = {
                    let mut b = ByteBuffer::new(&mut eb);
                    REG.put(&mut b).unwrap()
                };
                assert_eq!(r.as_bytes(), &eb[..en]);
            }
            _ => panic!("expected GetResponse::Normal with data"),
        }
    }

    /// A value that does not fit the response PDU is answered with a
    /// `DataAccessError`, and `handle_get` still returns `Ok`: an oversized
    /// attribute must not abort the connection (and all its AAs).
    #[test]
    fn server_get_answers_oversized_value_with_error() {
        static BIG: [u8; 2000] = [0xAA; 2000];

        struct BigCodec;
        impl Codec for BigCodec {
            fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
                let mut n = buf.put_u8(0x09)?; // octet-string
                n += cosempdu::axdr::put_length(buf, BIG.len())?;
                n += buf.write(&BIG)?;
                Ok(n)
            }
            fn assign(&mut self, _data: &Data<'_>) -> cosempdu::Result<()> {
                Ok(())
            }
        }
        static BIG_CODEC: BigCodec = BigCodec;
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2),
            access: RW,
            kind: AttrKind::Static(&BIG_CODEC),
        }];

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(NO_MUT));
        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let key = AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2);
        let descriptor = descriptor(ClassId::Register, key);

        // Small response buffer: the 2000-byte value cannot fit.
        let mut tx = [0u8; 64];
        let tx_n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut Settings::public(),
                    &mut b,
                    &mut Pools::<3, 3, 3>::new().blocks,
                    &Pools::<3, 3, 3>::new().dedicated,
                )
                .expect("an oversized value must not fail the request")
        };

        let resp = {
            let mut r = Reader::new(&tx[..tx_n]);
            GetResponse::get(&mut r).unwrap()
        };
        match resp {
            GetResponse::Normal(GetResponseNormal {
                result: GetDataResult::DataAccessError(DataAccessResult::OtherReason),
                ..
            }) => {}
            _ => panic!("expected DataAccessError::OtherReason for an oversized value"),
        }
    }

    /// A large value whose codec implements a windowed encoder is transferred with
    /// `get-response-with-datablock`, and reassembling the blocks yields the full
    /// A-XDR encoding.
    #[test]
    fn server_get_block_transfers_large_codec_value() {
        use cosempdu::apdu::GetResponseWithDatablock;

        static BIG: [u8; 2000] = [0x5A; 2000];

        struct BigOctet;
        impl Codec for BigOctet {
            fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
                let mut n = buf.put_u8(0x09)?; // octet-string
                n += put_length(buf, BIG.len())?;
                n += buf.write(&BIG)?;
                Ok(n)
            }
            fn assign(&mut self, _data: &Data<'_>) -> cosempdu::Result<()> {
                Ok(())
            }
            fn put_block(
                &self,
                offset: usize,
                max: usize,
                buf: &mut ByteBuffer<'_>,
            ) -> Option<cosempdu::Result<(usize, bool)>> {
                let mut header = [0u8; 10];
                let mut hb = ByteBuffer::new(&mut header);
                let hlen = {
                    let mut n = hb.put_u8(0x09).ok()?;
                    n += put_length(&mut hb, BIG.len()).ok()?;
                    n
                };
                let total = hlen + BIG.len();
                let mut written = 0usize;
                written += cosempdu::data::put_window(&header[..hlen], 0, offset, max, buf).ok()?;
                written += cosempdu::data::put_window(&BIG, hlen, offset, max, buf).ok()?;
                Some(Ok((written, offset.saturating_add(written) >= total)))
            }
        }
        static BIG_CODEC: BigOctet = BigOctet;
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2),
            access: RW,
            kind: AttrKind::Static(&BIG_CODEC),
        }];

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(NO_MUT));
        let mut pools = Pools::<3, 3, 3>::new();
        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let key = AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2);
        let descriptor = descriptor(ClassId::Register, key);
        let mut ctx = Settings::public();
        ctx.state.set_assoc(AssociationState::Associated);

        // Full encoding in one normal response (large buffer).
        let mut full_buf = [0u8; 2100];
        let full = {
            let mut b = ByteBuffer::new(&mut full_buf);
            let n = server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut ctx,
                    &mut b,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap();
            match GetResponse::get(&mut Reader::new(&full_buf[..n])).unwrap() {
                GetResponse::Normal(GetResponseNormal {
                    result: GetDataResult::Data(d),
                    ..
                }) => d.as_bytes().to_vec(),
                other => panic!("expected normal data, got {other:?}"),
            }
        };
        assert_eq!(full[0], 0x09);
        assert_eq!(full.len(), 1 + 3 + BIG.len()); // tag + length(2000) + data

        // Same value split into small blocks; reassemble and compare.
        let mut assembled = std::vec::Vec::new();
        // `None` = first request; `Some(k)` = the client confirms block `k`
        // (Green Book 9.4.6.3: it sends the number of the block it received).
        let mut confirmed: Option<u32> = None;
        loop {
            let mut tx = [0u8; 64];
            let n = {
                let mut b = ByteBuffer::new(&mut tx);
                match confirmed {
                    None => server
                        .handle_get(
                            invoke,
                            descriptor,
                            &mut ctx,
                            &mut b,
                            &mut pools.blocks,
                            &pools.dedicated,
                        )
                        .unwrap(),
                    Some(ack) => server
                        .handle_get_next(
                            invoke,
                            ack,
                            &mut ctx,
                            &mut b,
                            &mut pools.blocks,
                            &pools.dedicated,
                        )
                        .unwrap(),
                }
            };
            let resp = GetResponse::get(&mut Reader::new(&tx[..n])).unwrap();
            match resp {
                GetResponse::WithDatablock(GetResponseWithDatablock { result: block, .. }) => {
                    let payload = match block.result {
                        cosempdu::apdu::DataBlockGResult::RawData(bytes) => bytes,
                        other => panic!("expected raw-data, got {other:?}"),
                    };
                    assembled.extend_from_slice(payload);
                    if block.last_block {
                        break;
                    }
                    confirmed = Some(block.block_number);
                }
                other => panic!("expected GetResponse::WithDatablock, got {other:?}"),
            }
        }
        assert_eq!(assembled, full);
        assert_eq!(ctx.block_slot, crate::NO_SLOT);
    }

    #[test]
    fn server_handles_get_request_missing_object() {
        let mut server = test_device!(&[] as &[AttrSpec], &mut *core::ptr::addr_of_mut!(NO_MUT));

        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::Register.as_u16(),
            instance_id: ObisCode::new(0xff, 0xff, 0xff, 0xff, 0xff, 0xff).bytes,
            attribute_id: 2,
        };
        let mut tx = [0u8; 128];
        let tx_n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut Settings::public(),
                    &mut b,
                    &mut Pools::<3, 3, 3>::new().blocks,
                    &Pools::<3, 3, 3>::new().dedicated,
                )
                .unwrap()
        };

        let resp = {
            let mut r = Reader::new(&tx[..tx_n]);
            GetResponse::get(&mut r).unwrap()
        };

        match resp {
            GetResponse::Normal(GetResponseNormal {
                invoke,
                result: GetDataResult::DataAccessError(code),
            }) => {
                assert_eq!(invoke.invoke_id(), 1);
                assert_eq!(code, DataAccessResult::ObjectUnavailable);
            }
            _ => panic!("expected GetResponse::Normal with DataAccessError"),
        }
    }

    #[test]
    fn server_get_set_persistent() {
        static SN: DoubleLongUnsigned = DoubleLongUnsigned(123456);
        static mut REGISTER: DoubleLongUnsigned = DoubleLongUnsigned(230000);
        static ATTRS: [AttrSpec; 2] = [
            AttrSpec {
                key: AttributeKey::new(ObisCode::new(0, 0, 96, 1, 0, 255), 2),
                access: Access::new(
                    AttributeAccessMode::ReadOnly,
                    AttributeAccessMode::NoAccess,
                    AttributeAccessMode::WriteOnly,
                ),
                kind: AttrKind::Static(&SN),
            },
            AttrSpec {
                key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2),
                access: RW,
                kind: AttrKind::Persistent(0),
            },
        ];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(REGISTER));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));

        let mut backing = [0u8; 64];
        let mut buf = ByteBuffer::new(&mut backing);
        put(
            &server,
            ClassId::Register,
            REG_OBJ.value(),
            &Settings::reader(),
            &mut buf,
        )
        .unwrap();
        assert_eq!(buf.extract(), &[0x06, 0x00, 0x03, 0x82, 0x70]);

        set_data(
            &mut server,
            ClassId::Register,
            REG_OBJ.value(),
            &Settings::configurator(),
            &Data::DoubleLongUnsigned(1),
        )
        .unwrap();
        {
            let mut backing = [0u8; 64];
            let mut buf = ByteBuffer::new(&mut backing);
            put(
                &server,
                ClassId::Register,
                REG_OBJ.value(),
                &Settings::public(),
                &mut buf,
            )
            .unwrap();
            assert_eq!(buf.extract(), &[0x06, 0x00, 0x00, 0x00, 0x01]);
        }

        assert_eq!(
            put(
                &server,
                ClassId::Register,
                REG_OBJ.value(),
                &Settings::with_sap(0x08),
                &mut buf
            ),
            Err(DataAccessResult::ScopeOfAccessViolated)
        );
        assert_eq!(
            set_data(
                &mut server,
                ClassId::Register,
                REG_OBJ.value(),
                &Settings::public(),
                &Data::DoubleLongUnsigned(2)
            ),
            Err(DataAccessResult::ScopeOfAccessViolated)
        );
        assert!(set_data(
            &mut server,
            ClassId::Register,
            REG_OBJ.value(),
            &Settings::configurator(),
            &Data::Unsigned(200)
        )
        .is_err());
        assert_eq!(
            set_data(
                &mut server,
                ClassId::Data,
                SERIAL_OBJ.value(),
                &Settings::configurator(),
                &Data::Unsigned(0)
            ),
            Err(DataAccessResult::ReadWriteDenied)
        );

        let missing = ObisCode::new(0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
        assert_eq!(
            put(
                &server,
                ClassId::Register,
                AttributeKey::new(missing, 2),
                &Settings::public(),
                &mut buf
            ),
            Err(DataAccessResult::ObjectUnavailable)
        );
        assert_eq!(
            set_data(
                &mut server,
                ClassId::Register,
                AttributeKey::new(missing, 2),
                &Settings::public(),
                &Data::NullData
            ),
            Err(DataAccessResult::ObjectUnavailable)
        );
    }

    #[test]
    fn server_dynamic_update() {
        static mut CLOCK_TIME: DateTime = DateTime([0; 12]);
        static mut SCAL: ScalUnit = ScalUnit {
            scaler: 0,
            unit: 255,
        };
        static ATTRS: [AttrSpec; 2] = [
            AttrSpec {
                key: AttributeKey::new(ObisCode::CLOCK, 2),
                access: RW,
                kind: AttrKind::Dynamic(0),
            },
            AttrSpec {
                key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 3),
                access: RW,
                kind: AttrKind::Persistent(1),
            },
        ];
        static mut MUT: [Option<&'static mut dyn Codec>; 2] = [None, None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(CLOCK_TIME));
            MUT[1] = Some(&mut *core::ptr::addr_of_mut!(SCAL));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));

        let t: [u8; 12] = [
            0x07, 0xE8, 0x0A, 0x09, 0x00, 0x0F, 0x2A, 0x00, 0x00, 0x00, 0x00, 0xFF,
        ];
        server.update(CLOCK_OBJ.time(), &Data::DateTime(t)).unwrap();
        {
            let mut backing = [0u8; 64];
            let mut buf = ByteBuffer::new(&mut backing);
            put(
                &server,
                ClassId::Clock,
                CLOCK_OBJ.time(),
                &Settings::public(),
                &mut buf,
            )
            .unwrap();
            assert_eq!(
                buf.extract(),
                &[0x19, 0x07, 0xE8, 0x0A, 0x09, 0x00, 0x0F, 0x2A, 0x00, 0x00, 0x00, 0x00, 0xFF]
            );
        }

        assert_eq!(
            set_data(
                &mut server,
                ClassId::Clock,
                CLOCK_OBJ.time(),
                &Settings::configurator(),
                &Data::DateTime(t)
            ),
            Err(DataAccessResult::ReadWriteDenied)
        );

        assert_eq!(
            server.update(
                REG_OBJ.scaler_unit(),
                &Data::Structure(&[Data::Integer(0), Data::Enum(255)])
            ),
            Err(Error::ReadOnly)
        );
    }

    #[test]
    fn server_dynamic_system_title() {
        static mut TITLE: OctetStringSized<8> = OctetStringSized([0u8; 8]);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::new(0, 0, 96, 1, 0, 255), 2),
            access: RW,
            kind: AttrKind::Dynamic(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(TITLE));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));

        let combined = [0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04];
        server
            .update(SERIAL_OBJ.value(), &Data::OctetString(&combined))
            .unwrap();

        {
            let mut backing = [0u8; 64];
            let mut buf = ByteBuffer::new(&mut backing);
            put(
                &server,
                ClassId::Data,
                SERIAL_OBJ.value(),
                &Settings::public(),
                &mut buf,
            )
            .unwrap();
            assert_eq!(
                buf.extract(),
                &[0x09, 0x08, 0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04]
            );
        }

        let combined2 = [0xFF, 0xFF, 0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E];
        server
            .update(SERIAL_OBJ.value(), &Data::OctetString(&combined2))
            .unwrap();
        {
            let mut backing = [0u8; 64];
            let mut buf = ByteBuffer::new(&mut backing);
            put(
                &server,
                ClassId::Data,
                SERIAL_OBJ.value(),
                &Settings::public(),
                &mut buf,
            )
            .unwrap();
            assert_eq!(
                buf.extract(),
                &[0x09, 0x08, 0xFF, 0xFF, 0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E]
            );
        }

        assert_eq!(
            set_data(
                &mut server,
                ClassId::Data,
                SERIAL_OBJ.value(),
                &Settings::configurator(),
                &Data::OctetString(&combined2),
            ),
            Err(DataAccessResult::ReadWriteDenied)
        );
    }

    #[test]
    fn server_dynamic_array() {
        static mut ARRAY: ArrayOwned<Unsigned, 4> = ArrayOwned::new_empty(Unsigned(0));
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::new(0, 0, 96, 1, 0, 255), 2),
            access: RW,
            kind: AttrKind::Dynamic(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(ARRAY));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));

        // Update (assign): array of 3 unsigned (variable length).
        let values = [Data::Unsigned(1), Data::Unsigned(2), Data::Unsigned(3)];
        server
            .update(SERIAL_OBJ.value(), &Data::Array(&values))
            .unwrap();

        // Read (put): array {3} unsigned.
        let mut backing = [0u8; 64];
        let mut buf = ByteBuffer::new(&mut backing);
        put(
            &server,
            ClassId::Data,
            SERIAL_OBJ.value(),
            &Settings::public(),
            &mut buf,
        )
        .unwrap();
        assert_eq!(
            buf.extract(),
            &[0x01, 0x03, 0x11, 0x01, 0x11, 0x02, 0x11, 0x03]
        );

        // Capacity overflow (5 > 4) — error.
        let bad = [Data::Unsigned(1); 5];
        assert!(server
            .update(SERIAL_OBJ.value(), &Data::Array(&bad))
            .is_err());
    }

    #[test]
    fn server_stream_set_scalar() {
        static mut REGISTER: DoubleLongUnsigned = DoubleLongUnsigned(0);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(REGISTER));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));
        let key = REG_OBJ.value();

        let mut backing = [0u8; 64];
        let n = {
            let mut buf = ByteBuffer::new(&mut backing);
            Data::DoubleLongUnsigned(42).put(&mut buf).unwrap()
        };

        {
            let mut s = server
                .stream_set(ClassId::Register, key, &Settings::configurator())
                .unwrap();
            let mid = n / 2;
            s.push(&backing[..mid]).unwrap();
            s.push(&backing[mid..n]).unwrap();
            s.finish().unwrap();
        }

        let mut out = [0u8; 64];
        let mut buf = ByteBuffer::new(&mut out);
        put(
            &server,
            ClassId::Register,
            key,
            &Settings::public(),
            &mut buf,
        )
        .unwrap();
        assert_eq!(buf.extract(), &[0x06, 0x00, 0x00, 0x00, 0x2A]);
    }

    #[test]
    fn server_stream_set_composite() {
        static mut SCAL: ScalUnit = ScalUnit {
            scaler: 0,
            unit: 255,
        };
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 3),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(SCAL));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));
        let key = REG_OBJ.scaler_unit();

        let mut backing = [0u8; 64];
        let n = {
            let mut buf = ByteBuffer::new(&mut backing);
            Data::Structure(&[Data::Integer(3), Data::Enum(1)])
                .put(&mut buf)
                .unwrap()
        };

        {
            let mut s = server
                .stream_set(ClassId::Register, key, &Settings::configurator())
                .unwrap();
            s.push(&backing[..n]).unwrap();
            s.finish().unwrap();
        }

        let mut out = [0u8; 64];
        let mut buf = ByteBuffer::new(&mut out);
        put(
            &server,
            ClassId::Register,
            key,
            &Settings::public(),
            &mut buf,
        )
        .unwrap();
        assert_eq!(buf.extract(), &[0x02, 0x02, 0x0F, 0x03, 0x16, 0x01]);
    }

    #[test]
    fn server_stream_set_blob() {
        static mut VALUE: OctetString<60> = OctetString::new(&[]);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(VALUE));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));
        let key = REG_OBJ.value();

        let content: [u8; 60] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        let mut backing = [0u8; 128];
        let n = {
            let mut b = ByteBuffer::new(&mut backing);
            Data::OctetString(&content).put(&mut b).unwrap()
        };

        {
            let mut s = server
                .stream_set(ClassId::Register, key, &Settings::configurator())
                .unwrap();
            for chunk in backing[..n].chunks(20) {
                s.push(chunk).unwrap();
            }
            s.finish().unwrap();
        }

        let mut out = [0u8; 128];
        let mut buf = ByteBuffer::new(&mut out);
        put(
            &server,
            ClassId::Register,
            key,
            &Settings::public(),
            &mut buf,
        )
        .unwrap();
        assert_eq!(buf.extract(), &backing[..n]);
    }

    #[test]
    fn server_validate_structure() {
        static mut SCAL: ScalUnit = ScalUnit { scaler: 3, unit: 1 };
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 3),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(SCAL));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));
        let key = REG_OBJ.scaler_unit();

        set_data(
            &mut server,
            ClassId::Register,
            key,
            &Settings::configurator(),
            &Data::Structure(&[Data::Integer(7), Data::Enum(2)]),
        )
        .unwrap();
        {
            let mut backing = [0u8; 64];
            let mut buf = ByteBuffer::new(&mut backing);
            put(
                &server,
                ClassId::Register,
                key,
                &Settings::public(),
                &mut buf,
            )
            .unwrap();
            assert_eq!(buf.extract(), &[0x02, 0x02, 0x0F, 0x07, 0x16, 0x02]);
        }

        assert!(set_data(
            &mut server,
            ClassId::Register,
            key,
            &Settings::configurator(),
            &Data::Structure(&[Data::Unsigned(1), Data::Unsigned(2)])
        )
        .is_err());
    }

    #[test]
    fn server_validates_class_id() {
        static mut REGISTER: DoubleLongUnsigned = DoubleLongUnsigned(0);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL, 2),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(REGISTER));
        }

        let server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));
        let key = REG_OBJ.value();

        let mut backing = [0u8; 64];
        let mut buf = ByteBuffer::new(&mut backing);

        put(
            &server,
            ClassId::Register,
            key,
            &Settings::public(),
            &mut buf,
        )
        .unwrap();

        assert!(matches!(
            put(&server, ClassId::Clock, key, &Settings::public(), &mut buf),
            Err(DataAccessResult::ObjectClassInconsistent)
        ));

        let unknown = ObisCode::new(9, 9, 9, 9, 9, 9);
        assert_eq!(
            put(
                &server,
                ClassId::Register,
                AttributeKey::new(unknown, 2),
                &Settings::public(),
                &mut buf
            ),
            Err(DataAccessResult::ObjectUnavailable)
        );
    }

    #[test]
    fn server_register_activation_register_assignment() {
        static mut VALUE: RegisterAssignmentValue<2> =
            RegisterAssignmentValue([ObjectDefinition::EMPTY; 2]);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ObisCode::new(0, 0, 96, 1, 1, 255), 2),
            access: RW,
            kind: AttrKind::Persistent(0),
        }];
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(VALUE));
        }

        let mut server = test_device!(&ATTRS, &mut *core::ptr::addr_of_mut!(MUT));
        let key = RA_OBJ.register_assignment();

        let ln0 = ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL;
        let ln1 = ObisCode::ACTIVE_ENERGY_EXPORT_TOTAL;
        let f0 = [
            Data::LongUnsigned(ClassId::Register.as_u16()),
            Data::OctetString(&ln0.bytes),
        ];
        let f1 = [
            Data::LongUnsigned(ClassId::ExtendedRegister.as_u16()),
            Data::OctetString(&ln1.bytes),
        ];
        let items = [Data::Structure(&f0), Data::Structure(&f1)];
        let mut backing = [0u8; 128];
        let n = {
            let mut b = ByteBuffer::new(&mut backing);
            Data::Array(&items).put(&mut b).unwrap()
        };

        {
            let mut s = server
                .stream_set(ClassId::RegisterActivation, key, &Settings::configurator())
                .unwrap();
            let a = n / 3;
            let b = 2 * a;
            s.push(&backing[..a]).unwrap();
            s.push(&backing[a..b]).unwrap();
            s.push(&backing[b..n]).unwrap();
            s.finish().unwrap();
        }

        let mut out = [0u8; 128];
        let mut buf = ByteBuffer::new(&mut out);
        put(
            &server,
            ClassId::RegisterActivation,
            key,
            &Settings::public(),
            &mut buf,
        )
        .unwrap();
        assert_eq!(
            buf.extract(),
            &[
                0x01, 0x02, 0x02, 0x02, 0x12, 0x00, 0x03, 0x09, 0x06, 0x01, 0x00, 0x01, 0x08, 0x00,
                0xFF, 0x02, 0x02, 0x12, 0x00, 0x04, 0x09, 0x06, 0x01, 0x00, 0x02, 0x08, 0x00, 0xFF,
            ]
        );
    }

    #[test]
    fn server_get_objects_by_type() {
        let server = test_device!(&[] as &[AttrSpec], &mut *core::ptr::addr_of_mut!(NO_MUT));

        // Each type has a single instance.
        assert_eq!(server.get_objects::<Register>().next(), Some(REG_OBJ));
        assert_eq!(server.get_objects::<Clock>().next(), Some(CLOCK_OBJ));
        assert_eq!(server.get_objects::<DataObject>().next(), Some(SERIAL_OBJ));
        assert_eq!(
            server.get_objects::<RegisterActivation>().next(),
            Some(RA_OBJ)
        );

        // A type absent from the catalog yields an empty iterator (no panic).
        assert_eq!(server.get_objects::<ExtendedRegister>().count(), 0);
    }

    /// The advertised conformance must match what is compiled in: a client is
    /// allowed to use every service in the negotiated block, so we must not
    /// advertise services that answer `RequestError::NotSupported` (Green Book
    /// 9.4.6.1).
    #[test]
    fn server_conformance_advertises_only_implemented_services() {
        let c = SERVER_CONFORMANCE;

        // `general-glo` / `general-ded` are compiled only with `hls-gmac`.
        assert_eq!(c.is_general_protection(), cfg!(feature = "hls-gmac"));
        // GBT APDUs are not implemented.
        assert!(!c.is_general_block_transfer());

        // GET / SET / ACTION and (with the Cargo feature) long GET
        // (`get-response-with-datablock`).
        assert!(c.is_get());
        assert!(c.is_set());
        assert!(c.is_action());
        assert!(c.is_attribute0_supported_with_get());
        assert_eq!(
            c.is_block_transfer_with_get_or_read(),
            cfg!(feature = "block_transfer_with_get_or_read")
        );

        // Not implemented: list/multiple references, SET/ACTION block transfer,
        // selective access, priority management, notifications.
        assert!(!c.is_multiple_references());
        assert!(!c.is_block_transfer_with_set_or_write());
        assert!(!c.is_block_transfer_with_action());
        assert!(!c.is_selective_access());
        assert!(!c.is_priority_mgmt_supported());
        assert!(!c.is_event_notification());
        assert!(!c.is_data_notification());

        // `offered_conformance` gates `general_protection` on the AA ciphering.
        assert!(
            !offered_conformance(&Conformances::ALL, &Settings::public()).is_general_protection()
        );
        let mut ciphered = Settings::public();
        ciphered.app_context = ApplicationContextName::LogicalNameCiphering;
        assert_eq!(
            offered_conformance(&Conformances::ALL, &ciphered).is_general_protection(),
            cfg!(feature = "hls-gmac")
        );
    }

    /// The offered conformance is derived from the actual attribute/method access
    /// of the AA level (and authentication): a level with no writable attribute is
    /// not offered SET, and a method callable only by the authenticated
    /// configurator yields ACTION only for that context.
    #[test]
    fn offered_conformance_follows_access() {
        static ATTRS: [AttrDesc; 1] = [AttrDesc {
            key: AttrKey {
                object: 0,
                attribute_id: 2,
            },
            access: Access::new(
                AttributeAccessMode::ReadOnly,
                AttributeAccessMode::ReadOnly,
                AttributeAccessMode::ReadOnly,
            ),
            kind: RomKind::Static(0),
        }];
        static METHODS: [MethodDesc; 1] = [MethodDesc {
            key: MethodDescKey {
                object: 0,
                method_id: 1,
            },
            access: MethodAccess::new(
                MethodAccessMode::NoAccess,
                MethodAccessMode::NoAccess,
                MethodAccessMode::AuthenticatedAccess,
            ),
        }];

        let table = offered_conformance_table(&ATTRS, &METHODS);

        // Read-only attribute: GET for everyone, never SET.
        let public = Settings::public();
        let c = offered_conformance(&table, &public);
        assert!(c.is_get());
        assert!(!c.is_set());
        // The only method needs the authenticated configurator.
        assert!(!c.is_action());

        let mut configurator = Settings::configurator();
        assert!(!offered_conformance(&table, &configurator).is_action());
        configurator.state.set_authenticated(true);
        assert!(offered_conformance(&table, &configurator).is_action());
    }

    #[test]
    fn server_default_catalog_has_associations() {
        use dlms1::ic::association_ln::ATTR_ASSOCIATED_PARTNERS_ID;
        use dlms1::ic::AssociationLn;

        // Default catalog: LDN + three Association LN associations + Security setup.
        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        // Four Association LN objects: base + public/reader/configurator.
        let assocs = server
            .get_objects::<AssociationLn>()
            .collect::<std::vec::Vec<_>>();
        assert_eq!(assocs.len(), 4);

        // attr 3 is computed (`AssociatedPartners`) — encode it and decode the
        // A-XDR: structure(2) { integer client_SAP, long-unsigned server_SAP }.
        let partners = |ctx: &Settings, obis: ObisCode| -> Option<(u8, u16)> {
            let key = AttributeKey::new(obis, ATTR_ASSOCIATED_PARTNERS_ID);
            let kind = match server.lookup_value(descriptor(ClassId::AssociationLn, key), ctx) {
                Ok(GetValue::Computed(kind)) => kind,
                _ => return None,
            };
            let mut raw = [0u8; 16];
            let n = {
                let mut b = ByteBuffer::new(&mut raw);
                server
                    .computed_put(kind, ctx, &mut b, &Pools::<3, 3, 3>::new().dedicated)
                    .ok()?
            };
            let raw = &raw[..n];
            (raw.len() == 7 && raw[0] == 0x02 && raw[1] == 0x02 && raw[2] == 0x0F && raw[4] == 0x12)
                .then(|| (raw[3], u16::from_be_bytes([raw[5], raw[6]])))
        };

        let mechanism = |ctx: &Settings, obis: ObisCode| -> Option<u8> {
            let key = AttributeKey::new(obis, ATTR_AUTHENTICATION_MECHANISM_NAME);
            match server.lookup_value(descriptor(ClassId::AssociationLn, key), ctx) {
                Ok(GetValue::Codec(codec)) => codec.authentication_mechanism(),
                _ => None,
            }
        };

        // Without an association selected, the base alias has no attr 3.
        let base_key = AttributeKey::new(ASSOC_LN_BASE_OBIS, ATTR_ASSOCIATED_PARTNERS_ID);
        assert!(matches!(
            server.lookup_value(
                descriptor(ClassId::AssociationLn, base_key),
                &Settings::public()
            ),
            Err(DataAccessResult::ReadWriteDenied)
        ));

        // `associated_partners_id` (attr 3) of the real associations is computed
        // from the instance's `client_SAP` and reports
        // `{client_SAP, server_SAP = 1}`; `authentication_mechanism_name` (attr 6)
        // — LLS for public/reader, HLS for the configurator. The base alias
        // (`0.0.40.0.0.255`) resolves to the selected association.
        for assoc in &assocs {
            if assoc.obis == ASSOC_LN_BASE_OBIS {
                continue;
            }
            let expected_sap = match assoc.obis {
                ASSOC_LN_PUBLIC_OBIS => client_sap::PUBLIC,
                ASSOC_LN_READER_OBIS => client_sap::READER,
                _ => client_sap::CONFIGURATOR,
            };
            let expected_mechanism = match assoc.obis {
                ASSOC_LN_PUBLIC_OBIS => AUTH_MECH_PUBLIC,
                ASSOC_LN_READER_OBIS => AUTH_MECH_READER,
                _ => AUTH_MECH_CONFIGURATOR,
            };
            let idx = server
                .find_object(ClassId::AssociationLn.as_u16(), &assoc.obis)
                .unwrap()
                .0 as u8;
            let mut ctx = Settings::with_sap(expected_sap);
            ctx.assoc_idx = idx;
            assert_eq!(
                partners(&ctx, assoc.obis),
                Some((expected_sap, SERVER_SAP)),
                "OBIS {:?}",
                assoc.obis
            );
            assert_eq!(
                partners(&ctx, ASSOC_LN_BASE_OBIS),
                Some((expected_sap, SERVER_SAP)),
                "base alias for {:?}",
                assoc.obis
            );
            assert_eq!(
                mechanism(&ctx, assoc.obis),
                Some(expected_mechanism),
                "OBIS {:?}",
                assoc.obis
            );
            assert_eq!(
                mechanism(&ctx, ASSOC_LN_BASE_OBIS),
                Some(expected_mechanism),
                "base alias for {:?}",
                assoc.obis
            );
        }
    }

    /// `object_list` advertises only the methods that the requesting client
    /// level may invoke (the ROM method registry, filtered by `MethodAccess`).
    #[test]
    fn server_object_list_methods_follow_access() {
        use crate::client_sap;
        use dlms1::ic::association_ln::{
            MethodAccessMode, ObjectListSource, METHOD_CHANGE_HLS_SECRET,
            METHOD_REPLY_TO_HLS_AUTHENTICATION,
        };

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);
        static METHODS: [crate::MethodDesc; crate::METHOD_COUNT] =
            crate::merge_methods::<{ crate::METHOD_COUNT }>(
                &[],
                crate::OBJECTS,
                &[],
                crate::METHODS,
            );

        let server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &METHODS,
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        let public = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_PUBLIC_OBIS)
            .unwrap()
            .0 as usize;
        let reader = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_READER_OBIS)
            .unwrap()
            .0 as usize;
        let configurator = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_CONFIGURATOR_OBIS)
            .unwrap()
            .0 as usize;

        // The reader sees its own `change_HLS_secret`, not the configurator's.
        let list = DeviceObjectList {
            server: &server,
            sap: client_sap::READER,
        };
        assert_eq!(list.method_count(reader), 1);
        assert_eq!(
            list.method(reader, 0),
            (
                METHOD_CHANGE_HLS_SECRET,
                MethodAccessMode::AuthenticatedAccess
            )
        );
        assert_eq!(list.method_count(configurator), 0);
        assert_eq!(list.method_count(public), 0);

        // Same for the configurator: `reply_to_HLS_authentication` (1, plain
        // `Access` — it is called before authentication) and `change_HLS_secret`
        // (2, `AuthenticatedAccess`).
        let list = DeviceObjectList {
            server: &server,
            sap: client_sap::CONFIGURATOR,
        };
        assert_eq!(list.method_count(configurator), 2);
        assert_eq!(
            list.method(configurator, 0),
            (METHOD_REPLY_TO_HLS_AUTHENTICATION, MethodAccessMode::Access)
        );
        assert_eq!(
            list.method(configurator, 1),
            (
                METHOD_CHANGE_HLS_SECRET,
                MethodAccessMode::AuthenticatedAccess
            )
        );
        assert_eq!(list.method_count(reader), 0);

        // The anonymous public level has no methods at all.
        let list = DeviceObjectList {
            server: &server,
            sap: client_sap::PUBLIC,
        };
        assert_eq!(list.method_count(public), 0);
        assert_eq!(list.method_count(reader), 0);
    }

    /// Security setup — общий объект: доступен только тому уровню клиента,
    /// чья ассоциация ссылается на него (`security_setup_reference`, attr 9).
    /// Одна ассоциация на уровень → правило выражено потолком `Access`.
    #[cfg(feature = "hls-gmac")]
    #[test]
    fn server_security_setup_only_for_configurator() {
        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);
        static mut POLICY: Enum = Enum(0);
        static mut MUT: [Option<&'static mut dyn Codec>; 2] = [None, None];
        unsafe {
            MUT[1] = Some(&mut *core::ptr::addr_of_mut!(POLICY));
        }

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );

        let suite = SecuritySetup::new(SECURITY_SETUP_OBIS).security_suite();
        let policy = SecuritySetup::new(SECURITY_SETUP_OBIS).security_policy();
        let title = SecuritySetup::new(SECURITY_SETUP_OBIS).server_system_title();
        let client_title = SecuritySetup::new(SECURITY_SETUP_OBIS).client_system_title();

        // The configurator association references the Security setup → read allowed.
        assert!(server
            .lookup_value(
                descriptor(ClassId::SecuritySetup, suite),
                &Settings::configurator()
            )
            .is_ok());
        assert!(server
            .lookup_value(
                descriptor(ClassId::SecuritySetup, policy),
                &Settings::configurator()
            )
            .is_ok());
        assert!(server
            .lookup_value(
                descriptor(ClassId::SecuritySetup, client_title),
                &Settings::configurator()
            )
            .is_ok());
        assert!(server
            .lookup_value(
                descriptor(ClassId::SecuritySetup, title),
                &Settings::configurator()
            )
            .is_ok());

        // Public and reader have no reference → no access at all.
        assert!(matches!(
            server.lookup_value(
                descriptor(ClassId::SecuritySetup, suite),
                &Settings::public()
            ),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));
        let reader = Settings::reader();
        assert!(matches!(
            server.lookup_value(descriptor(ClassId::SecuritySetup, suite), &reader),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));

        // Write side: `security_policy` is `Persistent` but read-only for SET
        // (only the `security_activate` method changes it), so the denial is
        // access-based; `title` is `Computed` (kind-based).
        assert!(matches!(
            server.stream_set(ClassId::SecuritySetup, policy, &Settings::configurator()),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));
        assert!(matches!(
            server.stream_set(ClassId::SecuritySetup, title, &reader),
            Err(DataAccessResult::ReadWriteDenied)
        ));
        assert!(matches!(
            server.stream_set(ClassId::SecuritySetup, title, &Settings::configurator()),
            Err(DataAccessResult::ReadWriteDenied)
        ));
    }

    /// During HLS authentication (`Associating`, after Pass 2) the server grants
    /// access only to `reply_to_HLS_authentication` (ACTION); GET/SET are not
    /// allowed until the AA is established (Green Book 9.2.2.2.2.4).
    #[cfg(any(feature = "tcp", feature = "ble"))]
    #[test]
    fn get_set_are_rejected_during_hls_authentication() {
        static EMPTY: [AttrSpec; 0] = [];
        static mut NO_MUT_LOCAL: [Option<&'static mut dyn Codec>; 0] = [];
        let mut server = test_device!(&EMPTY, &mut *core::ptr::addr_of_mut!(NO_MUT_LOCAL));

        let mut settings = Settings::configurator();
        settings
            .state
            .set_assoc(crate::AssociationState::Associating);
        let mut pools = Pools::<3, 3, 3>::new();

        // 0xC0 = Get-Request, 0xC1 = Set-Request.
        for tag in [0xC0u8, 0xC1u8] {
            let mut apdu = [tag];
            let mut tx = cosempdu::buffer::ArrayBuffer::<{ crate::TX_BUF }>::new();
            let n = server
                .dispatch(
                    &mut settings,
                    &mut apdu,
                    &mut tx,
                    0x30,
                    false,
                    0,
                    &mut pools,
                )
                .unwrap()
                .unwrap();
            let exc = cosempdu::apdu::ExceptionResponse::get(&mut cosempdu::buffer::Reader::new(
                &tx.as_bytes()[..n],
            ))
            .unwrap();
            assert_eq!(
                exc.state_error,
                cosempdu::apdu::StateError::ServiceNotAllowed
            );
            assert_eq!(
                exc.service_error,
                cosempdu::apdu::ServiceError_::OperationNotPossible
            );
        }
    }

    /// `object_list` advertises only objects that the level can access at all.
    #[test]
    fn server_object_list_hides_inaccessible_objects() {
        use crate::client_sap;
        use dlms1::ic::association_ln::ObjectListSource;

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        // `(objects listed, is the Security setup among them)`.
        let scan = |sap: u8| -> (usize, bool) {
            let source = DeviceObjectList {
                server: &server,
                sap,
            };
            let mut has_security_setup = false;
            for item in 0..source.object_count() {
                if source.element(item).logical_name == SECURITY_SETUP_OBIS {
                    has_security_setup = true;
                }
            }
            (source.object_count(), has_security_setup)
        };

        // With ciphering enabled the configurator references it → the whole
        // catalog. Public/reader have no access to the Security setup → the
        // object is left out (the Invocation counter is readable at all levels).
        // Without `hls-gmac` there is no Security setup at all: every level sees
        // the same catalog.
        #[cfg(feature = "hls-gmac")]
        {
            assert_eq!(scan(client_sap::CONFIGURATOR), (crate::OBJECTS.len(), true));
            assert_eq!(scan(client_sap::PUBLIC), (crate::OBJECTS.len() - 1, false));
            assert_eq!(scan(client_sap::READER), (crate::OBJECTS.len() - 1, false));
        }
        #[cfg(not(feature = "hls-gmac"))]
        {
            assert_eq!(
                scan(client_sap::CONFIGURATOR),
                (crate::OBJECTS.len(), false)
            );
            assert_eq!(scan(client_sap::PUBLIC), (crate::OBJECTS.len(), false));
            assert_eq!(scan(client_sap::READER), (crate::OBJECTS.len(), false));
        }
    }

    /// Attribute 1 (`logical_name`) is implicit for every catalog object.
    ///
    /// The base alias (`0.0.40.0.0.255`) reports its own OBIS even when a real
    /// association is selected (it is a catalog object listed in `object_list`),
    /// while attr 3/5/8 resolve to the selected association.
    #[test]
    fn server_get_logical_name_for_all_objects() {
        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        // The configurator association references the Security setup, so every
        // catalog object (including the shared one) is reachable.
        let mut ctx = Settings::configurator();
        ctx.assoc_idx = server.object_index(&ASSOC_LN_CONFIGURATOR_OBIS).unwrap() as u8;
        for &(obj, _) in crate::OBJECTS {
            let obis = obj.obis();
            let descriptor = CosemAttributeDescriptor {
                class_id: obj.class_id().as_u16(),
                instance_id: obis.bytes,
                attribute_id: ATTR_LOGICAL_NAME,
            };
            let mut tx = [0u8; 64];
            let n = {
                let mut b = ByteBuffer::new(&mut tx);
                server
                    .handle_get(
                        invoke,
                        descriptor,
                        &mut ctx,
                        &mut b,
                        &mut Pools::<3, 3, 3>::new().blocks,
                        &Pools::<3, 3, 3>::new().dedicated,
                    )
                    .unwrap()
            };
            let resp = {
                let mut r = Reader::new(&tx[..n]);
                GetResponse::get(&mut r).unwrap()
            };
            let mut expected = [0u8; 8];
            expected[0] = 0x09; // octet-string
            expected[1] = 0x06;
            expected[2..].copy_from_slice(&obis.bytes);
            match resp {
                GetResponse::Normal(GetResponseNormal {
                    result: GetDataResult::Data(d),
                    ..
                }) => assert_eq!(d.as_bytes(), &expected[..], "OBIS {obis:?}"),
                other => panic!("expected data, got {other:?}"),
            }
        }
    }

    /// `application_context_name` (attr 4): the current/base association uses the
    /// negotiated context; a foreign one reports its configured context (stored on
    /// the [`AssociationLn`] instance).
    #[test]
    fn server_get_application_context_name() {
        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let invoke = InvokeIdAndPriority::from_bits(1, true, false);

        let expected = |app: ApplicationContextName| {
            let mut bytes = [0u8; 17];
            let n = {
                let mut b = ByteBuffer::new(&mut bytes);
                ContextNameStructure::from_application_context(app)
                    .put(&mut b)
                    .unwrap()
            };
            assert_eq!(n, 17);
            bytes
        };

        let configurator_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_CONFIGURATOR_OBIS)
            .unwrap()
            .0 as u8;
        let reader_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_READER_OBIS)
            .unwrap()
            .0 as u8;

        let mut get = |ctx: &mut Settings, obis: ObisCode| -> std::vec::Vec<u8> {
            let descriptor = CosemAttributeDescriptor {
                class_id: ClassId::AssociationLn.as_u16(),
                instance_id: obis.bytes,
                attribute_id: ATTR_APPLICATION_CONTEXT_NAME,
            };
            let mut tx = [0u8; 64];
            let n = {
                let mut b = ByteBuffer::new(&mut tx);
                server
                    .handle_get(
                        invoke,
                        descriptor,
                        ctx,
                        &mut b,
                        &mut Pools::<3, 3, 3>::new().blocks,
                        &Pools::<3, 3, 3>::new().dedicated,
                    )
                    .unwrap()
            };
            let mut r = Reader::new(&tx[..n]);
            match GetResponse::get(&mut r).unwrap() {
                GetResponse::Normal(GetResponseNormal {
                    result: GetDataResult::Data(d),
                    ..
                }) => d.as_bytes().to_vec(),
                other => panic!("expected data, got {other:?}"),
            }
        };

        // Current = configurator, negotiated ciphering.
        let mut ctx = Settings::configurator();
        ctx.assoc_idx = configurator_idx;
        ctx.app_context = ApplicationContextName::LogicalNameCiphering;
        assert_eq!(
            get(&mut ctx, ASSOC_LN_CONFIGURATOR_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameCiphering)[..]
        );
        assert_eq!(
            get(&mut ctx, ASSOC_LN_BASE_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameCiphering)[..]
        );
        // Foreign public/reader have no `security_setup_reference`.
        assert_eq!(
            get(&mut ctx, ASSOC_LN_PUBLIC_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameNoCiphering)[..]
        );
        assert_eq!(
            get(&mut ctx, ASSOC_LN_READER_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameNoCiphering)[..]
        );

        // Current = reader, no ciphering; a foreign configurator has attr 9 only
        // when ciphering is enabled.
        let mut ctx = Settings::reader();
        ctx.assoc_idx = reader_idx;
        ctx.app_context = ApplicationContextName::LogicalNameNoCiphering;
        assert_eq!(
            get(&mut ctx, ASSOC_LN_READER_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameNoCiphering)[..]
        );
        assert_eq!(
            get(&mut ctx, ASSOC_LN_BASE_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameNoCiphering)[..]
        );
        #[cfg(feature = "hls-gmac")]
        assert_eq!(
            get(&mut ctx, ASSOC_LN_CONFIGURATOR_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameCiphering)[..]
        );
        #[cfg(not(feature = "hls-gmac"))]
        assert_eq!(
            get(&mut ctx, ASSOC_LN_CONFIGURATOR_OBIS).as_slice(),
            &expected(ApplicationContextName::LogicalNameNoCiphering)[..]
        );
    }

    /// `xDLMS_context_info` (attr 5) is computed from the session state (not stored):
    /// GET returns the structure `{ conformance, max_receive, max_send, dlms_version,
    /// quality_of_service = 0, cyphering_info }`.
    #[test]
    fn server_get_xdlms_context_info_computed() {
        use dlms1::ic::association_ln::{ATTR_ASSOCIATION_STATUS, ATTR_XDLMS_CONTEXT_INFO};

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: ASSOC_LN_CONFIGURATOR_OBIS.bytes,
            attribute_id: ATTR_XDLMS_CONTEXT_INFO,
        };
        let mut ctx = Settings::configurator();
        ctx.tx_max = 1200;
        ctx.conformance = Conformance([0x11, 0x22, 0x33]);
        ctx.assoc_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_CONFIGURATOR_OBIS)
            .unwrap()
            .0 as u8;
        ctx.state.set_assoc(AssociationState::Associated);

        let mut tx = [0u8; 128];
        let n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut ctx,
                    &mut b,
                    &mut Pools::<3, 3, 3>::new().blocks,
                    &Pools::<3, 3, 3>::new().dedicated,
                )
                .unwrap()
        };

        let resp = {
            let mut r = Reader::new(&tx[..n]);
            GetResponse::get(&mut r).unwrap()
        };
        // xDLMS_context_info bytes: structure(6) { conformance, max_receive,
        // max_send, dlms_version, quality_of_service, cyphering_info }.
        let ctx_info = |conformance: [u8; 3], receive: u16, send: u16| {
            [
                0x02,
                0x06, // structure {6}
                0x04,
                0x18,
                conformance[0],
                conformance[1],
                conformance[2], // bit-string
                0x12,
                (receive >> 8) as u8,
                receive as u8, // max_receive
                0x12,
                (send >> 8) as u8,
                send as u8, // max_send
                0x11,
                0x06, // unsigned 6 (dlms_version)
                0x0F,
                0x00, // integer 0 (quality_of_service)
                0x09,
                0x00, // empty octet-string (cyphering_info)
            ]
        };
        match resp {
            GetResponse::Normal(GetResponseNormal {
                invoke,
                result: GetDataResult::Data(r),
            }) => {
                assert_eq!(invoke.invoke_id(), 1);
                assert_eq!(
                    r.as_bytes(),
                    ctx_info([0x11, 0x22, 0x33], ctx.max_receive_pdu(), 1200)
                );
            }
            other => panic!("expected GetResponse::Normal with data, got {other:?}"),
        }

        // The base OBIS (`0.0.40.0.0.255`) is always available and yields the same value.
        let base_descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: ASSOC_LN_BASE_OBIS.bytes,
            attribute_id: ATTR_XDLMS_CONTEXT_INFO,
        };
        let n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    base_descriptor,
                    &mut ctx,
                    &mut b,
                    &mut Pools::<3, 3, 3>::new().blocks,
                    &Pools::<3, 3, 3>::new().dedicated,
                )
                .unwrap()
        };
        let resp = {
            let mut r = Reader::new(&tx[..n]);
            GetResponse::get(&mut r).unwrap()
        };
        match resp {
            GetResponse::Normal(GetResponseNormal {
                result: GetDataResult::Data(r),
                ..
            }) => {
                assert_eq!(
                    r.as_bytes(),
                    ctx_info([0x11, 0x22, 0x33], ctx.max_receive_pdu(), 1200)
                );
            }
            other => panic!("expected GetResponse::Normal with data, got {other:?}"),
        }

        // A foreign association (reader while currently configurator) has no
        // negotiated parameters → the server's default xDLMS_context_info.
        let other_descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: ASSOC_LN_READER_OBIS.bytes,
            attribute_id: ATTR_XDLMS_CONTEXT_INFO,
        };
        let n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    other_descriptor,
                    &mut ctx,
                    &mut b,
                    &mut Pools::<3, 3, 3>::new().blocks,
                    &Pools::<3, 3, 3>::new().dedicated,
                )
                .unwrap()
        };
        let resp = {
            let mut r = Reader::new(&tx[..n]);
            GetResponse::get(&mut r).unwrap()
        };
        match resp {
            GetResponse::Normal(GetResponseNormal {
                result: GetDataResult::Data(r),
                ..
            }) => {
                assert_eq!(
                    r.as_bytes(),
                    ctx_info(
                        SERVER_CONFORMANCE.0,
                        ctx.max_receive_pdu(),
                        ctx.max_send_pdu()
                    )
                );
            }
            other => panic!("expected GetResponse::Normal with data, got {other:?}"),
        }

        // association_status (attr 8): the current/base association reflects the
        // session state; a foreign association has no active session.
        let mut get_bytes = |obis: ObisCode, attribute_id: i8| {
            let descriptor = CosemAttributeDescriptor {
                class_id: ClassId::AssociationLn.as_u16(),
                instance_id: obis.bytes,
                attribute_id,
            };
            let mut tx = [0u8; 128];
            let n = {
                let mut b = ByteBuffer::new(&mut tx);
                server
                    .handle_get(
                        invoke,
                        descriptor,
                        &mut ctx,
                        &mut b,
                        &mut Pools::<3, 3, 3>::new().blocks,
                        &Pools::<3, 3, 3>::new().dedicated,
                    )
                    .unwrap()
            };
            let mut r = Reader::new(&tx[..n]);
            match GetResponse::get(&mut r).unwrap() {
                GetResponse::Normal(GetResponseNormal {
                    result: GetDataResult::Data(d),
                    ..
                }) => d.as_bytes().to_vec(),
                other => panic!("expected GetResponse::Normal with data, got {other:?}"),
            }
        };
        assert_eq!(
            get_bytes(ASSOC_LN_CONFIGURATOR_OBIS, ATTR_ASSOCIATION_STATUS).as_slice(),
            &[0x16, 0x02], // enum 2 (associated)
        );
        assert_eq!(
            get_bytes(ASSOC_LN_BASE_OBIS, ATTR_ASSOCIATION_STATUS).as_slice(),
            &[0x16, 0x02], // enum 2 (associated)
        );
        assert_eq!(
            get_bytes(ASSOC_LN_READER_OBIS, ATTR_ASSOCIATION_STATUS).as_slice(),
            &[0x16, 0x00], // enum 0 (non-associated)
        );
    }

    /// Computed values that do not fit into `tx` are split into
    /// `get-response-with-datablock` blocks (strategy 1: re-encode + window).
    /// A 20-byte buffer is too small even for the 19-byte `xDLMS_context_info`.
    #[test]
    fn server_get_xdlms_context_info_block_transfer() {
        use cosempdu::apdu::GetResponseWithDatablock;

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);
        static mut MUT: [Option<&'static mut dyn Codec>; 5] = [None, None, None, None, None];

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new();

        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: ASSOC_LN_CONFIGURATOR_OBIS.bytes,
            attribute_id: ATTR_XDLMS_CONTEXT_INFO,
        };
        let mut ctx = Settings::configurator();
        ctx.tx_max = 1200;
        ctx.conformance = Conformance([0x11, 0x22, 0x33]);
        ctx.assoc_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_CONFIGURATOR_OBIS)
            .unwrap()
            .0 as u8;
        ctx.state.set_assoc(AssociationState::Associated);

        // Full A-XDR `xDLMS_context_info` (19 bytes). The receive size follows
        // the compiled APDU capability (1024 or 2048).
        let max_receive = ctx.max_receive_pdu().to_be_bytes();
        let expected = [
            0x02,
            0x06, // structure {6}
            0x04,
            0x18,
            0x11,
            0x22,
            0x33, // bit-string 24
            0x12,
            max_receive[0],
            max_receive[1], // long-unsigned max receive
            0x12,
            0x04,
            0xB0, // long-unsigned 1200
            0x11,
            0x06, // unsigned 6
            0x0F,
            0x00, // integer 0
            0x09,
            0x00, // empty octet-string
        ];

        let mut assembled = [0u8; 32];
        let mut len = 0usize;
        // `None` = first request; `Some(k)` = the client confirms block `k`.
        let mut confirmed: Option<u32> = None;
        loop {
            let mut tx = [0u8; 20];
            let n = {
                let mut b = ByteBuffer::new(&mut tx);
                match confirmed {
                    None => server
                        .handle_get(
                            invoke,
                            descriptor,
                            &mut ctx,
                            &mut b,
                            &mut pools.blocks,
                            &pools.dedicated,
                        )
                        .unwrap(),
                    Some(ack) => server
                        .handle_get_next(
                            invoke,
                            ack,
                            &mut ctx,
                            &mut b,
                            &mut pools.blocks,
                            &pools.dedicated,
                        )
                        .unwrap(),
                }
            };
            let resp = {
                let mut r = Reader::new(&tx[..n]);
                GetResponse::get(&mut r).unwrap()
            };
            match resp {
                GetResponse::WithDatablock(GetResponseWithDatablock { result: block, .. }) => {
                    let payload = match block.result {
                        cosempdu::apdu::DataBlockGResult::RawData(bytes) => bytes,
                        other => panic!("expected raw-data, got {other:?}"),
                    };
                    assembled[len..len + payload.len()].copy_from_slice(payload);
                    len += payload.len();
                    if block.last_block {
                        break;
                    }
                    confirmed = Some(block.block_number);
                }
                other => panic!("expected GetResponse::WithDatablock, got {other:?}"),
            }
        }

        assert_eq!(&assembled[..len], &expected);
        assert_eq!(ctx.block_slot, crate::NO_SLOT);
    }

    /// `block_capacity` must terminate and be maximal at the A-XDR length-prefix
    /// boundaries (fixed-point iteration used to oscillate at `tx_max` 138/267).
    #[test]
    fn block_capacity_boundaries() {
        let server = test_device!(&[] as &[AttrSpec], &mut *core::ptr::addr_of_mut!(NO_MUT));
        let mut ctx = Settings::configurator();
        ctx.tx_max = 0; // use the buffer size

        for avail in [
            10usize, 11, 20, 127, 128, 129, 130, 137, 138, 139, 255, 256, 257, 258, 267, 268, 1024,
        ] {
            let mut backing = [0u8; 1024];
            let buf = ByteBuffer::new(&mut backing[..avail]);
            let cap = server.block_capacity(&ctx, &buf);
            assert!(
                9 + length_prefix_len(cap) + cap <= avail,
                "does not fit: avail={avail} cap={cap}"
            );
            if cap + 1 <= avail {
                assert!(
                    9 + length_prefix_len(cap + 1) + cap + 1 > avail,
                    "not maximal: avail={avail} cap={cap}"
                );
            }
        }
    }

    /// `object_list` (Association LN, attr 2) is computed per association and can
    /// be transferred in blocks: the reassembled blocks equal the whole value.
    #[test]
    fn server_get_object_list_transfer() {
        use cosempdu::apdu::GetResponseWithDatablock;
        use cosempdu::axdr::get_length;

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);
        static mut MUT: [Option<&'static mut dyn Codec>; 5] = [None, None, None, None, None];

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new();

        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: ASSOC_LN_CONFIGURATOR_OBIS.bytes,
            attribute_id: ATTR_OBJECT_LIST,
        };
        let mut ctx = Settings::configurator();
        ctx.tx_max = 1200;
        ctx.assoc_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_CONFIGURATOR_OBIS)
            .unwrap()
            .0 as u8;
        ctx.state.set_assoc(AssociationState::Associated);

        // 1) Whole value in one normal response (large buffer).
        let mut big = [0u8; 1024];
        let n = {
            let mut b = ByteBuffer::new(&mut big);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut ctx,
                    &mut b,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        let full = {
            let mut r = Reader::new(&big[..n]);
            match GetResponse::get(&mut r).unwrap() {
                GetResponse::Normal(GetResponseNormal {
                    result: GetDataResult::Data(d),
                    ..
                }) => d.as_bytes().to_vec(),
                other => panic!("expected normal data, got {other:?}"),
            }
        };
        // array of all catalog objects
        assert_eq!(full[0], 0x01);
        {
            let mut r = Reader::new(&full[1..]);
            assert_eq!(get_length(&mut r).unwrap(), crate::OBJECTS.len());
        }

        // 2) Same value split into 20-byte blocks.
        let mut assembled = std::vec::Vec::new();
        // `None` = first request; `Some(k)` = the client confirms block `k`.
        let mut confirmed: Option<u32> = None;
        loop {
            let mut tx = [0u8; 20];
            let n = {
                let mut b = ByteBuffer::new(&mut tx);
                match confirmed {
                    None => server
                        .handle_get(
                            invoke,
                            descriptor,
                            &mut ctx,
                            &mut b,
                            &mut pools.blocks,
                            &pools.dedicated,
                        )
                        .unwrap(),
                    Some(ack) => server
                        .handle_get_next(
                            invoke,
                            ack,
                            &mut ctx,
                            &mut b,
                            &mut pools.blocks,
                            &pools.dedicated,
                        )
                        .unwrap(),
                }
            };
            let resp = {
                let mut r = Reader::new(&tx[..n]);
                GetResponse::get(&mut r).unwrap()
            };
            match resp {
                GetResponse::WithDatablock(GetResponseWithDatablock { result: block, .. }) => {
                    let payload = match block.result {
                        cosempdu::apdu::DataBlockGResult::RawData(bytes) => bytes,
                        other => panic!("expected raw-data, got {other:?}"),
                    };
                    assembled.extend_from_slice(payload);
                    if block.last_block {
                        break;
                    }
                    confirmed = Some(block.block_number);
                }
                other => panic!("expected GetResponse::WithDatablock, got {other:?}"),
            }
        }

        assert_eq!(assembled, full);
        assert_eq!(ctx.block_slot, crate::NO_SLOT);
    }

    /// Green Book 9.4.6.3: `Get-Request-Next` carries the number of the block the
    /// client **received**; the server then sends `+1`. Errors map to a last-block
    /// datablock (`long-get-aborted` / `no-long-get-in-progress`).
    #[test]
    fn server_get_next_confirms_received_block() {
        use cosempdu::apdu::{DataBlockGResult, GetResponseWithDatablock};
        use dlms1::ic::association_ln::ATTR_OBJECT_LIST;

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);
        static mut MUT: [Option<&'static mut dyn Codec>; 5] = [None, None, None, None, None];

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new();
        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: ASSOC_LN_CONFIGURATOR_OBIS.bytes,
            attribute_id: ATTR_OBJECT_LIST,
        };
        let mut ctx = Settings::configurator();
        ctx.tx_max = 1200;
        ctx.assoc_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_CONFIGURATOR_OBIS)
            .unwrap()
            .0 as u8;
        ctx.state.set_assoc(AssociationState::Associated);

        // Block 0 (small buffer): not last.
        let mut tx = [0u8; 20];
        let n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut ctx,
                    &mut b,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        match GetResponse::get(&mut Reader::new(&tx[..n])).unwrap() {
            GetResponse::WithDatablock(GetResponseWithDatablock { result: block, .. }) => {
                assert_eq!(block.block_number, 0);
                assert!(!block.last_block);
            }
            other => panic!("expected WithDatablock, got {other:?}"),
        }

        // Confirm block 0 → the server sends block 1.
        let n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get_next(
                    invoke,
                    0,
                    &mut ctx,
                    &mut b,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        match GetResponse::get(&mut Reader::new(&tx[..n])).unwrap() {
            GetResponse::WithDatablock(GetResponseWithDatablock { result: block, .. }) => {
                assert_eq!(block.block_number, 1);
                assert!(matches!(block.result, DataBlockGResult::RawData(_)));
            }
            other => panic!("expected WithDatablock, got {other:?}"),
        }

        // Wrong confirmation → long-get-aborted, last block, echoing the number.
        let n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get_next(
                    invoke,
                    99,
                    &mut ctx,
                    &mut b,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        match GetResponse::get(&mut Reader::new(&tx[..n])).unwrap() {
            GetResponse::WithDatablock(GetResponseWithDatablock { result: block, .. }) => {
                assert!(block.last_block);
                assert_eq!(block.block_number, 99);
                assert!(matches!(
                    block.result,
                    DataBlockGResult::DataAccessError(DataAccessResult::LongGetAborted)
                ));
            }
            other => panic!("expected WithDatablock, got {other:?}"),
        }
        assert_eq!(ctx.block_slot, crate::NO_SLOT);

        // No transfer in progress → no-long-get-in-progress.
        let n = {
            let mut b = ByteBuffer::new(&mut tx);
            server
                .handle_get_next(
                    invoke,
                    7,
                    &mut ctx,
                    &mut b,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        match GetResponse::get(&mut Reader::new(&tx[..n])).unwrap() {
            GetResponse::WithDatablock(GetResponseWithDatablock { result: block, .. }) => {
                assert!(block.last_block);
                assert_eq!(block.block_number, 7);
                assert!(matches!(
                    block.result,
                    DataBlockGResult::DataAccessError(DataAccessResult::NoLongGetInProgress)
                ));
            }
            other => panic!("expected WithDatablock, got {other:?}"),
        }
    }

    /// Pool exhaustion is transient: the first AA takes the only block slot, the
    /// second gets `temporary-failure` (not a started-but-untracked transfer), and
    /// succeeds after the slot is freed (Green Book 9.4.6.3).
    #[test]
    fn server_get_returns_temporary_failure_when_block_pool_is_full() {
        use cosempdu::apdu::GetResponseWithDatablock;
        use dlms1::ic::association_ln::ATTR_OBJECT_LIST;

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);
        static mut MUT: [Option<&'static mut dyn Codec>; 5] = [None, None, None, None, None];

        // One block-transfer slot for the whole device: the second AA must get
        // `temporary-failure`.
        let mut pools = Pools::<3, 1, 0>::new();
        let mut server = LogicalDevice::<3>::with_capacity(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        let invoke = InvokeIdAndPriority::from_bits(1, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: ASSOC_LN_CONFIGURATOR_OBIS.bytes,
            attribute_id: ATTR_OBJECT_LIST,
        };
        let assoc_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_CONFIGURATOR_OBIS)
            .unwrap()
            .0 as u8;

        // Two independent AAs (each `Settings` owns its own `block_slot`).
        let mut a = Settings::configurator();
        let mut b = Settings::configurator();
        for ctx in [&mut a, &mut b] {
            ctx.tx_max = 1200;
            ctx.assoc_idx = assoc_idx;
            ctx.state.set_assoc(AssociationState::Associated);
        }

        // AA A takes the only slot (the small buffer forces a block transfer).
        let mut tx = [0u8; 20];
        let n = {
            let mut buf = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut a,
                    &mut buf,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        match GetResponse::get(&mut Reader::new(&tx[..n])).unwrap() {
            GetResponse::WithDatablock(GetResponseWithDatablock { result, .. }) => {
                assert!(!result.last_block);
            }
            other => panic!("expected WithDatablock, got {other:?}"),
        }
        assert_ne!(a.block_slot, NO_SLOT);

        // AA B: the pool is full → `temporary-failure`, no slot is retained.
        let n = {
            let mut buf = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut b,
                    &mut buf,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        match GetResponse::get(&mut Reader::new(&tx[..n])).unwrap() {
            GetResponse::Normal(GetResponseNormal {
                result: GetDataResult::DataAccessError(DataAccessResult::TemporaryFailure),
                ..
            }) => {}
            other => panic!("expected temporary-failure, got {other:?}"),
        }
        assert_eq!(b.block_slot, NO_SLOT);

        // Free A's slot; B's retry now starts the transfer.
        pools.blocks.clear(&mut a);
        let n = {
            let mut buf = ByteBuffer::new(&mut tx);
            server
                .handle_get(
                    invoke,
                    descriptor,
                    &mut b,
                    &mut buf,
                    &mut pools.blocks,
                    &pools.dedicated,
                )
                .unwrap()
        };
        match GetResponse::get(&mut Reader::new(&tx[..n])).unwrap() {
            GetResponse::WithDatablock(GetResponseWithDatablock { result, .. }) => {
                assert!(!result.last_block);
            }
            other => panic!("expected WithDatablock after retry, got {other:?}"),
        }
        assert_ne!(b.block_slot, NO_SLOT);
    }

    /// Secret (attr 7) — Persistent: readable only by the owning association's
    /// client level after authentication; SET is denied (the value is changed
    /// through `change_HLS_secret`, method 2). Other levels — no access.
    #[test]
    fn server_secret_authenticated_owner_only() {
        static mut SECRETS: [Option<&'static mut dyn Codec>; 4] = [None, None, None, None];
        static mut S_READER: OctetString<16> = OctetString::new(b"ABCDEFGH");
        static mut S_CONFIG: OctetString<16> = OctetString::new(b"ABCDEFGH");

        unsafe {
            SECRETS[2] = Some(&mut *core::ptr::addr_of_mut!(S_READER));
            SECRETS[3] = Some(&mut *core::ptr::addr_of_mut!(S_CONFIG));
        }

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(SECRETS) },
            SERVER_SAP,
        );

        let reader_secret = AssociationLn::new(ASSOC_LN_READER_OBIS).secret();
        let config_secret = AssociationLn::new(ASSOC_LN_CONFIGURATOR_OBIS).secret();

        // The owning level reads its own secret after authentication; SET is
        // denied — the value is changed through method 2 (see the ACTION test).
        let mut reader = Settings::reader();
        reader.state.set_authenticated(true);
        assert!(server
            .lookup_value(descriptor(ClassId::AssociationLn, reader_secret), &reader)
            .is_ok());
        assert!(matches!(
            server.stream_set(ClassId::AssociationLn, reader_secret, &reader),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));

        let mut configurator = Settings::configurator();
        configurator.state.set_authenticated(true);
        assert!(server
            .lookup_value(
                descriptor(ClassId::AssociationLn, config_secret),
                &configurator
            )
            .is_ok());
        assert!(matches!(
            server.stream_set(ClassId::AssociationLn, config_secret, &configurator),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));

        // Without authentication the owning level has no access (`Authenticated*`).
        let plain_reader = Settings::reader();
        assert!(matches!(
            server.stream_set(ClassId::AssociationLn, reader_secret, &plain_reader),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));
        assert!(matches!(
            server.lookup_value(
                descriptor(ClassId::AssociationLn, reader_secret),
                &plain_reader
            ),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));

        // Other client levels have no access to a foreign secret.
        let public = Settings::public();
        for ctx in [&public, &configurator] {
            assert!(matches!(
                server.stream_set(ClassId::AssociationLn, reader_secret, ctx),
                Err(DataAccessResult::ScopeOfAccessViolated)
            ));
            assert!(matches!(
                server.lookup_value(descriptor(ClassId::AssociationLn, reader_secret), ctx),
                Err(DataAccessResult::ScopeOfAccessViolated)
            ));
        }
        assert!(matches!(
            server.stream_set(ClassId::AssociationLn, config_secret, &reader),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));
    }

    /// The base alias `0.0.40.0.0.255` is resolved by SET as well (like GET/ACTION):
    /// the lookup address becomes the current association's object.
    #[test]
    fn server_stream_set_resolves_base_alias() {
        static mut SECRETS: [Option<&'static mut dyn Codec>; 4] = [None, None, None, None];
        static mut S_READER: OctetString<16> = OctetString::new(b"ABCDEFGH");
        unsafe {
            SECRETS[2] = Some(&mut *core::ptr::addr_of_mut!(S_READER));
        }

        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let mut server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(SECRETS) },
            SERVER_SAP,
        );
        let reader_idx = server
            .find_object(ClassId::AssociationLn.as_u16(), &ASSOC_LN_READER_OBIS)
            .unwrap()
            .0 as u8;

        // `secret` (attr 7) does not exist on the bare alias object, but it does
        // on the resolved association — where it is write-protected. So the denial
        // is `ScopeOfAccessViolated`, not `ObjectUndefined`.
        let key = AssociationLn::new(ASSOC_LN_BASE_OBIS).secret();
        let mut ctx = Settings::reader();
        ctx.assoc_idx = reader_idx;
        ctx.state.set_authenticated(true);
        assert!(matches!(
            server.stream_set(ClassId::AssociationLn, key, &ctx),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));

        // Without a selected association the alias stays the alias (no attr 7).
        ctx.assoc_idx = u8::MAX;
        assert!(matches!(
            server.stream_set(ClassId::AssociationLn, key, &ctx),
            Err(DataAccessResult::ObjectUndefined)
        ));
    }

    /// Every entry of the ROM method registry must have a dispatch handler in
    /// `LogicalDevice::handle_action` — otherwise the method is advertised in
    /// `object_list` but cannot be executed (`hardware-fault`).
    #[cfg(any(feature = "tcp", feature = "ble"))]
    #[test]
    fn every_registry_method_has_handler() {
        /// Same check as below, for an arbitrary registry table.
        fn all_handled(methods: &[MethodSpec]) -> bool {
            methods.iter().all(|spec| {
                let class_id = crate::OBJECTS
                    .iter()
                    .find(|(_, obis)| *obis == spec.key.obis)
                    .expect("a method OBIS must be in the catalog")
                    .0
                    .class_id();
                has_handler(class_id, spec.key.method_id)
            })
        }

        assert!(
            all_handled(crate::METHODS),
            "a registry entry is advertised but has no handler in handle_action"
        );

        // Negative control: `add_object` (method 3) is a declared method of
        // Association LN without a handler, so the check must reject it.
        let drifted = [MethodSpec {
            key: AssociationLn::new(ASSOC_LN_READER_OBIS).add_object(),
            access: READER_METHOD_ACCESS,
        }];
        assert!(
            !all_handled(&drifted),
            "a method without a handler was not detected"
        );
    }

    /// `computed_len` must match what `computed_put` actually encodes: the length
    /// is used to size block-transfer windows, so a mismatch would truncate or pad the value
    /// and the client would get a corrupted attribute.
    #[test]
    fn computed_len_matches_computed_put() {
        static OBJECTS: &[&dyn InterfaceClass] =
            &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
        static ROM_ATTRS: [AttrDesc; crate::ATTRS.len()] =
            crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
        static ROM_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

        let server = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        let mut ctx = Settings::configurator();
        ctx.assoc_idx = server.object_index(&ASSOC_LN_CONFIGURATOR_OBIS).unwrap() as u8;
        ctx.tx_max = 1200;
        ctx.conformance = Conformance([0x11, 0x22, 0x33]);
        ctx.state.set_assoc(AssociationState::Associated);

        // One value per variant. The exhaustive `match` below is the guard: a new
        // `ComputedKind` variant breaks it instead of silently escaping the test.
        let kinds = [
            ComputedKind::XdlmsContextInfo,
            ComputedKind::DefaultXdlmsContextInfo,
            ComputedKind::AssociationStatus,
            ComputedKind::DefaultAssociationStatus,
            ComputedKind::ObjectList(client_sap::CONFIGURATOR),
            ComputedKind::AssociatedPartners(client_sap::CONFIGURATOR),
            ComputedKind::LogicalName(ASSOC_LN_BASE_OBIS),
            ComputedKind::ApplicationContext(ApplicationContextName::LogicalNameCiphering),
            ComputedKind::ClientSystemTitle,
            ComputedKind::ServerSystemTitle,
            #[cfg(feature = "hls-gmac")]
            ComputedKind::ClientGloInvocationCounter(INVOCATION_COUNTER_OBIS),
        ];
        for kind in kinds {
            match kind {
                ComputedKind::XdlmsContextInfo
                | ComputedKind::DefaultXdlmsContextInfo
                | ComputedKind::AssociationStatus
                | ComputedKind::DefaultAssociationStatus
                | ComputedKind::ObjectList(_)
                | ComputedKind::AssociatedPartners(_)
                | ComputedKind::LogicalName(_)
                | ComputedKind::ApplicationContext(_)
                | ComputedKind::ClientSystemTitle
                | ComputedKind::ServerSystemTitle => {}
                #[cfg(feature = "hls-gmac")]
                ComputedKind::ClientGloInvocationCounter(_) => {}
            }

            let len = server
                .computed_len(kind, &ctx, &Pools::<3, 3, 3>::new().dedicated)
                .unwrap();
            let mut storage = [0u8; 1024];
            let n = {
                let mut b = ByteBuffer::new(&mut storage);
                server
                    .computed_put(kind, &ctx, &mut b, &Pools::<3, 3, 3>::new().dedicated)
                    .unwrap()
            };
            assert_eq!(len, n, "computed_len mismatch for {kind:?}");
        }
    }

    #[test]
    fn memory_sizes() {
        use core::mem::size_of;

        println!("Settings = {} B", size_of::<Settings>());
        println!("MethodAccess = {} B", size_of::<MethodAccess>());
        println!("Access = {} B", size_of::<Access>());
        println!("AttributeKey = {} B", size_of::<AttributeKey>());
        println!("AttrKind = {} B", size_of::<AttrKind>());
        println!("RomKind = {} B", size_of::<RomKind>());
        println!("AttrKey = {} B", size_of::<AttrKey>());
        println!("AttrSpec = {} B", size_of::<AttrSpec>());
        println!("AttrDesc = {} B", size_of::<AttrDesc>());
        println!("ComputedKind = {} B", size_of::<ComputedKind>());
        println!("GetValue = {} B", size_of::<GetValue<'_>>());
        println!("LogicalDevice = {} B", size_of::<LogicalDevice>());
    }

    /// `ClientLevel` and `Access` slots must stay in sync: both are generated
    /// from the same level list (`client_levels!`).
    #[test]
    fn client_levels_match_access_slots() {
        assert_eq!(ClientLevel::ALL.len(), ClientLevel::COUNT);
        for (index, level) in ClientLevel::ALL.iter().enumerate() {
            assert_eq!(level.index(), index);
            assert_eq!(ClientLevel::from_sap(level.sap()), Some(*level));
        }

        let access = Access::new(
            AttributeAccessMode::ReadOnly,
            AttributeAccessMode::NoAccess,
            AttributeAccessMode::ReadAndWrite,
        );
        assert_eq!(access.iter().count(), ClientLevel::COUNT);
        assert_eq!(
            access.get(ClientLevel::Configurator),
            AttributeAccessMode::ReadAndWrite
        );
    }
}

#[cfg(all(test, feature = "optical"))]
mod transport_tests {
    use crate::{ConnectionManager, Error, Media, ASSOC_SLOTS, RX_BUF, SERVER_SAP};

    #[test]
    fn connect_disconnect_and_slot_reuse() {
        let mut manager = ConnectionManager::<3>::new();
        let s0 = manager
            .on_connect::<ASSOC_SLOTS>(SERVER_SAP, Media::Optical)
            .unwrap();
        let _s1 = manager
            .on_connect::<ASSOC_SLOTS>(SERVER_SAP, Media::Optical)
            .unwrap();
        let _s2 = manager
            .on_connect::<ASSOC_SLOTS>(SERVER_SAP, Media::Optical)
            .unwrap();

        // The optical slot limit (N = 3) is exhausted.
        assert!(matches!(
            manager.on_connect::<ASSOC_SLOTS>(SERVER_SAP, Media::Optical),
            Err(Error::NoSlot)
        ));

        // Releasing a slot returns it to the pool.
        manager.release(&s0);
        let _s3 = manager
            .on_connect::<ASSOC_SLOTS>(SERVER_SAP, Media::Optical)
            .unwrap();
    }

    #[test]
    fn data_accumulates_and_overflow() {
        let mut manager = ConnectionManager::<3>::new();
        let mut s = manager
            .on_connect::<ASSOC_SLOTS>(SERVER_SAP, Media::Optical)
            .unwrap();

        assert!(s.push_rx(&[1, 2, 3]));
        assert_eq!(s.rx(), &[1, 2, 3]);

        // rx-buffer overflow (push_rx returns false).
        let big = [0u8; RX_BUF + 1];
        assert!(!s.push_rx(&big));
    }

    /// HDLC PDU capacity is derived from the buffer length minus the frame
    /// overhead (one byte of overhead is stored, not a PDU size).
    #[test]
    fn hdlc_pdu_capacity() {
        use crate::transport::HDLC_FRAME_OVERHEAD;
        use crate::{HdlcState, Settings, TransportRef, TX_BUF};

        let transport = TransportRef::Hdlc(HdlcState::new(1));
        assert_eq!(transport.pdu_overhead(), HDLC_FRAME_OVERHEAD as u8);

        let mut ctx = Settings::public();
        ctx.pdu_overhead = transport.pdu_overhead();
        assert_eq!(ctx.max_receive_pdu(), (RX_BUF - HDLC_FRAME_OVERHEAD) as u16);
        assert_eq!(ctx.max_send_pdu(), (TX_BUF - HDLC_FRAME_OVERHEAD) as u16);
    }
}

#[cfg(all(test, any(feature = "tcp", feature = "ble")))]
mod wrapper_tests {
    use crate::client_sap;
    use crate::{
        AssociationState, AttrDesc, Dispatcher, Error, LogicalDevice, Media, Pools, Session,
        Settings, TransportRef, Wrapper, NO_SERVER_SAP, SERVER_SAP,
    };
    use cosempdu::acse::{ACSEApdu, RLRQapdu, ReleaseRequestReason, ReleaseResponseReason};
    use cosempdu::apdu::Conformance;
    #[cfg(feature = "hls-gmac")]
    use cosempdu::apdu::{ExceptionResponse, ImplicitTagged, ServiceError_, StateError};
    use cosempdu::buffer::{ByteBuffer, Reader};
    use cosempdu::data::Codec;
    use dlms1::ic::InterfaceClass;

    const CONF: Conformance = Conformance([0x00, 0x7E, 0x1F]);
    static mut NO_MUT: [Option<&'static mut dyn Codec>; 0] = [];

    /// Test helper: a bound TCP session for `server` with the default number of
    /// association slots. The transport slot lives in a throw-away
    /// [`crate::ConnectionManager`]; tests that check slot exhaustion use a real
    /// manager explicitly.
    #[cfg(feature = "tcp")]
    fn connect(server: &LogicalDevice) -> Session {
        let mut manager = crate::ConnectionManager::<3>::new();
        manager.on_connect(server.server_sap(), Media::Tcp).unwrap()
    }

    /// Test helper: a bound TCP session with `A` association slots.
    #[cfg(feature = "tcp")]
    fn connect_n<const A: usize>(server: &LogicalDevice) -> Session<A> {
        let mut manager = crate::ConnectionManager::<3>::new();
        manager.on_connect(server.server_sap(), Media::Tcp).unwrap()
    }

    /// Deterministic random source for tests (not used in production). The
    /// atomic keeps concurrent tests safe while giving different bytes.
    #[cfg(any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384"))]
    static TEST_RNG_STATE: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(0x9E37_79B9);

    #[cfg(any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384"))]
    fn test_rng(out: &mut [u8]) -> bool {
        use std::sync::atomic::Ordering;
        for byte in out {
            let mut x = TEST_RNG_STATE.fetch_add(0x9E37_79B9, Ordering::Relaxed);
            x ^= x >> 16;
            x = x.wrapping_mul(0x7FEB_352D);
            x ^= x >> 15;
            *byte = x as u8;
        }
        true
    }

    /// Pools with the deterministic test RNG installed (for HLS handshakes).
    #[cfg(any(feature = "hls-gmac", feature = "ecdsa_p256", feature = "ecdsa_p384"))]
    fn test_pools() -> Pools<3, 3, 3> {
        let mut pools = Pools::<3, 3, 3>::new();
        pools.set_rng(test_rng);
        pools
    }

    /// Serializes tests that share process-wide test state (mock NVM, static
    /// scratch buffers). HLS state itself is per-server now (`Pools::hls`).
    #[cfg(feature = "hls-gmac")]
    static HLS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Default catalog (LDN + 3 associations + Security setup) — for AARQ tests.
    static DEFAULT_OBJECTS: &[&dyn InterfaceClass] =
        &crate::merge_objects::<{ crate::OBJECTS.len() }>(&[], crate::OBJECTS);
    static DEFAULT_ATTRS: [AttrDesc; crate::ATTRS.len()] =
        crate::merge_attrs::<{ crate::ATTRS.len() }>(&[], crate::OBJECTS, &[], crate::ATTRS);
    static DEFAULT_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT] =
        crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT }>(&[], crate::ATTRS);

    /// Test setup: install the AA context of `sap` (client_SAP) in `state`.
    ///
    /// The negotiated conformance is set to the test `CONF` (get/set/action), so
    /// services pass the `dispatch` conformance gate.
    fn install(session: &mut Session, sap: u8, state: AssociationState) {
        let mut settings = Settings::with_sap(sap);
        settings.state.set_assoc(state);
        settings.conformance = CONF;
        crate::association_insert(&mut session.associations, settings);
    }

    /// Test helper: the AA context of `sap` (panics if not installed).
    fn assoc(session: &mut Session, sap: u8) -> &mut Settings {
        crate::association_mut(&mut session.associations, sap).expect("the AA is installed")
    }

    /// Test helper: state of the AA with `sap` (`None` = not established).
    fn state_of(session: &Session, sap: u8) -> Option<AssociationState> {
        crate::association(&session.associations, sap).map(|settings| settings.state.assoc())
    }

    /// B2: a session starts unbound; `attach` validates the destination wPort,
    /// takes one transport slot and records the server id (used by a dispatcher
    /// on disconnect).
    #[cfg(feature = "tcp")]
    #[test]
    fn attach_routes_by_server_sap() {
        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new();
        let mut manager = crate::ConnectionManager::<3>::new();
        let mut session = Session::<1>::new(Media::Tcp, TransportRef::Unbound);

        assert!(!session.is_bound());
        assert_eq!(session.server_sap(), NO_SERVER_SAP);

        // A WPDU for another wPort is not ours; the session stays unbound.
        assert_eq!(
            manager.attach(&mut session, SERVER_SAP, SERVER_SAP + 1, 0x10),
            Err(Error::ForeignAddress)
        );
        assert!(!session.is_bound());

        // Our wPort: the transport ref (source wPort) and the server id are set.
        manager
            .attach(&mut session, SERVER_SAP, SERVER_SAP, 0x10)
            .unwrap();
        assert!(session.is_bound());
        assert_eq!(session.server_sap(), SERVER_SAP);
        assert_eq!(session.transport_ref.own_address(), SERVER_SAP);
        assert_eq!(
            session.transport_ref.pdu_overhead(),
            crate::WPDU_HEADER_LEN as u8
        );

        // Re-attaching to the same server is a no-op.
        manager
            .attach(&mut session, SERVER_SAP, SERVER_SAP, 0x10)
            .unwrap();

        // Another server cannot take the session over.
        assert_eq!(
            manager.attach(&mut session, SERVER_SAP + 1, SERVER_SAP + 1, 0x10),
            Err(Error::AlreadyBound)
        );

        manager.release(&session);
        server.on_disconnect_session(&session, &mut pools);
    }

    /// Phase 3: `Dispatcher` routes the first WPDU by `destination wPort`, binds
    /// the session and uses the shared pools; a bound connection drops frames for
    /// another server.
    #[cfg(feature = "tcp")]
    #[test]
    fn dispatcher_routes_by_server_sap() {
        use cosempdu::acse::{AARQapdu, ApplicationContextName, AssociationResult};
        use cosempdu::apdu::InitiateRequest;

        static mut NO_MUT_A: [Option<&'static mut dyn Codec>; 0] = [];
        static mut NO_MUT_B: [Option<&'static mut dyn Codec>; 0] = [];

        let s1: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT_A) },
            SERVER_SAP,
        );
        let s2: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT_B) },
            SERVER_SAP + 1,
        );
        let mut servers = [s1, s2];
        let mut pools = Pools::<3, 3, 3>::new();
        let mut connection_manager = crate::ConnectionManager::<3>::new();
        let mut dispatcher =
            Dispatcher::<3, 3, 3, 3>::new(&mut pools, &mut connection_manager, &mut servers)
                .unwrap();
        assert_eq!(
            dispatcher.device(SERVER_SAP + 1).unwrap().server_sap(),
            SERVER_SAP + 1
        );

        // AARQ of the public AA (anonymous).
        let req = InitiateRequest::new(CONF, 1200);
        let mut ui = [0u8; 64];
        let ui_len = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&ui[..ui_len]);
        let mut apdu = [0u8; 256];
        let apdu_len = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();

        let mut session = Session::<1>::new(Media::Tcp, TransportRef::Unbound);

        // No server owns the destination wPort: the frame is dropped and the
        // session stays unbound (Green Book 7.3.3.5).
        session.rx_mut()[..apdu_len].copy_from_slice(&apdu[..apdu_len]);
        session.set_rx_len(apdu_len);
        let send = dispatcher
            .bind_and_process(&mut session, Wrapper::new(0x10, 9))
            .unwrap();
        assert!(!send);
        assert!(!session.is_bound());

        // The first WPDU for server 2 binds the session and is served there.
        session.rx_mut()[..apdu_len].copy_from_slice(&apdu[..apdu_len]);
        session.set_rx_len(apdu_len);
        let send = dispatcher
            .bind_and_process(&mut session, Wrapper::new(0x10, SERVER_SAP + 1))
            .unwrap();
        assert!(send, "AARE is sent");
        assert!(session.is_bound());
        assert_eq!(session.server_sap(), SERVER_SAP + 1);
        assert_eq!(
            crate::association(&session.associations, client_sap::PUBLIC)
                .map(|settings| settings.state.assoc()),
            Some(AssociationState::Associated)
        );
        let txb = session.tx();
        let (_, resp_len) = Wrapper::get(&mut Reader::new(&txb[..8])).unwrap();
        match ACSEApdu::get(&mut Reader::new(&txb[8..8 + resp_len as usize])).unwrap() {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
            other => panic!("expected AARE, got {other:?}"),
        }

        // A bound connection to server 2 drops a frame addressed to server 1.
        session.rx_mut()[..apdu_len].copy_from_slice(&apdu[..apdu_len]);
        session.set_rx_len(apdu_len);
        let send = dispatcher
            .process(&mut session, Wrapper::new(0x10, SERVER_SAP))
            .unwrap();
        assert!(!send, "a foreign destination wPort is discarded");

        // `close` releases the transport slot and unbinds; a second close is
        // a no-op.
        dispatcher.close(&mut session);
        assert!(!session.is_bound());
        dispatcher.close(&mut session);
    }

    /// Two servers with the same `server_SAP` would be ambiguous: rejected at
    /// construction.
    #[cfg(feature = "tcp")]
    #[test]
    fn dispatcher_rejects_duplicate_server_sap() {
        static mut NO_MUT_A: [Option<&'static mut dyn Codec>; 0] = [];
        static mut NO_MUT_B: [Option<&'static mut dyn Codec>; 0] = [];

        let mut servers = [
            LogicalDevice::new(
                DEFAULT_OBJECTS,
                &DEFAULT_ATTRS,
                &[],
                &DEFAULT_CODECS,
                unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT_A) },
                SERVER_SAP,
            ),
            LogicalDevice::new(
                DEFAULT_OBJECTS,
                &DEFAULT_ATTRS,
                &[],
                &DEFAULT_CODECS,
                unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT_B) },
                SERVER_SAP,
            ),
        ];
        let mut pools = Pools::<3, 3, 3>::new();
        let mut connection_manager = crate::ConnectionManager::<3>::new();
        assert!(matches!(
            Dispatcher::<3, 3, 3, 3>::new(&mut pools, &mut connection_manager, &mut servers),
            Err(Error::DuplicateServerSap)
        ));
    }

    /// With `block_transfer_with_get_or_read` the conformance advertises long
    /// GET, so a zero-depth block pool is a configuration error (Green Book
    /// 9.4.6.1: never advertise a service that cannot be performed).
    #[cfg(all(feature = "tcp", feature = "block_transfer_with_get_or_read"))]
    #[test]
    #[should_panic(expected = "non-empty block pool")]
    fn dispatcher_rejects_empty_block_pool() {
        let mut servers = [LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        )];
        let mut pools = Pools::<3, 0, 0>::new();
        let mut connection_manager = crate::ConnectionManager::<3>::new();
        let _ = Dispatcher::<3, 3, 0, 0>::new(&mut pools, &mut connection_manager, &mut servers);
    }

    /// An unbound session never took a transport slot: `on_disconnect_session`
    /// on it must not free one (a shared input may create sessions before
    /// routing them).
    #[cfg(feature = "tcp")]
    #[test]
    fn unbound_disconnect_keeps_transport_slots() {
        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new();
        let mut manager = crate::ConnectionManager::<3>::new();

        let a: Session = manager.on_connect(SERVER_SAP, Media::Tcp).unwrap();
        let _b: Session = manager.on_connect(SERVER_SAP, Media::Tcp).unwrap();
        let _c: Session = manager.on_connect(SERVER_SAP, Media::Tcp).unwrap();
        assert!(matches!(
            manager.on_connect::<1>(SERVER_SAP, Media::Tcp),
            Err(Error::NoSlot)
        ));

        // N unbound disconnects do not free the real slots.
        for _ in 0..4 {
            let unbound = Session::<1>::new(Media::Tcp, TransportRef::Unbound);
            manager.release(&unbound);
            server.on_disconnect_session(&unbound, &mut pools);
        }
        assert!(matches!(
            manager.on_connect::<1>(SERVER_SAP, Media::Tcp),
            Err(Error::NoSlot)
        ));

        // A bound session does free its slot.
        manager.release(&a);
        server.on_disconnect_session(&a, &mut pools);
        assert!(manager.on_connect::<1>(SERVER_SAP, Media::Tcp).is_ok());
    }

    #[test]
    fn wrapper_put_get_roundtrip() {
        let setting = Wrapper::new(0, 0x1234);

        let apdu = [0x0F, 0x01, 0x02, 0x03];
        let mut backing = [0u8; 64];
        let n = {
            let mut buf = ByteBuffer::new(&mut backing);
            setting.put(&mut buf, |b| b.write(&apdu)).unwrap()
        };

        let mut reader = Reader::new(&backing[..n]);
        let (decoded, apdu_len) = Wrapper::get(&mut reader).unwrap();
        assert_eq!(apdu_len as usize, apdu.len());
        assert_eq!(decoded.destination_port(), 0x1234);
        assert_eq!(decoded.source_port(), 0);
        assert_eq!(reader.read(apdu_len as usize).unwrap(), &apdu[..]);
    }

    /// RLRQ (release-request) → RLRE (normal) + association-release indication.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_handles_rlrq() {
        use crate::client_sap;
        use crate::AssociationState;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        // State after AARQ: src=server(1) → dst=client(16).
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );

        // RLRQ APDU (reason normal).
        let mut backing = [0u8; 16];
        let apdu_n = {
            let mut b = ByteBuffer::new(&mut backing);
            RLRQapdu {
                reason: Some(ReleaseRequestReason::Normal),
                user_information: None,
            }
            .put(&mut b)
            .unwrap()
        };
        session.rx_mut()[..apdu_n].copy_from_slice(&backing[..apdu_n]);
        session.set_rx_len(apdu_n);

        // Must write RLRE into tx and put the session into Disconnecting.
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }
        assert!(state_of(&session, client_sap::PUBLIC).is_none());

        // Response: WPDU header + RLRE.
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Rlre(r) => assert_eq!(r.reason, Some(ReleaseResponseReason::Normal)),
            other => panic!("expected RLRE, got {other:?}"),
        }
    }

    /// A release APDU that cannot be interpreted is silently discarded: no RLRE
    /// is sent and the association stays established (Green Book 9.3.3 — no
    /// `.indication` without an RLRQ).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_discards_malformed_rlrq() {
        use crate::client_sap;
        use crate::AssociationState;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );

        // `62 05` promises 5 content bytes, only 3 follow → BER length mismatch.
        let malformed = [0x62, 0x05, 0x80, 0x01, 0x00];
        session.rx_mut()[..malformed.len()].copy_from_slice(&malformed);
        session.set_rx_len(malformed.len());

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(!send, "a discarded APDU must not produce a response");
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated)
        );

        // An RLRQ with no optional fields is valid: `62 00` → RLRE + release.
        session.rx_mut()[..2].copy_from_slice(&[0x62, 0x00]);
        session.set_rx_len(2);
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "a valid RLRQ must be answered with an RLRE");
        assert!(state_of(&session, client_sap::PUBLIC).is_none());
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        assert!(matches!(
            ACSEApdu::get(&mut Reader::new(apdu)).unwrap(),
            ACSEApdu::Rlre(_)
        ));
    }

    /// Wrapper PDU capability is derived from the actual buffer lengths and the
    /// single transport-overhead byte (the WPDU header): `buffer - overhead`.
    #[test]
    fn wrapper_pdu_capacity() {
        use crate::{RX_BUF, TX_BUF, WPDU_HEADER_LEN};

        let transport = TransportRef::Wrapper(Wrapper::new(1, 16));
        assert_eq!(transport.pdu_overhead(), WPDU_HEADER_LEN as u8);

        let mut ctx = Settings::public();
        ctx.pdu_overhead = transport.pdu_overhead();
        assert_eq!(ctx.max_receive_pdu(), (RX_BUF - WPDU_HEADER_LEN) as u16);
        assert_eq!(ctx.max_send_pdu(), (TX_BUF - WPDU_HEADER_LEN) as u16);
    }

    /// AARQ (anonymous public association) → AARE + Session.state = Associated.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_handles_aarq() {
        use crate::AssociationState;
        use cosempdu::acse::{AARQapdu, ApplicationContextName, AssociationResult};
        use cosempdu::apdu::{ImplicitTagged, InitiateRequest, InitiateResponse};

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);

        // AARQ APDU.
        let req = InitiateRequest::new(CONF, 1200);
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&ui[..n]);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        // received: client (src=16) → server (dst=1).
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated)
        );

        // Response: AARE (accepted).
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::Accepted);
                // The server advertises its real receive capability: the rx buffer
                // minus the transport overhead (the WPDU header).
                let ui = a.user_information.expect("initiate-response");
                let resp = InitiateResponse::get(&mut Reader::new(ui)).unwrap();
                assert_eq!(
                    resp.server_max_receive_pdu_size,
                    (crate::RX_BUF - crate::WPDU_HEADER_LEN) as u16
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// An AARQ that cannot be decoded is discarded: no AARE, no state change
    /// (Green Book 9.3.2 — `.indication` only for a correctly formatted AARQ).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_discards_malformed_aarq() {
        use crate::client_sap;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);

        // `60 05` promises 5 content bytes, only 3 follow → BER length mismatch.
        let malformed = [0x60, 0x05, 0xA1, 0x09, 0x06];
        session.rx_mut()[..malformed.len()].copy_from_slice(&malformed);
        session.set_rx_len(malformed.len());

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(!send, "a discarded AARQ must not produce a response");
        assert!(state_of(&session, client_sap::PUBLIC).is_none());
    }

    /// A valid AARQ without `user-information` (no xDLMS InitiateRequest) is
    /// rejected with an AARE carrying an `acse-service-provider` diagnostic
    /// (Green Book 9.4.4.1: "the AARQ syntax is not acceptable").
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_rejects_aarq_without_user_information() {
        use crate::client_sap;
        use cosempdu::acse::{
            AARQapdu, AcseServiceProvider, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult,
        };

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);

        let aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        let mut apdu = [0u8; 128];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(
            send,
            "the rejection AARE is sent even without a known response_allowed"
        );
        // A rejection leaves no association state (and no AA slot) behind.
        assert!(state_of(&session, client_sap::PUBLIC).is_none());

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedPermanent);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven)
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// The requested mechanism must correspond to the association's
    /// `authentication_mechanism_name` (attr 6): public/reader are LLS, the
    /// configurator is HLS. A missing mechanism is rejected for an
    /// authenticating association, and an HLS association requires the
    /// authentication functional unit (sender-acse-requirements, bit 0).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_checks_authentication_mechanism() {
        use crate::client_sap;
        use crate::{AssociationState, Session};
        use cosempdu::acse::{
            AARQapdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult, AuthenticationValue, MechanismName,
        };
        use cosempdu::apdu::{ImplicitTagged, InitiateRequest, InitiateResponse};

        fn put_aarq(session: &mut Session, mechanism: Option<MechanismName>, auth_bit: bool) {
            let req = InitiateRequest::new(CONF, 1200);
            let mut ui = [0u8; 64];
            let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
            let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
            aarq.sender_acse_requirements = auth_bit;
            aarq.mechanism_name = mechanism;
            if auth_bit {
                aarq.calling_authentication_value = Some(AuthenticationValue::CharString(b"x"));
            }
            aarq.user_information = Some(&ui[..n]);
            let mut apdu = [0u8; 256];
            let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
            session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
            session.set_rx_len(m);
        }

        fn run(
            server: &mut LogicalDevice,
            mechanism: Option<MechanismName>,
            auth_bit: bool,
            source_sap: u16,
        ) -> (AssociationState, AcseServiceUser, bool) {
            let mut session = connect(&server);
            put_aarq(&mut session, mechanism, auth_bit);
            {
                let (associations, _, rx, tx) = session.parts();
                server
                    .process_request(
                        associations,
                        rx,
                        tx,
                        Wrapper::new(source_sap, 1),
                        &mut Pools::<3, 3, 3>::new(),
                    )
                    .unwrap();
            }
            let state = state_of(&session, source_sap as u8).unwrap_or(AssociationState::Idle);
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            let (diagnostic, has_initiate) = match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => {
                    assert_eq!(a.result, AssociationResult::RejectedPermanent);
                    let diagnostic = match a.result_source_diagnostic {
                        AssociateSourceDiagnostic::ServiceUser(d) => d,
                        other => panic!("expected service-user diagnostic, got {other:?}"),
                    };
                    // Green Book 9.4.4.1: a rejected AA carries the server's
                    // xDLMS context (InitiateResponse) in user-information.
                    let has_initiate = a
                        .user_information
                        .and_then(|ui| InitiateResponse::get(&mut Reader::new(ui)).ok())
                        .is_some();
                    (diagnostic, has_initiate)
                }
                other => panic!("expected AARE, got {other:?}"),
            };
            drop(session);

            (state, diagnostic, has_initiate)
        }

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        // Public (no auth) + HLS mechanism → exact-match: not recognised, and the
        // reject carries the server's xDLMS context.
        let (state, diagnostic, has_initiate) = run(
            &mut server,
            Some(MechanismName::HighLevelSecurityEcdsa),
            true,
            client_sap::PUBLIC as u16,
        );
        assert_eq!(state, AssociationState::Idle);
        assert_eq!(
            diagnostic,
            AcseServiceUser::AuthenticationMechanismNameNotRecognised
        );
        assert!(has_initiate, "rejected AA must carry InitiateResponse");

        // Reader (LLS) without a mechanism → mechanism name required.
        let (state, diagnostic, _) = run(&mut server, None, false, client_sap::READER as u16);
        assert_eq!(state, AssociationState::Idle);
        assert_eq!(
            diagnostic,
            AcseServiceUser::AuthenticationMechanismNameRequired
        );

        // Configurator (HLS) names a mechanism but does not select authentication
        // (sender-acse-requirements bit 0 clear) → mechanism name required.
        let (state, diagnostic, _) = run(
            &mut server,
            Some(MechanismName::HighLevelSecurity),
            false,
            client_sap::CONFIGURATOR as u16,
        );
        assert_eq!(state, AssociationState::Idle);
        assert_eq!(
            diagnostic,
            AcseServiceUser::AuthenticationMechanismNameRequired
        );

        // Configurator is configured for GMAC (5): other HLS mechanism ids are not
        // recognised. The check is exact (no level coercion): mechanism 2 used to
        // pass the old level-only check.
        for wrong in [
            MechanismName::HighLevelSecurity,
            MechanismName::HighLevelSecuritySha256,
            MechanismName::HighLevelSecurityEcdsa,
        ] {
            let (state, diagnostic, has_initiate) = run(
                &mut server,
                Some(wrong),
                true,
                client_sap::CONFIGURATOR as u16,
            );
            assert_eq!(state, AssociationState::Idle);
            assert_eq!(
                diagnostic,
                AcseServiceUser::AuthenticationMechanismNameNotRecognised,
                "mechanism {wrong:?} must be rejected"
            );
            assert!(has_initiate, "rejected AA must carry InitiateResponse");
        }
    }

    /// An Association LN whose `authentication_mechanism_name` (attr 6) exists but
    /// cannot be resolved (a `Computed` descriptor instead of a codec) violates the
    /// catalog invariant. The mechanism gate must fail closed in release builds too:
    /// a permanent rejection instead of accepting the AA without validation
    /// (`debug_assert` in `with_capacity` only covers debug builds).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_rejects_aarq_with_unresolvable_authentication_mechanism() {
        use crate::{AttrKind, AttrSpec, ASSOC_LN_PUBLIC, ASSOC_LN_PUBLIC_OBIS};
        use cosempdu::acse::{
            AARQapdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult,
        };
        use cosempdu::apdu::{ImplicitTagged, InitiateRequest, InitiateResponse};
        use dlms1::ic::association_ln::ATTR_AUTHENTICATION_MECHANISM_NAME;
        use dlms1::ic::AttributeKey;
        use dlms1::obis::ObisCode;

        // The public association only; attr 6 is present (so the catalog guard in
        // `with_capacity` passes) but `Computed`, i.e. it yields no mechanism id.
        static OBJ_PAIRS: [(&dyn InterfaceClass, ObisCode); 1] = crate::objects![ASSOC_LN_PUBLIC];
        static OBJECTS: &[&dyn InterfaceClass] = &crate::merge_objects::<1>(&[], &OBJ_PAIRS);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(ASSOC_LN_PUBLIC_OBIS, ATTR_AUTHENTICATION_MECHANISM_NAME),
            access: crate::RO,
            kind: AttrKind::Computed,
        }];
        static ROM_ATTRS: [AttrDesc; 1] = crate::merge_attrs::<1>(&[], &OBJ_PAIRS, &[], &ATTRS);

        let mut server: LogicalDevice = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &[],
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);

        let req = InitiateRequest::new(CONF, 1200);
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&ui[..n]);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::PUBLIC as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "a rejected AA is answered with an AARE");
        assert!(state_of(&session, client_sap::PUBLIC).is_none());

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedPermanent);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::NoReasonGiven)
                );
                assert!(
                    a.user_information
                        .and_then(|ui| InitiateResponse::get(&mut Reader::new(ui)).ok())
                        .is_some(),
                    "a rejected AA must carry the server's xDLMS context"
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// AARQ with version-too-low → AARE(RejectedPermanent) + ConfirmedServiceError(initiate: dlms-version-too-low).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_rejects_dlms_version_too_low() {
        use crate::AssociationState;
        use cosempdu::acse::{
            AARQapdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult,
        };
        use cosempdu::apdu::{
            confirmed_service_error_tag, ConfirmedServiceError, ImplicitTagged, Initiate,
            InitiateRequest, SnServiceError,
        };

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);

        // AARQ APDU with proposed_dlms_version_number = 5 (< 6).
        let req = InitiateRequest {
            dedicated_key: None,
            response_allowed: true,
            proposed_dlms_version_number: 5,
            proposed_conformance: CONF,
            client_max_receive_pdu_size: 1200,
        };
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&ui[..n]);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        // received: client (src=16) → server (dst=1).
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }

        // Association NOT established (stays idle).
        assert!(state_of(&session, client_sap::PUBLIC).is_none());

        // Response: AARE (rejected-permanent) + ConfirmedServiceError(initiate: dlms-version-too-low).
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedPermanent);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::NoReasonGiven)
                );
                let ui = a.user_information.expect("AARE with user-information");
                let cse = ConfirmedServiceError::get(&mut Reader::new(ui)).unwrap();
                assert_eq!(cse.tag, confirmed_service_error_tag::INITIATE_ERROR);
                assert_eq!(
                    cse.service_error,
                    SnServiceError::Initiate(Initiate::DlmsVersionTooLow)
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }

        // The rejection leaves no association state behind: the session is clean
        // and usable, so a corrected AARQ on the same session is accepted.
        assert!(state_of(&session, client_sap::PUBLIC).is_none());
        let mut retry_ui = [0u8; 64];
        let n = InitiateRequest::new(CONF, 1200)
            .put(&mut ByteBuffer::new(&mut retry_ui))
            .unwrap();
        let mut retry = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        retry.user_information = Some(&retry_ui[..n]);
        let mut retry_apdu = [0u8; 256];
        let m = retry.put(&mut ByteBuffer::new(&mut retry_apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&retry_apdu[..m]);
        session.set_rx_len(m);
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated)
        );
        assert_ne!(assoc(&mut session, client_sap::PUBLIC).assoc_idx, u8::MAX);
    }

    /// AARQ with ciphering but without calling-AP-title → AARE(RejectedPermanent) +
    /// acse-service-provider: no-reason-given.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_rejects_ciphering_without_calling_ap_title() {
        use cosempdu::acse::{
            AARQapdu, AcseServiceProvider, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult,
        };
        use cosempdu::apdu::InitiateRequest;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);

        // AARQ with application-context = LogicalNameCiphering and NO calling-AP-title.
        let req = InitiateRequest::new(CONF, 1200);
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameCiphering);
        aarq.user_information = Some(&ui[..n]);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        // received: client (src=16) → server (dst=1).
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }

        // Association NOT established (stays idle).
        assert!(state_of(&session, client_sap::PUBLIC).is_none());

        // Response: AARE (rejected-permanent) + acse-service-provider: no-reason-given.
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedPermanent);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven)
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// HLS/ECDSA pass 1/2 (called directly: the default configurator now
    /// advertises GMAC mechanism 5, so an ECDSA AARQ is rejected by the exact
    /// mechanism check with `authentication-mechanism-name-not-recognised`).
    #[cfg(all(feature = "tcp", any(feature = "ecdsa_p256", feature = "ecdsa_p384")))]
    #[test]
    fn process_request_hls_handshake() {
        use crate::{AssociationState, Settings, TX_BUF, WPDU_HEADER_LEN};
        use cosempdu::acse::{
            AARQapdu, ACSEApdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult, AuthenticationValue, MechanismName,
        };
        use cosempdu::buffer::ArrayBuffer;
        use dlms1::ic::ClassId;

        // HLS state is per-server now, so no global test lock is needed here.
        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut hls = crate::HlsPool::<3>::new();
        let assoc_idx = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_CONFIGURATOR_OBIS,
            )
            .unwrap()
            .0 as u8;

        // Call pass 1/2 directly with a given certificate / CtoS and scratch state.
        // Returns the encoded APDU (a WPDU header is pre-filled so both the success
        // and the reject paths write at the same offset).
        fn run(
            server: &mut LogicalDevice,
            hls: &mut crate::HlsPool<3>,
            assoc_idx: u8,
            cert: Option<&[u8]>,
            ctos: Option<&[u8]>,
            busy: bool,
        ) -> (Option<usize>, AssociationState, std::vec::Vec<u8>) {
            if busy {
                // Occupy every HLS slot: the next start must be rejected-transient.
                for slot in hls.slots.iter_mut() {
                    *slot = Some(crate::HlsHandshake::empty_with(
                        cosempdu::acse::MechanismName::HighLevelSecurityEcdsa as u8,
                    ));
                }
            } else {
                for slot in hls.slots.iter_mut() {
                    *slot = None;
                }
            }
            let mut settings = Settings::configurator();
            settings.assoc_idx = assoc_idx;
            settings.state.set_authenticated(true);
            settings.app_context = ApplicationContextName::LogicalNameNoCiphering;

            let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
            aarq.sender_acse_requirements = true;
            aarq.mechanism_name = Some(MechanismName::HighLevelSecurityEcdsa);
            aarq.calling_ae_qualifier = cert;
            aarq.calling_authentication_value = ctos.map(AuthenticationValue::CharString);

            let mut tx = ArrayBuffer::<TX_BUF>::new();
            tx.write(&[0u8; WPDU_HEADER_LEN]).unwrap();
            let n = server.start_hls_handshake(
                &mut settings,
                &aarq,
                &mut tx,
                true,
                hls,
                Some(test_rng),
            );
            let state = settings.state.assoc();
            let raw = tx.extract()[WPDU_HEADER_LEN..].to_vec();
            (n, state, raw)
        }

        let cert = [0x11u8; 64];
        let ctos = [0xAAu8; 16];

        // 1) Valid pass 1 → AARE accepted + HLS (0x0E) + StoC, state = Associating.
        let (n, state, raw) = run(
            &mut server,
            &mut hls,
            assoc_idx,
            Some(&cert),
            Some(&ctos),
            false,
        );
        assert_eq!(state, AssociationState::Associating);
        let n = n.expect("an AARE is produced");
        match ACSEApdu::get(&mut Reader::new(&raw[..n])).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::Accepted);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::AuthenticationRequired)
                );
                match a.responding_authentication_value {
                    Some(AuthenticationValue::CharString(v)) => {
                        assert_eq!(v.len(), 16, "StoC length");
                        assert_ne!(v, &ctos[..], "StoC must differ from CtoS");
                    }
                    other => panic!("expected StoC, got {other:?}"),
                }
            }
            other => panic!("expected AARE, got {other:?}"),
        }

        // 2) Pass 1 without a certificate → rejected-permanent (calling-AE-qualifier-not-recognized).
        let (n, state, raw) = run(&mut server, &mut hls, assoc_idx, None, Some(&ctos), false);
        assert_eq!(state, AssociationState::Idle);
        let n = n.expect("a rejecting AARE is produced");
        match ACSEApdu::get(&mut Reader::new(&raw[..n])).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedPermanent);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceUser(
                        AcseServiceUser::CallingAeQualifierNotRecognized
                    )
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }

        // 3) All HLS slots occupied → rejected-transient.
        let (n, state, raw) = run(
            &mut server,
            &mut hls,
            assoc_idx,
            Some(&cert),
            Some(&ctos),
            true,
        );
        assert_eq!(state, AssociationState::Idle);
        let n = n.expect("a rejecting AARE is produced");
        match ACSEApdu::get(&mut Reader::new(&raw[..n])).unwrap() {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::RejectedTransient),
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// Unknown APDU tag (LN) → ExceptionResponse (service-unknown, operation-not-possible).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_handles_unknown_tag_ln() {
        use cosempdu::apdu::{ExceptionResponse, ImplicitTagged, ServiceError_, StateError};

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session: Session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));

        // Tag [2] context-specific primitive — not GetRequest/SetRequest/ACSE.
        session.rx_mut()[0] = 0x82;
        session.set_rx_len(1);

        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        let exc = ExceptionResponse::get(&mut Reader::new(apdu)).unwrap();
        assert_eq!(exc.state_error, StateError::ServiceUnknown);
        assert_eq!(exc.service_error, ServiceError_::OperationNotPossible);
    }

    /// A service absent from the negotiated conformance block is answered with the
    /// Table 89 exception-response ("Request not supported with negotiated
    /// conformance") — Green Book 9.4.6.1. Here: GET while `get` is not negotiated.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_rejects_get_outside_negotiated_conformance() {
        use crate::AssociationState;
        use cosempdu::apdu::{
            CosemAttributeDescriptor, ExceptionResponse, GetRequest, ImplicitTagged,
            InvokeIdAndPriority, ServiceError_, StateError,
        };
        use dlms1::ic::association_ln::ATTR_LOGICAL_NAME;
        use dlms1::ic::ClassId;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );
        // No service negotiated (`install` sets CONF; override with an empty set).
        crate::association_mut(&mut session.associations, client_sap::PUBLIC)
            .unwrap()
            .conformance = Conformance([0; 3]);

        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: crate::ASSOC_LN_BASE_OBIS.bytes,
            attribute_id: ATTR_LOGICAL_NAME,
        };
        let mut backing = [0u8; 32];
        let n = {
            let mut b = ByteBuffer::new(&mut backing);
            GetRequest::put_normal(
                InvokeIdAndPriority::from_bits(1, true, false),
                descriptor,
                None,
                &mut b,
            )
            .unwrap()
        };
        session.rx_mut()[..n].copy_from_slice(&backing[..n]);
        session.set_rx_len(n);

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "the exception-response is a real response");
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated),
            "the association survives a service outside the conformance"
        );
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        let exc = ExceptionResponse::get(&mut Reader::new(apdu)).unwrap();
        assert_eq!(exc.state_error, StateError::ServiceNotAllowed);
        assert_eq!(exc.service_error, ServiceError_::ServiceNotSupported);
    }

    /// A malformed xDLMS request is answered with an exception-response (Table 89)
    /// and the association survives: the next valid request is served normally.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_answers_malformed_get_and_keeps_association() {
        use crate::AssociationState;
        use cosempdu::apdu::{
            CosemAttributeDescriptor, ExceptionResponse, GetDataResult, GetRequest, GetResponse,
            GetResponseNormal, ImplicitTagged, InvokeIdAndPriority, ServiceError_, StateError,
        };
        use dlms1::ic::association_ln::ATTR_LOGICAL_NAME;
        use dlms1::ic::ClassId;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );

        // Get-Request truncated after the tag and the type count: no invoke-id.
        session.rx_mut()[..2].copy_from_slice(&[0xC0, 0x01]);
        session.set_rx_len(2);

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "the exception-response is a real response");
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated),
            "the association must survive a malformed request"
        );
        {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            let exc = ExceptionResponse::get(&mut Reader::new(apdu)).unwrap();
            assert_eq!(exc.state_error, StateError::ServiceUnknown);
            assert_eq!(exc.service_error, ServiceError_::OperationNotPossible);
        }

        // The session is still usable: `logical_name` of the base association.
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::AssociationLn.as_u16(),
            instance_id: crate::ASSOC_LN_BASE_OBIS.bytes,
            attribute_id: ATTR_LOGICAL_NAME,
        };
        let mut backing = [0u8; 32];
        let n = {
            let mut b = ByteBuffer::new(&mut backing);
            GetRequest::put_normal(
                InvokeIdAndPriority::from_bits(3, true, false),
                descriptor,
                None,
                &mut b,
            )
            .unwrap()
        };
        session.rx_mut()[..n].copy_from_slice(&backing[..n]);
        session.set_rx_len(n);
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match GetResponse::get(&mut Reader::new(apdu)).unwrap() {
            GetResponse::Normal(GetResponseNormal {
                result: GetDataResult::Data(d),
                ..
            }) => {
                let mut expected = [0u8; 8];
                expected[0] = 0x09; // octet-string
                expected[1] = 0x06;
                expected[2..].copy_from_slice(&crate::ASSOC_LN_BASE_OBIS.bytes);
                assert_eq!(d.as_bytes(), &expected[..]);
            }
            other => panic!("expected data, got {other:?}"),
        }
    }

    /// An APDU whose outer tag cannot even be parsed is "not well formed" (Table 89):
    /// answered with an exception-response; the association and connection survive.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_answers_unparsable_tag_and_keeps_association() {
        use crate::AssociationState;
        use cosempdu::apdu::{ExceptionResponse, ImplicitTagged, ServiceError_, StateError};

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );

        // Empty APDU: the outer tag cannot be read.
        session.set_rx_len(0);
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(
            send,
            "a malformed APDU is answered, not a connection teardown"
        );

        {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let exc =
                ExceptionResponse::get(&mut Reader::new(&tx[8..8 + apdu_len as usize])).unwrap();
            assert_eq!(exc.state_error, StateError::ServiceUnknown);
            assert_eq!(exc.service_error, ServiceError_::OperationNotPossible);
        }
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated),
            "the association must survive an unparsable APDU"
        );
    }

    /// A WPDU from another calling wPort on an established session is discarded:
    /// this session serves a single AA (AAs on one TCP connection are told apart by
    /// wPort, Green Book 10.3.6.2), and the connection must survive (7.4.2.5.2 —
    /// closing it would release every AA on it).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_discards_foreign_source_port() {
        use crate::client_sap;
        use crate::AssociationState;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        // Associated as the public client: src=server(1) → dst=client(0x10).
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 0x10));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );

        // A valid RLRQ.
        session.rx_mut()[..2].copy_from_slice(&[0x62, 0x00]);
        session.set_rx_len(2);

        // From the configurator wPort (0x30) — another AE: discarded, session intact.
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(!send, "a WPDU from another AE must not be answered");
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated)
        );

        // From the associated wPort (0x10): served (RLRE + release).
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::PUBLIC as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send);
        assert!(state_of(&session, client_sap::PUBLIC).is_none());
    }

    /// Two associations on one connection, told apart by the calling wPort (Green
    /// Book 10.3.6.2): both are served independently, releasing one keeps the other.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_serves_two_associations_on_one_connection() {
        use crate::AssociationState;
        use cosempdu::apdu::{CosemAttributeDescriptor, GetRequest, InvokeIdAndPriority};
        use dlms1::ic::ClassId;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 0x10));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );
        install(
            &mut session,
            client_sap::READER,
            AssociationState::Associated,
        );

        // Get-Request: `logical_name` (attr 1) of the LDN — readable by both levels.
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::Data.as_u16(),
            instance_id: crate::LDN_OBIS.bytes,
            attribute_id: 1,
        };
        let mut backing = [0u8; 32];
        let n = GetRequest::put_normal(
            InvokeIdAndPriority::from_bits(1, true, false),
            descriptor,
            None,
            &mut ByteBuffer::new(&mut backing),
        )
        .unwrap();

        // The same request is served for each AA, routed by its calling wPort.
        for sap in [client_sap::PUBLIC, client_sap::READER] {
            session.rx_mut()[..n].copy_from_slice(&backing[..n]);
            session.set_rx_len(n);
            let send = {
                let (associations, _, rx, tx) = session.parts();
                server
                    .process_request(
                        associations,
                        rx,
                        tx,
                        Wrapper::new(sap as u16, 1),
                        &mut Pools::<3, 3, 3>::new(),
                    )
                    .unwrap()
            };
            assert!(send, "the AA on wPort {sap:#04x} is served");
        }

        // Release the public AA only: the reader one keeps its slot.
        session.rx_mut()[..2].copy_from_slice(&[0x62, 0x00]);
        session.set_rx_len(2);
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::PUBLIC as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "the release is confirmed for the public AA");
        assert!(state_of(&session, client_sap::PUBLIC).is_none());
        assert_eq!(
            state_of(&session, client_sap::READER),
            Some(AssociationState::Associated)
        );
    }

    /// The association slot count is a const parameter of [`Session`]: a
    /// `Session<1>` carries exactly one AA (saving RAM on constrained targets).
    #[cfg(feature = "tcp")]
    #[test]
    fn session_slot_count_is_configurable() {
        use cosempdu::apdu::{CosemAttributeDescriptor, GetRequest, InvokeIdAndPriority};
        use dlms1::ic::ClassId;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session: Session<1> = connect_n::<1>(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, client_sap::PUBLIC as u16));

        // The one and only slot is taken by the public AA.
        let mut public = Settings::with_sap(client_sap::PUBLIC);
        public.state.set_assoc(AssociationState::Associated);
        assert!(crate::association_insert(&mut session.associations, public));

        // GET `logical_name` (attr 1) of the LDN — served for the single AA.
        let descriptor = CosemAttributeDescriptor {
            class_id: ClassId::Data.as_u16(),
            instance_id: crate::LDN_OBIS.bytes,
            attribute_id: 1,
        };
        let mut backing = [0u8; 32];
        let n = GetRequest::put_normal(
            InvokeIdAndPriority::from_bits(1, true, false),
            descriptor,
            None,
            &mut ByteBuffer::new(&mut backing),
        )
        .unwrap();
        session.rx_mut()[..n].copy_from_slice(&backing[..n]);
        session.set_rx_len(n);
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::PUBLIC as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "the only AA slot is served");

        // With the single slot occupied, a second client level does not fit.
        let reader = Settings::with_sap(client_sap::READER);
        assert!(!crate::association_insert(
            &mut session.associations,
            reader
        ));
    }

    /// With no free association slot, a valid AARQ is answered with AARE
    /// rejected-transient and is **not** stored (no silent success-then-forget).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_rejects_aarq_when_no_slot() {
        use cosempdu::acse::{
            AARQapdu, ACSEApdu, AcseServiceProvider, ApplicationContextName,
            AssociateSourceDiagnostic, AssociationResult,
        };
        use cosempdu::apdu::InitiateRequest;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session: Session<1> = connect_n::<1>(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, client_sap::READER as u16));

        // The only slot is taken by the public AA.
        let mut public = Settings::with_sap(client_sap::PUBLIC);
        public.state.set_assoc(AssociationState::Associated);
        assert!(crate::association_insert(&mut session.associations, public));

        // A valid reader AARQ: there is no room for another AA.
        let req = InitiateRequest::new(CONF, 1200);
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&ui[..n]);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::READER as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "a rejected AARQ is still answered");

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        match ACSEApdu::get(&mut Reader::new(&tx[8..8 + apdu_len as usize])).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedTransient);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven)
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }

        // Nothing was stored; the existing AA is untouched.
        assert!(crate::association(&session.associations, client_sap::READER).is_none());
        assert_eq!(
            crate::association(&session.associations, client_sap::PUBLIC)
                .map(|settings| settings.state.assoc()),
            Some(AssociationState::Associated)
        );
    }

    /// A WPDU addressed to another wPort is discarded by the wrapper sublayer
    /// (Green Book 7.3.3.5): no response, no teardown, the session goes on.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_discards_wrong_wport() {
        use crate::client_sap;
        use crate::AssociationState;
        use cosempdu::acse::{AARQapdu, ApplicationContextName};
        use cosempdu::apdu::InitiateRequest;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);

        // A valid AARQ (public association) addressed to wPort 1 in the second half.
        let req = InitiateRequest::new(CONF, 1200);
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.user_information = Some(&ui[..n]);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        // Addressed to wPort 2 — not ours: dropped, nothing changes.
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 2),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(!send, "a WPDU for another wPort must not be answered");
        assert!(state_of(&session, client_sap::PUBLIC).is_none());

        // The same APDU addressed to wPort 1 is served: the session is intact.
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send);
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated)
        );
    }

    /// Only wrapper version 1 is known: for any other version the header layout
    /// (including the length field) is unknown, so the codec rejects the header and
    /// the channel closes the connection — there is nothing to resynchronise to.
    #[cfg(feature = "tcp")]
    #[test]
    fn wrapper_get_rejects_unsupported_version() {
        // version = 2, src = client(16), dst = our wPort(1), length = 10.
        let mut header = [0u8; 8];
        header[0..6].copy_from_slice(&[0x00, 0x02, 0x00, 0x10, 0x00, 0x01]);
        header[6..8].copy_from_slice(&10u16.to_be_bytes());
        assert!(Wrapper::get(&mut Reader::new(&header)).is_err());

        // Version 1 is decoded as usual.
        header[0..2].copy_from_slice(&1u16.to_be_bytes());
        let (decoded, apdu_len) = Wrapper::get(&mut Reader::new(&header)).unwrap();
        assert_eq!(
            (decoded.source_port(), decoded.destination_port(), apdu_len),
            (0x10, 1, 10)
        );
    }

    /// LLS (LowLevelSecurity): the password from calling-authentication-value is compared with
    /// the association `secret` (attr 7); correct password → accepted, wrong → rejected.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_lls_secret() {
        use crate::{AssociationState, Session};
        use cosempdu::acse::{
            AARQapdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult, AuthenticationValue, MechanismName,
        };
        use cosempdu::apdu::InitiateRequest;
        use dlms1::common_data_types::OctetString;

        // Association secrets (Persistent slots 2/3 of the default registry).
        static mut SECRET_READER: OctetString<16> = OctetString::new(b"ABCDEFGH");
        static mut SECRET_CONFIGURATOR: OctetString<16> = OctetString::new(b"ABCDEFGH");
        static mut LLS_MUT: [Option<&'static mut dyn Codec>; 4] = [None, None, None, None];

        unsafe {
            LLS_MUT[2] = Some(&mut *core::ptr::addr_of_mut!(SECRET_READER));
            LLS_MUT[3] = Some(&mut *core::ptr::addr_of_mut!(SECRET_CONFIGURATOR));
        }

        fn put_aarq(session: &mut Session, password: Option<&[u8]>) {
            let req = InitiateRequest::new(CONF, 1200);
            let mut ui = [0u8; 64];
            let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
            let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
            aarq.sender_acse_requirements = true;
            aarq.mechanism_name = Some(MechanismName::LowLevelSecurity);
            aarq.calling_authentication_value = password.map(AuthenticationValue::CharString);
            aarq.user_information = Some(&ui[..n]);
            let mut apdu = [0u8; 256];
            let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
            session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
            session.set_rx_len(m);
        }

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(LLS_MUT) },
            SERVER_SAP,
        );

        // 1) Correct password → accepted, state = Associated.
        //    LLS belongs to the reader association (SAP 0x20).
        let mut session = connect(&server);
        put_aarq(&mut session, Some(b"ABCDEFGH"));
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(0x20, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }
        assert_eq!(
            state_of(&session, client_sap::READER),
            Some(AssociationState::Associated)
        );
        {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
                other => panic!("expected AARE, got {other:?}"),
            }
        }
        session.clear_rx();

        // 2) Wrong password → rejected-permanent + authentication-failure, state = Idle.
        let mut session2 = connect(&server);
        put_aarq(&mut session2, Some(b"WRONG"));
        {
            let (associations, _, rx, tx) = session2.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(0x20, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }
        assert!(state_of(&session2, client_sap::READER).is_none());
        {
            let tx = session2.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => {
                    assert_eq!(a.result, AssociationResult::RejectedPermanent);
                    assert_eq!(
                        a.result_source_diagnostic,
                        AssociateSourceDiagnostic::ServiceUser(
                            AcseServiceUser::AuthenticationFailure
                        )
                    );
                }
                other => panic!("expected AARE, got {other:?}"),
            }
        }
    }

    /// `security_suite()` is resolved via `security_setup_reference` (attr 9)
    /// configurator → Security setup (class_id 64) → `security_suite` (attr 3).
    /// LLS associations (reader) have no reference → `None` (fallback AesGcm128).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_resolves_security_suite() {
        use dlms1::ic::{ClassId, SecuritySuite};

        let server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );

        // Configurator references the Security setup → AesGcm128 (enum 0).
        let (idx, _) = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_CONFIGURATOR_OBIS,
            )
            .unwrap();
        assert_eq!(
            server.security_suite(idx as u8),
            Some(SecuritySuite::AesGcm128)
        );

        // Reader (LLS) has no reference → None.
        let (idx, _) = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_READER_OBIS,
            )
            .unwrap();
        assert_eq!(server.security_suite(idx as u8), None);
    }

    /// Get-Request without an established association → "Association is not established"
    /// (LN: exception-response service-not-allowed / operation-not-possible).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_rejects_get_without_association_ln() {
        use cosempdu::apdu::{ExceptionResponse, ImplicitTagged, ServiceError_, StateError};

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session: Session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        // state = Idle — no association established.

        session.rx_mut()[0] = 0xC0; // Get-Request [192]
        session.set_rx_len(1);

        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        let exc = ExceptionResponse::get(&mut Reader::new(apdu)).unwrap();
        assert_eq!(exc.state_error, StateError::ServiceNotAllowed);
        assert_eq!(exc.service_error, ServiceError_::OperationNotPossible);
    }

    /// Set-Request::Normal → the value is applied to the attribute; the response is null-data.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_handles_set() {
        use crate::{Access, AssociationState, AttrDesc, AttrKind, AttrSpec};
        use cosempdu::apdu::{
            CosemAttributeDescriptor, DataAccessResult, ImplicitTagged, InvokeIdAndPriority,
            SetRequest, SetResponse, SetResponseNormal,
        };
        use dlms1::common_data_types::DoubleLongUnsigned;
        use dlms1::ic::{AttributeAccessMode, AttributeKey, Register};
        use dlms1::obis::ObisCode;

        static REG_OBJ: Register = Register::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL);
        static OBJ_PAIRS: [(&dyn InterfaceClass, ObisCode); 1] = crate::objects![REG_OBJ];
        static OBJECTS: &[&dyn InterfaceClass] = &crate::merge_objects::<1>(&[], &OBJ_PAIRS);

        static mut REGISTER: DoubleLongUnsigned = DoubleLongUnsigned(0);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(REG_OBJ.obis, 2),
            access: Access::new(
                AttributeAccessMode::ReadOnly,
                AttributeAccessMode::NoAccess,
                AttributeAccessMode::WriteOnly,
            ),
            kind: AttrKind::Persistent(0),
        }];
        static ROM_ATTRS: [AttrDesc; 1] = crate::merge_attrs::<1>(&[], &OBJ_PAIRS, &[], &ATTRS);
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];

        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(REGISTER));
        }
        let mut server: LogicalDevice = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &[],
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::CONFIGURATOR,
            AssociationState::Associated,
        );

        // Set-Request::Normal: value = DoubleLongUnsigned(7).
        let invoke = InvokeIdAndPriority::from_bits(2, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: REG_OBJ.class_id().as_u16(),
            instance_id: REG_OBJ.obis().bytes,
            attribute_id: 2,
        };
        let value = DoubleLongUnsigned(7);
        let mut backing = [0u8; 128];
        let apdu_n = {
            let mut b = ByteBuffer::new(&mut backing);
            SetRequest::put_normal(invoke, descriptor, None, &value, &mut b).unwrap()
        };
        session.rx_mut()[..apdu_n].copy_from_slice(&backing[..apdu_n]);
        session.set_rx_len(apdu_n);

        // Process: return true (continue); the attribute is updated.
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    // The frame must come from the association's own wPort.
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }
        assert_eq!(unsafe { REGISTER.0 }, 7);

        // Response: SetResponse::Normal (success).
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match SetResponse::get(&mut Reader::new(apdu)).unwrap() {
            SetResponse::Normal(SetResponseNormal {
                invoke,
                result: DataAccessResult::Success,
            }) => {
                assert_eq!(invoke.invoke_id(), 2);
            }
            other => panic!("expected SetResponse::Normal with success, got {other:?}"),
        }
    }

    /// A SET of an attribute that is being read with `get-response-with-datablock`
    /// is rejected as `temporary-failure`; the value and the transfer state are kept
    /// (the transfer would otherwise see a value change between blocks). The guard
    /// is device-wide: a SET from another association is rejected too.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_set_blocked_during_block_transfer() {
        use crate::{Access, AssociationState, AttrDesc, AttrKind, AttrSpec, GetBlock};
        use cosempdu::apdu::{
            CosemAttributeDescriptor, DataAccessResult, ImplicitTagged, InvokeIdAndPriority,
            SetRequest, SetResponse, SetResponseNormal,
        };
        use dlms1::common_data_types::DoubleLongUnsigned;
        use dlms1::ic::{AttributeAccessMode, AttributeKey, Register};
        use dlms1::obis::ObisCode;

        static REG_OBJ: Register = Register::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL);
        static OBJ_PAIRS: [(&dyn InterfaceClass, ObisCode); 1] = crate::objects![REG_OBJ];
        static OBJECTS: &[&dyn InterfaceClass] = &crate::merge_objects::<1>(&[], &OBJ_PAIRS);
        static mut REGISTER: DoubleLongUnsigned = DoubleLongUnsigned(1);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(REG_OBJ.obis, 2),
            access: Access::new(
                AttributeAccessMode::ReadOnly,
                AttributeAccessMode::NoAccess,
                AttributeAccessMode::WriteOnly,
            ),
            kind: AttrKind::Persistent(0),
        }];
        static ROM_ATTRS: [AttrDesc; 1] = crate::merge_attrs::<1>(&[], &OBJ_PAIRS, &[], &ATTRS);
        static mut MUT: [Option<&'static mut dyn Codec>; 1] = [None];

        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(REGISTER));
        }
        let mut server: LogicalDevice = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &[],
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::CONFIGURATOR,
            AssociationState::Associated,
        );

        let descriptor = CosemAttributeDescriptor {
            class_id: REG_OBJ.class_id().as_u16(),
            instance_id: REG_OBJ.obis().bytes,
            attribute_id: 2,
        };
        // Simulate an in-progress block transfer on exactly this attribute.
        let mut pools = Pools::<3, 3, 3>::new();
        let slot = crate::pool_alloc(
            &mut pools.blocks.slots,
            GetBlock {
                descriptor,
                block_number: 0,
            },
        )
        .unwrap();
        assoc(&mut session, client_sap::CONFIGURATOR).block_slot = slot;

        let invoke = InvokeIdAndPriority::from_bits(5, true, false);
        let value = DoubleLongUnsigned(7);
        let mut backing = [0u8; 128];
        let apdu_n = {
            let mut b = ByteBuffer::new(&mut backing);
            SetRequest::put_normal(invoke, descriptor, None, &value, &mut b).unwrap()
        };
        session.rx_mut()[..apdu_n].copy_from_slice(&backing[..apdu_n]);
        session.set_rx_len(apdu_n);
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut pools,
                )
                .unwrap();
        }

        // The value is unchanged and the block transfer is still in progress.
        assert_eq!(unsafe { REGISTER.0 }, 1, "the SET must not be applied");
        assert_eq!(
            pools.blocks.slots[slot as usize].map(|b| b.block_number),
            Some(0),
            "the transfer state must be preserved"
        );

        // Response: SetResponse::Normal(temporary-failure).
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        match SetResponse::get(&mut Reader::new(&tx[8..8 + apdu_len as usize])).unwrap() {
            SetResponse::Normal(SetResponseNormal {
                result: DataAccessResult::TemporaryFailure,
                ..
            }) => {}
            other => panic!("expected temporary-failure, got {other:?}"),
        }

        // Device-wide guard: the transfer belongs to another AA (reader); the
        // configurator's own `block_slot` is free, yet the SET of the same
        // attribute must still be rejected.
        assoc(&mut session, client_sap::CONFIGURATOR).block_slot = crate::NO_SLOT;
        install(
            &mut session,
            client_sap::READER,
            AssociationState::Associated,
        );
        assoc(&mut session, client_sap::READER).block_slot = slot;
        session.rx_mut()[..apdu_n].copy_from_slice(&backing[..apdu_n]);
        session.set_rx_len(apdu_n);
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut pools,
                )
                .unwrap();
        }
        assert_eq!(unsafe { REGISTER.0 }, 1, "the SET must not be applied");
        assert_eq!(
            pools.blocks.slots[slot as usize].map(|b| b.block_number),
            Some(0),
            "the transfer state must be preserved"
        );
        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        match SetResponse::get(&mut Reader::new(&tx[8..8 + apdu_len as usize])).unwrap() {
            SetResponse::Normal(SetResponseNormal {
                result: DataAccessResult::TemporaryFailure,
                ..
            }) => {}
            other => panic!("expected temporary-failure, got {other:?}"),
        }
    }

    /// Set-Request on a read-only attribute → SetResponse::Normal with ReadWriteDenied (does not abort).
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_handles_set_readonly() {
        use crate::{Access, AssociationState, AttrDesc, AttrKind, AttrSpec};
        use cosempdu::apdu::{
            CosemAttributeDescriptor, DataAccessResult, ImplicitTagged, InvokeIdAndPriority,
            SetRequest, SetResponse, SetResponseNormal,
        };
        use dlms1::common_data_types::DoubleLongUnsigned;
        use dlms1::ic::{AttributeAccessMode, AttributeKey, Register};
        use dlms1::obis::ObisCode;

        static REG_OBJ: Register = Register::new(ObisCode::ACTIVE_ENERGY_IMPORT_TOTAL);
        static OBJ_PAIRS: [(&dyn InterfaceClass, ObisCode); 1] = crate::objects![REG_OBJ];
        static OBJECTS: &[&dyn InterfaceClass] = &crate::merge_objects::<1>(&[], &OBJ_PAIRS);

        static REGISTER: DoubleLongUnsigned = DoubleLongUnsigned(0);
        static ATTRS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(REG_OBJ.obis, 2),
            access: Access::new(
                AttributeAccessMode::ReadOnly,
                AttributeAccessMode::NoAccess,
                AttributeAccessMode::WriteOnly,
            ),
            kind: AttrKind::Static(&REGISTER),
        }];
        static ROM_ATTRS: [AttrDesc; 1] = crate::merge_attrs::<1>(&[], &OBJ_PAIRS, &[], &ATTRS);
        static ROM_CODECS: [&dyn Codec; 1] = crate::merge_codecs::<1>(&[], &ATTRS);

        let mut server: LogicalDevice = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &ROM_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::CONFIGURATOR,
            AssociationState::Associated,
        );

        // Set-Request::Normal: value = DoubleLongUnsigned(7).
        let invoke = InvokeIdAndPriority::from_bits(2, true, false);
        let descriptor = CosemAttributeDescriptor {
            class_id: REG_OBJ.class_id().as_u16(),
            instance_id: REG_OBJ.obis().bytes,
            attribute_id: 2,
        };
        let value = DoubleLongUnsigned(7);
        let mut backing = [0u8; 128];
        let apdu_n = {
            let mut b = ByteBuffer::new(&mut backing);
            SetRequest::put_normal(invoke, descriptor, None, &value, &mut b).unwrap()
        };
        session.rx_mut()[..apdu_n].copy_from_slice(&backing[..apdu_n]);
        session.set_rx_len(apdu_n);

        // Process: do not abort (true); the response is ReadWriteDenied.
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    // The frame must come from the association's own wPort.
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap();
        }

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match SetResponse::get(&mut Reader::new(apdu)).unwrap() {
            SetResponse::Normal(SetResponseNormal {
                invoke,
                result: DataAccessResult::ReadWriteDenied,
            }) => {
                assert_eq!(invoke.invoke_id(), 2);
            }
            other => panic!("expected SetResponse::Normal with ReadWriteDenied, got {other:?}"),
        }
    }

    /// `change_HLS_secret` (Association LN method 2): the current association
    /// changes its own secret through ACTION; the `secret` attribute stays
    /// read-only for SET.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_handles_change_secret_action() {
        use crate::{AssociationState, Session, Settings};
        use cosempdu::apdu::{
            ActionRequest, ActionResponse, ActionResponseNormal, ActionResult,
            CosemAttributeDescriptor, CosemMethodDescriptor, DataAccessResult, ImplicitTagged,
            InvokeIdAndPriority,
        };
        use dlms1::common_data_types::OctetString;
        use dlms1::ic::association_ln::{ATTR_SECRET, METHOD_CHANGE_HLS_SECRET};
        use dlms1::ic::{AttributeKey, ClassId};
        use dlms1::obis::ObisCode;

        static mut SECRETS: [Option<&'static mut dyn Codec>; 4] = [None, None, None, None];
        static mut S_READER: OctetString<16> = OctetString::new(b"ABCDEFGH");
        static mut S_CONFIG: OctetString<16> = OctetString::new(b"ABCDEFGH");
        unsafe {
            SECRETS[2] = Some(&mut *core::ptr::addr_of_mut!(S_READER));
            SECRETS[3] = Some(&mut *core::ptr::addr_of_mut!(S_CONFIG));
        }

        static METHODS: [crate::MethodDesc; crate::METHOD_COUNT] =
            crate::merge_methods::<{ crate::METHOD_COUNT }>(
                &[],
                crate::OBJECTS,
                &[],
                crate::METHODS,
            );

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &METHODS,
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(SECRETS) },
            SERVER_SAP,
        );
        let reader_idx = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_READER_OBIS,
            )
            .unwrap()
            .0 as u8;
        let configurator_idx = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_CONFIGURATOR_OBIS,
            )
            .unwrap()
            .0 as u8;

        fn put_action(session: &mut Session, obis: ObisCode, params: Option<&dyn Codec>) {
            let mut backing = [0u8; 128];
            let n = ActionRequest::put_normal(
                InvokeIdAndPriority::from_bits(1, true, false),
                CosemMethodDescriptor {
                    class_id: ClassId::AssociationLn.as_u16(),
                    instance_id: obis.bytes,
                    method_id: METHOD_CHANGE_HLS_SECRET,
                },
                params,
                &mut ByteBuffer::new(&mut backing),
            )
            .unwrap();
            session.rx_mut()[..n].copy_from_slice(&backing[..n]);
            session.set_rx_len(n);
        }

        /// Already A-XDR encoded invocation parameters (wire-level framing cases).
        struct Raw<'a>(&'a [u8]);

        impl Codec for Raw<'_> {
            fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
                for b in self.0 {
                    buf.put_u8(*b)?;
                }
                Ok(self.0.len())
            }

            fn assign(&mut self, _: &cosempdu::data::Data<'_>) -> cosempdu::Result<()> {
                Err(cosempdu::Error::Message("test-only encode parameters"))
            }
        }

        fn response_result(session: &Session) -> ActionResult {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ActionResponse::get(&mut Reader::new(apdu)).unwrap() {
                ActionResponse::Normal(ActionResponseNormal {
                    single_response, ..
                }) => single_response.result,
                other => panic!("expected ActionResponse::Normal, got {other:?}"),
            }
        }

        /// Feed one ACTION request (from the `source_sap` wPort) through
        /// `process_request`, return its result.
        fn exchange(
            server: &mut LogicalDevice,
            session: &mut Session,
            source_sap: u8,
            obis: ObisCode,
            params: Option<&dyn Codec>,
        ) -> ActionResult {
            put_action(session, obis, params);
            {
                let (associations, _, rx, tx) = session.parts();
                server
                    .process_request(
                        associations,
                        rx,
                        tx,
                        Wrapper::new(u16::from(source_sap), 1),
                        &mut Pools::<3, 3, 3>::new(),
                    )
                    .unwrap();
            }
            response_result(session)
        }

        /// Current reader `secret` value (A-XDR, tag included).
        fn secret_bytes(server: &LogicalDevice, settings: &Settings, out: &mut [u8; 32]) -> usize {
            let key = AttributeKey::new(crate::ASSOC_LN_READER_OBIS, ATTR_SECRET);
            server
                .lookup_value(
                    CosemAttributeDescriptor {
                        class_id: ClassId::AssociationLn.as_u16(),
                        instance_id: key.obis.bytes,
                        attribute_id: key.attribute_id,
                    },
                    settings,
                )
                .unwrap()
                .put(&mut ByteBuffer::new(out))
                .unwrap()
        }

        // 1) The authenticated reader changes its own secret.
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 0x20));
        install(
            &mut session,
            client_sap::READER,
            AssociationState::Associated,
        );
        assoc(&mut session, client_sap::READER).assoc_idx = reader_idx;
        assoc(&mut session, client_sap::READER)
            .state
            .set_authenticated(true);
        assert_eq!(
            exchange(
                &mut server,
                &mut session,
                client_sap::READER,
                crate::ASSOC_LN_READER_OBIS,
                Some(&OctetString::<16>::new(b"NEWSECRET")),
            ),
            ActionResult::Success
        );

        // The new value is stored and readable by the owner; SET is still denied.
        let key = AttributeKey::new(crate::ASSOC_LN_READER_OBIS, ATTR_SECRET);
        let mut backing = [0u8; 32];
        let n = server
            .lookup_value(
                CosemAttributeDescriptor {
                    class_id: ClassId::AssociationLn.as_u16(),
                    instance_id: key.obis.bytes,
                    attribute_id: key.attribute_id,
                },
                assoc(&mut session, client_sap::READER),
            )
            .unwrap()
            .put(&mut ByteBuffer::new(&mut backing))
            .unwrap();
        assert_eq!(&backing[..n], b"\x09\x09NEWSECRET");
        assert!(matches!(
            server.stream_set(
                ClassId::AssociationLn,
                key,
                assoc(&mut session, client_sap::READER)
            ),
            Err(DataAccessResult::ScopeOfAccessViolated)
        ));

        // 2) An unauthenticated reader cannot change the secret.
        assoc(&mut session, client_sap::READER)
            .state
            .set_authenticated(false);
        assert_eq!(
            exchange(
                &mut server,
                &mut session,
                client_sap::READER,
                crate::ASSOC_LN_READER_OBIS,
                Some(&OctetString::<16>::new(b"ANOTHER1")),
            ),
            ActionResult::ScopeOfAccessViolated
        );

        // 3) A foreign association (configurator) cannot change the reader's secret.
        install(
            &mut session,
            client_sap::CONFIGURATOR,
            AssociationState::Associated,
        );
        assoc(&mut session, client_sap::CONFIGURATOR).assoc_idx = configurator_idx;
        assoc(&mut session, client_sap::CONFIGURATOR)
            .state
            .set_authenticated(true);
        assert_eq!(
            exchange(
                &mut server,
                &mut session,
                client_sap::CONFIGURATOR,
                crate::ASSOC_LN_READER_OBIS,
                Some(&OctetString::<16>::new(b"ANOTHER1")),
            ),
            ActionResult::ScopeOfAccessViolated
        );

        // 4) `structure { octet-string }` parameters are accepted too.
        assoc(&mut session, client_sap::READER)
            .state
            .set_authenticated(true);
        assert_eq!(
            exchange(
                &mut server,
                &mut session,
                client_sap::READER,
                crate::ASSOC_LN_READER_OBIS,
                Some(&Raw(&[
                    0x02, 0x01, 0x09, 0x08, b'S', b'T', b'R', b'U', b'C', b'T', b'0', b'1',
                ])),
            ),
            ActionResult::Success
        );
        let mut secret = [0u8; 32];
        let n = secret_bytes(
            &server,
            crate::association(&session.associations, client_sap::READER).unwrap(),
            &mut secret,
        );
        assert_eq!(&secret[..n], b"\x09\x08STRUCT01");

        // 5) A `structure` with two elements is `type-unmatched`.
        assert_eq!(
            exchange(
                &mut server,
                &mut session,
                client_sap::READER,
                crate::ASSOC_LN_READER_OBIS,
                Some(&Raw(&[0x02, 0x02, 0x09, 0x01, b'A', 0x09, 0x01, b'B'])),
            ),
            ActionResult::TypeUnmatched
        );

        // 6) No invocation parameters at all → `type-unmatched`.
        assert_eq!(
            exchange(
                &mut server,
                &mut session,
                client_sap::READER,
                crate::ASSOC_LN_READER_OBIS,
                None,
            ),
            ActionResult::TypeUnmatched
        );

        // Neither rejected call (5, 6) changed the secret.
        let mut secret = [0u8; 32];
        let n = secret_bytes(
            &server,
            crate::association(&session.associations, client_sap::READER).unwrap(),
            &mut secret,
        );
        assert_eq!(&secret[..n], b"\x09\x08STRUCT01");
    }

    /// Wrapper sublayer (Green Book 7.3.3.5): a WPDU addressed to another wPort
    /// is discarded at the channel boundary — no response, no teardown, and the
    /// APDU is never parsed.
    #[cfg(feature = "tcp")]
    #[test]
    fn handle_request_discards_foreign_wport() {
        /// One-frame channel: hands out the prepared WPDU, counts writes.
        struct FakeChannel {
            frame: Option<(Wrapper, usize)>,
            apdu: &'static [u8],
            writes: usize,
        }

        impl crate::Channel for FakeChannel {
            type Frame = Wrapper;

            async fn read(
                &mut self,
                buf: &mut [u8],
            ) -> Result<(Wrapper, usize), cosempdu::error::Error> {
                let frame = self.frame.take().expect("only one frame is prepared");
                buf[..self.apdu.len()].copy_from_slice(self.apdu);
                Ok(frame)
            }

            async fn write(&mut self, _data: &[u8]) -> Result<(), cosempdu::error::Error> {
                self.writes += 1;
                Ok(())
            }
        }

        /// WPDU header as received by the server: `client` → `server` wPort.
        fn header(client: u16, server: u16, apdu_len: u16) -> (Wrapper, usize) {
            let mut bytes = [0u8; 8];
            bytes[0..2].copy_from_slice(&crate::WRAPPER_VERSION.to_be_bytes());
            bytes[2..4].copy_from_slice(&client.to_be_bytes());
            bytes[4..6].copy_from_slice(&server.to_be_bytes());
            bytes[6..8].copy_from_slice(&apdu_len.to_be_bytes());
            let (frame, len) = Wrapper::get(&mut Reader::new(&bytes)).unwrap();
            (frame, len as usize)
        }

        /// Poll a future once: the fake channel never waits for I/O.
        fn run<F: core::future::Future>(fut: F) -> F::Output {
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            let mut fut = core::pin::pin!(fut);
            match fut.as_mut().poll(&mut cx) {
                core::task::Poll::Ready(value) => value,
                core::task::Poll::Pending => panic!("the fake channel must not block"),
            }
        }

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        let mut pools = Pools::<3, 3, 3>::new();

        // Empty APDU addressed to a foreign wPort: dropped before `process_request`
        // (proved by `writes == 0`; the control below shows it would be answered).
        let mut channel = FakeChannel {
            frame: Some(header(0x10, 2, 0)),
            apdu: &[],
            writes: 0,
        };
        assert!(run(server.handle_request(&mut session, &mut channel, &mut pools)).is_ok());
        assert_eq!(channel.writes, 0, "a foreign WPDU gets no response");
        assert_eq!(session.rx_len(), 0, "the frame is discarded from rx");

        // Control: the same WPDU addressed to our wPort reaches the dispatcher,
        // which answers the unparsable APDU with an exception-response (Table 89).
        let mut channel = FakeChannel {
            frame: Some(header(0x10, 1, 0)),
            apdu: &[],
            writes: 0,
        };
        assert!(run(server.handle_request(&mut session, &mut channel, &mut pools)).is_ok());
        assert_eq!(channel.writes, 1, "a malformed APDU is answered");
    }

    /// Security setup `security_activate`: protection can only be strengthened;
    /// reserved bits are rejected; the new policy applies on success.
    #[cfg(feature = "hls-gmac")]
    #[test]
    fn process_request_handles_security_activate() {
        use crate::GetValue;
        use cosempdu::apdu::{ActionResult, CosemAttributeDescriptor, CosemMethodDescriptor};
        use dlms1::ic::security_setup::{
            security_policy as bits, ATTR_SECURITY_POLICY, METHOD_SECURITY_ACTIVATE,
        };
        use dlms1::ic::ClassId;
        use dlms1::Enum;

        static METHODS: [crate::MethodDesc; crate::METHOD_COUNT] =
            crate::merge_methods::<{ crate::METHOD_COUNT }>(
                &[],
                crate::OBJECTS,
                &[],
                crate::METHODS,
            );
        static mut POLICY: Enum = Enum(0);
        static mut MUT: [Option<&'static mut dyn Codec>; 2] = [None, None];
        unsafe {
            MUT[1] = Some(&mut *core::ptr::addr_of_mut!(POLICY));
        }

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &METHODS,
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new();

        let assoc_idx = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_CONFIGURATOR_OBIS,
            )
            .unwrap()
            .0 as u8;
        let mut settings = Settings::configurator();
        settings.assoc_idx = assoc_idx;
        settings.state.set_authenticated(true);

        let method = CosemMethodDescriptor {
            class_id: ClassId::SecuritySetup.as_u16(),
            instance_id: crate::SECURITY_SETUP_OBIS.bytes,
            method_id: METHOD_SECURITY_ACTIVATE,
        };
        let policy_attr = CosemAttributeDescriptor {
            class_id: ClassId::SecuritySetup.as_u16(),
            instance_id: crate::SECURITY_SETUP_OBIS.bytes,
            attribute_id: ATTR_SECURITY_POLICY,
        };
        let policy = |server: &LogicalDevice| -> u8 {
            match server.lookup_value(policy_attr, &Settings::configurator()) {
                Ok(GetValue::Codec(codec)) => codec.enum_value().unwrap(),
                _ => panic!("security_policy unavailable"),
            }
        };

        // 0 -> authenticated request (bit 2).
        let bytes = [0x16u8, bits::AUTHENTICATED_REQUEST];
        assert_eq!(
            server.handle_action(&mut settings, method, Some(Reader::new(&bytes)), &mut pools),
            Ok(None)
        );
        assert_eq!(policy(&server), bits::AUTHENTICATED_REQUEST);

        // Add encryption (bit 3): still strengthening -> success.
        let bytes = [
            0x16u8,
            bits::AUTHENTICATED_REQUEST | bits::ENCRYPTED_REQUEST,
        ];
        assert_eq!(
            server.handle_action(&mut settings, method, Some(Reader::new(&bytes)), &mut pools),
            Ok(None)
        );
        assert_eq!(
            policy(&server),
            bits::AUTHENTICATED_REQUEST | bits::ENCRYPTED_REQUEST
        );

        // Dropping a protection is not allowed -> read-write-denied.
        let bytes = [0x16u8, bits::AUTHENTICATED_REQUEST];
        assert_eq!(
            server.handle_action(&mut settings, method, Some(Reader::new(&bytes)), &mut pools),
            Err(ActionResult::ReadWriteDenied)
        );
        assert_eq!(
            policy(&server),
            bits::AUTHENTICATED_REQUEST | bits::ENCRYPTED_REQUEST
        );

        // Reserved bit 0 must be 0 -> type-unmatched.
        let bytes = [0x16u8, 0x01];
        assert_eq!(
            server.handle_action(&mut settings, method, Some(Reader::new(&bytes)), &mut pools),
            Err(ActionResult::TypeUnmatched)
        );

        // Wrong value tag -> type-unmatched.
        let bytes = [0x11u8, 0x04];
        assert_eq!(
            server.handle_action(&mut settings, method, Some(Reader::new(&bytes)), &mut pools),
            Err(ActionResult::TypeUnmatched)
        );

        // Policy now requires authenticated+encrypted requests: an InitiateRequest
        // with authentication only is rejected, authentication+encryption is fine.
        assert!(server
            .check_initiate_protection(&settings, Some(0x10), false)
            .is_some());
        assert!(server
            .check_initiate_protection(&settings, Some(0x30), false)
            .is_none());

        // Add the digital-signature requirement: signing is not implemented, so
        // the InitiateRequest fails closed regardless of A/E.
        let bytes = [
            0x16u8,
            bits::AUTHENTICATED_REQUEST | bits::ENCRYPTED_REQUEST | bits::DIGITALLY_SIGNED_REQUEST,
        ];
        assert_eq!(
            server.handle_action(&mut settings, method, Some(Reader::new(&bytes)), &mut pools),
            Ok(None)
        );
        assert!(server
            .check_initiate_protection(&settings, Some(0x30), false)
            .is_some());

        // A plain xDLMS APDU is rejected when the policy requires protection.
        settings
            .state
            .set_assoc(crate::AssociationState::Associated);
        let mut apdu = [0xC0u8];
        let mut tx = cosempdu::buffer::ArrayBuffer::<{ crate::TX_BUF }>::new();
        let n = server
            .dispatch(
                &mut settings,
                &mut apdu,
                &mut tx,
                0x30,
                false,
                0,
                &mut pools,
            )
            .unwrap()
            .unwrap();
        let exc = cosempdu::apdu::ExceptionResponse::get(&mut cosempdu::buffer::Reader::new(
            &tx.as_bytes()[..n],
        ))
        .unwrap();
        assert_eq!(
            exc.state_error,
            cosempdu::apdu::StateError::ServiceNotAllowed
        );
        assert_eq!(
            exc.service_error,
            cosempdu::apdu::ServiceError_::DecipheringError
        );
    }

    /// Security setup `key_transfer`: unwrap global keys with the master key
    /// (RFC 3394), commit atomically, and only through the referenced Security
    /// setup of the current association.
    #[cfg(feature = "hls-gmac")]
    #[test]
    fn process_request_handles_key_transfer() {
        use crate::SecurityKeys;
        use cosempdu::apdu::{ActionResult, CosemMethodDescriptor};
        use dlms1::ic::security_setup::METHOD_KEY_TRANSFER;
        use dlms1::ic::ClassId;

        static METHODS: [crate::MethodDesc; crate::METHOD_COUNT] =
            crate::merge_methods::<{ crate::METHOD_COUNT }>(
                &[],
                crate::OBJECTS,
                &[],
                crate::METHODS,
            );

        // RFC 3394 §4.1: KEK 000102…0F wraps key 001122…FF.
        const KEK: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        const NEW_KEY: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        const WRAPPED: [u8; 24] = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];

        // `data ::= array { structure { enum key_id, octet-string key_wrapped } }`.
        fn data(key_id: u8, wrapped: &[u8]) -> std::vec::Vec<u8> {
            let mut v = std::vec![0x01, 0x01, 0x02, 0x02, 0x16, key_id, 0x09];
            v.push(wrapped.len() as u8);
            v.extend_from_slice(wrapped);
            v
        }

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &METHODS,
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new();
        server.set_security_keys(SecurityKeys {
            kek: KEK,
            ..SecurityKeys::new()
        });

        let assoc_idx = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_CONFIGURATOR_OBIS,
            )
            .unwrap()
            .0 as u8;
        let setup_idx = server
            .find_object(ClassId::SecuritySetup.as_u16(), &crate::SECURITY_SETUP_OBIS)
            .unwrap()
            .0;

        let mut settings = Settings::configurator();
        settings.assoc_idx = assoc_idx;
        settings.state.set_authenticated(true);

        let descriptor = CosemMethodDescriptor {
            class_id: ClassId::SecuritySetup.as_u16(),
            instance_id: crate::SECURITY_SETUP_OBIS.bytes,
            method_id: METHOD_KEY_TRANSFER,
        };

        // key_id 0 = GUEK (the HLS GMAC block-cipher key EK).
        let bytes = data(0, &WRAPPED);
        assert_eq!(
            server.handle_action(
                &mut settings,
                descriptor,
                Some(Reader::new(&bytes)),
                &mut pools
            ),
            Ok(None)
        );
        assert_eq!(server.security_keys().guek, NEW_KEY);

        // A corrupted wrapped key → read-write-denied, keys unchanged (atomic).
        let mut bad = WRAPPED;
        bad[0] ^= 0x01;
        let bytes = data(2, &bad);
        assert_eq!(
            server.handle_action(
                &mut settings,
                descriptor,
                Some(Reader::new(&bytes)),
                &mut pools
            ),
            Err(ActionResult::ReadWriteDenied)
        );
        assert_eq!(server.security_keys().gak, [0u8; 16]);
        assert_eq!(server.security_keys().guek, NEW_KEY);

        // All four key_ids are writable: 1 → GBEK, 2 → GAK, 3 → KEK. The new KEK
        // is unwrapped with the current KEK, then everything commits at once.
        let bytes = data(1, &WRAPPED);
        assert_eq!(
            server.handle_action(
                &mut settings,
                descriptor,
                Some(Reader::new(&bytes)),
                &mut pools
            ),
            Ok(None)
        );
        assert_eq!(server.security_keys().gbek, NEW_KEY);

        let bytes = data(2, &WRAPPED);
        assert_eq!(
            server.handle_action(
                &mut settings,
                descriptor,
                Some(Reader::new(&bytes)),
                &mut pools
            ),
            Ok(None)
        );
        assert_eq!(server.security_keys().gak, NEW_KEY);

        let bytes = data(3, &WRAPPED);
        assert_eq!(
            server.handle_action(
                &mut settings,
                descriptor,
                Some(Reader::new(&bytes)),
                &mut pools
            ),
            Ok(None)
        );
        assert_eq!(server.security_keys().kek, NEW_KEY);

        // An association without `security_setup_reference` (reader) cannot write it.
        let reader_idx = server
            .find_object(
                ClassId::AssociationLn.as_u16(),
                &crate::ASSOC_LN_READER_OBIS,
            )
            .unwrap()
            .0 as u8;
        let mut reader = Settings::reader();
        reader.assoc_idx = reader_idx;
        reader.state.set_authenticated(true);
        let bytes = data(0, &WRAPPED);
        assert_eq!(
            server.key_transfer(&reader, setup_idx, Some(Reader::new(&bytes))),
            Err(ActionResult::ScopeOfAccessViolated)
        );

        // Malformed invocation parameters (not an array) → type-unmatched.
        let not_array = [0x09u8, 0x00];
        assert_eq!(
            server.key_transfer(&settings, setup_idx, Some(Reader::new(&not_array))),
            Err(ActionResult::TypeUnmatched)
        );
    }

    /// HLS needs a cryptographic random source: without one the server fails
    /// closed instead of issuing a predictable `StoC` (Green Book 9.2.3.5).
    #[cfg(feature = "hls-gmac")]
    #[test]
    fn process_request_rejects_hls_without_rng() {
        use cosempdu::acse::{
            AARQapdu, ACSEApdu, AcseServiceProvider, ApplicationContextName,
            AssociateSourceDiagnostic, AssociationResult, AuthenticationValue, MechanismName,
        };
        use cosempdu::apdu::InitiateRequest;

        const CLIENT_TITLE: [u8; 8] = [0x4d, 0x4d, 0x4d, 0x00, 0x00, 0x00, 0x00, 0x01];
        const CTOS: &[u8] = b"K56iVagY";

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut pools = Pools::<3, 3, 3>::new(); // no `set_rng` on purpose
        let mut session = connect(&server);

        let req = InitiateRequest::new(CONF, 1200);
        let mut ui = [0u8; 64];
        let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
        aarq.sender_acse_requirements = true;
        aarq.mechanism_name = Some(MechanismName::HighLevelSecurityGmac);
        aarq.calling_ap_title = Some(&CLIENT_TITLE);
        aarq.calling_authentication_value = Some(AuthenticationValue::CharString(CTOS));
        aarq.user_information = Some(&ui[..n]);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);

        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut pools,
                )
                .unwrap();
        }
        assert!(state_of(&session, client_sap::CONFIGURATOR).is_none());

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedTransient);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven)
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// Interop regression (GXDLMSDirector 9.0.2409.2501): the pass-3 challenge is
    /// carried by a protected frame whose header IC is one **ahead** of the IC
    /// inside `f(StoC)`. The frame is deciphered (and `client_glo_ic` advanced)
    /// before the inner challenge is checked, so the check must compare against the
    /// value at handshake start (9.2.3.3.7.3), not the already-advanced one.
    #[cfg(feature = "hls-gmac")]
    #[test]
    fn process_request_hls_gmac_accepts_challenge_ic_behind_frame_ic() {
        use cosempdu::acse::{ACSEApdu, AssociationResult};

        // Captured AARQ: configurator, LN_WITH_CIPHERING, HighGMAC, CtoS and
        // `glo-initiateRequest` with IC=86 (client title ABCDEFGH).
        #[rustfmt::skip]
        const AARQ: [u8; 83] = [
            0x60, 0x51, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x03, 0xA6,
            0x0A, 0x04, 0x08, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x8A, 0x02, 0x07,
            0x80, 0x8B, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x05, 0xAC, 0x12, 0x80, 0x10,
            0x57, 0x6D, 0x4E, 0x26, 0x65, 0x6B, 0x57, 0x0E, 0x1A, 0x12, 0x6A, 0x71, 0x11, 0x2F,
            0x67, 0x2B, 0xBE, 0x17, 0x04, 0x15, 0x21, 0x13, 0x20, 0x00, 0x00, 0x00, 0x56, 0x2B,
            0xC7, 0xE8, 0xEF, 0xA7, 0x93, 0x71, 0x0D, 0x04, 0x6B, 0x43, 0x82, 0x7F, 0x15,
        ];
        // Captured pass 3: `glo-action-request` (SC=0x20, frame IC=88) whose inner
        // ActionRequest carries `f(StoC)` with SC=0x10 and IC=87.
        #[rustfmt::skip]
        const PASS3: [u8; 39] = [
            0xCB, 0x25, 0x20, 0x00, 0x00, 0x00, 0x58, 0xF7, 0x62, 0x28, 0xC1, 0xB1, 0xFC, 0x1E,
            0xC6, 0x08, 0x8C, 0xDB, 0x3C, 0x11, 0xD3, 0x8C, 0x35, 0x02, 0xD0, 0x69, 0xF7, 0x72,
            0x45, 0xC5, 0x67, 0x4F, 0xED, 0x75, 0x56, 0xB4, 0x8C, 0x49, 0x5F,
        ];
        // StoC from the captured AARE (the challenge the client MACed).
        const STOC: [u8; 16] = [
            0xD7, 0x87, 0x76, 0x47, 0x53, 0xB7, 0xFF, 0x1F, 0x7B, 0x0B, 0x70, 0x9A, 0x22, 0x68,
            0x9E, 0x26,
        ];

        static METHODS: [crate::MethodDesc; crate::METHOD_COUNT] =
            crate::merge_methods::<{ crate::METHOD_COUNT }>(
                &[],
                crate::OBJECTS,
                &[],
                crate::METHODS,
            );

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &METHODS,
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut pools = test_pools();
        let mut session: Session = connect(&server);
        session.transport_ref =
            TransportRef::Wrapper(Wrapper::new(1, client_sap::CONFIGURATOR as u16));

        // AARQ → accepted, `client_glo_ic` = 86 + 1 = 87.
        session.rx_mut()[..AARQ.len()].copy_from_slice(&AARQ);
        session.set_rx_len(AARQ.len());
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut pools,
                )
                .unwrap();
        }
        {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            match ACSEApdu::get(&mut Reader::new(&tx[8..8 + apdu_len as usize])).unwrap() {
                ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
                other => panic!("expected AARE, got {other:?}"),
            }
        }
        assert_eq!(server.client_invocation_counter(), 87);

        // Use the StoC the captured challenge was computed over.
        {
            let settings = crate::association(&session.associations, client_sap::CONFIGURATOR)
                .expect("association established");
            pools
                .hls
                .state_mut(settings)
                .expect("handshake pending")
                .stoc
                .set(&STOC);
        }

        // Pass 3: frame IC=88, challenge IC=87 → accepted.
        session.rx_mut()[..PASS3.len()].copy_from_slice(&PASS3);
        session.set_rx_len(PASS3.len());
        {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut pools,
                )
                .unwrap();
        }
        assert_eq!(
            state_of(&session, client_sap::CONFIGURATOR),
            Some(AssociationState::Associated)
        );
        // The frame advanced the lowest value to 89; the challenge (87) must not
        // lower it.
        assert_eq!(server.client_invocation_counter(), 89);
    }

    /// HLS GMAC 4-pass end-to-end: AARQ (CtoS) → AARE (StoC) → ACTION pass 3 →
    /// pass 4 (`f(CtoS)`) → `Associated`; a wrong `f(StoC)` drops the AA.
    #[cfg(feature = "hls-gmac")]
    #[test]
    fn process_request_hls_gmac_handshake() {
        // Serialize with the mock-NVM tests (shared process-wide state).
        let _hls = HLS_TEST_LOCK.lock().unwrap();
        use crate::crypto::{hls_gmac_f, Aes128};
        use crate::{AssociationState, SecurityKeys};
        use cosempdu::acse::{
            AARQapdu, ACSEApdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult, AuthenticationValue, MechanismName,
        };
        use cosempdu::apdu::{
            ActionRequest, ActionResponse, ActionResult, CosemMethodDescriptor, GetDataResult,
            ImplicitTagged, InitiateRequest, InvokeIdAndPriority,
        };
        use cosempdu::axdr::get_length;
        use dlms1::ic::association_ln::METHOD_REPLY_TO_HLS_AUTHENTICATION;
        use dlms1::ic::ClassId;
        use dlms1::{OctetString, OctetStringSized};

        // Green Book Table 43 material.
        const EK: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        const AK: [u8; 16] = [
            0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd,
            0xde, 0xdf,
        ];
        const CLIENT_TITLE: [u8; 8] = [0x4d, 0x4d, 0x4d, 0x00, 0x00, 0x00, 0x00, 0x01];
        // Server system title is derived: MAN_ID (KPZ) + last 5 octets of the LDN.
        const SERVER_TITLE: [u8; 8] = [b'K', b'P', b'Z', 0x11, 0x22, 0x33, 0x44, 0x55];
        const CTOS: &[u8] = b"K56iVagY";

        // Base LDN (slot 0); its last 5 octets feed the server system title.
        static mut LDN_CELL: OctetStringSized<16> = OctetStringSized([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55,
        ]);
        static mut MUT: [Option<&'static mut dyn Codec>; 2] = [None, None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(LDN_CELL));
        }

        static METHODS: [crate::MethodDesc; crate::METHOD_COUNT] =
            crate::merge_methods::<{ crate::METHOD_COUNT }>(
                &[],
                crate::OBJECTS,
                &[],
                crate::METHODS,
            );

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &METHODS,
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(SecurityKeys {
            guek: EK,
            gak: AK,
            ..SecurityKeys::new()
        });
        let mut pools = Pools::<3, 3, 3>::new();
        pools.set_rng(test_rng);

        fn put_aarq(session: &mut Session) {
            let req = InitiateRequest::new(CONF, 1200);
            let mut ui = [0u8; 64];
            let n = req.put(&mut ByteBuffer::new(&mut ui)).unwrap();
            let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameNoCiphering);
            aarq.sender_acse_requirements = true;
            aarq.mechanism_name = Some(MechanismName::HighLevelSecurityGmac);
            aarq.calling_ap_title = Some(&CLIENT_TITLE);
            aarq.calling_authentication_value = Some(AuthenticationValue::CharString(CTOS));
            aarq.user_information = Some(&ui[..n]);
            let mut apdu = [0u8; 256];
            let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();
            session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
            session.set_rx_len(m);
        }

        fn put_action(session: &mut Session, f: &[u8]) {
            let octet = OctetString::<17>::new(f);
            let mut backing = [0u8; 128];
            let n = ActionRequest::put_normal(
                InvokeIdAndPriority::from_bits(1, true, false),
                CosemMethodDescriptor {
                    class_id: ClassId::AssociationLn.as_u16(),
                    instance_id: crate::ASSOC_LN_CONFIGURATOR_OBIS.bytes,
                    method_id: METHOD_REPLY_TO_HLS_AUTHENTICATION,
                },
                Some(&octet),
                &mut ByteBuffer::new(&mut backing),
            )
            .unwrap();
            session.rx_mut()[..n].copy_from_slice(&backing[..n]);
            session.set_rx_len(n);
        }

        fn exchange(
            server: &mut LogicalDevice,
            session: &mut Session,
            pools: &mut Pools<3, 3, 3>,
            sap: u8,
        ) {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(associations, rx, tx, Wrapper::new(sap as u16, 1), pools)
                .unwrap();
        }

        fn read_stoc(session: &Session) -> std::vec::Vec<u8> {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => match a.responding_authentication_value {
                    Some(AuthenticationValue::CharString(v)) => v.to_vec(),
                    other => panic!("expected StoC, got {other:?}"),
                },
                other => panic!("expected AARE, got {other:?}"),
            }
        }

        fn action_result(session: &Session) -> ActionResult {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ActionResponse::get(&mut Reader::new(apdu)).unwrap() {
                ActionResponse::Normal(n) => n.single_response.result,
                other => panic!("expected ActionResponse, got {other:?}"),
            }
        }

        // --- Pass 1/2: AARQ → AARE with StoC. ---
        // HLS state is per connection, but GUEK is per logical device: a second
        // connection (even with the same wPort) is rejected-transient while the
        // first holds the GUEK reservation. Disconnect releases both.
        let mut session = connect(&server);
        put_aarq(&mut session);
        exchange(
            &mut server,
            &mut session,
            &mut pools,
            client_sap::CONFIGURATOR,
        );

        let mut same_port = connect(&server);
        put_aarq(&mut same_port);
        exchange(
            &mut server,
            &mut same_port,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        {
            let tx = same_port.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::RejectedTransient),
                frame => panic!("expected AARE, got {frame:?}"),
            }
        }
        server.on_disconnect_session(&same_port, &mut pools);

        // Abandon the handshake (no pass 3): disconnect releases GUEK and the HLS slot.
        server.on_disconnect_session(&session, &mut pools);
        let mut session = connect(&server);
        put_aarq(&mut session);
        exchange(
            &mut server,
            &mut session,
            &mut pools,
            client_sap::CONFIGURATOR,
        );

        let stoc: std::vec::Vec<u8> = {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => {
                    assert_eq!(a.result, AssociationResult::Accepted);
                    assert_eq!(
                        a.result_source_diagnostic,
                        AssociateSourceDiagnostic::ServiceUser(
                            AcseServiceUser::AuthenticationRequired
                        )
                    );
                    assert_eq!(a.mechanism_name, Some(MechanismName::HighLevelSecurityGmac));
                    assert_eq!(a.responder_acse_requirements, Some(&[0x07, 0x80][..]));
                    assert_eq!(a.responding_ap_title, Some(&SERVER_TITLE[..]));
                    assert!(
                        a.user_information.is_some(),
                        "AARE carries InitiateResponse"
                    );
                    match a.responding_authentication_value {
                        Some(AuthenticationValue::CharString(v)) => v.to_vec(),
                        other => panic!("expected StoC, got {other:?}"),
                    }
                }
                other => panic!("expected AARE, got {other:?}"),
            }
        };
        assert_eq!(
            state_of(&session, client_sap::CONFIGURATOR),
            Some(AssociationState::Associating)
        );

        // --- Pass 3/4: ACTION f(StoC) → f(CtoS). ---
        let aes = Aes128::new(&EK);
        let mut f = [0u8; 17];
        assert!(hls_gmac_f(&aes, &AK, &CLIENT_TITLE, 0x10, 1, &stoc, &mut f));
        put_action(&mut session, &f);
        exchange(
            &mut server,
            &mut session,
            &mut pools,
            client_sap::CONFIGURATOR,
        );

        let f_ctos: std::vec::Vec<u8> = {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ActionResponse::get(&mut Reader::new(apdu)).unwrap() {
                ActionResponse::Normal(n) => {
                    assert_eq!(n.single_response.result, ActionResult::Success);
                    let mut r = match n.single_response.return_parameters {
                        Some(GetDataResult::Data(r)) => r,
                        other => panic!("expected pass-4 data, got {other:?}"),
                    };
                    assert_eq!(r.get_u8().unwrap(), 0x09, "octet-string");
                    let len = get_length(&mut r).unwrap();
                    r.read(len).unwrap().to_vec()
                }
                other => panic!("expected ActionResponse, got {other:?}"),
            }
        };
        assert_eq!(f_ctos.len(), 17);
        let ic_server = u32::from_be_bytes([f_ctos[1], f_ctos[2], f_ctos[3], f_ctos[4]]);
        let mut expected = [0u8; 17];
        assert!(hls_gmac_f(
            &aes,
            &AK,
            &SERVER_TITLE,
            f_ctos[0],
            ic_server,
            CTOS,
            &mut expected
        ));
        assert_eq!(f_ctos[..], expected[..], "pass 4 f(CtoS)");
        assert_eq!(
            state_of(&session, client_sap::CONFIGURATOR),
            Some(AssociationState::Associated)
        );

        // GUEK is exclusive: a second client cannot associate while this AA
        // holds it — the AARE is rejected-transient; after the release the next
        // client is accepted again.
        let mut other = connect(&server);
        put_aarq(&mut other);
        exchange(
            &mut server,
            &mut other,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        {
            let tx = other.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::RejectedTransient),
                frame => panic!("expected AARE, got {frame:?}"),
            }
        }
        server.on_disconnect_session(&other, &mut pools);

        // Release this connection; the next client may take GUEK again.
        server.on_disconnect_session(&session, &mut pools);

        // The successful pass 3 consumed client IC 1: the lowest acceptable
        // value is now 2.
        assert_eq!(server.client_invocation_counter(), 2);

        // Every rejection drops the AA, so each case below starts a fresh
        // handshake on the same connection.
        let mut session2 = connect(&server);

        // --- Stale IC with a valid tag → rejected (9.2.3.3.7.3). ---
        put_aarq(&mut session2);
        exchange(
            &mut server,
            &mut session2,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        let stoc_stale = read_stoc(&session2);
        let mut f_stale = [0u8; 17];
        assert!(hls_gmac_f(
            &aes,
            &AK,
            &CLIENT_TITLE,
            0x10,
            1,
            &stoc_stale,
            &mut f_stale
        ));
        put_action(&mut session2, &f_stale);
        exchange(
            &mut server,
            &mut session2,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        assert_eq!(action_result(&session2), ActionResult::ReadWriteDenied);
        assert_eq!(
            state_of(&session2, client_sap::CONFIGURATOR),
            Some(AssociationState::Idle)
        );

        // --- Fresh IC with a wrong tag → rejected. ---
        put_aarq(&mut session2);
        exchange(
            &mut server,
            &mut session2,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        let mut bad = [0u8; 17];
        bad[0] = 0x10;
        bad[1..5].copy_from_slice(&server.client_invocation_counter().to_be_bytes());
        put_action(&mut session2, &bad);
        exchange(
            &mut server,
            &mut session2,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        assert_eq!(action_result(&session2), ActionResult::ReadWriteDenied);
        assert_eq!(
            state_of(&session2, client_sap::CONFIGURATOR),
            Some(AssociationState::Idle)
        );

        // --- IC == u32::MAX with a valid tag → rejected (cannot advance). ---
        put_aarq(&mut session2);
        exchange(
            &mut server,
            &mut session2,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        let stoc_max = read_stoc(&session2);
        let mut f_max = [0u8; 17];
        assert!(hls_gmac_f(
            &aes,
            &AK,
            &CLIENT_TITLE,
            0x10,
            u32::MAX,
            &stoc_max,
            &mut f_max
        ));
        put_action(&mut session2, &f_max);
        exchange(
            &mut server,
            &mut session2,
            &mut pools,
            client_sap::CONFIGURATOR,
        );
        assert_eq!(action_result(&session2), ActionResult::ReadWriteDenied);
        assert_eq!(
            state_of(&session2, client_sap::CONFIGURATOR),
            Some(AssociationState::Idle)
        );
    }

    // --- Ciphered APDUs (Green Book 9.2.7.2.4) ------------------------------

    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    const CIPHER_GUEK: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    const CIPHER_GAK: [u8; 16] = [
        0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde,
        0xdf,
    ];
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    const CIPHER_CLIENT_TITLE: [u8; 8] = [0x4d, 0x4d, 0x4d, 0, 0, 0, 0, 1];
    /// `MAN_ID` + zeros — what `server_system_title_bytes` derives with no LDN slot.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    const CIPHER_SERVER_TITLE: [u8; 8] = [b'K', b'P', b'Z', 0, 0, 0, 0, 0];

    /// A server with a ready **ciphered** public association (Associated,
    /// `LN with ciphering`, client system title) and the GUEK/GAK provisioned.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    fn ciphering_session() -> (LogicalDevice, Session, Pools<3, 3, 3>) {
        use cosempdu::acse::{ApplicationContextName, SystemTitle};

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, client_sap::PUBLIC as u16));
        let mut s = Settings::public();
        s.state.set_assoc(AssociationState::Associated);
        s.conformance = CONF;
        s.app_context = ApplicationContextName::LogicalNameCiphering;
        s.system_title_c = Some(SystemTitle::from_slice(&CIPHER_CLIENT_TITLE).unwrap());
        crate::association_insert(&mut session.associations, s);
        (server, session, Pools::<3, 3, 3>::new())
    }

    /// Plain `Get-Request` for the LDN `logical_name` (readable by any level).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    fn plain_ldn_get() -> std::vec::Vec<u8> {
        use cosempdu::apdu::{CosemAttributeDescriptor, GetRequest, InvokeIdAndPriority};

        let descriptor = CosemAttributeDescriptor {
            class_id: dlms1::ic::ClassId::Data.as_u16(),
            instance_id: crate::LDN_OBIS.bytes,
            attribute_id: 1,
        };
        let mut backing = [0u8; 64];
        let n = GetRequest::put_normal(
            InvokeIdAndPriority::from_bits(1, true, false),
            descriptor,
            None,
            &mut ByteBuffer::new(&mut backing),
        )
        .unwrap();
        backing[..n].to_vec()
    }

    /// Client-side ciphering of `plain` (test helper): frame it with `tag`, applying
    /// the protection selected by the security-control byte `sc`.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    fn protect_request(
        tag: u8,
        general: bool,
        sc: u8,
        ic: u32,
        ek: &crate::crypto::Aes128,
        ak: &[u8; 16],
        title: &[u8; 8],
        plain: &[u8],
    ) -> std::vec::Vec<u8> {
        use crate::crypto::{gcm_ctr_in_place, gcm_encrypt_in_place, gmac_concat, GMAC_TAG_LEN};

        let e = sc & 0x20 != 0;
        let a = sc & 0x10 != 0;
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(title);
        iv[8..].copy_from_slice(&ic.to_be_bytes());
        let mut aad = [0u8; 17];
        aad[0] = sc;
        aad[1..].copy_from_slice(ak);

        let mut payload = std::vec::Vec::from(plain);
        let auth: Option<[u8; GMAC_TAG_LEN]> = if e && a {
            let mut t = [0u8; GMAC_TAG_LEN];
            gcm_encrypt_in_place(ek, &iv, &aad, &mut payload, &mut t);
            Some(t)
        } else if e {
            gcm_ctr_in_place(ek, &iv, &mut payload);
            None
        } else if a {
            Some(gmac_concat(ek, &iv, &aad, &payload))
        } else {
            None
        };

        let ciph_len = 5 + payload.len() + auth.map_or(0, |_| GMAC_TAG_LEN);
        let mut out = std::vec::Vec::new();
        out.push(tag);
        if general {
            out.push(8);
            out.extend_from_slice(title);
        }
        let mut len = [0u8; 9];
        let n = crate::write_axdr_len(&mut len, ciph_len);
        out.extend_from_slice(&len[..n]);
        out.push(sc);
        out.extend_from_slice(&ic.to_be_bytes());
        out.extend_from_slice(&payload);
        if let Some(t) = auth {
            out.extend_from_slice(&t);
        }
        out
    }

    /// Feed a ciphered request through `process_request`; returns the response APDU
    /// (without the WPDU header), or `None` if the frame was dropped.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    fn run_protected(
        server: &mut LogicalDevice,
        session: &mut Session,
        pools: &mut Pools<3, 3, 3>,
        req: &[u8],
        sap: u8,
    ) -> Option<std::vec::Vec<u8>> {
        session.rx_mut()[..req.len()].copy_from_slice(req);
        session.set_rx_len(req.len());
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(associations, rx, tx, Wrapper::new(u16::from(sap), 1), pools)
                .unwrap()
        };
        if send {
            Some(session.tx()[crate::WPDU_HEADER_LEN..].to_vec())
        } else {
            None
        }
    }

    /// Invocation counter of a protected response APDU (test helper): `SC‖IC`
    /// right after the envelope header.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    fn response_ic(resp: &[u8]) -> u32 {
        use cosempdu::axdr::get_length;

        let mut r = Reader::new(&resp[1..]);
        if matches!(resp[0], 0xDB | 0xDC) {
            let tlen = get_length(&mut r).unwrap();
            r.read(tlen).unwrap();
        }
        let _ = get_length(&mut r).unwrap();
        let content = &resp[1 + r.pos()..];
        u32::from_be_bytes([content[1], content[2], content[3], content[4]])
    }

    /// LogicalDevice-side unprotection of a response (test helper): verify/decrypt and
    /// return the inner xDLMS APDU.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    fn unprotect_response(
        resp: &[u8],
        expect_tag: u8,
        ek: &crate::crypto::Aes128,
        ak: &[u8; 16],
        title: &[u8; 8],
    ) -> std::vec::Vec<u8> {
        use crate::crypto::{gcm_ctr_in_place, gcm_decrypt_in_place, gmac_concat, GMAC_TAG_LEN};
        use cosempdu::axdr::get_length;

        assert_eq!(resp[0], expect_tag, "response APDU tag");
        let general = matches!(resp[0], 0xDB | 0xDC);
        let mut r = Reader::new(&resp[1..]);
        if general {
            let tlen = get_length(&mut r).unwrap();
            assert_eq!(tlen, 8);
            r.read(8).unwrap();
        }
        let clen = get_length(&mut r).unwrap();
        let start = 1 + r.pos();
        let content = &resp[start..start + clen];

        let sc = content[0];
        let ic = u32::from_be_bytes([content[1], content[2], content[3], content[4]]);
        let a = sc & 0x10 != 0;
        let e = sc & 0x20 != 0;
        let taglen = if a { GMAC_TAG_LEN } else { 0 };
        let plen = content.len() - 5 - taglen;
        let mut payload = content[5..5 + plen].to_vec();
        let tag = &content[5 + plen..5 + plen + taglen];

        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(title);
        iv[8..].copy_from_slice(&ic.to_be_bytes());
        let mut aad = [0u8; 17];
        aad[0] = sc;
        aad[1..].copy_from_slice(ak);

        if e && a {
            assert!(gcm_decrypt_in_place(ek, &iv, &aad, &mut payload, tag));
        } else if e {
            gcm_ctr_in_place(ek, &iv, &mut payload);
        } else if a {
            let t = gmac_concat(ek, &iv, &aad, &payload);
            assert_eq!(&t[..], &tag[..GMAC_TAG_LEN]);
        }
        payload
    }

    /// Secured release (Green Book 9.3.3, 9.4.5.2): a ciphered AA releases with an
    /// RLRQ carrying a ciphered `glo-initiateRequest`; the RLRE must mirror it with
    /// a ciphered `glo-initiateResponse` carrying the negotiated context.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_confirms_secured_release() {
        use crate::crypto::Aes128;
        use cosempdu::apdu::{InitiateRequest, InitiateResponse};

        let (mut server, mut session, mut pools) = ciphering_session();
        let ek = Aes128::new(&CIPHER_GUEK);

        // Ciphered `glo-initiateRequest` in the RLRQ user-information (SC=A+E, IC=0).
        let mut init = [0u8; 32];
        let init_len = InitiateRequest::new(CONF, 1200)
            .put(&mut ByteBuffer::new(&mut init))
            .unwrap();
        let glo = protect_request(
            0x21,
            false,
            0x30,
            0,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &init[..init_len],
        );
        let mut request = [0u8; 64];
        let n = RLRQapdu {
            reason: Some(ReleaseRequestReason::Normal),
            user_information: Some(&glo),
        }
        .put(&mut ByteBuffer::new(&mut request))
        .unwrap();

        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &request[..n],
            client_sap::PUBLIC,
        )
        .expect("secured RLRQ is confirmed");

        let rlre = match ACSEApdu::get(&mut Reader::new(&resp)).unwrap() {
            ACSEApdu::Rlre(rlre) => rlre,
            other => panic!("expected RLRE, got {other:?}"),
        };
        assert_eq!(rlre.reason, Some(ReleaseResponseReason::Normal));
        let ui = rlre
            .user_information
            .expect("RLRE carries the ciphered InitiateResponse");
        let inner = unprotect_response(ui, 0x28, &ek, &CIPHER_GAK, &CIPHER_SERVER_TITLE);
        assert_eq!(inner[0], 0x08, "inner InitiateResponse");
        InitiateResponse::get(&mut Reader::new(&inner)).expect("InitiateResponse decodes");

        // The AA is released (session cleanup after the RLRE).
        assert!(state_of(&session, client_sap::PUBLIC).is_none());
    }

    /// Secured release that cannot be verified is silently discarded: no RLRE, the
    /// AA stays `Associated` (Green Book 9.4.5.2) — a plain RLRE would confirm an
    /// unauthenticated release.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_discards_unverifiable_secured_release() {
        use crate::crypto::Aes128;
        use cosempdu::apdu::InitiateRequest;

        let (mut server, mut session, mut pools) = ciphering_session();
        let ek = Aes128::new(&CIPHER_GUEK);

        let mut init = [0u8; 32];
        let init_len = InitiateRequest::new(CONF, 1200)
            .put(&mut ByteBuffer::new(&mut init))
            .unwrap();
        // IC = u32::MAX is rejected outright by the GUEK decryption counter.
        let glo = protect_request(
            0x21,
            false,
            0x30,
            u32::MAX,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &init[..init_len],
        );
        let mut request = [0u8; 64];
        let n = RLRQapdu {
            reason: Some(ReleaseRequestReason::Normal),
            user_information: Some(&glo),
        }
        .put(&mut ByteBuffer::new(&mut request))
        .unwrap();

        assert!(
            run_protected(
                &mut server,
                &mut session,
                &mut pools,
                &request[..n],
                client_sap::PUBLIC,
            )
            .is_none(),
            "unverifiable secured RLRQ is silently discarded"
        );
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated),
            "the AA stays established"
        );
    }

    /// Green Book 9.3.3: `Proposed_xDLMS_Context` in the RLRQ is valid only for a
    /// ciphered AA. On a plain AA the `user-information` is not a ciphered
    /// `InitiateRequest`, so the RLRQ is silently discarded (9.4.5.2): no RLRE.
    #[cfg(feature = "tcp")]
    #[test]
    fn process_request_discards_release_user_information_on_plain_aa() {
        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, 16));
        install(
            &mut session,
            client_sap::PUBLIC,
            AssociationState::Associated,
        );

        let ui = [0x21u8, 0x00];
        let mut backing = [0u8; 32];
        let n = RLRQapdu {
            reason: Some(ReleaseRequestReason::Normal),
            user_information: Some(&ui),
        }
        .put(&mut ByteBuffer::new(&mut backing))
        .unwrap();
        session.rx_mut()[..n].copy_from_slice(&backing[..n]);
        session.set_rx_len(n);

        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(!send, "the RLRQ is silently discarded");
        assert_eq!(
            state_of(&session, client_sap::PUBLIC),
            Some(AssociationState::Associated),
            "the AA stays established"
        );
    }

    /// Authenticated-only (`A=1, E=0`) service-specific glo GET: the plaintext is
    /// in the clear, protected by a GMAC tag; the response is protected the same
    /// way and a replay of the same IC is dropped.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_handles_protected_glo_get_auth_only() {
        use crate::crypto::Aes128;

        let (mut server, mut session, mut pools) = ciphering_session();
        let ek = Aes128::new(&CIPHER_GUEK);
        let req = protect_request(
            0xC8,
            false,
            0x10,
            1,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("ciphered GET is served");
        let inner = unprotect_response(&resp, 0xCC, &ek, &CIPHER_GAK, &CIPHER_SERVER_TITLE);
        assert_eq!(inner[0], 0xC4, "inner Get-Response");

        // Reusing the same invocation counter is below the lowest acceptable
        // value → Table 89: exception-response with the lowest acceptable value.
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("replayed frame is answered");
        let e = ExceptionResponse::get(&mut Reader::new(&resp)).expect("exception-response");
        assert_eq!(e.state_error, StateError::ServiceNotAllowed);
        assert_eq!(e.service_error, ServiceError_::InvocationCounterError(2));
    }

    /// Green Book 9.2.3.3.7.3: an incoming IC equal to `u32::MAX` is rejected —
    /// the counter cannot advance past it, so accepting it would wrap the
    /// lowest-acceptable value to 0 and reopen the replay window.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn invocation_counter_max_is_rejected_without_wrapping() {
        use crate::crypto::Aes128;

        let (mut server, mut session, mut pools) = ciphering_session();
        let ek = Aes128::new(&CIPHER_GUEK);
        let req = protect_request(
            0xC8,
            false,
            0x10,
            u32::MAX,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("frame is answered");
        let e = ExceptionResponse::get(&mut Reader::new(&resp)).expect("exception-response");
        assert_eq!(e.state_error, StateError::ServiceNotAllowed);
        assert_eq!(e.service_error, ServiceError_::InvocationCounterError(0));
        // The lowest acceptable value did not advance/wrap.
        assert_eq!(server.client_invocation_counter(), 0);
    }

    /// The server (outgoing) GUEK counter does not wrap: at `u32::MAX` the next
    /// value is unavailable and encryption must fail (Green Book 9.2.3.3.7.3).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn server_invocation_counter_does_not_wrap() {
        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.security.primary_mut().glo_server_ic = u32::MAX;
        assert_eq!(server.next_glo_ic(0), None);
        assert_eq!(server.security.primary().glo_server_ic, u32::MAX);
        assert_eq!(server.server_invocation_counter(), u32::MAX);
    }

    /// Security setups are addressed by their catalog OBIS: `empty` leaves all
    /// slots free, `provision` fills them in order (rejecting duplicates), and
    /// `resolve` maps a reference to its slot. The `Invocation counter` object
    /// `0-b-43-1-e-255` selects the setup with the same instance `e`.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn security_setups_provision_and_resolve() {
        use crate::{invocation_counter_obis, SecurityKeys, SecuritySetups, SECURITY_SETUP_OBIS};

        let first = SECURITY_SETUP_OBIS;
        let second = dlms1::obis::ObisCode::new(0, 0, 43, 0, 2, 255);

        let mut sets = SecuritySetups::<2>::empty();
        assert_eq!(sets.provision(first), Some(0));
        assert_eq!(sets.provision(second), Some(1));
        assert_eq!(sets.provision(first), None, "duplicate OBIS");
        assert_eq!(
            sets.provision(dlms1::obis::ObisCode::new(0, 0, 43, 0, 3, 255)),
            None,
            "no free slot"
        );

        assert_eq!(sets.resolve(&first), Some(0));
        assert_eq!(sets.resolve(&second), Some(1));
        assert_eq!(sets.get(0).keys, SecurityKeys::new());
        assert_eq!(sets.get(0).obis, Some(first));

        assert_eq!(
            sets.invocation_counter_slot(&invocation_counter_obis(0, 1)),
            Some(0)
        );
        assert_eq!(
            sets.invocation_counter_slot(&invocation_counter_obis(0, 2)),
            Some(1)
        );
        assert_eq!(
            sets.invocation_counter_slot(&invocation_counter_obis(0, 3)),
            None
        );
    }

    /// Key material is isolated per setup, and reusing another setup's non-zero
    /// GUEK/GAK is rejected (their IV counters would collide).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn security_setups_reject_duplicate_guek() {
        use crate::{SecurityKeys, SecuritySetups, SECURITY_SETUP_OBIS};

        let mut sets = SecuritySetups::<2>::empty();
        sets.provision(SECURITY_SETUP_OBIS);
        sets.provision(dlms1::obis::ObisCode::new(0, 0, 43, 0, 2, 255));

        let key = [7u8; 16];
        sets.get_mut(0).keys = SecurityKeys {
            guek: key,
            ..SecurityKeys::new()
        };

        let mut next = SecurityKeys {
            guek: key,
            ..SecurityKeys::new()
        };
        assert!(sets.has_conflicting_guek(1, &next));
        // Zero keys are "unprovisioned" and never conflict.
        assert!(!sets.has_conflicting_guek(1, &SecurityKeys::new()));
        // Re-provisioning the same slot is not a conflict.
        assert!(!sets.has_conflicting_guek(0, &next));
        // A different GUEK is fine.
        next.guek = [8u8; 16];
        assert!(!sets.has_conflicting_guek(1, &next));
    }

    /// GUEK ownership is tracked per Security setup: different setups do not
    /// overwrite each other's owner (the counters are per slot).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn guek_owner_is_per_setup() {
        use crate::{GuekOwner, SecuritySetups, SECURITY_SETUP_OBIS};

        let mut sets = SecuritySetups::<2>::empty();
        sets.provision(SECURITY_SETUP_OBIS);
        sets.provision(dlms1::obis::ObisCode::new(0, 0, 43, 0, 2, 255));

        sets.set_guek_owner(
            0,
            Some(GuekOwner {
                addr: 1,
                conn: 0x1000,
            }),
        );
        sets.set_guek_owner(
            1,
            Some(GuekOwner {
                addr: 2,
                conn: 0x2000,
            }),
        );

        // Slot 1 did not overwrite slot 0.
        assert_eq!(sets.guek_owner(0).map(|o| o.addr), Some(1));
        assert_eq!(sets.guek_owner(1).map(|o| o.addr), Some(2));

        sets.set_guek_owner(0, None);
        assert!(sets.guek_owner(0).is_none());
        assert_eq!(sets.guek_owner(1).map(|o| o.conn), Some(0x2000));
    }

    /// Encrypted and authenticated (`A=1, E=1`) service-specific glo GET.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_handles_protected_glo_get_encrypted() {
        use crate::crypto::Aes128;

        let (mut server, mut session, mut pools) = ciphering_session();
        let ek = Aes128::new(&CIPHER_GUEK);
        let req = protect_request(
            0xC8,
            false,
            0x30,
            1,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("encrypted GET is served");
        let inner = unprotect_response(&resp, 0xCC, &ek, &CIPHER_GAK, &CIPHER_SERVER_TITLE);
        assert_eq!(inner[0], 0xC4, "inner Get-Response");
    }

    /// `general-glo-ciphering` `[219]` (`SEQUENCE { system-title, ciphered-content }`).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_handles_general_glo_ciphering() {
        use crate::crypto::Aes128;

        let (mut server, mut session, mut pools) = ciphering_session();
        let ek = Aes128::new(&CIPHER_GUEK);
        let req = protect_request(
            0xDB,
            true,
            0x30,
            1,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("general-glo GET is served");
        let inner = unprotect_response(&resp, 0xDB, &ek, &CIPHER_GAK, &CIPHER_SERVER_TITLE);
        assert_eq!(inner[0], 0xC4, "inner Get-Response");
    }

    /// A corrupted authentication tag → `exception-response (deciphering-error)`
    /// (Table 89).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_answers_tampered_protected() {
        use crate::crypto::Aes128;

        let (mut server, mut session, mut pools) = ciphering_session();
        let ek = Aes128::new(&CIPHER_GUEK);
        let mut req = protect_request(
            0xC8,
            false,
            0x30,
            1,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let last = req.len() - 1;
        req[last] ^= 0x01;
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("tampered frame is answered");
        let e = ExceptionResponse::get(&mut Reader::new(&resp)).expect("exception-response");
        assert_eq!(e.state_error, StateError::ServiceNotAllowed);
        assert_eq!(e.service_error, ServiceError_::DecipheringError);
    }

    /// Ciphered AARQ (`LN_WITH_CIPHERING`): the user-information is a
    /// `glo-initiateRequest` (`0x21`, E=1/A=0); the AARE must carry a ciphered
    /// `glo-initiateResponse` (`0x28`). This is the GXDLMSDirector handshake.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_handles_ciphered_aarq() {
        use cosempdu::acse::{
            AARQapdu, ACSEApdu, AcseServiceUser, ApplicationContextName, AssociateSourceDiagnostic,
            AssociationResult, AuthenticationValue, MechanismName,
        };
        use cosempdu::apdu::{ImplicitTagged, InitiateRequest, InitiateResponse};
        use dlms1::OctetStringSized;

        let _hls = HLS_TEST_LOCK.lock().unwrap();

        static mut LDN_CELL: OctetStringSized<16> = OctetStringSized([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55,
        ]);
        static mut MUT: [Option<&'static mut dyn Codec>; 2] = [None, None];
        unsafe {
            MUT[0] = Some(&mut *core::ptr::addr_of_mut!(LDN_CELL));
        }
        static METHODS: [crate::MethodDesc; crate::METHOD_COUNT] =
            crate::merge_methods::<{ crate::METHOD_COUNT }>(
                &[],
                crate::OBJECTS,
                &[],
                crate::METHODS,
            );

        const SERVER_TITLE: [u8; 8] = [b'K', b'P', b'Z', 0x11, 0x22, 0x33, 0x44, 0x55];
        const CTOS: &[u8] = b"K56iVagY";

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &METHODS,
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut session = connect(&server);
        session.transport_ref =
            TransportRef::Wrapper(Wrapper::new(1, client_sap::CONFIGURATOR as u16));

        let ek = crate::crypto::Aes128::new(&CIPHER_GUEK);

        // Plain InitiateRequest, ciphered as glo-initiateRequest (E=1, A=0, IC=0).
        let mut init = [0u8; 32];
        let init_len = InitiateRequest::new(CONF, 1200)
            .put(&mut ByteBuffer::new(&mut init))
            .unwrap();
        let init_ui = protect_request(
            0x21,
            false,
            0x20,
            0,
            &ek,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &init[..init_len],
        );

        let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameCiphering);
        aarq.sender_acse_requirements = true;
        aarq.mechanism_name = Some(MechanismName::HighLevelSecurityGmac);
        aarq.calling_ap_title = Some(&CIPHER_CLIENT_TITLE);
        aarq.calling_authentication_value = Some(AuthenticationValue::CharString(CTOS));
        aarq.user_information = Some(&init_ui);
        let mut apdu = [0u8; 256];
        let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();

        session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
        session.set_rx_len(m);
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut test_pools(),
                )
                .unwrap()
        };
        assert!(send, "ciphered AARQ is answered");

        // The AARE carries a ciphered glo-initiateResponse (0x28).
        let ui = {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => {
                    assert_eq!(a.result, AssociationResult::Accepted);
                    assert_eq!(
                        a.result_source_diagnostic,
                        AssociateSourceDiagnostic::ServiceUser(
                            AcseServiceUser::AuthenticationRequired
                        )
                    );
                    assert_eq!(a.mechanism_name, Some(MechanismName::HighLevelSecurityGmac));
                    a.user_information
                        .expect("AARE carries user-information")
                        .to_vec()
                }
                other => panic!("expected AARE, got {other:?}"),
            }
        };
        assert_eq!(ui[0], 0x28, "glo-initiateResponse tag");
        let plain = unprotect_response(&ui, 0x28, &ek, &CIPHER_GAK, &SERVER_TITLE);
        assert_eq!(plain[0], 0x08, "inner InitiateResponse");
        InitiateResponse::get(&mut Reader::new(&plain)).expect("InitiateResponse decodes");

        assert_eq!(
            state_of(&session, client_sap::CONFIGURATOR),
            Some(AssociationState::Associating)
        );
    }

    /// Interop vector: the exact AARQ captured from GXDLMSDirector 9.0.2409.2501
    /// (`LN_WITH_CIPHERING`, client title `ABCDEFGH`, ciphered `glo-initiateRequest`).
    /// Checks that we decipher it with the real GUEK and answer with a ciphered
    /// `glo-initiateResponse`.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_accepts_real_ciphered_aarq() {
        use cosempdu::acse::{
            ACSEApdu, AssociateSourceDiagnostic, AssociationResult, MechanismName,
        };
        use cosempdu::apdu::{ImplicitTagged, InitiateResponse};

        #[rustfmt::skip]
        const AARQ: [u8; 83] = [
            0x60, 0x51, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x03, 0xA6,
            0x0A, 0x04, 0x08, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x8A, 0x02, 0x07,
            0x80, 0x8B, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x05, 0xAC, 0x12, 0x80, 0x10,
            0x20, 0x15, 0x08, 0x3F, 0x08, 0x20, 0x26, 0x39, 0x01, 0x68, 0x4A, 0x19, 0x4C, 0x3F,
            0x41, 0x08, 0xBE, 0x17, 0x04, 0x15, 0x21, 0x13, 0x20, 0x00, 0x00, 0x00, 0x00, 0x1F,
            0x58, 0x4B, 0x30, 0x32, 0xAF, 0x28, 0x57, 0x07, 0x12, 0xC6, 0x0D, 0x7E, 0x8F,
        ];
        // Default LDN (slot 0 absent) → server Sys-T = MAN_ID + zeros.
        const SERVER_TITLE: [u8; 8] = [b'K', b'P', b'Z', 0, 0, 0, 0, 0];

        let _hls = HLS_TEST_LOCK.lock().unwrap();

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut session = connect(&server);
        session.transport_ref =
            TransportRef::Wrapper(Wrapper::new(1, client_sap::CONFIGURATOR as u16));

        session.rx_mut()[..AARQ.len()].copy_from_slice(&AARQ);
        session.set_rx_len(AARQ.len());
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut test_pools(),
                )
                .unwrap()
        };
        assert!(send, "real ciphered AARQ is answered");

        let ui = {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => {
                    assert_eq!(a.result, AssociationResult::Accepted);
                    assert_eq!(
                        a.result_source_diagnostic,
                        AssociateSourceDiagnostic::ServiceUser(
                            cosempdu::acse::AcseServiceUser::AuthenticationRequired
                        )
                    );
                    assert_eq!(a.mechanism_name, Some(MechanismName::HighLevelSecurityGmac));
                    a.user_information.expect("user-information").to_vec()
                }
                other => panic!("expected AARE, got {other:?}"),
            }
        };
        assert_eq!(ui[0], 0x28, "glo-initiateResponse tag");
        let ek = crate::crypto::Aes128::new(&CIPHER_GUEK);
        let plain = unprotect_response(&ui, 0x28, &ek, &CIPHER_GAK, &SERVER_TITLE);
        assert_eq!(plain[0], 0x08, "inner InitiateResponse");
        InitiateResponse::get(&mut Reader::new(&plain)).expect("InitiateResponse decodes");
        assert_eq!(
            state_of(&session, client_sap::CONFIGURATOR),
            Some(AssociationState::Associating)
        );
    }

    /// `LN_WITH_CIPHERING` on an association without a `security_setup_reference`
    /// (public has none) is rejected: there is no security context for that AA
    /// (Green Book 4.5.5, Blue Book 6.2.36).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_rejects_ciphering_without_security_setup() {
        use cosempdu::acse::{
            ACSEApdu, AcseServiceUser, AssociateSourceDiagnostic, AssociationResult,
        };

        // The same real ciphered AARQ as `process_request_accepts_real_ciphered_aarq`
        // (`LN_WITH_CIPHERING`, client title `ABCDEFGH`, ciphered glo-initiateRequest),
        // but sent on the public `client_SAP` (no `security_setup_reference`).
        #[rustfmt::skip]
        const AARQ: [u8; 83] = [
            0x60, 0x51, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x03, 0xA6,
            0x0A, 0x04, 0x08, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x8A, 0x02, 0x07,
            0x80, 0x8B, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x05, 0xAC, 0x12, 0x80, 0x10,
            0x20, 0x15, 0x08, 0x3F, 0x08, 0x20, 0x26, 0x39, 0x01, 0x68, 0x4A, 0x19, 0x4C, 0x3F,
            0x41, 0x08, 0xBE, 0x17, 0x04, 0x15, 0x21, 0x13, 0x20, 0x00, 0x00, 0x00, 0x00, 0x1F,
            0x58, 0x4B, 0x30, 0x32, 0xAF, 0x28, 0x57, 0x07, 0x12, 0xC6, 0x0D, 0x7E, 0x8F,
        ];

        let _hls = HLS_TEST_LOCK.lock().unwrap();

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, client_sap::PUBLIC as u16));

        session.rx_mut()[..AARQ.len()].copy_from_slice(&AARQ);
        session.set_rx_len(AARQ.len());
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::PUBLIC as u16, 1),
                    &mut Pools::<3, 3, 3>::new(),
                )
                .unwrap()
        };
        assert!(send, "rejected AARQ is answered");

        let tx = session.tx();
        let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
        let apdu = &tx[8..8 + apdu_len as usize];
        match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
            ACSEApdu::Aare(a) => {
                assert_eq!(a.result, AssociationResult::RejectedPermanent);
                assert_eq!(
                    a.result_source_diagnostic,
                    AssociateSourceDiagnostic::ServiceUser(
                        AcseServiceUser::ApplicationContextNameNotSupported
                    )
                );
            }
            other => panic!("expected AARE, got {other:?}"),
        }
        assert!(state_of(&session, client_sap::PUBLIC).is_none());
    }

    /// Enforces the two InitiateRequest protection rules (Green Book 9.1.4.4):
    /// a `dedicated_key` requires authenticated+encrypted protection, and the
    /// `security_policy` sets the minimum (authenticated / encrypted request).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_enforces_initiate_protection() {
        use cosempdu::acse::{
            AARQapdu, ACSEApdu, ApplicationContextName, AssociationResult, AuthenticationValue,
            MechanismName,
        };
        use cosempdu::apdu::InitiateRequest;
        use dlms1::ic::security_setup::security_policy as pol;

        const CLIENT_TITLE: [u8; 8] = *b"ABCDEFGH";
        const CTOS: &[u8] = b"K56iVagY";

        // `sc`: A=0x10, E=0x20. Returns whether the AARE was Accepted.
        fn run_case(policy: u8, sc: u8, dedicated: Option<[u8; 16]>) -> bool {
            use dlms1::Enum;

            let _hls = HLS_TEST_LOCK.lock().unwrap();

            // The default catalog exposes `security_policy` (attr 2) as
            // `Static(0)`. Point it at a `Dynamic(4)` slot holding
            // `Enum(policy)` for this case, as if configured out-of-band
            // (slot 4 does not collide with the LDN/secrets at 0/2/3).
            let setup_idx = DEFAULT_OBJECTS
                .iter()
                .position(|o| o.obis() == crate::SECURITY_SETUP_OBIS)
                .expect("Security setup object") as u16;
            // Host-test scratch, reused across the sequential cases (the whole
            // `run_case` runs under `HLS_TEST_LOCK`). Statics instead of
            // `Box::leak` keep the no-heap rule even in the test binary.
            static mut ATTRS: [AttrDesc; crate::ATTRS.len()] =
                crate::merge_attrs::<{ crate::ATTRS.len() }>(
                    &[],
                    crate::OBJECTS,
                    &[],
                    crate::ATTRS,
                );
            static mut POLICY: Enum = Enum(0);
            static mut MUT: [Option<&'static mut dyn Codec>; 5] = [None, None, None, None, None];

            // Reset the shared descriptors, then point `security_policy` (attr 2)
            // at slot 4 holding `Enum(policy)` for this case.
            let (attrs, mutable) = unsafe {
                core::ptr::addr_of_mut!(ATTRS).write(DEFAULT_ATTRS);
                for d in (*core::ptr::addr_of_mut!(ATTRS)).iter_mut() {
                    if d.key.object == setup_idx
                        && d.key.attribute_id == dlms1::ic::security_setup::ATTR_SECURITY_POLICY
                    {
                        d.kind = crate::RomKind::Dynamic(4);
                    }
                }
                core::ptr::addr_of_mut!(POLICY).write(Enum(policy));
                MUT[4] = None;
                MUT[4] = Some(&mut *core::ptr::addr_of_mut!(POLICY));
                (
                    &*core::ptr::addr_of!(ATTRS) as &'static [AttrDesc],
                    &mut *core::ptr::addr_of_mut!(MUT)
                        as &'static mut [Option<&'static mut dyn Codec>],
                )
            };

            let mut server: LogicalDevice = LogicalDevice::new(
                DEFAULT_OBJECTS,
                attrs,
                &[],
                &DEFAULT_CODECS,
                mutable,
                SERVER_SAP,
            );
            server.set_security_keys(crate::SecurityKeys {
                kek: [0; 16],
                guek: CIPHER_GUEK,
                gbek: [0; 16],
                gak: CIPHER_GAK,
            });
            let mut session: Session = connect(&server);
            session.transport_ref =
                TransportRef::Wrapper(Wrapper::new(1, client_sap::CONFIGURATOR as u16));

            let ek = crate::crypto::Aes128::new(&CIPHER_GUEK);
            let dk = dedicated.unwrap_or([0u8; 16]);
            let mut req = InitiateRequest::new(CONF, 1200);
            if dedicated.is_some() {
                req.dedicated_key = Some(&dk);
            }
            let mut init = [0u8; 48];
            let init_len = req.put(&mut ByteBuffer::new(&mut init)).unwrap();
            let init_ui = protect_request(
                0x21,
                false,
                sc,
                0,
                &ek,
                &CIPHER_GAK,
                &CLIENT_TITLE,
                &init[..init_len],
            );

            let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameCiphering);
            aarq.sender_acse_requirements = true;
            aarq.mechanism_name = Some(MechanismName::HighLevelSecurityGmac);
            aarq.calling_ap_title = Some(&CLIENT_TITLE);
            aarq.calling_authentication_value = Some(AuthenticationValue::CharString(CTOS));
            aarq.user_information = Some(&init_ui);
            let mut apdu = [0u8; 256];
            let m = aarq.put(&mut ByteBuffer::new(&mut apdu)).unwrap();

            session.rx_mut()[..m].copy_from_slice(&apdu[..m]);
            session.set_rx_len(m);
            let send = {
                let (associations, _, rx, tx) = session.parts();
                server
                    .process_request(
                        associations,
                        rx,
                        tx,
                        Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                        &mut test_pools(),
                    )
                    .unwrap()
            };
            if !send {
                return false;
            }
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            matches!(
                ACSEApdu::get(&mut Reader::new(apdu)).unwrap(),
                ACSEApdu::Aare(a) if a.result == AssociationResult::Accepted
            )
        }

        // Default policy: encryption-only initiate is accepted.
        assert!(run_case(0, 0x20, None));
        // Dedicated key ⇒ Green Book 9.1.4.4 (Annex 12.2, SC-AE = 0x30): the
        // InitiateRequest shall be authenticated *and* encrypted. Encryption-only
        // (A=0) and authentication-only (E=0) are both rejected.
        assert!(!run_case(0, 0x20, Some([0x11; 16])));
        assert!(!run_case(0, 0x10, Some([0x11; 16])));
        assert!(run_case(0, 0x30, Some([0x11; 16])));
        // Policy: encrypted request (bit 3) ⇒ E=1 required.
        assert!(!run_case(pol::ENCRYPTED_REQUEST, 0x10, None));
        assert!(run_case(pol::ENCRYPTED_REQUEST, 0x30, None));
        // Policy: authenticated request (bit 2) ⇒ A=1 required.
        assert!(!run_case(pol::AUTHENTICATED_REQUEST, 0x20, None));
        assert!(run_case(pol::AUTHENTICATED_REQUEST, 0x30, None));
    }

    /// Interop: the exact AARQ captured from GXDLMSDirector when it sends a
    /// dedicated key (`LN_WITH_CIPHERING`, `glo-initiateRequest` with `SC=0x20`
    /// — E=1, A=0 — carrying a 16-byte key).
    ///
    /// Green Book 9.1.4.4 (Annex 12.2, `SC-AE = 0x30`) requires the
    /// InitiateRequest to be authenticated **and** encrypted when a dedicated key
    /// is present. The client's `A=0` violates that, so the AA must be rejected
    /// rather than accepted with a weaker protection.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_rejects_real_aarq_with_unauthenticated_dedicated_key() {
        use cosempdu::acse::{ACSEApdu, AssociateSourceDiagnostic, AssociationResult};
        use cosempdu::apdu::{ImplicitTagged, InitiateRequest};

        #[rustfmt::skip]
        const AARQ: [u8; 100] = [
            0x60, 0x62, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x03, 0xA6,
            0x0A, 0x04, 0x08, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x8A, 0x02, 0x07,
            0x80, 0x8B, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x05, 0xAC, 0x12, 0x80, 0x10,
            0x74, 0x4C, 0x45, 0x58, 0x26, 0x2E, 0x42, 0x67, 0x13, 0x04, 0x6C, 0x00, 0x3C, 0x0C,
            0x47, 0x1E, 0xBE, 0x28, 0x04, 0x26, 0x21, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, 0x1F,
            0x59, 0x5B, 0xD7, 0x99, 0xA0, 0xE2, 0x5D, 0x9D, 0x6B, 0x1B, 0xDD, 0x61, 0x24, 0xA4,
            0xE0, 0xF2, 0x9B, 0x12, 0x28, 0x0B, 0x12, 0x6E, 0x00, 0xAF, 0x9B, 0xE3, 0x8C, 0x0C,
            0x7B, 0xAF,
        ];
        // Decrypted dedicated key (plaintext: `01 01 10 <key> 00 00 06 ...`).
        const DED: [u8; 16] = [
            0xE7, 0xAD, 0x50, 0xD5, 0x0E, 0x9A, 0x1B, 0xC3, 0x8D, 0xE0, 0x54, 0x02, 0x99, 0x6F,
            0xA6, 0xA8,
        ];
        // `glo-initiateRequest` ciphertext from the same AARQ (`SC=0x20`, IC=0).
        #[rustfmt::skip]
        const INITIATE_CIPHER: [u8; 31] = [
            0x1F, 0x59, 0x5B, 0xD7, 0x99, 0xA0, 0xE2, 0x5D, 0x9D, 0x6B, 0x1B, 0xDD, 0x61, 0x24,
            0xA4, 0xE0, 0xF2, 0x9B, 0x12, 0x28, 0x0B, 0x12, 0x6E, 0x00, 0xAF, 0x9B, 0xE3, 0x8C,
            0x0C, 0x7B, 0xAF,
        ];

        // The client really embedded a dedicated key into an encryption-only
        // payload — this is what makes the AARQ non-conformant, not our parsing.
        {
            let mut iv = [0u8; 12];
            iv[..8].copy_from_slice(b"ABCDEFGH");
            let aes = crate::crypto::Aes128::new(&CIPHER_GUEK);
            let mut pt = [0u8; 31];
            crate::crypto::gcm_ctr(&aes, &iv, &INITIATE_CIPHER, &mut pt);
            let req = InitiateRequest::get(&mut Reader::new(&pt)).expect("InitiateRequest decodes");
            assert_eq!(req.dedicated_key, Some(&DED[..]));
        }

        let _hls = HLS_TEST_LOCK.lock().unwrap();

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut pools = Pools::<3, 3, 3>::new();
        let mut session: Session = connect(&server);
        session.transport_ref =
            TransportRef::Wrapper(Wrapper::new(1, client_sap::CONFIGURATOR as u16));

        session.rx_mut()[..AARQ.len()].copy_from_slice(&AARQ);
        session.set_rx_len(AARQ.len());
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut pools,
                )
                .unwrap()
        };
        assert!(send, "AARQ is answered with a rejection");
        {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => {
                    assert_eq!(a.result, AssociationResult::RejectedPermanent);
                    assert_eq!(
                        a.result_source_diagnostic,
                        AssociateSourceDiagnostic::ServiceUser(
                            cosempdu::acse::AcseServiceUser::AuthenticationFailure
                        )
                    );
                }
                other => panic!("expected AARE, got {other:?}"),
            }
        }
        assert!(
            crate::association(&session.associations, client_sap::CONFIGURATOR).is_none(),
            "AA must not be established"
        );
    }

    /// Interop: the exact AARQ captured from GXDLMSDirector when it sends a
    /// dedicated key **authenticated and encrypted** (`SC=0x30`, as required by
    /// Green Book 9.1.4.4 / Annex 12.2). The AA must be accepted and the key
    /// stored in `Settings::dedicated_key` for the subsequent `ded-*` frames.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn process_request_accepts_real_aarq_with_authenticated_dedicated_key() {
        use cosempdu::acse::{ACSEApdu, AssociationResult};
        use cosempdu::apdu::{ImplicitTagged, InitiateResponse};

        #[rustfmt::skip]
        const AARQ: [u8; 112] = [
            0x60, 0x6E, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x03, 0xA6,
            0x0A, 0x04, 0x08, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x8A, 0x02, 0x07,
            0x80, 0x8B, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x05, 0xAC, 0x12, 0x80, 0x10,
            0x2B, 0x57, 0x4D, 0x52, 0x2C, 0x43, 0x2B, 0x09, 0x2B, 0x24, 0x4C, 0x07, 0x69, 0x03,
            0x2F, 0x3D, 0xBE, 0x34, 0x04, 0x32, 0x21, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x1F,
            0x59, 0x5B, 0xD7, 0x99, 0xA0, 0xE2, 0x5D, 0x9D, 0x6B, 0x1B, 0xDD, 0x61, 0x24, 0xA4,
            0xE0, 0xF2, 0x9B, 0x12, 0x28, 0x0B, 0x12, 0x6E, 0x00, 0xAF, 0x9B, 0xE3, 0x8C, 0x0C,
            0x7B, 0xAF, 0xAC, 0x9C, 0x84, 0x54, 0x4D, 0xF5, 0x53, 0xAD, 0x92, 0xBA, 0xFF, 0x52,
        ];
        // Same dedicated key as in the `SC=0x20` vector (the ciphertext is identical;
        // only the security control byte and the GMAC tag differ).
        const DED: [u8; 16] = [
            0xE7, 0xAD, 0x50, 0xD5, 0x0E, 0x9A, 0x1B, 0xC3, 0x8D, 0xE0, 0x54, 0x02, 0x99, 0x6F,
            0xA6, 0xA8,
        ];
        const SERVER_TITLE: [u8; 8] = [b'K', b'P', b'Z', 0, 0, 0, 0, 0];

        let _hls = HLS_TEST_LOCK.lock().unwrap();

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut pools = test_pools();
        let mut session: Session = connect(&server);
        session.transport_ref =
            TransportRef::Wrapper(Wrapper::new(1, client_sap::CONFIGURATOR as u16));

        session.rx_mut()[..AARQ.len()].copy_from_slice(&AARQ);
        session.set_rx_len(AARQ.len());
        let send = {
            let (associations, _, rx, tx) = session.parts();
            server
                .process_request(
                    associations,
                    rx,
                    tx,
                    Wrapper::new(client_sap::CONFIGURATOR as u16, 1),
                    &mut pools,
                )
                .unwrap()
        };
        assert!(send, "authenticated dedicated-key AARQ is answered");

        let ui = {
            let tx = session.tx();
            let (_, apdu_len) = Wrapper::get(&mut Reader::new(&tx[..8])).unwrap();
            let apdu = &tx[8..8 + apdu_len as usize];
            match ACSEApdu::get(&mut Reader::new(apdu)).unwrap() {
                ACSEApdu::Aare(a) => {
                    assert_eq!(a.result, AssociationResult::Accepted);
                    a.user_information.expect("user-information").to_vec()
                }
                other => panic!("expected AARE, got {other:?}"),
            }
        };
        assert_eq!(ui[0], 0x28, "glo-initiateResponse tag");
        let ek = crate::crypto::Aes128::new(&CIPHER_GUEK);
        let plain = unprotect_response(&ui, 0x28, &ek, &CIPHER_GAK, &SERVER_TITLE);
        assert_eq!(plain[0], 0x08, "inner InitiateResponse");
        InitiateResponse::get(&mut Reader::new(&plain)).expect("InitiateResponse decodes");

        let settings = crate::association(&session.associations, client_sap::CONFIGURATOR)
            .expect("association created");
        let ded = settings.dedicated_slot;
        assert_ne!(ded, crate::NO_SLOT);
        assert_eq!(
            pools.dedicated.slots[ded as usize].map(|s| s.key),
            Some(crate::DedicatedKey::Aes128(DED))
        );

        // The dedicated key is a new EK for this AA: its decryption counter starts
        // at 0, independently of the GUEK counter (already 1 after the AARQ).
        const CLIENT_TITLE: [u8; 8] = *b"ABCDEFGH";
        crate::association_mut(&mut session.associations, client_sap::CONFIGURATOR)
            .unwrap()
            .state
            .set_assoc(AssociationState::Associated);
        let ded_ek = crate::crypto::Aes128::new(&DED);
        let ded_get = protect_request(
            0xD0,
            false,
            0x30,
            0,
            &ded_ek,
            &CIPHER_GAK,
            &CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &ded_get,
            client_sap::CONFIGURATOR,
        )
        .expect("ded GET with IC=0 is served");
        let inner = unprotect_response(&resp, 0xD4, &ded_ek, &CIPHER_GAK, &SERVER_TITLE);
        assert_eq!(inner[0], 0xC4, "inner Get-Response");
        // The dedicated-key encryption counter is its own one (per EK, 9.2.3.3.7.3):
        // it starts at 0 for this AA, so the first response uses IC = 1 — the GUEK
        // counter is already at 1 after the AARE (a shared counter would give 2).
        assert_eq!(
            response_ic(&resp),
            1,
            "dedicated-key response IC starts at 1"
        );

        // Replaying the same dedicated-key IC → Table 89 exception-response.
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &ded_get,
            client_sap::CONFIGURATOR,
        )
        .expect("stale ded IC is answered");
        let e = ExceptionResponse::get(&mut Reader::new(&resp)).expect("exception-response");
        assert_eq!(e.service_error, ServiceError_::InvocationCounterError(1));
    }

    /// Green Book 9.2.3.3.7.3: the client invocation counter belongs to the
    /// encryption key (GUEK), not to the AA, so it keeps increasing across
    /// re-associations. A client that restarts at IC = 0 (e.g. GXDLMSDirector) is
    /// non-conformant: the replayed AARQ is refused (the GUEK decryption counter
    /// verifies it) and stale protected APDUs are answered per Table 89.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn client_invocation_counter_is_monotonic_across_associations() {
        use crate::crypto::Aes128;
        use cosempdu::acse::{AARQapdu, ApplicationContextName, AssociationResult};
        use cosempdu::apdu::InitiateRequest;

        // The default public AA has no Security setup reference (see
        // `process_request_rejects_ciphering_without_security_setup`). Add attr 9
        // for it, so this test can cipher over `client_sap::PUBLIC`.
        const PUBLIC_REF: crate::AttrSpec = crate::AttrSpec {
            key: crate::AssociationLn::new(crate::ASSOC_LN_PUBLIC_OBIS).security_setup_reference(),
            access: crate::RO,
            kind: crate::AttrKind::Static(&crate::SECURITY_SETUP_REF),
        };
        static CIPHER_ATTRS: [AttrDesc; crate::ATTRS.len() + 1] =
            crate::merge_attrs::<{ crate::ATTRS.len() + 1 }>(
                &[],
                crate::OBJECTS,
                crate::ATTRS,
                &[PUBLIC_REF],
            );
        static CIPHER_CODECS: [&dyn Codec; crate::DEFAULT_STATIC_ATTR_COUNT + 1] =
            crate::merge_codecs::<{ crate::DEFAULT_STATIC_ATTR_COUNT + 1 }>(
                crate::ATTRS,
                &[PUBLIC_REF],
            );

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &CIPHER_ATTRS,
            &[],
            &CIPHER_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_security_keys(crate::SecurityKeys {
            kek: [0; 16],
            guek: CIPHER_GUEK,
            gbek: [0; 16],
            gak: CIPHER_GAK,
        });
        let mut pools = Pools::<3, 3, 3>::new();
        let mut session: Session = connect(&server);
        session.transport_ref = TransportRef::Wrapper(Wrapper::new(1, client_sap::PUBLIC as u16));

        let ek = Aes128::new(&CIPHER_GUEK);

        // Ciphered AARQ of an anonymous public AA with the given GUEK IC.
        let aarq_with_ic = |ic: u32| {
            let mut init = [0u8; 32];
            let init_len = InitiateRequest::new(CONF, 1200)
                .put(&mut ByteBuffer::new(&mut init))
                .unwrap();
            let init_ui = protect_request(
                0x21,
                false,
                0x20,
                ic,
                &ek,
                &CIPHER_GAK,
                &CIPHER_CLIENT_TITLE,
                &init[..init_len],
            );
            let mut aarq = AARQapdu::new(ApplicationContextName::LogicalNameCiphering);
            aarq.calling_ap_title = Some(&CIPHER_CLIENT_TITLE);
            aarq.user_information = Some(&init_ui);
            let mut buf = [0u8; 256];
            let n = aarq.put(&mut ByteBuffer::new(&mut buf)).unwrap();
            buf[..n].to_vec()
        };
        let get_with_ic = |ic: u32| {
            protect_request(
                0xC8,
                false,
                0x30,
                ic,
                &ek,
                &CIPHER_GAK,
                &CIPHER_CLIENT_TITLE,
                &plain_ldn_get(),
            )
        };
        // Plain RLRQ, as GXDLMSDirector sends it.
        const RLRQ: [u8; 5] = [0x62, 0x03, 0x80, 0x01, 0x00];

        // AA #1: AARQ IC=0 → GET IC=1. AA #2: AARQ IC=2 → GET IC=3 (continues).
        for (aarq_ic, get_ic) in [(0u32, 1u32), (2, 3)] {
            let aarq = aarq_with_ic(aarq_ic);
            let resp = run_protected(
                &mut server,
                &mut session,
                &mut pools,
                &aarq,
                client_sap::PUBLIC,
            )
            .unwrap_or_else(|| panic!("AARQ IC={aarq_ic} is answered"));
            match ACSEApdu::get(&mut Reader::new(&resp)).unwrap() {
                ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::Accepted),
                other => panic!("AARQ IC={aarq_ic}: expected AARE, got {other:?}"),
            }

            let get = get_with_ic(get_ic);
            let resp = run_protected(
                &mut server,
                &mut session,
                &mut pools,
                &get,
                client_sap::PUBLIC,
            )
            .unwrap_or_else(|| panic!("GET IC={get_ic} is served"));
            let inner = unprotect_response(&resp, 0xCC, &ek, &CIPHER_GAK, &CIPHER_SERVER_TITLE);
            assert_eq!(inner[0], 0xC4, "GET IC={get_ic}: inner Get-Response");

            // A stale IC inside the AA → Table 89 exception-response.
            let stale = get_with_ic(aarq_ic);
            let resp = run_protected(
                &mut server,
                &mut session,
                &mut pools,
                &stale,
                client_sap::PUBLIC,
            )
            .expect("stale IC is answered");
            let e = ExceptionResponse::get(&mut Reader::new(&resp)).expect("exception-response");
            assert_eq!(
                e.service_error,
                ServiceError_::InvocationCounterError(get_ic + 1)
            );

            assert!(
                run_protected(
                    &mut server,
                    &mut session,
                    &mut pools,
                    &RLRQ,
                    client_sap::PUBLIC
                )
                .is_some(),
                "AA: RLRE is sent"
            );
        }

        // AA #3: the client replays its initial IC = 0 → the GUEK decryption
        // counter (now 4) rejects the AARQ; the AA is refused.
        let aarq = aarq_with_ic(0);
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &aarq,
            client_sap::PUBLIC,
        )
        .expect("AARQ is answered with a rejection");
        match ACSEApdu::get(&mut Reader::new(&resp)).unwrap() {
            ACSEApdu::Aare(a) => assert_eq!(a.result, AssociationResult::RejectedPermanent),
            other => panic!("expected AARE, got {other:?}"),
        }
    }

    /// Interop: decrypt the real GXDLMSDirector `glo-get-request` from the log
    /// (`SC=0x20` E=1/A=0, IC=2) — it must be a Get-Request for the association
    /// `object_list` via the base alias (i.e. "Collecting objects").
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn decrypts_real_client_glo_get() {
        use crate::crypto::{gcm_ctr, Aes128};
        use cosempdu::apdu::{GetRequest, ImplicitTagged};

        const CT: [u8; 13] = [
            0xE2, 0x7E, 0x21, 0xA9, 0xF3, 0x6D, 0x32, 0xF0, 0x9B, 0x4D, 0x40, 0xBC, 0xF4,
        ];
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(b"ABCDEFGH");
        iv[8..].copy_from_slice(&2u32.to_be_bytes());
        let aes = Aes128::new(&CIPHER_GUEK);
        let mut pt = [0u8; 13];
        gcm_ctr(&aes, &iv, &CT, &mut pt);

        match GetRequest::get(&mut Reader::new(&pt)).expect("GetRequest decodes") {
            GetRequest::Normal(n) => {
                assert_eq!(
                    n.descriptor.class_id,
                    dlms1::ic::ClassId::AssociationLn.as_u16()
                );
                assert_eq!(n.descriptor.instance_id, crate::ASSOC_LN_BASE_OBIS.bytes);
                assert_eq!(n.descriptor.attribute_id, 2);
            }
            other => panic!("expected normal get, got {other:?}"),
        }
    }

    /// A ciphered AA reserves the protection-envelope overhead from the response
    /// space, so a datablock sized to the buffer still fits once wrapped.
    #[cfg(feature = "tcp")]
    #[test]
    fn ciphered_tx_available_reserves_overhead() {
        use cosempdu::acse::ApplicationContextName;

        let server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        let mut backing = [0u8; crate::TX_BUF];
        let mut b = ByteBuffer::new(&mut backing);
        b.set_pos(crate::WPDU_HEADER_LEN).unwrap();

        let mut ctx = Settings::public();
        let plain = server.tx_available(&ctx, &b);
        ctx.app_context = ApplicationContextName::LogicalNameCiphering;
        let ciphered = server.tx_available(&ctx, &b);

        assert_eq!(plain - ciphered, 29, "reserved envelope overhead");
        assert!(ciphered >= 40, "still room for a small response block");
    }

    /// Dedicated-key ciphering (`ded-get-request 0xD0`): EK = dedicated key, AK = GAK.
    #[cfg(all(feature = "tcp", feature = "hls-gmac", feature = "aes128"))]
    #[test]
    fn process_request_handles_dedicated_key_ciphering() {
        use crate::crypto::Aes128;

        const DED: [u8; 16] = [0x5a; 16];
        let (mut server, mut session, mut pools) = ciphering_session();
        let slot = crate::pool_alloc(
            &mut pools.dedicated.slots,
            crate::DedicatedKeyState::new(crate::DedicatedKey::Aes128(DED)),
        )
        .unwrap();
        crate::association_mut(&mut session.associations, client_sap::PUBLIC)
            .unwrap()
            .dedicated_slot = slot;

        let ded = Aes128::new(&DED);
        let req = protect_request(
            0xD0,
            false,
            0x30,
            1,
            &ded,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("dedicated-key GET is served");
        let inner = unprotect_response(&resp, 0xD4, &ded, &CIPHER_GAK, &CIPHER_SERVER_TITLE);
        assert_eq!(inner[0], 0xC4, "inner Get-Response");
    }

    /// `general-ded-ciphering` `[220]` (`0xDC`).
    #[cfg(all(feature = "tcp", feature = "hls-gmac", feature = "aes128"))]
    #[test]
    fn process_request_handles_general_ded_ciphering() {
        use crate::crypto::Aes128;

        const DED: [u8; 16] = [0x33; 16];
        let (mut server, mut session, mut pools) = ciphering_session();
        let slot = crate::pool_alloc(
            &mut pools.dedicated.slots,
            crate::DedicatedKeyState::new(crate::DedicatedKey::Aes128(DED)),
        )
        .unwrap();
        crate::association_mut(&mut session.associations, client_sap::PUBLIC)
            .unwrap()
            .dedicated_slot = slot;

        let ded = Aes128::new(&DED);
        let req = protect_request(
            0xDC,
            true,
            0x30,
            1,
            &ded,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("general-ded GET is served");
        let inner = unprotect_response(&resp, 0xDC, &ded, &CIPHER_GAK, &CIPHER_SERVER_TITLE);
        assert_eq!(inner[0], 0xC4, "inner Get-Response");
    }

    /// A `ded-*` APDU without a dedicated key → `exception-response
    /// (deciphering-error)` (Table 89).
    #[cfg(all(feature = "tcp", feature = "hls-gmac", feature = "aes128"))]
    #[test]
    fn process_request_answers_ded_without_key() {
        use crate::crypto::Aes128;

        let (mut server, mut session, mut pools) = ciphering_session(); // dedicated_key = None
        let ded = Aes128::new(&[0x5a; 16]);
        let req = protect_request(
            0xD0,
            false,
            0x30,
            1,
            &ded,
            &CIPHER_GAK,
            &CIPHER_CLIENT_TITLE,
            &plain_ldn_get(),
        );
        let resp = run_protected(
            &mut server,
            &mut session,
            &mut pools,
            &req,
            client_sap::PUBLIC as u8,
        )
        .expect("ded without key is answered");
        let e = ExceptionResponse::get(&mut Reader::new(&resp)).expect("exception-response");
        assert_eq!(e.service_error, ServiceError_::DecipheringError);
    }

    /// The GUEK `Invocation counter` object (`0-b-43-1-e-255`, Blue Book 6.2.36)
    /// exposes the invocation counter element of the IV **received from the
    /// client** (the server's lowest acceptable client IC). The server's own
    /// outgoing counter is internal — the client does not need it.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn invocation_counter_objects_are_readable() {
        use crate::{AttrKind, AttrSpec, GetValue};
        use cosempdu::apdu::CosemAttributeDescriptor;
        use cosempdu::data::Data;
        use dlms1::ic::{AttributeKey, ClassId, DataObject};
        use dlms1::obis::ObisCode;

        static COUNTER: DataObject = DataObject::new(crate::INVOCATION_COUNTER_OBIS);
        static OBJ_PAIRS: [(&dyn InterfaceClass, ObisCode); 1] = crate::objects![COUNTER];
        static SPECS: [AttrSpec; 1] = [AttrSpec {
            key: AttributeKey::new(COUNTER.obis, 2),
            access: crate::RO,
            kind: AttrKind::Computed,
        }];
        static OBJECTS: &[&dyn InterfaceClass] = &crate::merge_objects::<1>(&[], &OBJ_PAIRS);
        static ROM_ATTRS: [AttrDesc; 1] = crate::merge_attrs::<1>(&[], &OBJ_PAIRS, &[], &SPECS);

        let mut server: LogicalDevice = LogicalDevice::new(
            OBJECTS,
            &ROM_ATTRS,
            &[],
            &[],
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        {
            let slot = server.security.primary_mut();
            slot.glo_server_ic = 7;
            slot.glo_client_ic = 3;
        }

        let ctx = Settings::public();
        let desc = CosemAttributeDescriptor {
            class_id: ClassId::Data.as_u16(),
            instance_id: crate::INVOCATION_COUNTER_OBIS.bytes,
            attribute_id: 2,
        };
        let GetValue::Computed(kind) = server.lookup_value(desc, &ctx).unwrap() else {
            panic!("expected a computed invocation counter");
        };
        let mut got = [0u8; 8];
        let n = server
            .computed_put(
                kind,
                &ctx,
                &mut ByteBuffer::new(&mut got),
                &Pools::<3, 3, 3>::new().dedicated,
            )
            .unwrap();
        let mut want = [0u8; 8];
        let wn = Data::DoubleLongUnsigned(3)
            .put(&mut ByteBuffer::new(&mut want))
            .unwrap();
        assert_eq!(
            &got[..n],
            &want[..wn],
            "client counter (received from client)"
        );
    }

    /// Mock NVM: a process-wide `Vec<u8>` (tests touching it are serialized by
    /// `HLS_TEST_LOCK`).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    struct TestNvm;
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    static TEST_NVM_MEM: std::sync::Mutex<std::vec::Vec<u8>> =
        std::sync::Mutex::new(std::vec::Vec::new());
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    impl crate::Nvm for TestNvm {
        fn load(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), crate::Error> {
            let mem = TEST_NVM_MEM.lock().unwrap();
            for (i, b) in buf.iter_mut().enumerate() {
                *b = mem.get(offset + i).copied().unwrap_or(0xFF);
            }
            Ok(())
        }
        fn save(&mut self, offset: usize, buf: &[u8]) -> Result<(), crate::Error> {
            let mut mem = TEST_NVM_MEM.lock().unwrap();
            let end = offset + buf.len();
            if mem.len() < end {
                mem.resize(end, 0xFF);
            }
            mem[offset..end].copy_from_slice(buf);
            Ok(())
        }
        fn commit(&mut self) -> Result<(), crate::Error> {
            Ok(())
        }
    }

    /// Security keys and GUEK counters survive a "reboot" via [`crate::Nvm`]:
    /// a fresh `LogicalDevice` restores every provisioned setup's keys
    /// (`KEY_OFF + slot * NVM_KEY_LEN`) and counters (`IC_OFF + slot * NVM_IC_LEN`).
    /// Blank records leave the RAM defaults.
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn security_state_persists_via_nvm() {
        const IC_OFF: usize = 16;
        const KEY_OFF: usize = IC_OFF + 4 * 12; // after the IC area of MAX_SECURITY_SETUPS
        const SECOND: dlms1::obis::ObisCode = dlms1::obis::ObisCode::new(0, 0, 43, 0, 2, 255);

        // Startup order: RAM defaults first (they may reset counters), attach NVM,
        // restore keys, then counters. A second setup is provisioned too, so both
        // per-slot areas (`slot * NVM_KEY_LEN`, `slot * NVM_IC_LEN`) are exercised.
        fn reboot() -> LogicalDevice {
            // The mock NVM keeps its state in `TEST_NVM_MEM`; the handles are
            // zero-sized, so two statics serve the serialized reboots (hot IC
            // region and cold key region are separate backends, distinct offsets
            // in the shared test buffer).
            static mut NVM_IC: TestNvm = TestNvm;
            static mut NVM_KEYS: TestNvm = TestNvm;
            let mut server: LogicalDevice = LogicalDevice::new(
                DEFAULT_OBJECTS,
                &DEFAULT_ATTRS,
                &[],
                &DEFAULT_CODECS,
                unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
                SERVER_SAP,
            );
            server.set_security_keys(crate::SecurityKeys {
                kek: [0; 16],
                guek: CIPHER_GUEK,
                gbek: [0; 16],
                gak: CIPHER_GAK,
            });
            assert_eq!(server.security.provision(SECOND), Some(1));
            // SAFETY: only one `LogicalDevice` outlives a `reboot`; calls are serial
            // (the test drops each server before the next reboot) and the test
            // holds `HLS_TEST_LOCK`.
            server.set_nvm_ic(unsafe { &mut *core::ptr::addr_of_mut!(NVM_IC) }, IC_OFF);
            server.set_nvm_keys(unsafe { &mut *core::ptr::addr_of_mut!(NVM_KEYS) }, KEY_OFF);
            server
        }

        let _hls = HLS_TEST_LOCK.lock().unwrap();
        TEST_NVM_MEM.lock().unwrap().clear();

        let slot0 = |s: &LogicalDevice| {
            (
                s.security.slots[0].glo_server_ic,
                s.security.slots[0].glo_client_ic,
            )
        };
        let slot1 = |s: &LogicalDevice| {
            (
                s.security.slots[1].glo_server_ic,
                s.security.slots[1].glo_client_ic,
            )
        };

        // Blank NVM: no record → RAM defaults, counters 0.
        let mut server = reboot();
        server.load_security_keys().unwrap();
        assert_eq!(server.security.slots[0].keys.guek, CIPHER_GUEK);
        assert_eq!(server.security.slots[0].keys.gak, CIPHER_GAK);
        assert_eq!(server.security.slots[1].keys, crate::SecurityKeys::new());
        server.load_invocation_counters().unwrap();
        assert_eq!(slot0(&server), (0, 0));
        assert_eq!(slot1(&server), (0, 0));

        // Overwrite both setups and persist keys + counters.
        let keys0 = crate::SecurityKeys {
            kek: [3; 16],
            guek: [1; 16],
            gbek: [4; 16],
            gak: [2; 16],
        };
        let keys1 = crate::SecurityKeys {
            kek: [13; 16],
            guek: [11; 16],
            gbek: [14; 16],
            gak: [12; 16],
        };
        server.security.slots[0].keys = keys0;
        server.security.slots[1].keys = keys1;
        // The record stores the server high-water mark, not the exact used IC.
        server.security.slots[0].glo_server_reserved = 41;
        server.security.slots[0].glo_client_ic = 17;
        server.security.slots[1].glo_server_reserved = 52;
        server.security.slots[1].glo_client_ic = 28;
        server.save_security_keys(0);
        server.save_security_keys(1);
        let _ = server.save_invocation_counters(0);
        let _ = server.save_invocation_counters(1);
        drop(server);

        let mut server = reboot();
        server.load_security_keys().unwrap();
        server.load_invocation_counters().unwrap();
        assert_eq!(server.security.slots[0].keys, keys0);
        assert_eq!(server.security.slots[1].keys, keys1);
        assert_eq!(slot0(&server), (41, 17));
        assert_eq!(slot1(&server), (52, 28));
    }

    /// The server IC reserves ahead: the hot record is written about once per
    /// [`crate::SERVER_IC_RESERVE_WINDOW`], and a reboot restarts at the reserved
    /// value (skipping forward, never reusing an IV).
    #[cfg(all(feature = "tcp", feature = "hls-gmac"))]
    #[test]
    fn server_ic_reserves_ahead() {
        use crate::SERVER_IC_RESERVE_WINDOW;

        const OFF: usize = 0;
        let _hls = HLS_TEST_LOCK.lock().unwrap();
        TEST_NVM_MEM.lock().unwrap().clear();

        static mut NVM_IC: TestNvm = TestNvm;
        static mut NVM_IC2: TestNvm = TestNvm;

        let mut server: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        server.set_nvm_ic(unsafe { &mut *core::ptr::addr_of_mut!(NVM_IC) }, OFF);
        // The first IV reserves `1 + WINDOW` *before* it is used.
        assert_eq!(server.next_glo_ic(0), Some(1));
        assert_eq!(
            server.security.slots[0].glo_server_reserved,
            1 + SERVER_IC_RESERVE_WINDOW
        );
        // Within the reservation: no new write, the mark is unchanged.
        assert_eq!(server.next_glo_ic(0), Some(2));
        assert_eq!(
            server.security.slots[0].glo_server_reserved,
            1 + SERVER_IC_RESERVE_WINDOW
        );
        drop(server);

        // A fresh device starts at the reserved mark and continues one past it.
        let mut rebooted: LogicalDevice = LogicalDevice::new(
            DEFAULT_OBJECTS,
            &DEFAULT_ATTRS,
            &[],
            &DEFAULT_CODECS,
            unsafe { &mut *core::ptr::addr_of_mut!(NO_MUT) },
            SERVER_SAP,
        );
        rebooted.set_nvm_ic(unsafe { &mut *core::ptr::addr_of_mut!(NVM_IC2) }, OFF);
        rebooted.load_invocation_counters().unwrap();
        assert_eq!(
            rebooted.server_invocation_counter(),
            1 + SERVER_IC_RESERVE_WINDOW
        );
        assert_eq!(rebooted.next_glo_ic(0), Some(2 + SERVER_IC_RESERVE_WINDOW));
    }
}
