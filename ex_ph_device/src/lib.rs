//! A **physical device**: several [`LogicalDevice`]s on one physical input.
//!
//! A physical DLMS/COSEM device may contain more than one logical device. Each
//! logical device has its own COSEM object model, its own `server_SAP`
//! (`destination wPort`) and its own `Security setup` / keys, while the physical
//! device shares one transport input and one RAM budget for the cold-state pools
//! ([`Pools`]: dedicated keys, block transfers, HLS handshakes).
//!
//! This example crate wires up a ready-made device with [`LOGICAL_DEVICE_COUNT`]
//! logical devices on top of the generic [`server::PhysicalDevice`]:
//!
//! - [`OBJECTS`], [`ATTRS`] and [`CODECS`] — one **shared ROM catalog**. The
//!   application attributes are `Static` values ([`SERIAL`], [`REGISTER`]), so
//!   all logical devices read the same bytes without extra RAM;
//! - mutable RAM slots are **per logical device** (the base LDN in slot 0 and the
//!   LLS secrets in slots 2/3), so each logical device has its own device name and
//!   passwords. Slot 1 is reserved;
//! - the logical devices get `server_SAP = SERVER_SAP + i` (1, 2, 3) and are
//!   routed by `PhysicalDevice::dispatcher` (feature `tcp`/`ble`).
//!
//! No heap is used: all storage is `static`.
//!
//! ## Examples (feature `tcp`)
//!
//! ```text
//! # one listener, three logical devices routed by `Dispatcher`
//! cargo run -p ex_ph_device --features tcp --example tcp-server
//! # one connection per `server_SAP` (AARQ + GET on the shared attributes)
//! cargo run -p ex_ph_device --features tcp --example tcp-client
//! ```
//!
//! ```no_run
//! use ex_ph_device::{new, PhysicalDevice};
//!
//! let mut device: PhysicalDevice<3, 3, 3, 3> = new();
//! // HLS (`hls-gmac` / ECDSA) requires a cryptographic random source; without it
//! // those associations are refused (fail-closed). Pass the hardware TRNG:
//! // device.pools.set_rng(trng_fill);
//! // e.g. provision per-logical-device keys before serving:
//! for logical_device in &mut device.logical_devices {
//!     // logical_device.set_security_keys(...);
//!     // logical_device.set_nvm_ic(ic_nvm, ic_offset);   // hot: counters
//!     // logical_device.set_nvm_keys(key_nvm, key_offset); // cold: keys
//!     let _ = logical_device.server_sap();
//! }
//! ```

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(test)]
extern crate std;

use cosempdu::data::Codec;
use dlms1::common_data_types::DoubleLongUnsigned;
use dlms1::ic::{AttributeAccessMode, AttributeKey, DataObject, InterfaceClass, Register};
use dlms1::obis::ObisCode;
use dlms1::{OctetString, OctetStringSized};
use server::{
    Access, AttrDesc, AttrKind, AttrSpec, LogicalDevice, MethodDesc, OnceCell, Pools, SERVER_SAP,
};

/// Number of logical devices in a [`PhysicalDevice`].
pub const LOGICAL_DEVICE_COUNT: usize = 3;

/// Default LLS password (the standard DLMS `ABCDEFGH`), per logical device.
const DEFAULT_LLS_SECRET: &[u8] = b"ABCDEFGH";

/// Mutable RAM slots of one logical device: LDN (0), Security setup
/// `security_policy` (1, `hls-gmac` only), reader LLS secret (2), configurator
/// LLS secret (3).
const MUTABLE_SLOTS: usize = 4;

// ---------------------------------------------------------------------------
// Shared static attributes (ROM): one catalog for every logical device
// ---------------------------------------------------------------------------

static SERIAL_OBJ: DataObject = DataObject::new(ObisCode::new(0, 0, 96, 1, 0, 255));
static REGISTER_OBJ: Register = Register::new(ObisCode::new(1, 0, 1, 8, 0, 255));

/// Shared read-only serial number (`Static`, same value for all logical devices).
pub static SERIAL: OctetString<16> = OctetString::new(b"PHYS-DEVICE-001");

/// Shared read-only register (`Static`, same value for all logical devices).
pub static REGISTER: DoubleLongUnsigned = DoubleLongUnsigned(1000);

/// Application object catalog (on top of [`server::OBJECTS`]).
const APP_OBJECTS: &[(&dyn InterfaceClass, ObisCode)] = &[
    (&SERIAL_OBJ, SERIAL_OBJ.obis),
    (&REGISTER_OBJ, REGISTER_OBJ.obis),
];

/// Read-only rights for every client level.
const RO: Access = Access::new(
    AttributeAccessMode::ReadOnly,
    AttributeAccessMode::ReadOnly,
    AttributeAccessMode::ReadOnly,
);

/// Application attribute table (on top of [`server::ATTRS`]): `Static` values only.
const APP_ATTRS: &[AttrSpec] = &[
    AttrSpec {
        key: AttributeKey::new(SERIAL_OBJ.obis, 2),
        access: RO,
        kind: AttrKind::Static(&SERIAL),
    },
    AttrSpec {
        key: AttributeKey::new(REGISTER_OBJ.obis, 2),
        access: RO,
        kind: AttrKind::Static(&REGISTER),
    },
];

/// ROM object catalog shared by all logical devices (default + application objects).
pub static OBJECTS: &[&dyn InterfaceClass] = &server::merge_objects::<
    { server::OBJECTS.len() + APP_OBJECTS.len() },
>(server::OBJECTS, APP_OBJECTS);

/// ROM attribute catalog shared by all logical devices (default + application attrs).
pub static ATTRS: [AttrDesc; server::ATTRS.len() + APP_ATTRS.len()] =
    server::merge_attrs::<{ server::ATTRS.len() + APP_ATTRS.len() }>(
        server::OBJECTS,
        APP_OBJECTS,
        server::ATTRS,
        APP_ATTRS,
    );

/// ROM codec array for the `Static` attributes (shared by all logical devices).
pub static CODECS: &[&dyn Codec] = &server::merge_codecs::<
    { server::static_attr_count(server::ATTRS) + server::static_attr_count(APP_ATTRS) },
>(server::ATTRS, APP_ATTRS);

/// Method registry of the physical device (`key_transfer`, HLS methods, ...).
static METHODS: [MethodDesc; server::METHOD_COUNT] =
    server::merge_methods::<{ server::METHOD_COUNT }>(
        server::OBJECTS,
        APP_OBJECTS,
        server::METHODS,
        &[],
    );

// ---------------------------------------------------------------------------
// Per-logical-device RAM slots
// ---------------------------------------------------------------------------

/// RAM slots of every logical device (mutated only during [`new`]).
static mut MUT: [[Option<&'static mut dyn Codec>; MUTABLE_SLOTS]; LOGICAL_DEVICE_COUNT] =
    [const { [None, None, None, None] }; LOGICAL_DEVICE_COUNT];

/// Base LDN of each logical device (RAM slot 0).
static LDN: [OnceCell<OctetStringSized<16>>; LOGICAL_DEVICE_COUNT] =
    [const { OnceCell::new() }; LOGICAL_DEVICE_COUNT];
/// Reader association's LLS secret (RAM slot 2).
static SECRET_READER: [OnceCell<OctetString<16>>; LOGICAL_DEVICE_COUNT] =
    [const { OnceCell::new() }; LOGICAL_DEVICE_COUNT];
/// Configurator association's LLS secret (RAM slot 3).
static SECRET_CONFIGURATOR: [OnceCell<OctetString<16>>; LOGICAL_DEVICE_COUNT] =
    [const { OnceCell::new() }; LOGICAL_DEVICE_COUNT];
/// Security setup `security_policy` (RAM slot 1, `hls-gmac` only).
#[cfg(feature = "hls-gmac")]
static POLICY: [OnceCell<dlms1::Enum>; LOGICAL_DEVICE_COUNT] =
    [const { OnceCell::new() }; LOGICAL_DEVICE_COUNT];

/// Guards the one-time initialization of the `static` RAM slots.
static INIT: OnceCell<()> = OnceCell::new();

/// Default base LDN of logical device `index`: `MAN_ID` + zeros + the device
/// index in the last octet, so every logical device has a distinct server
/// system title (`MAN_ID` + last 5 octets of the LDN).
const fn default_ldn(index: usize) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0] = server::MAN_ID[0];
    bytes[1] = server::MAN_ID[1];
    bytes[2] = server::MAN_ID[2];
    bytes[15] = (index + 1) as u8;
    bytes
}

// ---------------------------------------------------------------------------
// PhysicalDevice
// ---------------------------------------------------------------------------

/// The example physical device: [`LOGICAL_DEVICE_COUNT`] logical devices that
/// share one ROM catalog ([`OBJECTS`]/[`ATTRS`]/[`CODECS`]) and one [`Pools`].
///
/// This is the generic [`server::PhysicalDevice`] with the demo's logical-device
/// count fixed. `N` — maximum concurrent transport connections of the physical
/// device (and the `LogicalDevice` session-capacity parameter); `D`/`BT`/`H` —
/// the shared pool depths (dedicated keys / datablock transfers / HLS handshakes).
pub type PhysicalDevice<
    const N: usize = 3,
    const D: usize = 3,
    const BT: usize = 3,
    const H: usize = 3,
> = server::PhysicalDevice<LOGICAL_DEVICE_COUNT, N, D, BT, H>;

/// Build the example device: [`LOGICAL_DEVICE_COUNT`] logical devices that share
/// the ROM catalog and one [`Pools`].
///
/// Logical device `i` gets `server_SAP = SERVER_SAP + i`, the shared ROM catalog
/// and its own RAM slots (base LDN + the two LLS secrets).
///
/// # Panics
///
/// On the second call in one process: the mutable slots are `static`
/// (no heap, one physical device per firmware image).
pub fn new<const N: usize, const D: usize, const BT: usize, const H: usize>(
) -> PhysicalDevice<N, D, BT, H> {
    // One physical device per process: the mutable RAM slots are static.
    INIT.init(());

    let logical_devices: [LogicalDevice<N>; LOGICAL_DEVICE_COUNT] = core::array::from_fn(|index| {
        let ldn = LDN[index].init(OctetStringSized(default_ldn(index)));
        let reader = SECRET_READER[index].init(OctetString::new(DEFAULT_LLS_SECRET));
        let configurator = SECRET_CONFIGURATOR[index].init(OctetString::new(DEFAULT_LLS_SECRET));

        // SAFETY: `INIT` guarantees this runs once, so the `&'static mut`
        // slices handed to the logical devices are disjoint and unique.
        let mutable: &'static mut [Option<&'static mut dyn Codec>] =
            unsafe { &mut *core::ptr::addr_of_mut!(MUT[index]) };
        mutable[0] = Some(ldn);
        mutable[2] = Some(reader);
        mutable[3] = Some(configurator);
        #[cfg(feature = "hls-gmac")]
        {
            mutable[1] = Some(POLICY[index].init(dlms1::Enum(0)));
        }

        LogicalDevice::with_capacity(
            OBJECTS,
            &ATTRS,
            &METHODS,
            CODECS,
            mutable,
            SERVER_SAP + index as u16,
        )
    });

    PhysicalDevice {
        logical_devices,
        pools: Pools::new(),
        connection_manager: server::ConnectionManager::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One physical device with three logical devices: unique SAPs, the shared
    /// static catalog and the per-device mutable slots.
    #[test]
    fn physical_device_has_three_logical_devices() {
        #[allow(unused_mut)] // `mut` is needed only with `tcp`/`ble` (dispatcher)
        let mut device: PhysicalDevice<3, 3, 3, 3> = new();

        assert_eq!(device.logical_devices.len(), LOGICAL_DEVICE_COUNT);
        let saps: std::vec::Vec<u16> = device
            .logical_devices
            .iter()
            .map(|logical_device| logical_device.server_sap())
            .collect();
        assert_eq!(saps, std::vec![SERVER_SAP, SERVER_SAP + 1, SERVER_SAP + 2]);

        // The shared ROM catalog includes the application objects and attrs.
        assert_eq!(ATTRS.len(), server::ATTRS.len() + APP_ATTRS.len());
        assert!(OBJECTS.len() == server::OBJECTS.len() + APP_OBJECTS.len());

        // Each logical device got its own mutable slots (distinct LDNs => distinct
        // server system titles; they are derived from the LDN's last 5 octets).
        assert!(device.logical_device(SERVER_SAP).is_some());
        assert!(device.logical_device(SERVER_SAP + 2).is_some());
        assert!(device.logical_device(SERVER_SAP + 3).is_none());

        #[cfg(any(feature = "tcp", feature = "ble"))]
        {
            let dispatcher = device.dispatcher();
            assert!(dispatcher.device(SERVER_SAP).is_some());
            assert!(dispatcher.device(SERVER_SAP + 2).is_some());
            assert!(dispatcher.device(0).is_none());
        }
    }
}
