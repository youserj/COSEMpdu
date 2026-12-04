//! COSEM Interface Classes and the OBIS Object Identification System
//! (DLMS UA 1000-1 Ed. 14, the "Blue Book").
//!
//! This crate builds on [`cosempdu`] (which provides the COSEM [`Data`] type and
//! the A-XDR codec) and adds the two data-model layers defined by the Blue Book:
//!
//! - [`obis`] — the OBIS Object Identification System (clause 4): the 6-byte
//!   [`ObisCode`] `A.B.C.D.E.F`, its logical-name form, value-group enums and the
//!   short-name (SN) base-name mapping.
//! - [`ic`] — the COSEM interface classes (clause 7): the [`ClassId`] enumeration,
//!   the [`InterfaceClass`] trait and concrete class implementations.
//!
//! The crate is `no_std`-compatible (uses only `core`), mirroring `cosempdu`.
//!
//! The A-XDR encoding rules used by the underlying codec are transcribed in
//! `doc/IEC61334-6-2000/` (index: `doc/REFERENCES.md`).

#![cfg_attr(not(feature = "std"), no_std)]

pub mod common_data_types;
pub mod error;
pub mod ic;
pub mod obis;

pub use common_data_types::{
    Array, ArrayOwned, Bcd, BitString, Boolean, CompactArray, Date, DateTime, DeltaDoubleLong,
    DeltaDoubleLongUnsigned, DeltaInteger, DeltaLong, DeltaLongUnsigned, DeltaUnsigned, DoubleLong,
    DoubleLongUnsigned, Enum, Float32, Float64, Integer, Long, Long64, Long64Unsigned,
    LongUnsigned, NullData, OctetString, OctetStringSized, Time, Unsigned, Utf8String,
    VisibleString,
};
pub use error::{Error, Result};
pub use ic::{
    AttributeInfo, AttributeKey, AttributeType, ClassId, Classifier, CommonDataType,
    InterfaceClass, Validator,
};
pub use obis::ObisCode;
