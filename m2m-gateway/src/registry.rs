//! Persistent meter assignment table, keyed by LDN.
//!
//! The table survives WAN link drops: on reconnect the gateway looks the meter
//! up by its LDN first and reuses its virtual wPort, so the HES configuration
//! never has to change.

use std::collections::HashMap;
use std::fmt;

use dlms1::OctetString;

use crate::wport::{is_meter_wport, is_virtual_wport, VIRTUAL_WPORT_COUNT, VIRTUAL_WPORT_MIN};

/// Number of `u64` words needed to track all virtual wPorts.
const OCCUPIED_WORDS: usize = (VIRTUAL_WPORT_COUNT as usize + 63) / 64;

/// Logical Device Name: `octet-string` of up to 16 octets (Blue Book 4.1.8.2:
/// the first 3 octets are the manufacturer ID, followed by up to 13 octets of
/// device-specific data), read from `0-0:42.0.0.255`, attr 2.
pub type Ldn = OctetString<16>;

/// One registered meter's assignment.
///
/// The LDN itself is stored once as the `by_ldn` map key (and once in the
/// `by_virtual` reverse index); it is not duplicated inside this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeterEntry {
    /// The logical device's real (server) wPort, discovered from the SAP
    /// assignment or equal to the Management LD wPort for a single-LD meter.
    /// `0` while the entry was restored from persistence and the meter has not
    /// reconnected yet.
    pub real_wport: u16,
    /// Virtual wPort the gateway assigns for HES addressing: the HES puts it in
    /// the WPDU destination field to select this meter.
    pub virtual_wport: u16,
}

/// Registration table error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The learned meter wPort is outside `1 / 0x10..=0x7E`.
    InvalidMeterWport(u16),
    /// All virtual wPorts are taken.
    VirtualWportsExhausted,
    /// Persisted virtual wPort is outside the gateway range.
    InvalidVirtualWport(u16),
    /// Persisted table contains the same LDN twice.
    DuplicateLdn(Ldn),
    /// Persisted table contains the same virtual wPort twice.
    DuplicateVirtualWport(u16),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::InvalidMeterWport(w) => {
                write!(f, "meter wPort {w:#06x} is not 1 or 0x10..=0x7E")
            }
            RegistryError::VirtualWportsExhausted => write!(f, "no free virtual wPort left"),
            RegistryError::InvalidVirtualWport(w) => {
                write!(f, "virtual wPort {w:#06x} is outside 0x0080..=0xFFFE")
            }
            RegistryError::DuplicateLdn(ldn) => write!(f, "duplicate LDN {ldn:?}"),
            RegistryError::DuplicateVirtualWport(w) => {
                write!(f, "duplicate virtual wPort {w:#06x}")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// LDN → meter assignment table with a virtual-wPort reverse index.
///
/// Occupancy of the virtual wPort range is tracked by a bitset (~8 KB) so the
/// lowest free address is found in O(words) sequential memory (usually the
/// first word) instead of scanning the hash map.
#[derive(Debug)]
pub struct MeterRegistry {
    by_ldn: HashMap<Ldn, MeterEntry>,
    by_virtual: HashMap<u16, Ldn>,
    occupied: [u64; OCCUPIED_WORDS],
}

impl Default for MeterRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MeterRegistry {
    pub fn new() -> Self {
        Self {
            by_ldn: HashMap::new(),
            by_virtual: HashMap::new(),
            occupied: [0; OCCUPIED_WORDS],
        }
    }

    /// Register (or refresh) a meter.
    ///
    /// Idempotent per LDN: a reconnecting meter keeps its virtual wPort (the
    /// spec: look the LDN up before allocating).
    pub fn register(&mut self, ldn: Ldn, real_wport: u16) -> Result<MeterEntry, RegistryError> {
        if !is_meter_wport(real_wport) {
            return Err(RegistryError::InvalidMeterWport(real_wport));
        }

        if let Some(entry) = self.by_ldn.get_mut(&ldn) {
            entry.real_wport = real_wport;
            return Ok(entry.clone());
        }

        let virtual_wport = self.alloc_virtual()?;
        let entry = MeterEntry {
            real_wport,
            virtual_wport,
        };
        self.mark_occupied(virtual_wport);
        self.by_virtual.insert(virtual_wport, ldn);
        self.by_ldn.insert(ldn, entry);
        Ok(entry)
    }

    /// The assignment for `ldn`, if any.
    pub fn entry_for_ldn(&self, ldn: &Ldn) -> Option<&MeterEntry> {
        self.by_ldn.get(ldn)
    }

    /// Restore persisted assignments. `real_wport` is left unknown (`0`) until
    /// the meter reconnects and calls [`Self::register`].
    pub fn restore(&mut self, assignments: &[(Ldn, u16)]) -> Result<(), RegistryError> {
        for (ldn, virtual_wport) in assignments {
            if !is_virtual_wport(*virtual_wport) {
                return Err(RegistryError::InvalidVirtualWport(*virtual_wport));
            }
            if self.by_ldn.contains_key(ldn) {
                return Err(RegistryError::DuplicateLdn(*ldn));
            }
            if self.by_virtual.contains_key(virtual_wport) {
                return Err(RegistryError::DuplicateVirtualWport(*virtual_wport));
            }
            let entry = MeterEntry {
                real_wport: 0,
                virtual_wport: *virtual_wport,
            };
            self.mark_occupied(*virtual_wport);
            self.by_virtual.insert(*virtual_wport, *ldn);
            self.by_ldn.insert(*ldn, entry);
        }
        Ok(())
    }

    /// Remove a persisted assignment (used to roll back a failed persistence
    /// write during registration).
    pub fn unregister(&mut self, ldn: &Ldn) -> Option<MeterEntry> {
        let entry = self.by_ldn.remove(ldn)?;
        self.by_virtual.remove(&entry.virtual_wport);
        self.mark_free(entry.virtual_wport);
        Some(entry)
    }

    /// The LDN and assignment for a virtual (HES-facing) wPort, if any.
    pub fn entry_for_virtual(&self, virtual_wport: u16) -> Option<(&Ldn, &MeterEntry)> {
        let ldn = self.by_virtual.get(&virtual_wport)?;
        self.by_ldn.get_key_value(ldn)
    }

    /// All known assignments as `(LDN, entry)` pairs, in unspecified order.
    /// Includes meters restored from persistence that have not reconnected yet.
    pub fn entries(&self) -> impl Iterator<Item = (&Ldn, &MeterEntry)> {
        self.by_ldn.iter()
    }

    /// Snapshot of the assignment table for the gateway's Management Logical
    /// Device (`SAP assignment`, class 17, `0-0:41.0.0.255` attr 2):
    /// `(SAP = virtual wPort, LDN)`, sorted by virtual wPort. Includes meters
    /// restored from persistence that have not reconnected yet, so the list is
    /// stable across WAN drops.
    pub fn sap_assignment(&self) -> Vec<(u16, Ldn)> {
        let mut entries: Vec<(u16, Ldn)> = self
            .by_ldn
            .iter()
            .map(|(ldn, entry)| (entry.virtual_wport, *ldn))
            .collect();
        entries.sort_by_key(|(virtual_wport, _)| *virtual_wport);
        entries
    }

    /// Number of registered meters.
    pub fn len(&self) -> usize {
        self.by_ldn.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_ldn.is_empty()
    }

    fn virtual_bit(virtual_wport: u16) -> (usize, u64) {
        let index = (virtual_wport - VIRTUAL_WPORT_MIN) as usize;
        (index / 64, 1u64 << (index % 64))
    }

    fn mark_occupied(&mut self, virtual_wport: u16) {
        let (word, bit) = Self::virtual_bit(virtual_wport);
        self.occupied[word] |= bit;
    }

    fn mark_free(&mut self, virtual_wport: u16) {
        let (word, bit) = Self::virtual_bit(virtual_wport);
        self.occupied[word] &= !bit;
    }

    /// Return the lowest free virtual wPort so deleted slots are reused before
    /// allocating higher addresses.
    fn alloc_virtual(&self) -> Result<u16, RegistryError> {
        for (word_index, word) in self.occupied.iter().enumerate() {
            if *word == u64::MAX {
                continue;
            }
            let bit = (!*word).trailing_zeros() as usize;
            let index = word_index * 64 + bit;
            if index < VIRTUAL_WPORT_COUNT as usize {
                return Ok(VIRTUAL_WPORT_MIN + index as u16);
            }
        }
        Err(RegistryError::VirtualWportsExhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ldn(bytes: &[u8]) -> Ldn {
        Ldn::try_new(bytes).unwrap()
    }

    #[test]
    fn assigns_unique_virtual_wports() {
        let mut registry = MeterRegistry::new();
        let a = registry.register(ldn(b"AAAAAA"), 1).unwrap();
        let b = registry.register(ldn(b"BBBBBB"), 0x10).unwrap();
        assert_eq!(a.virtual_wport, VIRTUAL_WPORT_MIN);
        assert_eq!(b.virtual_wport, VIRTUAL_WPORT_MIN + 1);
        assert_eq!(registry.len(), 2);
        let (stored_ldn, entry) = registry.entry_for_virtual(a.virtual_wport).unwrap();
        assert_eq!(*stored_ldn, ldn(b"AAAAAA"));
        assert_eq!(entry.real_wport, 1);
    }

    #[test]
    fn reconnect_by_ldn_reuses_virtual_wport() {
        let mut registry = MeterRegistry::new();
        let first = registry.register(ldn(b"DEV"), 1).unwrap();
        let second = registry.register(ldn(b"DEV"), 1).unwrap();
        assert_eq!(second.virtual_wport, first.virtual_wport);
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn rejects_invalid_meter_wport() {
        let mut registry = MeterRegistry::new();
        assert_eq!(
            registry.register(ldn(b"DEV"), 0x80),
            Err(RegistryError::InvalidMeterWport(0x80))
        );
    }

    #[test]
    fn short_ldn_is_distinct_from_longer_one() {
        let mut registry = MeterRegistry::new();
        let a = registry.register(ldn(b"AB"), 1).unwrap();
        let b = registry
            .register(ldn(b"AB\0\0\0\0\0\0\0\0\0\0\0\0\0\0"), 1)
            .unwrap();
        assert_ne!(a.virtual_wport, b.virtual_wport);
    }

    #[test]
    fn restore_and_unregister_roundtrip() {
        let mut registry = MeterRegistry::new();
        registry
            .restore(&[(ldn(b"A"), 0x0080), (ldn(b"B"), 0x0081)])
            .unwrap();
        assert_eq!(registry.len(), 2);
        assert_eq!(registry.entry_for_ldn(&ldn(b"A")).unwrap().real_wport, 0);

        let reconnected = registry.register(ldn(b"A"), 1).unwrap();
        assert_eq!(reconnected.virtual_wport, 0x0080);
        assert_eq!(reconnected.real_wport, 1);

        let removed = registry.unregister(&ldn(b"B")).unwrap();
        assert_eq!(removed.virtual_wport, 0x0081);
        assert!(registry.entry_for_virtual(0x0081).is_none());
    }

    #[test]
    fn reuses_lowest_freed_virtual_wport() {
        let mut registry = MeterRegistry::new();
        let a = registry.register(ldn(b"A"), 1).unwrap();
        let b = registry.register(ldn(b"B"), 1).unwrap();
        let c = registry.register(ldn(b"C"), 1).unwrap();
        assert_eq!(a.virtual_wport, VIRTUAL_WPORT_MIN);
        assert_eq!(b.virtual_wport, VIRTUAL_WPORT_MIN + 1);
        assert_eq!(c.virtual_wport, VIRTUAL_WPORT_MIN + 2);

        registry.unregister(&ldn(b"A"));
        registry.unregister(&ldn(b"B"));
        let d = registry.register(ldn(b"D"), 1).unwrap();
        assert_eq!(d.virtual_wport, VIRTUAL_WPORT_MIN);
        let e = registry.register(ldn(b"E"), 1).unwrap();
        assert_eq!(e.virtual_wport, VIRTUAL_WPORT_MIN + 1);

        // A restored table also fills the lowest gap first.
        let mut restored = MeterRegistry::new();
        restored
            .restore(&[(ldn(b"A"), 0x0080), (ldn(b"C"), 0x0082)])
            .unwrap();
        let b = restored.register(ldn(b"B"), 1).unwrap();
        assert_eq!(b.virtual_wport, 0x0081);
    }

    #[test]
    fn fills_the_entire_virtual_wport_space() {
        let mut registry = MeterRegistry::new();
        let assignments: Vec<(Ldn, u16)> = (0..crate::wport::VIRTUAL_WPORT_COUNT)
            .map(|i| {
                let ldn = Ldn::try_new(&i.to_be_bytes()).unwrap();
                (ldn, VIRTUAL_WPORT_MIN + i)
            })
            .collect();
        registry.restore(&assignments).unwrap();
        assert_eq!(registry.len(), crate::wport::VIRTUAL_WPORT_COUNT as usize);

        let extra = Ldn::try_new(b"OVERFLOW").unwrap();
        assert_eq!(
            registry.register(extra, 1),
            Err(RegistryError::VirtualWportsExhausted)
        );
    }
}
