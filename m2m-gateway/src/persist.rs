//! Persistence for the LDN → virtual wPort assignment table.
//!
//! Two backends are provided:
//!
//! - [`SnapshotJournalStore`] for PC/edge: an atomic snapshot plus an
//!   append-only journal;
//! - [`FixedSlotStore`] for embedded-like storage: fixed-size NVM slots with a
//!   CRC and rotating slot allocation.
//!
//! Only the stable assignment is persisted. `real_wport` is relearned on every
//! reconnect and live TCP/AA state is never restored.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::config::{GatewayConfig, RegistryBackend};
use crate::registry::Ldn;
use crate::wport::is_virtual_wport;

const SNAPSHOT_MAGIC: [u8; 4] = *b"M2MS";
const JOURNAL_MAGIC: [u8; 4] = *b"M2MJ";
const FORMAT_VERSION: u8 = 1;
const JOURNAL_COMPACT_BYTES: u64 = 64 * 1024;
const SLOT_SIZE: usize = 32;
const SLOT_SEQ_LEN: usize = 4;
const SLOT_LDN_LEN: usize = 1;
const SLOT_LDN_OFFSET: usize = SLOT_SEQ_LEN + SLOT_LDN_LEN;
const SLOT_LDN_MAX: usize = 16;
const SLOT_VIRTUAL_OFFSET: usize = SLOT_LDN_OFFSET + SLOT_LDN_MAX;
const SLOT_CRC_OFFSET: usize = SLOT_VIRTUAL_OFFSET + 2;
const SLOT_CRC_LEN: usize = 4;
/// Reserved `virtual_wport` value in a journal/slot record: deletes the LDN.
/// Valid virtual wPorts are `0x0080..=0xFFFE`, so `0` is free for a tombstone.
const TOMBSTONE_WPORT: u16 = 0;

/// One persisted assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredAssignment {
    pub ldn: Ldn,
    pub virtual_wport: u16,
}

/// Persistence interface used by the gateway startup and meter registration.
pub trait RegistryStore: Send {
    /// Read all persisted assignments and seed the in-memory mirror.
    fn load(&mut self) -> io::Result<Vec<StoredAssignment>>;

    /// Append new assignments. Re-appending an unchanged assignment is a no-op.
    fn append(&mut self, new: &[StoredAssignment]) -> io::Result<()>;

    /// Remove an assignment (writes a tombstone). Returns whether it existed.
    fn remove(&mut self, ldn: &Ldn) -> io::Result<bool>;
}

/// Open the configured backend. Persistence is mandatory: the gateway cannot
/// keep stable `LDN → virtual wPort` assignments without it.
pub fn open(config: &GatewayConfig) -> io::Result<Box<dyn RegistryStore>> {
    match config.registry_backend {
        RegistryBackend::SnapshotJournal => {
            Ok(Box::new(SnapshotJournalStore::open(&config.registry_path)?))
        }
        RegistryBackend::FixedSlot => Ok(Box::new(FixedSlotStore::open(
            &config.registry_path,
            config.registry_slots,
        )?)),
    }
}

fn snapshot_path(base: &Path) -> PathBuf {
    base.with_extension("snapshot")
}

fn journal_path(base: &Path) -> PathBuf {
    base.with_extension("journal")
}

fn fixed_slot_path(base: &Path) -> PathBuf {
    base.with_extension("nvm")
}

// ---------------------------------------------------------------------------
// Snapshot + append-only journal (PC)
// ---------------------------------------------------------------------------

/// PC/edge backend: a CRC-protected snapshot plus an append-only journal.
pub struct SnapshotJournalStore {
    snapshot: PathBuf,
    journal: PathBuf,
    data: HashMap<Ldn, u16>,
    journal_bytes: u64,
    journal_valid_len: u64,
}

impl SnapshotJournalStore {
    pub fn open(base: &Path) -> io::Result<Self> {
        let journal = journal_path(base);
        // Create the journal eagerly so the configured path is visible even
        // before the first meter is registered.
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal)?
            .sync_all()?;
        Ok(Self {
            snapshot: snapshot_path(base),
            journal,
            data: HashMap::new(),
            journal_bytes: 0,
            journal_valid_len: 0,
        })
    }

    fn read_snapshot(&mut self) -> io::Result<()> {
        let bytes = match fs::read(&self.snapshot) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let header = 4 + 1 + 3 + 4;
        if bytes.len() < header + 4 {
            return Err(invalid("snapshot is truncated"));
        }
        if bytes[..4] != SNAPSHOT_MAGIC {
            return Err(invalid("bad snapshot magic"));
        }
        if bytes[4] != FORMAT_VERSION {
            return Err(invalid("unsupported snapshot version"));
        }
        let expected_crc = u32::from_be_bytes(
            bytes[bytes.len() - 4..]
                .try_into()
                .map_err(|_| invalid("bad snapshot CRC field"))?,
        );
        if crc32(&bytes[..bytes.len() - 4]) != expected_crc {
            return Err(invalid("snapshot CRC mismatch"));
        }
        let count = u32::from_be_bytes(
            bytes[8..12]
                .try_into()
                .map_err(|_| invalid("bad snapshot count"))?,
        ) as usize;
        let mut pos = 12;
        for _ in 0..count {
            if pos >= bytes.len() - 4 {
                return Err(invalid("snapshot record is truncated"));
            }
            let len = bytes[pos] as usize;
            pos += 1;
            if len == 0 || len > SLOT_LDN_MAX || pos + len + 2 > bytes.len() - 4 {
                return Err(invalid("bad snapshot record"));
            }
            let ldn =
                Ldn::try_new(&bytes[pos..pos + len]).map_err(|_| invalid("bad LDN in snapshot"))?;
            pos += len;
            let virtual_wport = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
            pos += 2;
            if !is_virtual_wport(virtual_wport) {
                return Err(invalid("bad virtual wPort in snapshot"));
            }
            self.data.insert(ldn, virtual_wport);
        }
        if pos != bytes.len() - 4 {
            return Err(invalid("trailing bytes in snapshot"));
        }
        Ok(())
    }

    fn read_journal(&mut self) -> io::Result<()> {
        let bytes = match fs::read(&self.journal) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut pos = 0usize;
        while pos + 4 + 1 + 2 + 4 <= bytes.len() {
            if bytes[pos..pos + 4] != JOURNAL_MAGIC {
                break;
            }
            let len = bytes[pos + 4] as usize;
            if len == 0 || len > SLOT_LDN_MAX {
                break;
            }
            let record_len = 4 + 1 + len + 2 + 4;
            if pos + record_len > bytes.len() {
                break;
            }
            let expected_crc = u32::from_be_bytes(
                bytes[pos + record_len - 4..pos + record_len]
                    .try_into()
                    .map_err(|_| invalid("bad journal CRC field"))?,
            );
            if crc32(&bytes[pos..pos + record_len - 4]) != expected_crc {
                // A torn tail is expected after power loss. Ignore it and
                // everything after it; the next compaction writes a clean
                // snapshot.
                break;
            }
            let ldn_start = pos + 5;
            let ldn = Ldn::try_new(&bytes[ldn_start..ldn_start + len])
                .map_err(|_| invalid("bad LDN in journal"))?;
            let virtual_start = ldn_start + len;
            let virtual_wport =
                u16::from_be_bytes([bytes[virtual_start], bytes[virtual_start + 1]]);
            if virtual_wport == TOMBSTONE_WPORT {
                self.data.remove(&ldn);
            } else if is_virtual_wport(virtual_wport) {
                self.data.insert(ldn, virtual_wport);
            }
            pos += record_len;
        }
        self.journal_valid_len = pos as u64;
        Ok(())
    }

    fn write_snapshot(&self) -> io::Result<()> {
        let mut records: Vec<_> = self.data.iter().collect();
        records.sort_by_key(|(ldn, virtual_wport)| (*virtual_wport, ldn.as_slice().to_vec()));

        let mut out = Vec::with_capacity(12 + records.len() * (1 + SLOT_LDN_MAX + 2) + 4);
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&(records.len() as u32).to_be_bytes());
        for (ldn, virtual_wport) in records {
            out.push(ldn.len() as u8);
            out.extend_from_slice(ldn.as_slice());
            out.extend_from_slice(&virtual_wport.to_be_bytes());
        }
        let crc = crc32(&out);
        out.extend_from_slice(&crc.to_be_bytes());

        let temp = self.snapshot.with_extension("tmp");
        {
            let mut file = File::create(&temp)?;
            file.write_all(&out)?;
            file.sync_all()?;
        }
        match fs::rename(&temp, &self.snapshot) {
            Ok(()) => Ok(()),
            // Windows does not replace an existing destination atomically.
            Err(_) if self.snapshot.exists() => {
                fs::remove_file(&self.snapshot)?;
                fs::rename(&temp, &self.snapshot)
            }
            Err(e) => Err(e),
        }
    }

    fn compact(&mut self) -> io::Result<()> {
        self.write_snapshot()?;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&self.journal)?
            .sync_all()?;
        self.journal_bytes = 0;
        self.journal_valid_len = 0;
        Ok(())
    }

    /// Append raw journal records, repairing a torn tail first.
    fn write_journal(&mut self, records: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&self.journal)?;
        if file.metadata()?.len() > self.journal_valid_len {
            file.set_len(self.journal_valid_len)?;
        }
        file.seek(SeekFrom::End(0))?;
        file.write_all(records)?;
        file.sync_data()?;
        self.journal_bytes += records.len() as u64;
        self.journal_valid_len += records.len() as u64;
        Ok(())
    }
}

fn journal_record(assignment: StoredAssignment) -> Vec<u8> {
    let mut record = Vec::with_capacity(4 + 1 + assignment.ldn.len() + 2 + 4);
    record.extend_from_slice(&JOURNAL_MAGIC);
    record.push(assignment.ldn.len() as u8);
    record.extend_from_slice(assignment.ldn.as_slice());
    record.extend_from_slice(&assignment.virtual_wport.to_be_bytes());
    let crc = crc32(&record);
    record.extend_from_slice(&crc.to_be_bytes());
    record
}

impl RegistryStore for SnapshotJournalStore {
    fn load(&mut self) -> io::Result<Vec<StoredAssignment>> {
        self.data.clear();
        self.journal_valid_len = 0;
        self.read_snapshot()?;
        self.read_journal()?;
        self.journal_bytes = self.journal_valid_len;
        Ok(self
            .data
            .iter()
            .map(|(ldn, virtual_wport)| StoredAssignment {
                ldn: *ldn,
                virtual_wport: *virtual_wport,
            })
            .collect())
    }

    fn append(&mut self, new: &[StoredAssignment]) -> io::Result<()> {
        let mut records = Vec::new();
        let mut pending = Vec::new();
        for assignment in new {
            if self.data.get(&assignment.ldn) == Some(&assignment.virtual_wport) {
                continue;
            }
            records.extend_from_slice(&journal_record(*assignment));
            pending.push(*assignment);
        }
        if records.is_empty() {
            return Ok(());
        }

        self.write_journal(&records)?;
        for assignment in pending {
            self.data.insert(assignment.ldn, assignment.virtual_wport);
        }

        if self.journal_bytes > JOURNAL_COMPACT_BYTES {
            self.compact()?;
        }
        Ok(())
    }

    fn remove(&mut self, ldn: &Ldn) -> io::Result<bool> {
        if !self.data.contains_key(ldn) {
            return Ok(false);
        }
        let record = journal_record(StoredAssignment {
            ldn: *ldn,
            virtual_wport: TOMBSTONE_WPORT,
        });
        self.write_journal(&record)?;
        self.data.remove(ldn);
        if self.journal_bytes > JOURNAL_COMPACT_BYTES {
            self.compact()?;
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Fixed-slot NVM (embedded-style)
// ---------------------------------------------------------------------------

/// Embedded-style backend: fixed-size slots with CRC and rotating allocation.
///
/// A slot is written in sequence; when no free slots remain, the current table
/// is compacted back into the start of the region. This is a file-backed
/// simulation of a fixed-slot NVM; a real flash backend should provide its own
/// erase/wear-levelling policy behind the same `RegistryStore` interface.
pub struct FixedSlotStore {
    file: File,
    slots: usize,
    next_slot: usize,
    next_seq: u32,
    free_slots: usize,
    data: HashMap<Ldn, u16>,
}

impl FixedSlotStore {
    pub fn open(base: &Path, slots: usize) -> io::Result<Self> {
        let path = fixed_slot_path(base);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&path)?;
        let need = (slots * SLOT_SIZE) as u64;
        if file.metadata()?.len() != need {
            file.set_len(need)?;
        }
        Ok(Self {
            file,
            slots,
            next_slot: 0,
            next_seq: 1,
            free_slots: slots,
            data: HashMap::new(),
        })
    }

    fn read_slot(&mut self, index: usize) -> io::Result<[u8; SLOT_SIZE]> {
        let mut slot = [0u8; SLOT_SIZE];
        self.file
            .seek(SeekFrom::Start((index * SLOT_SIZE) as u64))?;
        use std::io::Read;
        self.file.read_exact(&mut slot)?;
        Ok(slot)
    }

    fn write_slot(
        &mut self,
        index: usize,
        seq: u32,
        assignment: StoredAssignment,
    ) -> io::Result<()> {
        let mut slot = [0u8; SLOT_SIZE];
        slot[..4].copy_from_slice(&seq.to_be_bytes());
        slot[4] = assignment.ldn.len() as u8;
        slot[SLOT_LDN_OFFSET..SLOT_LDN_OFFSET + assignment.ldn.len()]
            .copy_from_slice(assignment.ldn.as_slice());
        slot[SLOT_VIRTUAL_OFFSET..SLOT_VIRTUAL_OFFSET + 2]
            .copy_from_slice(&assignment.virtual_wport.to_be_bytes());
        let crc = crc32(&slot[..SLOT_CRC_OFFSET]);
        slot[SLOT_CRC_OFFSET..SLOT_CRC_OFFSET + SLOT_CRC_LEN].copy_from_slice(&crc.to_be_bytes());
        self.file
            .seek(SeekFrom::Start((index * SLOT_SIZE) as u64))?;
        self.file.write_all(&slot)
    }

    fn decode_slot(slot: &[u8; SLOT_SIZE]) -> Option<(u32, StoredAssignment)> {
        let seq = u32::from_be_bytes(slot[..4].try_into().ok()?);
        if seq == 0 {
            return None;
        }
        let len = slot[4] as usize;
        if len == 0 || len > SLOT_LDN_MAX {
            return None;
        }
        let ldn = Ldn::try_new(&slot[SLOT_LDN_OFFSET..SLOT_LDN_OFFSET + len]).ok()?;
        let virtual_wport = u16::from_be_bytes(
            slot[SLOT_VIRTUAL_OFFSET..SLOT_VIRTUAL_OFFSET + 2]
                .try_into()
                .ok()?,
        );
        if virtual_wport != TOMBSTONE_WPORT && !is_virtual_wport(virtual_wport) {
            return None;
        }
        let expected = u32::from_be_bytes(
            slot[SLOT_CRC_OFFSET..SLOT_CRC_OFFSET + SLOT_CRC_LEN]
                .try_into()
                .ok()?,
        );
        if crc32(&slot[..SLOT_CRC_OFFSET]) != expected {
            return None;
        }
        Some((seq, StoredAssignment { ldn, virtual_wport }))
    }

    fn find_free_slot(&mut self, start: usize) -> io::Result<Option<usize>> {
        for offset in 0..self.slots {
            let index = (start + offset) % self.slots;
            let slot = self.read_slot(index)?;
            if Self::decode_slot(&slot).is_none() {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    fn compact(&mut self, data: &HashMap<Ldn, u16>) -> io::Result<()> {
        if data.len() > self.slots {
            return Err(invalid("registry does not fit into fixed slots"));
        }
        let mut records: Vec<_> = data.iter().collect();
        records.sort_by_key(|(ldn, virtual_wport)| (*virtual_wport, ldn.as_slice().to_vec()));

        for index in 0..self.slots {
            if let Some((ldn, virtual_wport)) = records.get(index) {
                self.write_slot(
                    index,
                    1 + index as u32,
                    StoredAssignment {
                        ldn: **ldn,
                        virtual_wport: **virtual_wport,
                    },
                )?;
            } else {
                self.file
                    .seek(SeekFrom::Start((index * SLOT_SIZE) as u64))?;
                self.file.write_all(&[0u8; SLOT_SIZE])?;
            }
        }
        self.file.sync_all()?;
        self.next_seq = 1 + records.len() as u32;
        self.next_slot = records.len() % self.slots;
        self.free_slots = self.slots - records.len();
        Ok(())
    }
}

impl RegistryStore for FixedSlotStore {
    fn load(&mut self) -> io::Result<Vec<StoredAssignment>> {
        self.data.clear();
        let mut latest: HashMap<Ldn, (u32, u16)> = HashMap::new();
        let mut used = 0usize;
        let mut max_seq = 0u32;
        let mut max_seq_slot = 0usize;
        for index in 0..self.slots {
            let slot = self.read_slot(index)?;
            if let Some((seq, assignment)) = Self::decode_slot(&slot) {
                used += 1;
                if seq >= max_seq {
                    max_seq = seq;
                    max_seq_slot = index;
                }
                match latest.get(&assignment.ldn) {
                    Some((old_seq, _)) if *old_seq >= seq => {}
                    _ => {
                        latest.insert(assignment.ldn, (seq, assignment.virtual_wport));
                    }
                }
            }
        }
        self.data = latest
            .into_iter()
            .filter_map(|(ldn, (_, virtual_wport))| {
                (virtual_wport != TOMBSTONE_WPORT).then_some((ldn, virtual_wport))
            })
            .collect();
        self.next_seq = max_seq.saturating_add(1);
        self.next_slot = if used >= self.slots {
            0
        } else {
            (max_seq_slot + 1) % self.slots
        };
        self.free_slots = self.slots - used;
        Ok(self
            .data
            .iter()
            .map(|(ldn, virtual_wport)| StoredAssignment {
                ldn: *ldn,
                virtual_wport: *virtual_wport,
            })
            .collect())
    }

    fn append(&mut self, new: &[StoredAssignment]) -> io::Result<()> {
        let mut to_write = Vec::new();
        let mut merged = self.data.clone();
        for assignment in new {
            if self.data.get(&assignment.ldn) == Some(&assignment.virtual_wport) {
                continue;
            }
            to_write.push(*assignment);
            merged.insert(assignment.ldn, assignment.virtual_wport);
        }
        if to_write.is_empty() {
            return Ok(());
        }
        if self.free_slots < to_write.len() {
            self.compact(&merged)?;
            self.data = merged;
            return Ok(());
        }

        let mut slot = self.next_slot;
        for assignment in &to_write {
            let index = match self.find_free_slot(slot)? {
                Some(index) => index,
                None => {
                    self.compact(&merged)?;
                    self.data = merged;
                    return Ok(());
                }
            };
            self.write_slot(index, self.next_seq, *assignment)?;
            self.next_seq = self.next_seq.saturating_add(1);
            self.free_slots -= 1;
            slot = (index + 1) % self.slots;
        }
        self.file.sync_data()?;
        for assignment in to_write {
            self.data.insert(assignment.ldn, assignment.virtual_wport);
        }
        self.next_slot = slot;
        Ok(())
    }

    fn remove(&mut self, ldn: &Ldn) -> io::Result<bool> {
        if !self.data.contains_key(ldn) {
            return Ok(false);
        }
        let mut merged = self.data.clone();
        merged.remove(ldn);
        if self.free_slots == 0 {
            self.compact(&merged)?;
            self.data = merged;
            return Ok(true);
        }
        let Some(index) = self.find_free_slot(self.next_slot)? else {
            self.compact(&merged)?;
            self.data = merged;
            return Ok(true);
        };
        self.write_slot(
            index,
            self.next_seq,
            StoredAssignment {
                ldn: *ldn,
                virtual_wport: TOMBSTONE_WPORT,
            },
        )?;
        self.next_seq = self.next_seq.saturating_add(1);
        self.free_slots -= 1;
        self.next_slot = (index + 1) % self.slots;
        self.file.sync_data()?;
        self.data.remove(ldn);
        Ok(true)
    }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemoryStore {
    data: HashMap<Ldn, u16>,
}

#[cfg(test)]
impl RegistryStore for MemoryStore {
    fn load(&mut self) -> io::Result<Vec<StoredAssignment>> {
        Ok(self
            .data
            .iter()
            .map(|(ldn, virtual_wport)| StoredAssignment {
                ldn: *ldn,
                virtual_wport: *virtual_wport,
            })
            .collect())
    }

    fn append(&mut self, new: &[StoredAssignment]) -> io::Result<()> {
        for assignment in new {
            self.data.insert(assignment.ldn, assignment.virtual_wport);
        }
        Ok(())
    }

    fn remove(&mut self, ldn: &Ldn) -> io::Result<bool> {
        Ok(self.data.remove(ldn).is_some())
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_base(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("m2m-registry-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("registry")
    }

    fn ldn(bytes: &[u8]) -> Ldn {
        Ldn::try_new(bytes).unwrap()
    }

    #[test]
    fn snapshot_journal_roundtrip() {
        let base = temp_base("journal");
        {
            let mut store = SnapshotJournalStore::open(&base).unwrap();
            store.load().unwrap();
            store
                .append(&[
                    StoredAssignment {
                        ldn: ldn(b"METER-A"),
                        virtual_wport: 0x0080,
                    },
                    StoredAssignment {
                        ldn: ldn(b"METER-B"),
                        virtual_wport: 0x0081,
                    },
                ])
                .unwrap();
            store.compact().unwrap();
        }
        let mut store = SnapshotJournalStore::open(&base).unwrap();
        let mut loaded = store.load().unwrap();
        loaded.sort_by_key(|a| a.virtual_wport);
        assert_eq!(
            loaded,
            vec![
                StoredAssignment {
                    ldn: ldn(b"METER-A"),
                    virtual_wport: 0x0080,
                },
                StoredAssignment {
                    ldn: ldn(b"METER-B"),
                    virtual_wport: 0x0081,
                },
            ]
        );
        let _ = std::fs::remove_dir_all(base.parent().unwrap());
    }

    #[test]
    fn fixed_slot_roundtrip() {
        let base = temp_base("nvm");
        {
            let mut store = FixedSlotStore::open(&base, 4).unwrap();
            store.load().unwrap();
            for (i, name) in [b"A".as_slice(), b"B", b"C", b"D"].iter().enumerate() {
                store
                    .append(&[StoredAssignment {
                        ldn: ldn(name),
                        virtual_wport: 0x0080 + i as u16,
                    }])
                    .unwrap();
            }
        }
        let mut store = FixedSlotStore::open(&base, 4).unwrap();
        let mut loaded = store.load().unwrap();
        loaded.sort_by_key(|a| a.virtual_wport);
        assert_eq!(loaded.len(), 4);
        assert_eq!(loaded[0].ldn, ldn(b"A"));
        assert_eq!(loaded[3].ldn, ldn(b"D"));
        let _ = std::fs::remove_dir_all(base.parent().unwrap());
    }

    #[test]
    fn journal_remove_persists_tombstone() {
        let base = temp_base("journal-remove");
        {
            let mut store = SnapshotJournalStore::open(&base).unwrap();
            store.load().unwrap();
            store
                .append(&[
                    StoredAssignment {
                        ldn: ldn(b"METER-A"),
                        virtual_wport: 0x0080,
                    },
                    StoredAssignment {
                        ldn: ldn(b"METER-B"),
                        virtual_wport: 0x0081,
                    },
                ])
                .unwrap();
            assert!(store.remove(&ldn(b"METER-A")).unwrap());
            assert!(!store.remove(&ldn(b"METER-A")).unwrap());
        }
        let mut store = SnapshotJournalStore::open(&base).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(
            loaded,
            vec![StoredAssignment {
                ldn: ldn(b"METER-B"),
                virtual_wport: 0x0081,
            }]
        );
        let _ = std::fs::remove_dir_all(base.parent().unwrap());
    }

    #[test]
    fn fixed_slot_remove_persists_tombstone() {
        let base = temp_base("nvm-remove");
        {
            let mut store = FixedSlotStore::open(&base, 4).unwrap();
            store.load().unwrap();
            store
                .append(&[
                    StoredAssignment {
                        ldn: ldn(b"METER-A"),
                        virtual_wport: 0x0080,
                    },
                    StoredAssignment {
                        ldn: ldn(b"METER-B"),
                        virtual_wport: 0x0081,
                    },
                ])
                .unwrap();
            assert!(store.remove(&ldn(b"METER-A")).unwrap());
            assert!(!store.remove(&ldn(b"METER-A")).unwrap());
        }
        let mut store = FixedSlotStore::open(&base, 4).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(
            loaded,
            vec![StoredAssignment {
                ldn: ldn(b"METER-B"),
                virtual_wport: 0x0081,
            }]
        );

        // Re-registering the removed LDN after the tombstone must work.
        store
            .append(&[StoredAssignment {
                ldn: ldn(b"METER-A"),
                virtual_wport: 0x0082,
            }])
            .unwrap();
        let mut loaded = store.load().unwrap();
        loaded.sort_by_key(|a| a.virtual_wport);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].ldn, ldn(b"METER-B"));
        assert_eq!(loaded[1].ldn, ldn(b"METER-A"));
        assert_eq!(loaded[1].virtual_wport, 0x0082);
        let _ = std::fs::remove_dir_all(base.parent().unwrap());
    }
}
