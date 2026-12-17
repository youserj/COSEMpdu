//! NOR flash emulator for the PC (`pc-nor` feature).
//!
//! Models the W25Q16JL family: 2 MiB, **4 KiB erase sectors**, 256 B program
//! pages, NOR program semantics (a program may only clear bits, `1 -> 0`, so a
//! page must be erased first), per-sector erase counters and an endurance
//! limit (100 000 cycles by default).
//!
//! Storage strategy is an **A/B snapshot** of the whole region: `save` updates
//! an in-RAM key/value map (key = the `Nvm::save` offset), `commit` writes that
//! snapshot into the inactive bank, erasing the sectors it reuses. This keeps
//! *cold* keys (values not rewritten for a long time) safe across reclamation —
//! unlike a single global ring, which would drop them when its sector is erased.
//! The bank header is `magic | generation | used | crc`; each entry is
//! `key (u64) | len (u16) | crc32 | data`.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

/// Erase sector.
const SECTOR: usize = 4096;
/// Total media size (W25Q16JL) and the two A/B banks.
const SECTORS: usize = 512;
const BANKS: usize = 2;
const BANK_SECTORS: usize = SECTORS / BANKS;
const BANK_SIZE: usize = SECTOR * BANK_SECTORS;

/// Bank header: magic (4) + generation (4) + used (4) + crc32 of gen+used (4).
const MAGIC: [u8; 4] = *b"AB01";
const HEADER: usize = 16;
/// Entry header: key (8) + len (2) + crc32 (4).
const ENTRY_HEADER: usize = 14;

pub struct NorNvm {
    file: File,
    /// Logical flash image (`0xFF` = erased), `SECTORS * SECTOR` bytes.
    image: Vec<u8>,
    /// Current snapshot keyed by the `save` offset.
    entries: HashMap<u64, Vec<u8>>,
    /// Bank holding the current snapshot.
    active: usize,
    /// Generation of the current snapshot.
    generation: u32,
    /// `save` happened since the last `commit`.
    pending: bool,
    /// Erase cycles per sector (wear).
    erasures: Vec<u32>,
    endurance: u32,
    /// Sectors changed since the last commit.
    dirty: Vec<bool>,
}

impl NorNvm {
    pub fn open(path: &str) -> std::io::Result<Self> {
        Self::open_with(path, 100_000)
    }

    pub fn open_with(path: &str, endurance: u32) -> std::io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut image = vec![0xFFu8; SECTOR * SECTORS];
        let len = file.metadata()?.len() as usize;
        if len > 0 {
            file.seek(SeekFrom::Start(0))?;
            let n = len.min(image.len());
            file.read_exact(&mut image[..n]).ok();
        }

        // Pick the newest valid bank.
        let mut best: Option<(usize, u32, Vec<(u64, Vec<u8>)>)> = None;
        for bank in 0..BANKS {
            let Some((generation, used)) = bank_header(&image, bank) else {
                continue;
            };
            let Some(entries) = parse_bank(&image, bank, used) else {
                continue;
            };
            if best
                .as_ref()
                .map_or(true, |(_, g, _)| seq_after(generation, *g))
            {
                best = Some((bank, generation, entries));
            }
        }
        let (active, generation, entries) = best.unwrap_or_else(|| {
            (
                0,
                0,
                Vec::new(), // placeholder: filled below
            )
        });
        let entries = entries.into_iter().collect();

        Ok(Self {
            file,
            image,
            entries,
            active,
            generation,
            pending: false,
            erasures: vec![0; SECTORS],
            endurance,
            dirty: vec![false; SECTORS],
        })
    }

    /// Erase cycles accumulated per sector (for tests / diagnostics).
    #[cfg(test)]
    pub fn erasures(&self) -> &[u32] {
        &self.erasures
    }

    fn erase_sector(&mut self, sector: usize) -> Result<(), server::Error> {
        if self.erasures[sector] >= self.endurance {
            return Err(server::Error::Storage("nor: endurance exceeded"));
        }
        self.erasures[sector] += 1;
        let start = sector * SECTOR;
        self.image[start..start + SECTOR].fill(0xFF);
        self.dirty[sector] = true;
        Ok(())
    }
}

fn bank_header(image: &[u8], bank: usize) -> Option<(u32, usize)> {
    let base = bank * BANK_SIZE;
    let h = &image[base..base + HEADER];
    if h[..4] != MAGIC {
        return None;
    }
    let used = u32::from_be_bytes(h[8..12].try_into().ok()?) as usize;
    let crc = u32::from_be_bytes(h[12..16].try_into().ok()?);
    if crc != crc32(&h[4..12]) || used < HEADER || used > BANK_SIZE {
        return None;
    }
    let generation = u32::from_be_bytes(h[4..8].try_into().ok()?);
    Some((generation, used))
}

fn parse_bank(image: &[u8], bank: usize, used: usize) -> Option<Vec<(u64, Vec<u8>)>> {
    let base = bank * BANK_SIZE;
    let mut off = HEADER;
    let mut out = Vec::new();
    while off < used {
        if off + ENTRY_HEADER > used {
            return None;
        }
        let h = &image[base + off..base + off + ENTRY_HEADER];
        let key = u64::from_be_bytes(h[0..8].try_into().ok()?);
        let len = u16::from_be_bytes(h[8..10].try_into().ok()?) as usize;
        let crc = u32::from_be_bytes(h[10..14].try_into().ok()?);
        off += ENTRY_HEADER;
        if off + len > used {
            return None;
        }
        let data = &image[base + off..base + off + len];
        if crc32(data) != crc {
            return None;
        }
        out.push((key, data.to_vec()));
        off += len;
    }
    Some(out)
}

/// Wrap-safe `a` is after `b`.
fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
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

impl server::Nvm for NorNvm {
    fn load(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), server::Error> {
        match self.entries.get(&(offset as u64)) {
            Some(value) => {
                let n = value.len().min(buf.len());
                buf[..n].copy_from_slice(&value[..n]);
                if n < buf.len() {
                    buf[n..].fill(0xFF);
                }
            }
            None => buf.fill(0xFF),
        }
        Ok(())
    }

    fn save(&mut self, offset: usize, buf: &[u8]) -> Result<(), server::Error> {
        if buf.len() > u16::MAX as usize {
            return Err(server::Error::Storage("nor: value too large"));
        }
        self.entries.insert(offset as u64, buf.to_vec());
        self.pending = true;
        Ok(())
    }

    fn commit(&mut self) -> Result<(), server::Error> {
        if !self.pending {
            return Ok(());
        }

        // Serialise the whole snapshot into the inactive bank.
        let target = 1 - self.active;
        let generation = self.generation.wrapping_add(1);
        let mut out = Vec::with_capacity(HEADER + self.entries.len() * (ENTRY_HEADER + 16));
        out.resize(HEADER, 0);
        for (key, value) in &self.entries {
            out.extend_from_slice(&key.to_be_bytes());
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(&crc32(value).to_be_bytes());
            out.extend_from_slice(value);
        }
        if out.len() > BANK_SIZE {
            return Err(server::Error::Storage("nor: bank full"));
        }
        let used = out.len() as u32;
        out[..4].copy_from_slice(&MAGIC);
        out[4..8].copy_from_slice(&generation.to_be_bytes());
        out[8..12].copy_from_slice(&used.to_be_bytes());
        let header_crc = crc32(&out[4..12]);
        out[12..16].copy_from_slice(&header_crc.to_be_bytes());

        // Reclaim the sectors the snapshot will occupy, then program them.
        let need = (out.len() + SECTOR - 1) / SECTOR;
        let bank_base = target * BANK_SECTORS;
        for i in 0..need {
            self.erase_sector(bank_base + i)?;
        }
        let base = target * BANK_SIZE;
        for (i, &byte) in out.iter().enumerate() {
            let at = base + i;
            // NOR program only clears bits; the sector was just erased.
            self.image[at] &= byte;
            if self.image[at] != byte {
                return Err(server::Error::Storage("nor: program without erase"));
            }
        }

        self.active = target;
        self.generation = generation;
        self.pending = false;
        self.flush_dirty()
    }
}

impl NorNvm {
    /// Persist the sectors changed since the last commit and fsync.
    fn flush_dirty(&mut self) -> Result<(), server::Error> {
        let mut any = false;
        for (sector, dirty) in self.dirty.iter_mut().enumerate() {
            if !*dirty {
                continue;
            }
            let start = sector * SECTOR;
            self.file
                .seek(SeekFrom::Start(start as u64))
                .map_err(|_| server::Error::Storage("seek"))?;
            self.file
                .write_all(&self.image[start..start + SECTOR])
                .map_err(|_| server::Error::Storage("write"))?;
            *dirty = false;
            any = true;
        }
        if any {
            self.file
                .sync_data()
                .map_err(|_| server::Error::Storage("sync"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use server::Nvm;

    fn temp_path(tag: &str) -> String {
        std::env::temp_dir()
            .join(format!("cosem-nor-{}-{tag}.bin", std::process::id()))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn cold_keys_survive_reclamation() {
        let path = temp_path("cold");
        let mut nvm = NorNvm::open(&path).unwrap();
        nvm.save(0x1000, &[1, 2, 3]).unwrap();
        nvm.commit().unwrap();
        // Rewrite a different key many times across both banks.
        for i in 0..20u8 {
            nvm.save(0x2000, &[i]).unwrap();
            nvm.commit().unwrap();
        }
        let mut buf = [0u8; 3];
        nvm.load(0x1000, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3]);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn endurance_exceeded_is_refused() {
        let path = temp_path("wear");
        let mut nvm = NorNvm::open_with(&path, 1).unwrap();
        let mut result = Ok(());
        for i in 0..8u8 {
            result = nvm.save(0x1000, &[i]).and_then(|()| nvm.commit());
            if result.is_err() {
                break;
            }
        }
        assert!(matches!(result, Err(server::Error::Storage(_))));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn commit_reopen_roundtrip() {
        let path = temp_path("reopen");
        {
            let mut nvm = NorNvm::open(&path).unwrap();
            nvm.save(0x1000, &[4, 5, 6]).unwrap();
            nvm.save(0x2000, &[7]).unwrap();
            nvm.commit().unwrap();
        }
        let mut nvm = NorNvm::open(&path).unwrap();
        let mut buf = [0u8; 3];
        nvm.load(0x1000, &mut buf).unwrap();
        assert_eq!(buf, [4, 5, 6]);
        let mut one = [0u8; 1];
        nvm.load(0x2000, &mut one).unwrap();
        assert_eq!(one, [7]);
        // Uninitialised key reads as erased.
        let mut blank = [0u8; 2];
        nvm.load(0x3000, &mut blank).unwrap();
        assert_eq!(blank, [0xFF, 0xFF]);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn wear_is_counted() {
        let path = temp_path("count");
        let mut nvm = NorNvm::open(&path).unwrap();
        nvm.save(0x1000, &[1]).unwrap();
        nvm.commit().unwrap();
        nvm.save(0x1000, &[2]).unwrap();
        nvm.commit().unwrap();
        assert_eq!(nvm.erasures().iter().filter(|&&e| e > 0).count(), 2);
        let _ = std::fs::remove_file(path);
    }
}
