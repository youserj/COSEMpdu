//! Speed-optimized PC storage (default `pc-fast`).
//!
//! Models an ideal byte-addressable medium (FRAM-like): writes at any offset,
//! no erase, no wear. The whole image lives in RAM, so `save`/`load` never
//! touch the disk; `commit` persists only the pages that changed and fsyncs.
//! This is the fastest backend and the default for the PC demo.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

/// Persist granularity: only pages touched since the last commit are written.
const PAGE: usize = 4096;
/// Initial image size (W25Q16-class, 2 MiB); grows on demand.
const INITIAL: usize = 1 << 21;

pub struct FastNvm {
    file: File,
    image: Vec<u8>,
    /// One flag per `PAGE` of `image`.
    dirty: Vec<bool>,
}

impl FastNvm {
    pub fn open(path: &str) -> std::io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut image = vec![0xFFu8; INITIAL];
        let len = file.metadata()?.len() as usize;
        if len > 0 {
            if len > image.len() {
                image.resize(len, 0xFF);
            }
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut image[..len]).ok();
        }
        let pages = page_count(image.len());
        Ok(Self {
            file,
            image,
            dirty: vec![false; pages],
        })
    }

    fn grow(&mut self, end: usize) {
        if end > self.image.len() {
            let new_len = page_count(end) * PAGE;
            self.image.resize(new_len, 0xFF);
            self.dirty.resize(new_len / PAGE, false);
        }
    }
}

fn page_count(len: usize) -> usize {
    (len + PAGE - 1) / PAGE
}

impl server::Nvm for FastNvm {
    fn load(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), server::Error> {
        self.grow(offset + buf.len());
        buf.copy_from_slice(&self.image[offset..offset + buf.len()]);
        Ok(())
    }

    fn save(&mut self, offset: usize, buf: &[u8]) -> Result<(), server::Error> {
        self.grow(offset + buf.len());
        self.image[offset..offset + buf.len()].copy_from_slice(buf);
        let first = offset / PAGE;
        let last = (offset + buf.len() - 1) / PAGE;
        for d in &mut self.dirty[first..=last] {
            *d = true;
        }
        Ok(())
    }

    fn commit(&mut self) -> Result<(), server::Error> {
        let mut any = false;
        for (page, dirty) in self.dirty.iter_mut().enumerate() {
            if !*dirty {
                continue;
            }
            let start = page * PAGE;
            let end = (start + PAGE).min(self.image.len());
            self.file
                .seek(SeekFrom::Start(start as u64))
                .map_err(|_| server::Error::Storage("seek"))?;
            self.file
                .write_all(&self.image[start..end])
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
            .join(format!("cosem-fast-{}-{tag}.bin", std::process::id()))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn save_commit_reopen_roundtrip() {
        let path = temp_path("roundtrip");
        {
            let mut nvm = FastNvm::open(&path).unwrap();
            nvm.save(0x1000, &[1, 2, 3, 4]).unwrap();
            nvm.save(0x2000, &[9, 8]).unwrap();
            nvm.commit().unwrap();
        }
        let mut nvm = FastNvm::open(&path).unwrap();
        let mut buf = [0u8; 4];
        nvm.load(0x1000, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
        let mut buf2 = [0u8; 2];
        nvm.load(0x2000, &mut buf2).unwrap();
        assert_eq!(buf2, [9, 8]);
        // Uninitialised area reads as erased (0xFF).
        let mut blank = [0u8; 2];
        nvm.load(0x3000, &mut blank).unwrap();
        assert_eq!(blank, [0xFF, 0xFF]);
        let _ = std::fs::remove_file(path);
    }
}
