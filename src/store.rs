//! Content-addressed blob store (daemon) and blob assembly (both sides).

use crate::mux::Event;
use crate::proto::BlobHeader;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// `root/ab/abcdef…` — one file per BLAKE3 hash. Uploads of a file the store
/// already has are skipped entirely.
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn open(root: &Path) -> Result<Self> {
        std::fs::create_dir_all(root)?;
        Ok(Self { root: root.to_path_buf() })
    }
    pub fn path_for(&self, hash: &str) -> PathBuf {
        self.root.join(&hash[..2]).join(hash)
    }
    pub fn has(&self, hash: &str) -> bool {
        self.path_for(hash).is_file()
    }
}

struct Partial {
    header: BlobHeader,
    dest: PathBuf,
    tmp: PathBuf,
    file: tokio::fs::File,
    hasher: blake3::Hasher,
    got: u64,
}

/// Turns BlobBegin/Data/End events into verified files on disk.
#[derive(Default)]
pub struct BlobSink {
    open: HashMap<u32, Partial>,
}

impl BlobSink {
    /// Returns the header once a blob is complete and its BLAKE3 matches.
    pub async fn feed(
        &mut self,
        ev: Event,
        dest_for: impl FnOnce(&BlobHeader) -> Result<PathBuf>,
    ) -> Result<Option<BlobHeader>> {
        match ev {
            Event::BlobBegin { id, header } => {
                if self.open.contains_key(&id) {
                    bail!("duplicate blob id {id}");
                }
                let dest = dest_for(&header)?;
                if let Some(parent) = dest.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let mut name = dest.file_name().context("blob destination has no file name")?.to_os_string();
                name.push(".smx-partial");
                let tmp = dest.with_file_name(name);
                let file = tokio::fs::File::create(&tmp).await?;
                self.open.insert(id, Partial { header, dest, tmp, file, hasher: blake3::Hasher::new(), got: 0 });
                Ok(None)
            }
            Event::BlobData { id, data } => {
                let p = self.open.get_mut(&id).context("data for unknown blob")?;
                p.got += data.len() as u64;
                if p.got > p.header.size {
                    bail!("blob {} longer than announced", p.header.path);
                }
                p.hasher.update(&data);
                p.file.write_all(&data).await?;
                Ok(None)
            }
            Event::BlobEnd { id } => {
                let mut p = self.open.remove(&id).context("end of unknown blob")?;
                p.file.flush().await?;
                drop(p.file);
                let ok_size = p.got == p.header.size;
                let ok_hash = p.hasher.finalize().to_hex().as_str() == p.header.hash;
                if !ok_size || !ok_hash {
                    let _ = tokio::fs::remove_file(&p.tmp).await;
                    bail!(
                        "blob {} failed verification ({})",
                        p.header.path,
                        if ok_size { "BLAKE3 mismatch" } else { "size mismatch" }
                    );
                }
                tokio::fs::rename(&p.tmp, &p.dest).await?;
                Ok(Some(p.header))
            }
            Event::Msg(_) => bail!("not a blob event"),
        }
    }
}

impl Drop for BlobSink {
    fn drop(&mut self) {
        for p in self.open.values() {
            let _ = std::fs::remove_file(&p.tmp);
        }
    }
}
