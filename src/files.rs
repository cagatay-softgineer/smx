//! Workspace scanning, hashing and path safety.

use crate::proto::FileEntry;
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Directory names never uploaded.
pub const SKIP_DIRS: &[&str] = &[
    ".git", "target", "__pycache__", "node_modules", ".venv", "venv", "smx-out", ".mypy_cache",
];

pub fn hash_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().to_hex().to_string())
}

/// Patterns from `<root>/.smxignore`, one per line (`#` comments):
/// * `name`      — any file or directory with that exact name
/// * `dir/file`  — a relative path (and everything under it)
/// * `*.ext`     — any file with that extension
pub struct Ignore {
    patterns: Vec<String>,
}

impl Ignore {
    pub fn load(root: &Path) -> Self {
        let patterns = std::fs::read_to_string(root.join(".smxignore"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().trim_end_matches('/').replace('\\', "/"))
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        Self { patterns }
    }
    pub fn matches(&self, rel: &str, name: &str) -> bool {
        self.patterns.iter().any(|p| {
            if let Some(ext) = p.strip_prefix("*.") {
                name.rsplit_once('.').is_some_and(|(_, e)| e == ext)
            } else if p.contains('/') {
                rel == p || rel.starts_with(&format!("{p}/"))
            } else {
                name == p
            }
        })
    }
}

fn rel_string(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Recursively lists `root` (honouring `.smxignore`), returning manifest
/// entries plus their on-disk paths.
pub fn scan(root: &Path) -> Result<Vec<(FileEntry, PathBuf)>> {
    scan_with(root, &Ignore::load(root))
}

fn scan_with(root: &Path, ignore: &Ignore) -> Result<Vec<(FileEntry, PathBuf)>> {
    let mut out = Vec::new();
    let walker = walkdir::WalkDir::new(root).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        if e.file_type().is_dir() && SKIP_DIRS.contains(&name.as_ref()) {
            return false;
        }
        !ignore.matches(&rel_string(root, e.path()), &name)
    });
    for entry in walker {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel_str = rel_string(root, entry.path());
        if rel_str.ends_with(".smx-partial") {
            continue;
        }
        let size = entry.metadata()?.len();
        let hash = hash_file(entry.path())?;
        out.push((FileEntry { path: rel_str, hash, size }, entry.path().to_path_buf()));
    }
    out.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    Ok(out)
}

/// Files under `root` that are new or changed compared to `before`.
pub fn changed_files(root: &Path, before: &[FileEntry]) -> Result<Vec<(FileEntry, PathBuf)>> {
    let old: HashMap<&str, &str> = before.iter().map(|f| (f.path.as_str(), f.hash.as_str())).collect();
    // `.smxignore` limits uploads only; every file a job writes comes back.
    Ok(scan_with(root, &Ignore { patterns: vec![] })?
        .into_iter()
        .filter(|(e, _)| old.get(e.path.as_str()) != Some(&e.hash.as_str()))
        .collect())
}

/// Accepts only plain relative paths (no `..`, no root, no drive letters).
pub fn safe_rel_path(p: &str) -> Result<PathBuf> {
    let path = Path::new(p);
    if p.is_empty() || p.contains(':') || p.starts_with('/') || p.starts_with('\\') || path.is_absolute() {
        bail!("unsafe path {p:?}");
    }
    for c in path.components() {
        if !matches!(c, Component::Normal(_)) {
            bail!("unsafe path {p:?}");
        }
    }
    Ok(path.to_path_buf())
}

pub fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn human_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", U[i]) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_traversal() {
        for bad in ["../x", "a/../../x", "/etc/passwd", "C:/Windows/x", "C:x", "\\\\srv\\share", ""] {
            assert!(safe_rel_path(bad).is_err(), "{bad}");
        }
        assert!(safe_rel_path("data/train.csv").is_ok());
    }

    #[test]
    fn ignore_patterns() {
        let ig = Ignore { patterns: vec!["*.log".into(), "checkpoints".into(), "data/raw".into()] };
        assert!(ig.matches("run/train.log", "train.log"));
        assert!(ig.matches("a/checkpoints", "checkpoints"));
        assert!(ig.matches("data/raw/x.bin", "x.bin"));
        assert!(!ig.matches("data/rawer.bin", "rawer.bin"));
        assert!(!ig.matches("train.py", "train.py"));
    }
}
