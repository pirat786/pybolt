use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CACHE_ENTRIES: usize = 50_000;

#[derive(Default)]
pub struct HashCache {
    entries: HashMap<String, (u64, u64, u32, [u8; 32])>,
}

fn system_time_parts(t: SystemTime) -> (u64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

pub fn normalize_cache_key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

impl HashCache {
    pub fn load(path: &Path) -> Self {
        let mut entries = HashMap::with_capacity(4096);
        let Ok(raw) = fs::read_to_string(path) else {
            return Self { entries };
        };
        for line in raw.lines() {
            let mut parts = line.splitn(5, '\t');
            let (Some(sz_s), Some(sec_s), Some(ns_s), Some(hex_s), Some(p_s)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            let (Ok(size), Ok(secs), Ok(nanos), Ok(hash)) = (
                sz_s.parse::<u64>(),
                sec_s.parse::<u64>(),
                ns_s.parse::<u32>(),
                blake3::Hash::from_hex(hex_s),
            ) else {
                continue;
            };
            entries.insert(p_s.to_string(), (size, secs, nanos, *hash.as_bytes()));
        }
        Self { entries }
    }

    pub fn lookup(&self, path: &Path, size: u64, mtime: SystemTime) -> Option<blake3::Hash> {
        let key = normalize_cache_key(path);
        let (secs, nanos) = system_time_parts(mtime);
        let &(cached_sz, cached_s, cached_ns, bytes) = self.entries.get(&key)?;
        if cached_sz == size && cached_s == secs && cached_ns == nanos {
            Some(blake3::Hash::from_bytes(bytes))
        } else {
            None
        }
    }

    pub fn insert(&mut self, path: &Path, size: u64, mtime: SystemTime, hash: blake3::Hash) {
        let key = normalize_cache_key(path);
        let (secs, nanos) = system_time_parts(mtime);
        self.entries.insert(key, (size, secs, nanos, *hash.as_bytes()));
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("tsv.tmp.{}", std::process::id()));
        let file = File::create(&tmp)?;
        let mut w = BufWriter::new(file);
        for (k, (size, secs, nanos, bytes)) in self.entries.iter().take(MAX_CACHE_ENTRIES) {
            let hex = blake3::Hash::from_bytes(*bytes).to_hex();
            writeln!(w, "{size}\t{secs}\t{nanos}\t{hex}\t{k}")?;
        }
        w.flush()?;
        drop(w);
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn hash_cache_round_trip_and_invalidation() {
        let tmp = std::env::temp_dir().join(format!("pybolt_hash_cache_test_{}.tsv", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let p = Path::new("C:/test/foo.py");
        let t1 = UNIX_EPOCH + Duration::new(1_700_000_000, 123);
        let t2 = UNIX_EPOCH + Duration::new(1_700_000_001, 123);
        let h = blake3::hash(b"hello");

        let mut cache = HashCache::default();
        cache.insert(p, 5, t1, h);
        cache.save(&tmp).unwrap();

        let loaded = HashCache::load(&tmp);
        assert_eq!(loaded.lookup(p, 5, t1), Some(h));
        assert_eq!(loaded.lookup(p, 6, t1), None);
        assert_eq!(loaded.lookup(p, 5, t2), None);

        let _ = fs::remove_file(&tmp);
    }
}
