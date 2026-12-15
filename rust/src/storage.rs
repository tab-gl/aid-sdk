use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use crate::errors::{AidError, AidResult};
use crate::types::AidStorage;

/// Thread-safe in-memory `AidStorage`.
#[derive(Default)]
pub struct MemoryStorage {
    data: RwLock<HashMap<String, String>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AidStorage for MemoryStorage {
    fn get(&self, key: &str) -> AidResult<Option<String>> {
        let guard = self
            .data
            .read()
            .map_err(|_| AidError::storage("MemoryStorage lock poisoned"))?;
        Ok(guard.get(key).cloned())
    }

    fn set(&self, key: &str, value: &str) -> AidResult<()> {
        let mut guard = self
            .data
            .write()
            .map_err(|_| AidError::storage("MemoryStorage lock poisoned"))?;
        guard.insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn remove(&self, key: &str) -> AidResult<()> {
        let mut guard = self
            .data
            .write()
            .map_err(|_| AidError::storage("MemoryStorage lock poisoned"))?;
        guard.remove(key);
        Ok(())
    }
}

/// Storage adapter that namespaces all keys with `"<prefix>:"`.
pub struct PrefixedStorage {
    inner: Arc<dyn AidStorage>,
    prefix: String,
}

impl PrefixedStorage {
    pub fn new(inner: Arc<dyn AidStorage>, prefix: impl Into<String>) -> Self {
        Self {
            inner,
            prefix: format!("{}:", prefix.into()),
        }
    }
}

impl AidStorage for PrefixedStorage {
    fn get(&self, key: &str) -> AidResult<Option<String>> {
        self.inner.get(&format!("{}{}", self.prefix, key))
    }

    fn set(&self, key: &str, value: &str) -> AidResult<()> {
        self.inner.set(&format!("{}{}", self.prefix, key), value)
    }

    fn remove(&self, key: &str) -> AidResult<()> {
        self.inner.remove(&format!("{}{}", self.prefix, key))
    }
}

/// JSON file-backed `AidStorage` with atomic writes and owner-only permissions (`0600` on Unix).
pub struct FileStorage {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileStorage {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        }
    }

    fn read_all(&self) -> AidResult<HashMap<String, String>> {
        match fs::read_to_string(&self.path) {
            Ok(raw) => Ok(serde_json::from_str(&raw).unwrap_or_default()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
            Err(e) => Err(AidError::storage("Failed to read storage file").with_detail(e)),
        }
    }

    fn write_all(&self, map: &HashMap<String, String>) -> AidResult<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AidError::storage("Failed to create storage directory").with_detail(e))?;
        }
        let encoded = serde_json::to_string(map)
            .map_err(|e| AidError::storage("Failed to encode storage map").with_detail(e))?;
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, encoded)
            .map_err(|e| AidError::storage("Failed to write temporary storage file").with_detail(e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path)
            .map_err(|e| AidError::storage("Failed to commit storage file").with_detail(e))?;
        Ok(())
    }
}

impl AidStorage for FileStorage {
    fn get(&self, key: &str) -> AidResult<Option<String>> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| AidError::storage("FileStorage lock poisoned"))?;
        Ok(self.read_all()?.remove(key))
    }

    fn set(&self, key: &str, value: &str) -> AidResult<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| AidError::storage("FileStorage lock poisoned"))?;
        let mut map = self.read_all()?;
        map.insert(key.to_string(), value.to_string());
        self.write_all(&map)
    }

    fn remove(&self, key: &str) -> AidResult<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| AidError::storage("FileStorage lock poisoned"))?;
        let mut map = self.read_all()?;
        if map.remove(key).is_some() {
            self.write_all(&map)?;
        }
        Ok(())
    }
}
