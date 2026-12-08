//! テスト用のモックと一時ディレクトリ。

use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use zeroize::Zeroizing;

use crate::resolver::{ResolveError, SecretResolver};
use crate::uri::SecretRef;

#[derive(Default)]
pub struct MockResolver {
    values: HashMap<String, String>,
    pub resolved: Cell<usize>,
}

impl MockResolver {
    pub fn new(values: &[(&str, &str)]) -> Self {
        Self {
            values: values
                .iter()
                .map(|(r, v)| ((*r).to_owned(), (*v).to_owned()))
                .collect(),
            resolved: Cell::new(0),
        }
    }
}

impl SecretResolver for MockResolver {
    fn resolve(&self, reference: &SecretRef) -> Result<Option<Zeroizing<String>>, ResolveError> {
        self.resolved.set(self.resolved.get() + 1);
        Ok(self
            .values
            .get(&reference.to_string())
            .map(|v| Zeroizing::new(v.clone())))
    }

    fn exists(&self, reference: &SecretRef) -> Result<bool, ResolveError> {
        Ok(self.values.contains_key(&reference.to_string()))
    }
}

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "serk-cli-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap()
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
