//! What a trust store is tested over: each storage of the crate.

// Each test file uses a part of it.
#![allow(dead_code, unused_macros, unused_imports)]

use std::io;
use std::sync::Arc;

use coqui_peer::storage::{Access, Memory, Storage};
use zeroize::Zeroizing;

/// A new, empty storage, and the directory it is in when it is a folder.
pub struct Place {
    pub storage: Arc<dyn Storage>,
    pub directory: Option<tempfile::TempDir>,
}

/// What makes a test's storages.
pub type New = fn() -> Place;

pub fn memory() -> Place {
    Place {
        storage: Arc::new(Memory::default()),
        directory: None,
    }
}

#[cfg(feature = "folder")]
pub fn folder() -> Place {
    let directory = tempfile::tempdir().unwrap();
    Place {
        storage: Arc::new(coqui_peer::storage::Folder::at(
            directory.path().join("peers"),
        )),
        directory: Some(directory),
    }
}

/// What is told of an operation and its name before it is done, and may make it fail.
type Before = dyn Fn(&str, &str) -> io::Result<()> + Send + Sync;

/// A storage that says what it is asked to do, before it does it.
pub struct Watched {
    storage: Arc<dyn Storage>,
    before: Box<Before>,
}

impl Watched {
    pub fn arc(
        storage: &Arc<dyn Storage>,
        before: impl Fn(&str, &str) -> io::Result<()> + Send + Sync + 'static,
    ) -> Arc<dyn Storage> {
        Arc::new(Self {
            storage: Arc::clone(storage),
            before: Box::new(before),
        })
    }
}

impl Storage for Watched {
    fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        (self.before)("read", name)?;
        self.storage.read(name)
    }
    fn create(&self, name: &str, contents: &[u8], access: Access) -> io::Result<bool> {
        (self.before)("create", name)?;
        self.storage.create(name, contents, access)
    }
    fn replace(&self, name: &str, contents: &[u8], access: Access) -> io::Result<()> {
        (self.before)("replace", name)?;
        self.storage.replace(name, contents, access)
    }
    fn take(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        (self.before)("take", name)?;
        self.storage.take(name)
    }
    fn list(&self, section: &str) -> io::Result<Vec<String>> {
        (self.before)("list", section)?;
        self.storage.list(section)
    }
    fn lock(&self, name: &str) -> io::Result<Option<Box<dyn Send>>> {
        (self.before)("lock", name)?;
        self.storage.lock(name)
    }
}

/// Makes each function named, which takes a [`New`], a test over every storage of the crate.
macro_rules! over_each_storage {
    ($($test:ident)*) => {
        mod in_memory {
            $(#[test] fn $test() { super::$test(crate::common::memory); })*
        }
        #[cfg(feature = "folder")]
        mod in_a_folder {
            $(#[test] fn $test() { super::$test(crate::common::folder); })*
        }
    };
}
pub(crate) use over_each_storage;
