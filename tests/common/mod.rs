//! What a trust store is tested over: each storage of the crate.

// Each test file uses a part of it.
#![allow(dead_code)]

use std::sync::Arc;

use coqui_peer::storage::{Memory, Storage};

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
