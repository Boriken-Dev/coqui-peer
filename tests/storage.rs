//! The storages of this crate: the guarantees of `Storage`, the names it takes, what `Memory` shows,
//! and `read_or_create`.

use std::io;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};

use coqui_peer::storage::{Access, Memory, Storage, check_name, read_or_create};

#[cfg(feature = "storage-rules")]
#[test]
fn memory_keeps_the_rules() {
    coqui_peer::storage::rules::check(Memory::default);
}

#[cfg(feature = "storage-rules")]
#[test]
fn a_pointer_to_a_storage_keeps_the_rules_of_what_it_points_to() {
    use std::sync::Arc;

    use coqui_peer::storage::rules;
    rules::check(|| Arc::new(Memory::default()) as Arc<dyn Storage>);
    rules::check(|| Box::new(Memory::default()) as Box<dyn Storage>);
    rules::check(|| &*Box::leak(Box::new(Memory::default())));
}

/// A `Memory` with one fault each, which the rules must see.
#[cfg(feature = "storage-rules")]
mod faults {
    use coqui_peer::storage::rules;
    use zeroize::Zeroizing;

    use super::*;

    #[derive(Clone, Copy, PartialEq)]
    enum Fault {
        CreateReadsThenWrites,
        TakeReadsThenRemoves,
        ReplaceRemovesFirst,
        ListsEverySection,
        TakesAnyName,
        LockHoldsNobody,
        EmptyIsNone,
    }

    struct Faulty(Memory, Fault);

    impl Faulty {
        fn name(&self, name: &str) -> String {
            if self.1 == Fault::TakesAnyName {
                return name.replace(['/', '\\', ':', '.', '\n', '\0'], "_") + "x";
            }
            name.to_owned()
        }
    }

    impl Storage for Faulty {
        fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            let found = self.0.read(&self.name(name))?;
            Ok(found.filter(|found| self.1 != Fault::EmptyIsNone || !found.is_empty()))
        }
        fn create(&self, name: &str, contents: &[u8], access: Access) -> io::Result<bool> {
            if self.1 == Fault::CreateReadsThenWrites {
                let free = self.0.read(name)?.is_none();
                std::thread::yield_now();
                if free {
                    self.0.replace(name, contents, access)?;
                }
                return Ok(free);
            }
            self.0.create(&self.name(name), contents, access)
        }
        fn replace(&self, name: &str, contents: &[u8], access: Access) -> io::Result<()> {
            if self.1 == Fault::ReplaceRemovesFirst {
                self.0.take(name)?;
                std::thread::yield_now();
            }
            self.0.replace(&self.name(name), contents, access)
        }
        fn take(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            if self.1 == Fault::TakeReadsThenRemoves {
                let found = self.0.read(name)?;
                std::thread::yield_now();
                self.0.take(name)?;
                return Ok(found);
            }
            self.0.take(&self.name(name))
        }
        fn list(&self, section: &str) -> io::Result<Vec<String>> {
            let mut names = self.0.list(section)?;
            if self.1 == Fault::ListsEverySection {
                names.extend(self.0.list("two")?);
            }
            Ok(names)
        }
        fn lock(&self, name: &str) -> io::Result<Option<Box<dyn Send>>> {
            if self.1 == Fault::LockHoldsNobody {
                check_name(name)?;
                return Ok(Some(Box::new(())));
            }
            self.0.lock(name)
        }
    }

    #[test]
    fn the_rules_see_each_fault() {
        for (fault, said) in [
            (Fault::CreateReadsThenWrites, "exactly one wins"),
            (Fault::TakeReadsThenRemoves, "exactly one gets the record"),
            (Fault::ReplaceRemovesFirst, "whole"),
            (Fault::ListsEverySection, "every name of the section"),
            (Fault::TakesAnyName, "is not a name"),
            (Fault::LockHoldsNobody, "one holder at a time"),
            (Fault::EmptyIsNone, "an empty one is a record"),
        ] {
            let panic = std::panic::catch_unwind(|| {
                rules::check(|| Faulty(Memory::default(), fault));
            })
            .expect_err(said);
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                .unwrap();
            assert!(message.contains(said), "{said:?} expected, not {message:?}");
        }
    }
}

#[test]
fn a_name_is_one_or_two_parts_that_stay_inside() {
    for name in ["a", "a/b", "identity.pem", "accepted/0f.pem", "..a", "ñ"] {
        assert!(check_name(name).is_ok(), "{name:?}");
    }
    for name in [
        "", ".", "..", "/", "/a", "a/", "a//b", "../a", "a/..", "./a", "a/b/c", "a\\b", "c:a",
        "a\n", "a/\u{7f}", "\0",
    ] {
        let error = check_name(name).expect_err(name);
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
    }
    let error = Memory::default().list("a/b").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn a_clone_of_memory_shares_its_records_and_debug_shows_none() {
    let memory = Memory::default();
    let clone = memory.clone();
    let secret = b"the secret";
    assert!(memory.create("key", secret, Access::OwnerOnly).unwrap());
    assert_eq!(clone.read("key").unwrap().unwrap().as_slice(), secret);
    let shown = format!("{clone:?} {:?}", &clone as &dyn Storage);
    assert_eq!(shown, "Memory { records: 1, .. } Storage");
}

/// An error of another crate's: `read_or_create` hands it through.
#[derive(Debug)]
enum Own {
    Io(io::Error),
    NoRandom,
}

impl From<io::Error> for Own {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[test]
fn a_record_is_made_once_and_read_after() {
    let storage = Memory::default();
    let failed = read_or_create(&storage, "id", Access::OwnerOnly, || Err(Own::NoRandom));
    assert!(matches!(failed, Err(Own::NoRandom)));
    assert!(storage.read("id").unwrap().is_none());

    let made = read_or_create(&storage, "id", Access::OwnerOnly, || {
        Ok::<_, Own>(b"one".to_vec().into())
    });
    assert_eq!(made.unwrap().as_slice(), b"one");
    let read = read_or_create(&storage as &dyn Storage, "id", Access::OwnerOnly, || {
        Err(Own::NoRandom)
    });
    assert_eq!(read.unwrap().as_slice(), b"one");

    let refused = read_or_create(&storage, "../id", Access::OwnerOnly, || Err(Own::NoRandom));
    assert!(matches!(refused, Err(Own::Io(error)) if error.kind() == io::ErrorKind::InvalidInput));
}

#[test]
fn everyone_who_races_to_make_a_record_gets_the_same() {
    for _ in 0..50 {
        let storage = Memory::default();
        let made = AtomicUsize::new(0);
        let start = Barrier::new(8);
        let got: Vec<Vec<u8>> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8u8)
                .map(|thread| {
                    let (storage, made, start) = (&storage, &made, &start);
                    scope.spawn(move || {
                        start.wait();
                        read_or_create(storage, "id", Access::OwnerOnly, || {
                            made.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, io::Error>(vec![thread].into())
                        })
                        .unwrap()
                        .to_vec()
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(made.into_inner() >= 1);
        let kept = storage.read("id").unwrap().unwrap();
        assert!(got.iter().all(|got| *got == *kept));
    }
}
