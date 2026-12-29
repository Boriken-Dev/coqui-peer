//! What a trust store does with a storage that fails, holds records that are not sound, or is
//! shared: it accepts nobody it should not, and it asks the storage each time.

mod common;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use common::{New, over_each_storage};
use coqui_peer::storage::{Access, Memory, Storage, read_or_create};
use coqui_peer::{
    Error, InvitationOptions, KeyMaterial, Random, TrustStore, WaitingLimits, WhenTotalFull,
};
use zeroize::Zeroizing;

/// What an application's own storage says when it fails.
#[derive(Debug, PartialEq)]
struct Locked;

impl std::fmt::Display for Locked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the key store is locked")
    }
}

impl std::error::Error for Locked {}

/// Checks that `error` is the one the storage gave: its kind, its text and what it was made of.
#[track_caller]
fn is_the_storages_own(error: &io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "the key store is locked");
    let made_of = error.get_ref().and_then(|own| own.downcast_ref::<Locked>());
    assert_eq!(made_of, Some(&Locked));
}

/// Whether an operation on a name fails.
type Refuse = dyn Fn(&str, &str) -> bool + Send + Sync;

/// A `Memory` that fails where it is told to, once it is broken, and notes what it was asked.
#[derive(Clone)]
struct Failing {
    memory: Memory,
    broken: Arc<AtomicBool>,
    refuse: Arc<Refuse>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Failing {
    fn when(refuse: impl Fn(&str, &str) -> bool + Send + Sync + 'static) -> Self {
        Self {
            memory: Memory::default(),
            broken: Arc::default(),
            refuse: Arc::new(refuse),
            asked: Arc::default(),
        }
    }

    fn set_broken(&self, broken: bool) {
        self.broken.store(broken, Ordering::SeqCst);
        self.asked.lock().unwrap().clear();
    }

    fn ask(&self, operation: &str, name: &str) -> io::Result<()> {
        let section = name.split('/').next().unwrap_or_default();
        let kind = name.rsplit('.').next().unwrap_or_default();
        let asked = format!("{operation} {section} {kind}");
        self.asked.lock().unwrap().push(asked);
        if self.broken.load(Ordering::SeqCst) && (self.refuse)(operation, name) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, Locked));
        }
        Ok(())
    }
}

impl Storage for Failing {
    fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        self.ask("read", name)?;
        self.memory.read(name)
    }
    fn create(&self, name: &str, contents: &[u8], access: Access) -> io::Result<bool> {
        self.ask("create", name)?;
        self.memory.create(name, contents, access)
    }
    fn replace(&self, name: &str, contents: &[u8], access: Access) -> io::Result<()> {
        self.ask("replace", name)?;
        self.memory.replace(name, contents, access)
    }
    fn take(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        self.ask("take", name)?;
        self.memory.take(name)
    }
    fn list(&self, section: &str) -> io::Result<Vec<String>> {
        self.ask("list", section)?;
        self.memory.list(section)
    }
    fn lock(&self, name: &str) -> io::Result<Option<Box<dyn Send>>> {
        self.ask("lock", name)?;
        self.memory.lock(name)
    }
}

fn key(seed: u8) -> KeyMaterial {
    KeyMaterial::new("example", "PUBLIC KEY", vec![seed; 40]).unwrap()
}

fn random(seed: u8) -> Random {
    Random::from_fn(move |out| {
        out.fill(seed);
        Ok(())
    })
}

fn uses(uses: u32) -> InvitationOptions {
    let mut options = InvitationOptions::default();
    options.uses = uses;
    options
}

/// Checks that `result` is the storage's own error, as it gave it.
#[track_caller]
fn fails<T: std::fmt::Debug>(result: Result<T, Error>) {
    match result {
        Err(Error::Io(error)) => is_the_storages_own(&error),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_storages_error_reaches_who_opens_an_identity() {
    for operation in ["read", "create"] {
        let storage = Failing::when(move |asked, _| asked == operation);
        storage.set_broken(true);
        let made = read_or_create(&storage, "identity.pem", Access::OwnerOnly, || {
            Ok::<_, io::Error>(b"key".to_vec().into())
        });
        is_the_storages_own(&made.unwrap_err());
    }
}

#[test]
fn a_storage_that_fails_accepts_nobody_and_says_so() {
    let storage = Failing::when(|_, _| true);
    let store = TrustStore::open(storage.clone());
    let (accepted, waiting, successor) = (key(1), key(2), key(3));
    store.accept_key(&accepted).unwrap();
    store.record_waiting(&waiting, None);
    store
        .announce_successor(&accepted.id(), &successor)
        .unwrap();
    let invitation = store.invite(&random(1), uses(1), "").unwrap();
    assert!(store.is_accepted(&accepted.id()));

    storage.set_broken(true);
    assert!(!store.is_accepted(&accepted.id()));
    assert!(store.accepted_key(&accepted.id()).is_none());
    assert!(store.waiting_key(&waiting.id()).is_none());
    assert!(store.successor_key(&successor.id()).is_none());
    fails(store.accepted());
    fails(store.waiting());
    fails(store.successors());
    fails(store.retiring());
    fails(store.invitations());
    fails(store.accept(&waiting.id()));
    fails(store.accept_key(&key(4)));
    fails(store.accept_key(&accepted));
    fails(store.remove(&accepted.id()));
    fails(store.announce_successor(&accepted.id(), &key(5)));
    fails(store.prove_successor(&successor.id()));
    fails(store.promote_successor(&successor.id()));
    fails(store.invite(&random(2), uses(1), ""));
    fails(store.redeem(&invitation.secret));
    fails(store.revoke_invitation(&invitation.id()));
    store.record_waiting(&key(6), None);

    // Nothing was written while it failed.
    storage.set_broken(false);
    assert_eq!(store.accepted().unwrap(), [accepted.id()]);
    assert_eq!(store.waiting().unwrap()[0].id, waiting.id());
    assert_eq!(store.waiting().unwrap().len(), 1);
}

#[test]
fn a_store_that_cannot_read_a_record_does_not_write_over_it() {
    // The announcement of another key, which this store cannot read.
    let storage = Failing::when(|operation, name| {
        operation == "read" && (name.starts_with("successors/") || name.starts_with("accepted/"))
    });
    let store = TrustStore::open(storage.clone());
    let (one, two, successor) = (key(1), key(2), key(3));
    store.accept_key(&one).unwrap();
    store.accept_key(&two).unwrap();
    store.announce_successor(&one.id(), &successor).unwrap();
    storage.set_broken(true);
    fails(store.announce_successor(&two.id(), &successor));
    fails(store.accept_key(&one));
    let asked = storage.asked.lock().unwrap().join("\n");
    assert!(!asked.contains("replace") && !asked.contains("create"));
}

#[test]
fn a_peer_that_cannot_be_written_as_accepted_stays_waiting() {
    let storage = Failing::when(|operation, name| {
        matches!(operation, "create" | "replace") && name.starts_with("accepted/")
    });
    let store = TrustStore::open(storage.clone());
    store.record_waiting(&key(1), None);
    storage.set_broken(true);
    fails(store.accept(&key(1).id()));
    assert!(!store.is_accepted(&key(1).id()));
    storage.set_broken(false);
    store.accept(&key(1).id()).unwrap();
    assert!(store.is_accepted(&key(1).id()));
}

#[test]
fn removing_a_peer_goes_on_past_a_record_that_cannot_be_removed() {
    let storage = Failing::when(|operation, name| {
        operation == "take" && (name.starts_with("waiting/") || name.starts_with("successors/"))
    });
    let store = TrustStore::open(storage.clone());
    store.accept_key(&key(1)).unwrap();
    store.announce_successor(&key(1).id(), &key(2)).unwrap();
    storage.set_broken(true);
    fails(store.remove(&key(1).id()));
    assert!(!store.is_accepted(&key(1).id()));
    assert!(store.successor_key(&key(2).id()).is_none());
}

#[test]
fn redeeming_takes_the_invitation_and_never_reads_it_first() {
    let storage = Failing::when(|_, _| false);
    let store = TrustStore::open(storage.clone());
    let invitation = store.invite(&random(1), uses(2), "").unwrap();
    storage.set_broken(true);
    store.redeem(&invitation.secret).unwrap();
    assert_eq!(
        *storage.asked.lock().unwrap(),
        [
            "take invitations inv",
            "read invitations revoked",
            "create invitations inv",
            "read invitations revoked"
        ]
    );
}

#[test]
fn an_invitation_whose_revocation_cannot_be_read_is_not_redeemed() {
    let storage =
        Failing::when(|operation, name| operation == "read" && name.ends_with(".revoked"));
    let store = TrustStore::open(storage.clone());
    let invitation = store.invite(&random(1), uses(5), "").unwrap();
    storage.set_broken(true);
    fails(store.redeem(&invitation.secret));
    storage.set_broken(false);
    // Its uses are lost, rather than given to somebody who was revoked.
    assert!(matches!(
        store.redeem(&invitation.secret),
        Err(Error::NotInvited)
    ));
}

#[test]
fn a_revocation_that_cannot_be_marked_is_an_error() {
    let storage = Failing::when(|operation, _| operation == "create");
    let store = TrustStore::open(storage.clone());
    let invitation = store.invite(&random(1), uses(1), "").unwrap();
    storage.set_broken(true);
    fails(store.revoke_invitation(&invitation.id()));
}

#[test]
fn a_record_that_cannot_be_pushed_out_keeps_its_place_and_the_newcomer_out() {
    let storage = Failing::when(|operation, _| operation == "take");
    let mut limits = WaitingLimits::default();
    limits.total = 2;
    let store = TrustStore::builder()
        .storage(storage.clone())
        .limits(limits)
        .when_total_full(WhenTotalFull::ReplaceLargestSource)
        .build()
        .unwrap();
    let record = |seed: u8| {
        let source = format!("192.0.2.{seed}:1").parse().unwrap();
        store.record_waiting(&key(seed), Some(source));
    };
    record(1);
    record(2);
    storage.set_broken(true);
    record(3);
    assert_eq!(store.waiting().unwrap().len(), 2);
    assert!(store.waiting_key(&key(3).id()).is_none());
    storage.set_broken(false);
    record(4);
    assert_eq!(store.waiting().unwrap().len(), 2);
    assert!(store.waiting_key(&key(4).id()).is_some());
}

over_each_storage! {
    a_record_that_is_not_sound_is_not_trusted
    names_that_are_not_ids_are_not_listed
    what_another_store_wrote_is_seen_at_once
}

fn a_record_that_is_not_sound_is_not_trusted(new: New) {
    let place = new();
    let store = TrustStore::open(place.storage.clone());
    let (peer, other) = (key(1), key(2));
    store.accept_key(&other).unwrap();
    let name = |key: &KeyMaterial| format!("accepted/{}.pem", key.id().hex());
    let sound = place.storage.read(&name(&other)).unwrap().unwrap();
    let text = String::from_utf8(sound.to_vec()).unwrap();
    let without_method = text.replace("Method: example\n", "");
    let cut = &text[..text.len() / 2];
    let not_a_time = format!("Retires: soon\n{text}");
    for (id, record) in [
        (&peer, text.as_bytes()),
        (&other, b"".as_slice()),
        (&other, b"\xff\xfe"),
        (&other, without_method.as_bytes()),
        (&other, cut.as_bytes()),
        (&other, not_a_time.as_bytes()),
    ] {
        place
            .storage
            .replace(&name(id), record, Access::Default)
            .unwrap();
        assert!(!store.is_accepted(&id.id()), "{record:?}");
        assert!(store.accepted_key(&id.id()).is_none());
        assert!(!store.accepted().unwrap().contains(&id.id()));
    }
    // Accepting it writes a sound one over it.
    store.accept_key(&other).unwrap();
    assert!(store.is_accepted(&other.id()));

    place
        .storage
        .create(
            &format!("waiting/{}.pem", key(3).id().hex()),
            text.as_bytes(),
            Access::Default,
        )
        .unwrap();
    assert!(matches!(store.accept(&key(3).id()), Err(Error::Material)));
    assert!(!store.is_accepted(&key(3).id()));
}

fn names_that_are_not_ids_are_not_listed(new: New) {
    let place = new();
    let store = TrustStore::open(place.storage.clone());
    store.accept_key(&key(1)).unwrap();
    let hex = key(1).id().hex();
    let name = format!("accepted/{hex}.pem");
    let record = place.storage.read(&name).unwrap().unwrap();
    for name in [
        format!("accepted/{hex}"),
        format!("accepted/{hex}.txt"),
        format!("accepted/{}.pem", &hex[1..]),
        format!("accepted/{}.pem", key(1).id().to_base32_grouped()),
        format!("invitations/{hex}.pem"),
    ] {
        place
            .storage
            .create(&name, &record, Access::Default)
            .unwrap();
    }
    assert_eq!(store.accepted().unwrap(), [key(1).id()]);
    assert!(store.invitations().unwrap().is_empty());
}

fn what_another_store_wrote_is_seen_at_once(new: New) {
    let place = new();
    let (host, command) = (
        TrustStore::open(place.storage.clone()),
        TrustStore::open(place.storage.clone()),
    );
    host.record_waiting(&key(1), None);
    command.accept(&key(1).id()).unwrap();
    assert!(host.is_accepted(&key(1).id()));
    assert!(host.waiting().unwrap().is_empty());
    command.remove(&key(1).id()).unwrap();
    assert!(!host.is_accepted(&key(1).id()));
}
