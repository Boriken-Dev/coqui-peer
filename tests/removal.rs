//! Removing a peer: every key it holds goes, whatever it is doing at that moment and whatever the
//! storage does, and nobody else's.

mod common;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use common::{New, Place, Watched, memory, over_each_storage};
use coqui_peer::storage::{Access, Storage};
use coqui_peer::{Clock, Error, KeyMaterial, PeerId, RotationOptions, TrustStore};

const T0: u64 = 1_800_000_000;
const HOUR: u64 = 3600;

fn key(seed: u8) -> KeyMaterial {
    KeyMaterial::new("example", "PUBLIC KEY", vec![seed; 40]).unwrap()
}

fn id(seed: u8) -> PeerId {
    key(seed).id()
}

fn name(section: &str, seed: u8) -> String {
    format!("{section}/{}.pem", id(seed).hex())
}

/// A store over `storage` at `now`, whose promoted keys leave the old one `retire_after` seconds.
fn at(storage: &Arc<dyn Storage>, now: u64, retire_after: u64) -> TrustStore {
    let mut rotation = RotationOptions::default();
    rotation.retire_after = Duration::from_secs(retire_after);
    TrustStore::builder()
        .shared_storage(Arc::clone(storage))
        .clock(Clock::from_fn(move || {
            UNIX_EPOCH + Duration::from_secs(now)
        }))
        .rotation(rotation)
        .build()
        .unwrap()
}

fn open(place: &Place) -> TrustStore {
    at(&place.storage, T0, 24 * HOUR)
}

fn announced(store: &TrustStore, old: u8, new: u8) {
    store.announce_successor(&id(old), &key(new)).unwrap();
}

fn promoted(store: &TrustStore, old: u8, new: u8) {
    announced(store, old, new);
    store.prove_successor(&id(new)).unwrap();
    assert_eq!(store.promote_successor(&id(new)).unwrap(), id(old));
}

/// Checks that `removed` holds each of the keys once, the first of them first.
#[track_caller]
fn took(removed: Result<Vec<PeerId>, Error>, first: u8, others: &[u8]) {
    let mut removed = removed.unwrap();
    assert_eq!(removed.remove(0), id(first));
    removed.sort();
    let mut others: Vec<PeerId> = others.iter().map(|seed| id(*seed)).collect();
    others.sort();
    assert_eq!(removed, others);
}

/// Checks that the storage holds the records of these accepted keys, and no other key's at all.
#[track_caller]
fn only(storage: &dyn Storage, accepted: &[u8]) {
    let mut kept = storage.list("accepted").unwrap();
    kept.sort();
    let mut expected: Vec<String> = accepted
        .iter()
        .map(|seed| format!("{}.pem", id(*seed).hex()))
        .collect();
    expected.sort();
    assert_eq!(kept, expected);
    assert!(storage.list("waiting").unwrap().is_empty());
    assert!(storage.list("successors").unwrap().is_empty());
}

over_each_storage! {
    a_peer_goes_by_its_old_id_or_its_new_one
    a_pending_successor_goes_with_every_key_before_it
    a_pending_successor_goes_alone
    a_key_past_its_time_goes_alone
    a_key_retired_at_once_goes_alone
    records_that_name_each_other_in_a_loop_all_go
    a_promotion_that_was_interrupted_leaves_nobody
    a_successor_removed_before_is_not_a_link
    a_retiring_key_is_cut_off_and_its_successor_stays
    a_key_cut_off_leaves_an_older_one_linked_to_the_peer
    only_a_retiring_key_is_cut_off
    an_announcement_in_flight_does_not_bring_a_peer_back
    a_proof_in_flight_does_not_bring_a_peer_back
    a_promotion_in_flight_does_not_bring_a_peer_back
    an_acceptance_in_flight_does_not_bring_a_peer_back
    what_waits_for_a_removal_finds_nobody
}

fn a_peer_goes_by_its_old_id_or_its_new_one(new: New) {
    for (by, other) in [(1, 2), (2, 1)] {
        let place = new();
        let store = open(&place);
        store.accept_key(&key(9)).unwrap();
        store.accept_key(&key(1)).unwrap();
        promoted(&store, 1, 2);
        assert!(store.is_accepted(&id(1)) && store.is_accepted(&id(2)));
        took(store.remove(&id(by)), by, &[other]);
        only(&*place.storage, &[9]);
        assert!(store.remove(&id(by)).unwrap().is_empty());
    }
}

fn a_pending_successor_goes_with_every_key_before_it(new: New) {
    for (by, others) in [(1, [2, 3, 4]), (2, [1, 3, 4]), (3, [1, 2, 4])] {
        let place = new();
        let store = open(&place);
        store.accept_key(&key(1)).unwrap();
        promoted(&store, 1, 2);
        promoted(&store, 2, 3);
        announced(&store, 3, 4);
        // The successor may have knocked too.
        store.record_waiting(&key(4), None);
        took(store.remove(&id(by)), by, &others);
        only(&*place.storage, &[]);
    }
}

fn a_pending_successor_goes_alone(new: New) {
    let place = new();
    let store = open(&place);
    store.accept_key(&key(1)).unwrap();
    announced(&store, 1, 2);
    took(store.remove(&id(2)), 2, &[]);
    only(&*place.storage, &[1]);
    assert!(store.is_accepted(&id(1)));
    // It may announce again.
    announced(&store, 1, 2);
}

fn a_key_past_its_time_goes_alone(new: New) {
    for (by, left) in [(1, 2), (2, 1)] {
        let place = new();
        let store = open(&place);
        store.accept_key(&key(1)).unwrap();
        promoted(&store, 1, 2);
        let later = at(&place.storage, T0 + 24 * HOUR, 24 * HOUR);
        took(later.remove(&id(by)), by, &[]);
        only(&*place.storage, &[left]);
        assert_eq!(later.is_accepted(&id(2)), left == 2);
        assert!(!later.is_accepted(&id(1)));
    }
}

fn a_key_retired_at_once_goes_alone(new: New) {
    let place = new();
    let store = at(&place.storage, T0, 0);
    store.accept_key(&key(1)).unwrap();
    promoted(&store, 1, 2);
    took(store.remove(&id(1)), 1, &[]);
    only(&*place.storage, &[2]);
    assert!(store.is_accepted(&id(2)));
}

/// Writes that the accepted key `old` retires in an hour, `new` being its successor.
fn write_retiring(place: &Place, old: u8, new: u8) {
    let key = key(old);
    let text = format!(
        "Method: {}\nSuccessor: {}\nRetires: {}\n{}",
        key.method,
        id(new).hex(),
        T0 + HOUR,
        coqui_peer::pem::encode(&key.label, &key.bytes)
    );
    place
        .storage
        .replace(&name("accepted", old), text.as_bytes(), Access::Default)
        .unwrap();
}

fn records_that_name_each_other_in_a_loop_all_go(new: New) {
    let place = new();
    for (old, new) in [(1, 2), (2, 3), (3, 1), (4, 4)] {
        write_retiring(&place, old, new);
    }
    let store = open(&place);
    assert_eq!(store.accepted().unwrap().len(), 4);
    took(store.remove(&id(4)), 4, &[]);
    took(store.remove(&id(2)), 2, &[1, 3]);
    only(&*place.storage, &[]);
}

fn a_promotion_that_was_interrupted_leaves_nobody(new: New) {
    let place = new();
    let store = open(&place);
    store.accept_key(&key(1)).unwrap();
    announced(&store, 1, 2);
    store.prove_successor(&id(2)).unwrap();
    // The new key is written as accepted, and the old one never gets its retirement time.
    let text = coqui_peer::pem::encode(&key(2).label, &key(2).bytes);
    let record = format!("Method: example\n{text}");
    assert!(
        place
            .storage
            .create(&name("accepted", 2), record.as_bytes(), Access::Default)
            .unwrap()
    );
    assert!(store.is_accepted(&id(2)));
    took(store.remove(&id(1)), 1, &[2]);
    only(&*place.storage, &[]);
}

fn a_successor_removed_before_is_not_a_link(new: New) {
    let place = new();
    let store = open(&place);
    store.accept_key(&key(1)).unwrap();
    announced(&store, 1, 2);
    store.remove(&id(2)).unwrap();
    // It paired on its own since.
    store.accept_key(&key(2)).unwrap();
    took(store.remove(&id(1)), 1, &[]);
    only(&*place.storage, &[2]);
}

fn a_retiring_key_is_cut_off_and_its_successor_stays(new: New) {
    let place = new();
    let store = open(&place);
    store.accept_key(&key(1)).unwrap();
    promoted(&store, 1, 2);
    announced(&store, 2, 3);
    store.retire_now(&id(1)).unwrap();
    assert!(!store.is_accepted(&id(1)));
    assert!(store.is_accepted(&id(2)));
    assert!(store.retiring().unwrap().is_empty());
    assert_eq!(store.successor_key(&id(3)), Some(key(3)));
    assert!(matches!(store.retire_now(&id(1)), Err(Error::NotAccepted)));
}

fn a_key_cut_off_leaves_an_older_one_linked_to_the_peer(new: New) {
    for (by, other) in [(1, 3), (3, 1)] {
        let place = new();
        let store = open(&place);
        store.accept_key(&key(1)).unwrap();
        promoted(&store, 1, 2);
        promoted(&store, 2, 3);
        let retires = store.retiring().unwrap()[0].retires;
        store.retire_now(&id(2)).unwrap();
        let retiring = store.retiring().unwrap();
        assert_eq!(retiring.len(), 1);
        assert_eq!(retiring[0].id, id(1));
        assert_eq!(retiring[0].successor, Some(id(3)));
        assert_eq!(retiring[0].retires, retires);
        took(store.remove(&id(by)), by, &[other]);
        only(&*place.storage, &[]);
    }
}

fn only_a_retiring_key_is_cut_off(new: New) {
    let place = new();
    let store = open(&place);
    store.accept_key(&key(1)).unwrap();
    store.record_waiting(&key(5), None);
    let refuses = |store: &TrustStore, seed| {
        assert!(matches!(
            store.retire_now(&id(seed)),
            Err(Error::NotAccepted)
        ));
    };
    refuses(&store, 1);
    announced(&store, 1, 2);
    for seed in [1, 2, 5, 9] {
        refuses(&store, seed);
    }
    store.prove_successor(&id(2)).unwrap();
    store.promote_successor(&id(2)).unwrap();
    refuses(&store, 2);
    refuses(&at(&place.storage, T0 + 24 * HOUR, 0), 1);
    assert!(store.is_accepted(&id(1)) && store.is_accepted(&id(2)));
}

/// Runs `first`, holds it where it is about to do `operation` on `name`, starts `second`, and lets
/// `first` go on once `second` asks for the storage's lock or has ended. Each has a store of its
/// own over the storage, as two processes do.
fn overlapping<A: Send, B: Send>(
    storage: &Arc<dyn Storage>,
    retire_after: u64,
    (operation, name): (&'static str, String),
    first: impl FnOnce(&TrustStore) -> A + Send,
    second: impl FnOnce(&TrustStore) -> B + Send,
) -> (A, B) {
    let (there, arrived) = channel();
    let (go, wait) = channel::<()>();
    let (moved, moves) = channel();
    let held = Arc::new(AtomicBool::new(false));

    let (wait, was_held, is_there) = (Mutex::new(wait), Arc::clone(&held), there.clone());
    let holding = Watched::arc(storage, move |asked, on| {
        if asked == operation && on == name && !was_held.swap(true, Ordering::SeqCst) {
            let _ = is_there.send(());
            let _ = wait.lock().unwrap().recv();
        }
        Ok(())
    });
    let asks = moved.clone();
    let asking = Watched::arc(storage, move |asked, _| {
        if asked == "lock" {
            let _ = asks.send(());
        }
        Ok(())
    });
    let (holding, asking) = (
        at(&holding, T0, retire_after),
        at(&asking, T0, retire_after),
    );
    std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            let result = first(&holding);
            let _ = there.send(());
            result
        });
        arrived.recv().unwrap();
        assert!(
            held.load(Ordering::SeqCst),
            "it never got to where it is held"
        );
        let second = scope.spawn(move || {
            let result = second(&asking);
            let _ = moved.send(());
            result
        });
        moves.recv().unwrap();
        go.send(()).unwrap();
        (first.join().unwrap(), second.join().unwrap())
    })
}

fn an_announcement_in_flight_does_not_bring_a_peer_back(new: New) {
    for held in [
        ("replace", name("successors", 2)),
        ("replace", name("accepted", 1)),
    ] {
        let place = new();
        open(&place).accept_key(&key(1)).unwrap();
        let (announced, removed) = overlapping(
            &place.storage,
            HOUR,
            held,
            |store| store.announce_successor(&id(1), &key(2)),
            |store| store.remove(&id(1)),
        );
        announced.unwrap();
        took(removed, 1, &[2]);
        only(&*place.storage, &[]);
    }
}

fn a_proof_in_flight_does_not_bring_a_peer_back(new: New) {
    for by in [1, 2] {
        let place = new();
        let store = open(&place);
        store.accept_key(&key(1)).unwrap();
        announced(&store, 1, 2);
        let (proven, removed) = overlapping(
            &place.storage,
            HOUR,
            ("replace", name("successors", 2)),
            |store| store.prove_successor(&id(2)),
            |store| store.remove(&id(by)),
        );
        proven.unwrap();
        took(removed, by, if by == 1 { &[2] } else { &[] });
        only(&*place.storage, if by == 1 { &[] } else { &[1] });
        assert!(store.successor_key(&id(2)).is_none());
    }
}

fn a_promotion_in_flight_does_not_bring_a_peer_back(new: New) {
    // The old key may retire at once, and is past its time then when the removal gets to it.
    for retire_after in [HOUR, 0] {
        for held in [
            ("read", name("accepted", 1)),
            ("create", name("accepted", 2)),
            ("replace", name("accepted", 1)),
            ("take", name("successors", 2)),
        ] {
            let place = new();
            let store = open(&place);
            store.accept_key(&key(1)).unwrap();
            announced(&store, 1, 2);
            store.prove_successor(&id(2)).unwrap();
            // Written already when the removal begins, which then sees a key past its time.
            let is_written = held.0 == "take" && retire_after == 0;
            let (promoted, removed) = overlapping(
                &place.storage,
                retire_after,
                held,
                |store| store.promote_successor(&id(2)),
                |store| store.remove(&id(1)),
            );
            assert_eq!(promoted.unwrap(), id(1));
            took(removed, 1, if is_written { &[] } else { &[2] });
            only(&*place.storage, if is_written { &[2] } else { &[] });
        }
    }
}

fn an_acceptance_in_flight_does_not_bring_a_peer_back(new: New) {
    for held in [
        ("create", name("accepted", 1)),
        ("take", name("waiting", 1)),
    ] {
        let place = new();
        open(&place).record_waiting(&key(1), None);
        let (accepted, removed) = overlapping(
            &place.storage,
            HOUR,
            held,
            |store| store.accept(&id(1)),
            |store| store.remove(&id(1)),
        );
        accepted.unwrap();
        took(removed, 1, &[]);
        only(&*place.storage, &[]);
    }
}

fn what_waits_for_a_removal_finds_nobody(new: New) {
    type Change = fn(&TrustStore) -> Result<(), Error>;
    let changes: [(u8, Change); 5] = [
        (1, |store| store.announce_successor(&id(1), &key(3))),
        (1, |store| store.prove_successor(&id(2))),
        (1, |store| store.promote_successor(&id(2)).map(drop)),
        (5, |store| store.accept(&id(5))),
        (6, |store| store.retire_now(&id(6))),
    ];
    for (removes, change) in changes {
        let place = new();
        let store = open(&place);
        store.accept_key(&key(1)).unwrap();
        announced(&store, 1, 2);
        store.prove_successor(&id(2)).unwrap();
        store.record_waiting(&key(5), None);
        store.accept_key(&key(6)).unwrap();
        promoted(&store, 6, 7);
        // Held before the last record it takes.
        let last = if removes == 5 { "waiting" } else { "accepted" };
        let (removed, changed) = overlapping(
            &place.storage,
            HOUR,
            ("take", name(last, removes)),
            |store| store.remove(&id(removes)),
            change,
        );
        let removed = removed.unwrap();
        assert!(matches!(
            changed,
            Err(Error::NotAccepted | Error::NoSuccessor | Error::NotWaiting)
        ));
        for id in removed.iter().chain([&id(3)]) {
            assert!(!store.is_accepted(id));
            assert!(store.successor_key(id).is_none());
        }
    }
}

#[test]
fn a_removal_that_fails_part_way_is_finished_by_another() {
    let failed = AtomicUsize::new(0);
    // One operation fails, or every one from it on.
    for goes_on in [true, false] {
        for by in [1, 2, 3] {
            for fault in 0.. {
                let place = memory();
                let store = open(&place);
                store.accept_key(&key(9)).unwrap();
                store.accept_key(&key(1)).unwrap();
                promoted(&store, 1, 2);
                promoted(&store, 2, 3);
                announced(&store, 3, 4);

                let count = AtomicUsize::new(0);
                let hit = Arc::new(Mutex::new(None));
                let hits = Arc::clone(&hit);
                let faulty = Watched::arc(&place.storage, move |operation, name| {
                    let at = count.fetch_add(1, Ordering::SeqCst);
                    if at == fault || (at > fault && !goes_on) {
                        let mut hits = hits.lock().unwrap();
                        hits.get_or_insert((operation.to_owned(), name.to_owned()));
                        return Err(io::Error::other("unplugged"));
                    }
                    Ok(())
                });
                let result = at(&faulty, T0, 24 * HOUR).remove(&id(by));
                let Some((operation, on)) = hit.lock().unwrap().take() else {
                    // It ended before the fault: every one was tried.
                    took(result, by, &others(by));
                    break;
                };
                let what = format!("{by}: {operation} {on}, goes on: {goes_on}");
                if let Err(error) = result {
                    assert!(matches!(error, Error::Io(_)), "{what}");
                    failed.fetch_add(1, Ordering::SeqCst);
                    if goes_on && operation == "take" {
                        // The others went all the same.
                        let left = (1..=4).filter(|seed| store.is_accepted(&id(*seed)));
                        assert!(left.count() <= 1, "{what}");
                        assert!(store.successors().unwrap().is_empty(), "{what}");
                    }
                    store.remove(&id(by)).expect(&what);
                }
                assert_eq!(store.accepted().unwrap(), [id(9)], "{what}");
                only(&*place.storage, &[9]);
            }
        }
    }
    assert!(failed.into_inner() > 50, "the faults were not reached");
}

fn others(by: u8) -> Vec<u8> {
    (1..=4).filter(|seed| *seed != by).collect()
}

#[test]
fn a_removal_does_not_depend_on_the_lock_and_the_other_changes_do() {
    let place = memory();
    let store = open(&place);
    store.accept_key(&key(1)).unwrap();
    promoted(&store, 1, 2);
    announced(&store, 2, 3);
    store.record_waiting(&key(5), None);
    let unlockable = Watched::arc(&place.storage, |operation, _| match operation {
        "lock" => Err(io::Error::other("no locks today")),
        _ => Ok(()),
    });
    let changing = at(&unlockable, T0, HOUR);
    for changed in [
        changing.announce_successor(&id(2), &key(4)),
        changing.prove_successor(&id(3)),
        changing.promote_successor(&id(3)).map(drop),
        changing.accept(&id(5)),
        changing.accept_key(&key(6)).map(drop),
        changing.retire_now(&id(1)),
    ] {
        match changed {
            Err(Error::Io(error)) => assert_eq!(error.to_string(), "no locks today"),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(store.accepted().unwrap().len(), 2);
    assert_eq!(store.successors().unwrap()[0].proven, None);
    took(changing.remove(&id(1)), 1, &[2, 3]);
    assert!(store.accepted().unwrap().is_empty());
}

#[test]
fn asking_takes_no_lock_and_no_change_holds_two() {
    let place = memory();
    let locks = Arc::new(Mutex::new(Vec::new()));
    let asked = Arc::clone(&locks);
    let watched = Watched::arc(&place.storage, move |operation, name| {
        if operation == "lock" {
            asked.lock().unwrap().push(name.to_owned());
        }
        Ok(())
    });
    let store = at(&watched, T0, HOUR);
    store.accept_key(&key(1)).unwrap();
    promoted(&store, 1, 2);
    store.record_waiting(&key(5), None);
    let taken = std::mem::take(&mut *locks.lock().unwrap());
    assert_eq!(taken, ["accepted.lock"; 4]);

    // Held as another process holds it: whoever asks does not wait for it.
    let _held = place.storage.lock("accepted.lock").unwrap().unwrap();
    assert!(store.is_accepted(&id(1)));
    assert_eq!(store.accepted_key(&id(2)), Some(key(2)));
    assert_eq!(store.accepted().unwrap().len(), 2);
    assert_eq!(store.waiting().unwrap().len(), 1);
    assert_eq!(store.waiting_key(&id(5)), Some(key(5)));
    assert_eq!(store.retiring().unwrap().len(), 1);
    assert!(store.successors().unwrap().is_empty());
    assert!(store.successor_key(&id(3)).is_none());
    assert!(locks.lock().unwrap().is_empty());
}
