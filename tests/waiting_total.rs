//! What happens at the total: refusing, or pushing out the oldest entry of the source that holds
//! the most, in `WaitingQueue` and in the store.

mod common;

use core::net::SocketAddr;
use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use common::{New, Place, over_each_storage};
use coqui_peer::storage::{Access, Storage};
use coqui_peer::{
    Clock, KeyMaterial, PeerId, TrustStore, TrustStoreBuilder, WaitingLimits, WaitingQueue,
    WhenFull, WhenTotalFull,
};

fn id(n: u32) -> PeerId {
    PeerId::of(&n.to_be_bytes())
}

fn from(text: &str) -> Option<SocketAddr> {
    Some(text.parse().expect("a socket address"))
}

fn limits(per_source: usize, total: usize) -> WaitingLimits {
    let mut value = WaitingLimits::default();
    value.per_source = per_source;
    value.total = total;
    value.rerecord = Duration::from_secs(60);
    value
}

/// A queue that replaces at the total, with no rate limit.
fn queue(per_source: usize, total: usize) -> WaitingQueue {
    WaitingQueue::builder()
        .limits(limits(per_source, total))
        .record_interval(Duration::ZERO)
        .when_total_full(WhenTotalFull::ReplaceLargestSource)
        .build()
        .unwrap()
}

/// A host's storage beside a queue: every admission is applied to it, as a host does.
struct Host {
    queue: WaitingQueue,
    stored: Vec<PeerId>,
    total: usize,
    at: Instant,
}

impl Host {
    fn new(per_source: usize, total: usize) -> Self {
        Self::over(queue(per_source, total), total)
    }

    fn over(queue: WaitingQueue, total: usize) -> Self {
        Self {
            queue,
            stored: Vec::new(),
            total,
            at: Instant::now(),
        }
    }

    /// Records `n` from `source` one second after the last, and answers what was evicted when
    /// it was recorded.
    fn record(&mut self, n: u32, source: &str) -> Option<Vec<PeerId>> {
        self.at += Duration::from_secs(1);
        let admission = self
            .queue
            .admit(id(n), from(source), self.stored.len(), self.at);
        if !admission.record {
            assert!(admission.evict.is_empty(), "a refusal evicts nobody");
            return None;
        }
        for old in &admission.evict {
            let at = self.stored.iter().position(|had| had == old);
            self.stored.remove(at.expect("what is evicted was stored"));
        }
        self.stored.push(id(n));
        assert!(self.stored.len() <= self.total, "never above the total");
        Some(admission.evict)
    }

    fn holds(&self, n: u32) -> bool {
        self.stored.contains(&id(n))
    }
}

/// A source of its own for each `n`.
fn network(n: u32) -> String {
    format!("198.51.{}.{}:1", n / 250, n % 250 + 1)
}

#[test]
fn refusing_stays_the_default() {
    let mut queue = WaitingQueue::new(limits(16, 2));
    assert_eq!(queue.when_total_full(), WhenTotalFull::Refuse);
    let now = Instant::now();
    assert!(queue.admit(id(1), from("192.0.2.1:1"), 0, now).record);
    assert!(queue.admit(id(2), from("192.0.2.2:1"), 1, now).record);
    let admitted = queue.admit(id(3), from("192.0.2.3:1"), 2, now);
    assert!(!admitted.record && admitted.evict.is_empty());
}

#[test]
fn many_sources_to_the_total_then_a_newcomer_pushes_out_the_longest_waiting() {
    let mut host = Host::new(16, 20);
    for n in 1..=20 {
        assert_eq!(host.record(n, &network(n)), Some(Vec::new()));
    }
    assert_eq!(host.record(21, &network(21)), Some(vec![id(1)]));
    assert_eq!(host.record(22, &network(22)), Some(vec![id(2)]));
    assert!(host.holds(21) && host.holds(22));
    assert_eq!(host.stored.len(), 20);
}

#[test]
fn a_flood_from_one_source_pushes_out_its_own_and_no_single_peer() {
    let mut host = Host::new(16, 8);
    // Four honest peers alone at their source, then the flood fills what is left and goes on.
    for n in 1..=4 {
        assert!(host.record(n, &network(n)).is_some());
    }
    for n in 100..400 {
        host.record(n, "192.0.2.66:1");
    }
    assert!((1..=4).all(|n| host.holds(n)), "no honest peer is lost");
    assert!(
        (396..400).all(|n| host.holds(n)),
        "the flood keeps its latest"
    );
}

#[test]
fn a_flood_that_starts_on_a_full_queue_costs_one_single_peer_at_most() {
    let mut host = Host::new(16, 4);
    for n in 1..=4 {
        assert!(host.record(n, &network(n)).is_some());
    }
    // Every source holds one, the flood's counting its newcomer: the longest waiting goes once.
    assert_eq!(host.record(100, "192.0.2.66:1"), Some(vec![id(1)]));
    for n in 101..200 {
        assert_eq!(host.record(n, "192.0.2.66:1"), Some(vec![id(n - 1)]));
    }
    assert!((2..=4).all(|n| host.holds(n)));
}

#[test]
fn equal_counts_give_up_the_entry_waiting_longest_among_them() {
    let mut host = Host::new(16, 5);
    host.record(1, "192.0.2.3:1"); // alone, and the oldest of all
    host.record(2, "192.0.2.1:1");
    host.record(3, "192.0.2.2:1");
    host.record(4, "192.0.2.2:1");
    host.record(5, "192.0.2.1:1");
    // .1 and .2 hold two each: .1's first is older than .2's.
    assert_eq!(host.record(6, "192.0.2.4:1"), Some(vec![id(2)]));
    assert!(host.holds(1), "a source with fewer is not asked");
}

#[test]
fn the_newcomers_source_counts_like_any_other() {
    let mut host = Host::new(16, 5);
    host.record(1, "192.0.2.1:1");
    host.record(2, "192.0.2.1:1");
    host.record(3, "192.0.2.2:1");
    host.record(4, "192.0.2.2:1");
    host.record(5, "192.0.2.2:1");
    // .2 holds the most and is the newcomer's: it pushes out its own oldest.
    assert_eq!(host.record(6, "192.0.2.2:1"), Some(vec![id(3)]));
    // With the newcomer .1 holds three, as .2 does, and its entry is the longest waiting.
    assert_eq!(host.record(7, "192.0.2.1:1"), Some(vec![id(1)]));
    // .1 holds two and would hold three, as .2 does: .2's entry has waited less than .1's.
    assert_eq!(host.record(8, "192.0.2.1:1"), Some(vec![id(2)]));
}

#[test]
fn what_refuses_before_the_total_still_refuses_and_evicts_nobody() {
    let paced = WaitingQueue::builder()
        .limits(limits(2, 3))
        .when_total_full(WhenTotalFull::ReplaceLargestSource)
        .record_interval(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut host = Host::over(paced, 3);
    host.record(1, "192.0.2.1:1");
    host.record(2, "192.0.2.2:1");
    host.record(3, "192.0.2.3:1");
    let full = |host: &Host| host.stored == [id(1), id(2), id(3)];

    // record_interval: the source recorded two seconds ago.
    assert_eq!(host.record(4, "192.0.2.3:1"), None);
    assert!(full(&host));
    // rerecord: the same peer from the same source, past the interval.
    host.at += Duration::from_secs(20);
    host.stored.retain(|had| *had != id(3));
    host.queue.prune(host.at, |had| *had != id(3));
    assert_eq!(host.record(5, "192.0.2.4:1"), Some(Vec::new()));
    assert_eq!(host.record(3, "192.0.2.3:1"), None);
    assert_eq!(host.stored, [id(1), id(2), id(5)]);
}

#[test]
fn a_source_at_its_share_is_refused_at_the_total_and_evicts_nobody() {
    let mut host = Host::new(2, 4);
    host.record(1, "192.0.2.1:1");
    host.record(2, "192.0.2.1:1");
    host.record(3, "192.0.2.2:1");
    host.record(4, "192.0.2.2:1");
    assert_eq!(host.record(5, "192.0.2.1:1"), None);
    assert_eq!(host.stored.len(), 4);
}

#[test]
fn a_source_that_replaces_its_own_needs_nobody_elses_place() {
    let replacing = WaitingQueue::builder()
        .limits(limits(2, 4))
        .record_interval(Duration::ZERO)
        .when_full(WhenFull::ReplaceOldest)
        .when_total_full(WhenTotalFull::ReplaceLargestSource)
        .build()
        .unwrap();
    let mut host = Host::over(replacing, 4);
    host.record(1, "192.0.2.1:1");
    host.record(2, "192.0.2.1:1");
    host.record(3, "192.0.2.2:1");
    host.record(4, "192.0.2.2:1");
    // .2 gives up its own oldest, and .1, holding as many with older entries, keeps both.
    assert_eq!(host.record(5, "192.0.2.2:1"), Some(vec![id(3)]));
    assert!(host.holds(1) && host.holds(2));
}

#[test]
fn ipv4_mapped_and_ipv6_prefixes_count_as_one_source() {
    let mut host = Host::new(16, 4);
    host.record(1, "203.0.113.9:1");
    host.record(2, "192.0.2.1:1");
    host.record(3, "[::ffff:192.0.2.1]:1");
    host.record(4, "[2001:db8::1]:1");
    // The IPv4 address and its mapped form hold two, the most.
    assert_eq!(host.record(5, "203.0.113.10:1"), Some(vec![id(2)]));
    // Two addresses of one /64 are one source.
    let mut host = Host::new(16, 3);
    host.record(1, "203.0.113.9:1");
    host.record(2, "[2001:db8::1]:1");
    host.record(3, "[2001:db8::2]:1");
    assert_eq!(host.record(4, "203.0.113.10:1"), Some(vec![id(2)]));
}

#[test]
fn an_entry_the_host_no_longer_stores_is_not_chosen_nor_counted() {
    let mut host = Host::new(16, 4);
    host.record(1, "192.0.2.1:1");
    host.record(2, "192.0.2.1:1");
    host.record(3, "192.0.2.1:1");
    host.record(4, "192.0.2.2:1");
    // An operator takes two of .1's away; the queue still remembers them for `rerecord`.
    let taken = [id(1), id(2)];
    host.stored.retain(|had| !taken.contains(had));
    host.queue.prune(host.at, |had| !taken.contains(had));
    assert_eq!(host.queue.len(), 4);
    host.record(5, "192.0.2.3:1");
    host.record(6, "192.0.2.3:1");
    assert_eq!(host.stored.len(), 4);
    // .3 holds two, .1 one: the stale ones neither make .1 the largest nor are chosen.
    assert_eq!(host.record(7, "192.0.2.4:1"), Some(vec![id(5)]));
}

#[test]
fn a_peer_recorded_again_elsewhere_is_counted_where_it_is_now() {
    let mut host = Host::new(16, 3);
    host.record(1, "192.0.2.1:1");
    host.record(2, "192.0.2.1:1");
    // Removed without the queue being told, and shown again from another source.
    host.stored.retain(|had| *had != id(1));
    assert!(host.record(1, "192.0.2.2:1").is_some());
    host.record(3, "192.0.2.3:1");
    // Every source holds one now: the longest waiting goes, which is not the moved peer.
    assert_eq!(host.record(4, "192.0.2.4:1"), Some(vec![id(2)]));
}

#[test]
fn a_pushed_out_peer_waits_out_rerecord_and_takes_no_place() {
    let mut host = Host::new(1, 2);
    host.record(1, "192.0.2.1:1");
    host.record(2, "192.0.2.2:1");
    assert_eq!(host.record(3, "192.0.2.3:1"), Some(vec![id(1)]));
    assert_eq!(host.record(1, "192.0.2.1:1"), None, "within rerecord");
    // Its source's one place is free for another peer.
    assert_eq!(host.record(4, "192.0.2.1:1"), Some(vec![id(2)]));
    host.at += Duration::from_secs(60);
    assert!(host.record(1, "192.0.2.5:1").is_some());
    // Past their time, pushed out entries are forgotten.
    host.queue.prune(host.at + Duration::from_secs(60), |had| {
        host.stored.contains(had)
    });
    assert_eq!(host.queue.len(), 2);
}

#[test]
fn a_queue_that_knows_too_few_stored_entries_refuses_and_evicts_nobody() {
    let mut queue = queue(16, 3);
    let now = Instant::now();
    // The host stores three the queue was never told of.
    let admitted = queue.admit(id(9), from("192.0.2.9:1"), 3, now);
    assert!(!admitted.record && admitted.evict.is_empty());
    assert!(queue.is_empty());
    // Told of one, it has a place to give.
    queue.remember(id(1), from("192.0.2.1:1"), now);
    let admitted = queue.admit(id(9), from("192.0.2.9:1"), 3, now);
    assert!(admitted.record);
    assert_eq!(admitted.evict, [id(1)]);
    // Two places are wanted and one is known: refused, and nothing is given up.
    let admitted = queue.admit(id(8), from("192.0.2.8:1"), 4, now);
    assert!(!admitted.record && admitted.evict.is_empty());
}

#[test]
fn a_host_above_the_total_is_brought_down_to_it() {
    let mut queue = queue(16, 2);
    let now = Instant::now();
    for n in 1..=4 {
        queue.remember(
            id(n),
            from(&network(n)),
            now + Duration::from_secs(n.into()),
        );
    }
    let admitted = queue.admit(id(9), from("192.0.2.9:1"), 4, now + Duration::from_secs(9));
    assert!(admitted.record);
    assert_eq!(admitted.evict, [id(1), id(2), id(3)]);
}

#[test]
fn a_total_or_a_share_of_zero_records_nobody() {
    for (per_source, total) in [(0, 4), (4, 0)] {
        let mut queue = queue(per_source, total);
        let admitted = queue.admit(id(1), from("192.0.2.1:1"), 0, Instant::now());
        assert!(!admitted.record && admitted.evict.is_empty());
        assert!(queue.is_empty());
    }
}

fn key(seed: u32) -> KeyMaterial {
    let mut bytes = vec![7; 40];
    bytes.extend_from_slice(&seed.to_be_bytes());
    KeyMaterial::new("example", "PUBLIC KEY", bytes).unwrap()
}

fn builder(place: &Place, total: usize) -> TrustStoreBuilder {
    TrustStore::builder()
        .shared_storage(place.storage.clone())
        .record_interval(Duration::ZERO)
        .limits(limits(16, total))
}

fn store(place: &Place, total: usize) -> TrustStore {
    builder(place, total)
        .when_total_full(WhenTotalFull::ReplaceLargestSource)
        .build()
        .unwrap()
}

fn record(store: &TrustStore, seed: u32, source: &str) {
    store.record_waiting(&key(seed), from(source));
}

/// The waiting ids of `store` with the addresses they came from.
fn waiting(store: &TrustStore) -> BTreeMap<PeerId, String> {
    store
        .waiting()
        .unwrap()
        .into_iter()
        .map(|entry| (entry.id, entry.source.unwrap().ip().to_string()))
        .collect()
}

/// The name of the waiting record of `key(seed)`.
fn name(seed: u32) -> String {
    format!("waiting/{}.pem", key(seed).id().hex())
}

/// The records in `waiting/`, sound or not.
fn stored(storage: &Arc<dyn Storage>) -> usize {
    storage.list("waiting").unwrap().len()
}

over_each_storage! {
    a_store_replaces_the_oldest_of_the_largest_source
    a_store_counts_the_records_it_did_not_write_by_source_and_age
    a_record_that_does_not_say_since_when_counts_as_new
    a_store_that_refuses_keeps_who_is_waiting
    stores_sharing_a_storage_never_pass_the_total
    threads_sharing_a_store_never_pass_the_total
}

fn a_store_replaces_the_oldest_of_the_largest_source(new: New) {
    let place = new();
    let store = store(&place, 3);
    record(&store, 1, "192.0.2.1:1");
    record(&store, 2, "192.0.2.2:1");
    record(&store, 3, "192.0.2.2:2");
    record(&store, 4, "192.0.2.3:1");
    let kept = waiting(&store);
    assert_eq!(kept.len(), 3);
    assert!(kept.contains_key(&key(1).id()) && kept.contains_key(&key(4).id()));
    assert!(!kept.contains_key(&key(2).id()));
    assert!(store.waiting_key(&key(2).id()).is_none());
}

fn a_store_counts_the_records_it_did_not_write_by_source_and_age(new: New) {
    let place = new();
    // Recorded so long ago: older than any uptime, and in the other order than the seeds say.
    let recorded = |seed: u32, source: &str, years: u32| {
        let ago = Duration::from_secs(365 * 86_400) * years;
        let store = builder(&place, 4)
            .clock(Clock::from_fn(move || SystemTime::now() - ago))
            .build()
            .unwrap();
        record(&store, seed, source);
    };
    recorded(1, "192.0.2.1:1", 0);
    recorded(2, "192.0.2.2:1", 20);
    recorded(3, "192.0.2.2:2", 30);
    recorded(4, "192.0.2.3:1", 0);
    // Another process, or this one started again, knows none of them.
    let second = store(&place, 4);
    record(&second, 5, "192.0.2.4:1");
    let kept = waiting(&second);
    assert_eq!(kept.len(), 4);
    assert!(
        !kept.contains_key(&key(3).id()),
        "the older of the source with two"
    );
    record(&second, 6, "192.0.2.5:1");
    let kept = waiting(&second);
    assert_eq!(kept.len(), 4);
    assert!(
        !kept.contains_key(&key(2).id()),
        "all alone: the longest waiting"
    );
}

fn a_record_that_does_not_say_since_when_counts_as_new(new: New) {
    let place = new();
    let hour_ago = Clock::from_fn(|| SystemTime::now() - Duration::from_secs(3600));
    let first = builder(&place, 2).clock(hour_ago).build().unwrap();
    record(&first, 1, "192.0.2.1:1");
    record(&first, 2, "192.0.2.2:1");
    let record_of_1 = place.storage.read(&name(1)).unwrap().unwrap();
    let text = String::from_utf8(record_of_1.to_vec()).unwrap();
    let without: String = text
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("Since: "))
        .collect();
    assert_ne!(text, without);
    let access = Access::Default;
    place
        .storage
        .replace(&name(1), without.as_bytes(), access)
        .unwrap();

    record(&store(&place, 2), 3, "192.0.2.3:1");
    let kept = waiting(&first);
    assert!(kept.contains_key(&key(1).id()) && kept.contains_key(&key(3).id()));
}

fn a_store_that_refuses_keeps_who_is_waiting(new: New) {
    let place = new();
    let store = builder(&place, 2).build().unwrap();
    for seed in 1..=3 {
        record(&store, seed, &network(seed));
    }
    let kept = waiting(&store);
    assert_eq!(kept.len(), 2);
    assert!(!kept.contains_key(&key(3).id()));
    if let Some(directory) = &place.directory {
        assert!(!directory.path().join("peers/waiting.lock").exists());
    }
}

#[cfg(feature = "folder")]
#[test]
fn a_file_that_cannot_be_removed_keeps_its_place_and_the_newcomer_out() {
    let place = common::folder();
    let store = store(&place, 2);
    record(&store, 1, "192.0.2.1:1");
    record(&store, 2, "192.0.2.2:1");
    // A directory where the oldest file was: it cannot be removed as a file.
    let directory = place.directory.as_ref().unwrap().path();
    let path = directory.join("peers").join(name(1));
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    record(&store, 3, "192.0.2.3:1");
    assert_eq!(stored(&place.storage), 2);
    assert!(path.is_dir());
    assert!(store.waiting_key(&key(3).id()).is_none());
}

fn stores_sharing_a_storage_never_pass_the_total(new: New) {
    const TOTAL: usize = 4;
    let place = new();
    // One queue each, as two processes have: only the storage and its lock are shared.
    let stores: Vec<TrustStore> = (0..4).map(|_| store(&place, TOTAL)).collect();
    for round in 0..10 {
        let start = std::sync::Barrier::new(stores.len());
        std::thread::scope(|scope| {
            for (at, store) in (0u32..).zip(&stores) {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for n in 0..5 {
                        let seed = round * 100 + at * 10 + n;
                        record(store, seed, &network(seed));
                    }
                });
            }
        });
        let count = stored(&place.storage);
        assert!(count <= TOTAL, "{count} waiting after round {round}");
    }
    assert_eq!(stored(&place.storage), TOTAL);
}

fn threads_sharing_a_store_never_pass_the_total(new: New) {
    const TOTAL: usize = 4;
    for round in 0..20 {
        let place = new();
        let store = builder(&place, TOTAL).build().unwrap();
        let start = std::sync::Barrier::new(16);
        std::thread::scope(|scope| {
            for at in 0..16 {
                let (store, start) = (&store, &start);
                scope.spawn(move || {
                    start.wait();
                    record(store, at, &network(at));
                });
            }
        });
        assert_eq!(stored(&place.storage), TOTAL, "round {round}");
    }
}
