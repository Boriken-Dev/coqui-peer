//! The waiting queue is bounded per source, remembers the source, and keeps each method's
//! key material as given; invitations redeem once, and successor keys replace accepted ones.
//! Each test runs over every storage of the crate.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use common::{New, Place, Watched, over_each_storage};
use coqui_peer::storage::Access;
use coqui_peer::{
    Clock, Error, Invitation, InvitationId, InvitationOptions, KeyMaterial, MAX_PAYLOAD, PeerId,
    Random, RotationEvent, RotationOptions, TrustStore, WaitingLimits,
};

fn builder(new: New) -> (Place, coqui_peer::TrustStoreBuilder) {
    let place = new();
    // Most of these tests record in one instant: the rate limit has a test of its own.
    let builder = TrustStore::builder()
        .shared_storage(place.storage.clone())
        .record_interval(Duration::ZERO);
    (place, builder)
}

fn store(new: New) -> (Place, TrustStore) {
    let (place, builder) = builder(new);
    (place, builder.build().unwrap())
}

over_each_storage! {
    concurrent_acceptances_of_one_peer_succeed_once
    pairing_moves_a_waiting_peer_to_accepted
    keys_of_several_methods_live_side_by_side
    a_record_that_does_not_hash_to_its_name_is_not_accepted
    one_source_filling_its_cap_does_not_block_another
    a_store_can_be_told_to_replace_the_oldest_of_a_full_source
    a_store_records_one_new_peer_of_a_source_per_interval
    settings_survive_a_change_of_limits
    the_total_cap_stops_recording
    the_rerecord_interval_holds_per_source
    oversized_or_malformed_keys_are_not_recorded
    ipv6_sources_in_one_64_share_a_cap
    ipv4_sources_keep_a_cap_each
    ipv4_mapped_ipv6_sources_count_as_ipv4
    the_ipv6_prefix_is_configurable
    an_invitation_redeems_once
    an_invitation_with_uses_counts_them_down
    an_invitations_payload_is_kept_and_handed_back
    a_payload_past_its_bound_is_refused
    concurrent_redemptions_of_one_use_succeed_once
    an_expired_invitation_is_refused_and_removed
    a_revoked_invitation_cannot_be_redeemed
    an_ended_invitation_is_pruned_and_an_open_one_stays
    a_revocation_mark_stays_until_its_end
    a_mark_for_an_unknown_invitation_is_kept
    a_pruned_revocation_ends_a_redemption_in_flight
    a_redeem_that_meets_an_empty_mark_records_the_end
    redeeming_revoking_and_pruning_together_keep_the_invitations
    meaningless_invitation_options_are_errors
    a_successor_is_promoted_and_the_old_key_retires
    the_retire_window_is_an_option
    removing_a_key_drops_its_pending_successor
    a_new_announcement_replaces_the_pending_successor
    an_accepted_key_cannot_claim_another_keys_successor
    a_retired_key_that_pairs_again_is_accepted_again
    a_revocation_wins_over_redemptions_in_flight
    a_successor_is_promoted_only_once_proven_unless_allowed
}

fn key(method: &str, seed: u8) -> KeyMaterial {
    KeyMaterial::new(method, "PUBLIC KEY", vec![seed; 40]).unwrap()
}

fn record(store: &TrustStore, key: &KeyMaterial, source: &str) {
    let source: SocketAddr = source.parse().unwrap();
    store.record_waiting(key, Some(source));
}

fn pairing_moves_a_waiting_peer_to_accepted(new: New) {
    let (_place, store) = store(new);
    let peer = key("example", 1);
    record(&store, &peer, "192.0.2.1:1000");
    let waiting = store.waiting().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, peer.id());
    assert_eq!(waiting[0].source, Some("192.0.2.1:1000".parse().unwrap()));
    assert!(!store.is_accepted(&peer.id()));

    store.accept(&peer.id()).unwrap();
    assert!(store.is_accepted(&peer.id()));
    assert!(store.waiting().unwrap().is_empty());
    assert_eq!(store.accepted_key(&peer.id()), Some(peer.clone()));
    assert!(matches!(
        store.accept(&peer.id()),
        Err(Error::AlreadyAccepted)
    ));
    assert_eq!(store.remove(&peer.id()).unwrap(), [peer.id()]);
    assert!(!store.is_accepted(&peer.id()));
    assert!(matches!(store.accept(&peer.id()), Err(Error::NotWaiting)));
}

fn keys_of_several_methods_live_side_by_side(new: New) {
    let (_place, store) = store(new);
    let (one, two) = (key("alpha", 1), key("beta", 2));
    store.accept_key(&one).unwrap();
    store.accept_key(&two).unwrap();
    assert_eq!(store.accepted().unwrap().len(), 2);
    assert_eq!(store.accepted_key(&one.id()).unwrap().method, "alpha");
    assert_eq!(store.accepted_key(&two.id()).unwrap().method, "beta");
}

fn a_record_that_does_not_hash_to_its_name_is_not_accepted(new: New) {
    let (place, store) = store(new);
    let (real, other) = (key("example", 1), key("example", 2));
    store.accept_key(&other).unwrap();
    let name = |key: &KeyMaterial| format!("accepted/{}.pem", key.id().hex());
    let record = place.storage.take(&name(&other)).unwrap().unwrap();
    assert!(
        place
            .storage
            .create(&name(&real), &record, Access::Default)
            .unwrap()
    );
    assert!(!store.is_accepted(&real.id()));
    assert!(store.accepted_key(&real.id()).is_none());
}

fn one_source_filling_its_cap_does_not_block_another(new: New) {
    let (_place, store) = builder(new);
    let store = store
        .limits({
            let mut value = WaitingLimits::default();
            value.per_source = 2;
            value.total = 100;
            value.rerecord = Duration::from_secs(60);
            value
        })
        .build()
        .unwrap();
    let noisy: Vec<KeyMaterial> = (0..5).map(|seed| key("example", seed)).collect();
    for peer in &noisy {
        record(&store, peer, "192.0.2.1:1000");
    }
    let quiet = key("example", 9);
    record(&store, &quiet, "192.0.2.2:2000");

    let waiting = store.waiting().unwrap();
    assert_eq!(waiting.len(), 3);
    let from = |ip: &str| {
        waiting
            .iter()
            .filter(|entry| entry.source.is_some_and(|s| s.ip().to_string() == ip))
            .count()
    };
    assert_eq!(from("192.0.2.1"), 2);
    assert_eq!(from("192.0.2.2"), 1);
    // Those already waiting stay, and the newcomers are the ones refused.
    assert!(waiting.iter().any(|entry| entry.id == noisy[0].id()));
    assert!(waiting.iter().all(|entry| entry.id != noisy[4].id()));
    assert!(waiting.iter().any(|entry| entry.id == quiet.id()));
}

fn a_store_can_be_told_to_replace_the_oldest_of_a_full_source(new: New) {
    let (_place, store) = builder(new);
    let store = store
        .limits({
            let mut value = WaitingLimits::default();
            value.per_source = 2;
            value.total = 100;
            value.rerecord = Duration::from_secs(60);
            value
        })
        .when_full(coqui_peer::WhenFull::ReplaceOldest)
        .build()
        .unwrap();
    let noisy: Vec<KeyMaterial> = (0..3).map(|seed| key("example", seed)).collect();
    for peer in &noisy {
        record(&store, peer, "192.0.2.1:1000");
    }
    let waiting = store.waiting().unwrap();
    assert_eq!(waiting.len(), 2);
    assert!(waiting.iter().all(|entry| entry.id != noisy[0].id()));
}

fn a_store_records_one_new_peer_of_a_source_per_interval(new: New) {
    let place = new();
    let store = TrustStore::open(place.storage.clone());
    for seed in 0..5 {
        record(&store, &key("example", seed), "192.0.2.1:1000");
    }
    assert_eq!(store.waiting().unwrap().len(), 1);
    record(&store, &key("example", 9), "192.0.2.2:1000");
    assert_eq!(store.waiting().unwrap().len(), 2);
}

fn settings_survive_a_change_of_limits(new: New) {
    let (_place, store) = builder(new);
    let store = store
        .when_full(coqui_peer::WhenFull::ReplaceOldest)
        .limits({
            let mut value = WaitingLimits::default();
            value.per_source = 1;
            value.total = 100;
            value.rerecord = Duration::from_secs(60);
            value
        })
        .build()
        .unwrap();
    record(&store, &key("example", 0), "192.0.2.1:1000");
    record(&store, &key("example", 1), "192.0.2.1:1000");
    let waiting = store.waiting().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, key("example", 1).id());
}

fn the_total_cap_stops_recording(new: New) {
    let (_place, store) = builder(new);
    let store = store
        .limits({
            let mut value = WaitingLimits::default();
            value.per_source = 100;
            value.total = 2;
            value.rerecord = Duration::from_secs(60);
            value
        })
        .build()
        .unwrap();
    for seed in 0..5 {
        record(&store, &key("example", seed), "192.0.2.1:1000");
    }
    assert_eq!(store.waiting().unwrap().len(), 2);
}

fn the_rerecord_interval_holds_per_source(new: New) {
    let (_place, store) = store(new);
    let peer = key("example", 1);
    record(&store, &peer, "192.0.2.1:1000");
    store.remove(&peer.id()).unwrap();

    record(&store, &peer, "192.0.2.1:1001");
    assert!(store.waiting().unwrap().is_empty());
    record(&store, &peer, "192.0.2.2:2000");
    let waiting = store.waiting().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].source, Some("192.0.2.2:2000".parse().unwrap()));
}

fn oversized_or_malformed_keys_are_not_recorded(new: New) {
    let (_place, store) = store(new);
    let huge = KeyMaterial {
        method: "example".to_owned(),
        label: "PUBLIC KEY".to_owned(),
        bytes: vec![1; coqui_peer::MAX_KEY_BYTES + 1],
    };
    store.record_waiting(&huge, None);
    let bad_method = KeyMaterial {
        method: "Bad Method".to_owned(),
        label: "PUBLIC KEY".to_owned(),
        bytes: vec![1; 8],
    };
    store.record_waiting(&bad_method, None);
    assert!(store.waiting().unwrap().is_empty());
    assert!(matches!(store.accept_key(&huge), Err(Error::Material)));
}

/// The waiting entries after one peer is recorded from each of `sources`, two per source at most.
fn record_from_each(new: New, sources: &[&str]) -> Vec<coqui_peer::WaitingEntry> {
    let (_place, store) = builder(new);
    let store = store
        .limits({
            let mut value = WaitingLimits::default();
            value.per_source = 2;
            value.total = 100;
            value.rerecord = Duration::from_secs(60);
            value
        })
        .build()
        .unwrap();
    for (seed, source) in (0u8..).zip(sources) {
        record(&store, &key("example", seed), source);
    }
    store.waiting().unwrap()
}

fn ipv6_sources_in_one_64_share_a_cap(new: New) {
    let waiting = record_from_each(
        new,
        &[
            "[2001:db8:1:2::1]:1000",
            "[2001:db8:1:2::2]:1000",
            "[2001:db8:1:2:ffff::3]:1000",
            "[2001:db8:1:3::1]:1000",
        ],
    );
    assert_eq!(waiting.len(), 3);
    let in_first = waiting
        .iter()
        .filter(|entry| {
            entry
                .source
                .is_some_and(|s| s.ip().to_string().starts_with("2001:db8:1:2:"))
        })
        .count();
    assert_eq!(in_first, 2);
    // The full address is kept with each entry.
    assert!(
        waiting
            .iter()
            .any(|entry| entry.source == Some("[2001:db8:1:3::1]:1000".parse().unwrap()))
    );
}

fn ipv4_sources_keep_a_cap_each(new: New) {
    let waiting = record_from_each(
        new,
        &[
            "192.0.2.1:1000",
            "192.0.2.2:1000",
            "192.0.2.3:1000",
            "192.0.2.4:1000",
        ],
    );
    assert_eq!(waiting.len(), 4);
}

fn ipv4_mapped_ipv6_sources_count_as_ipv4(new: New) {
    let waiting = record_from_each(
        new,
        &[
            "[::ffff:192.0.2.1]:1000",
            "[::ffff:192.0.2.2]:1000",
            "[::ffff:192.0.2.3]:1000",
            "192.0.2.1:2000",
            "192.0.2.1:2001",
        ],
    );
    // Three mapped addresses are three IPv4 sources; the fourth and fifth entries share
    // 192.0.2.1 with the first, so that source keeps its newest two.
    assert_eq!(waiting.len(), 4);
}

fn the_ipv6_prefix_is_configurable(new: New) {
    let (_place, store) = builder(new);
    let store = store
        .limits({
            let mut value = WaitingLimits::default();
            value.per_source = 1;
            value.total = 100;
            value.rerecord = Duration::from_secs(60);
            value
        })
        .ipv6_prefix(48)
        .build()
        .unwrap();
    for (seed, source) in (0u8..).zip(["[2001:db8:1:2::1]:1000", "[2001:db8:1:3::1]:1000"]) {
        record(&store, &key("example", seed), source);
    }
    assert_eq!(store.waiting().unwrap().len(), 1);

    let (_place, store) = builder(new);
    let store = store
        .limits({
            let mut value = WaitingLimits::default();
            value.per_source = 1;
            value.total = 100;
            value.rerecord = Duration::from_secs(60);
            value
        })
        .ipv6_prefix(128)
        .build()
        .unwrap();
    for (seed, source) in (0u8..).zip(["[2001:db8:1:2::1]:1000", "[2001:db8:1:2::2]:1000"]) {
        record(&store, &key("example", seed), source);
    }
    assert_eq!(store.waiting().unwrap().len(), 2);
}

/// A clock the test moves by hand, in seconds since the Unix epoch.
#[derive(Clone)]
struct Hand(Arc<AtomicU64>);

impl Hand {
    fn at(seconds: u64) -> Self {
        Self(Arc::new(AtomicU64::new(seconds)))
    }

    fn clock(&self) -> Clock {
        let now = self.0.clone();
        Clock::from_fn(move || UNIX_EPOCH + Duration::from_secs(now.load(Ordering::SeqCst)))
    }

    fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

fn options(valid_for: u64, uses: u32) -> InvitationOptions {
    let mut value = InvitationOptions::default();
    value.valid_for = Duration::from_secs(valid_for);
    value.uses = uses;
    value
}

/// A deterministic source, for tests only: a counter.
fn counting() -> Random {
    let next = Arc::new(AtomicU64::new(1));
    Random::from_fn(move |out| {
        for byte in out {
            *byte = next.fetch_add(1, Ordering::SeqCst) as u8;
        }
        Ok(())
    })
}

const T0: u64 = 1_800_000_000;

fn an_invitation_redeems_once(new: New) {
    let (place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let invitation = store
        .invite(&counting(), InvitationOptions::default(), "kitchen tablet")
        .unwrap();
    assert_eq!(invitation.uses, 1);
    assert_eq!(
        invitation.expires,
        UNIX_EPOCH + Duration::from_secs(T0 + 24 * 3600)
    );
    let listed = store.invitations().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, invitation.id());
    assert_eq!(listed[0].label, "kitchen tablet");
    // The secret is not written anywhere in the store.
    let name = format!("invitations/{}.inv", invitation.id());
    let record = place.storage.read(&name).unwrap().unwrap();
    let text = String::from_utf8(record.to_vec()).unwrap();
    assert!(!text.contains(&PeerId::from_bytes(invitation.secret).hex()));

    let redeemed = store.redeem(&invitation.secret).unwrap();
    assert_eq!(redeemed.uses, 0);
    assert_eq!(redeemed.label, "kitchen tablet");
    assert!(matches!(
        store.redeem(&invitation.secret),
        Err(Error::NotInvited)
    ));
    assert!(store.invitations().unwrap().is_empty());
    assert!(matches!(store.redeem(&[9; 32]), Err(Error::NotInvited)));
}

fn an_invitation_with_uses_counts_them_down(new: New) {
    let (_place, store) = store(new);
    let options = {
        let mut value = InvitationOptions::default();
        value.uses = 2;
        value
    };
    let invitation = store.invite(&counting(), options, "").unwrap();
    assert_eq!(store.redeem(&invitation.secret).unwrap().uses, 1);
    assert_eq!(store.invitations().unwrap()[0].uses, 1);
    assert_eq!(store.redeem(&invitation.secret).unwrap().uses, 0);
    assert!(store.redeem(&invitation.secret).is_err());
}

fn an_invitations_payload_is_kept_and_handed_back(new: New) {
    let (_place, store) = store(new);
    // Bytes a header line cannot hold as they are.
    let payload = b"account 42\n\0\xffUses: 9".to_vec();
    let options = {
        let mut value = InvitationOptions::default();
        value.uses = 3;
        value.payload = payload.clone();
        value
    };
    assert!(format!("{options:?}").contains("payload_len: 20 "));
    let invitation = store.invite(&counting(), options, "").unwrap();
    assert_eq!(invitation.payload, payload);
    let listed = store.invitations().unwrap().remove(0);
    assert_eq!((&listed.payload, listed.uses), (&payload, 3));
    // The redemption writes the record again, with what it held.
    let first = store.redeem(&invitation.secret).unwrap();
    assert_eq!((&first.payload, first.uses), (&payload, 2));
    let second = store.redeem(&invitation.secret).unwrap();
    assert_eq!((&second.payload, second.uses), (&payload, 1));
    for shown in [format!("{invitation:?}"), format!("{listed:?}")] {
        assert!(shown.contains("payload_len: 20"), "{shown}");
        assert!(
            !shown.contains("account") && !shown.contains("97, 99"),
            "{shown}"
        );
    }
}

fn a_payload_past_its_bound_is_refused(new: New) {
    let (_place, store) = store(new);
    let options = |length| {
        let mut value = InvitationOptions::default();
        value.payload = vec![7; length];
        value
    };
    let refused = store
        .invite(&counting(), options(MAX_PAYLOAD + 1), "")
        .unwrap_err();
    assert!(matches!(refused, Error::PayloadTooLong));
    assert!(refused.to_string().contains("4096"));
    assert!(store.invitations().unwrap().is_empty());

    let invitation = store.invite(&counting(), options(MAX_PAYLOAD), "").unwrap();
    let redeemed = store.redeem(&invitation.secret).unwrap();
    assert_eq!(redeemed.payload, vec![7; MAX_PAYLOAD]);
}

fn concurrent_acceptances_of_one_peer_succeed_once(new: New) {
    for round in 0..20 {
        let (_place, store) = store(new);
        let peer = key("example", 1);
        record(&store, &peer, "192.0.2.1:1000");
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| store.accept(&peer.id())))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let wins = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(wins, 1, "round {round}: {results:?}");
        assert!(results.iter().all(|result| matches!(
            result,
            Ok(()) | Err(Error::AlreadyAccepted | Error::NotWaiting)
        )));
        assert!(store.is_accepted(&peer.id()));
        assert!(store.waiting().unwrap().is_empty());
    }
}

fn concurrent_redemptions_of_one_use_succeed_once(new: New) {
    let (_place, store) = store(new);
    // Many rounds: the race shows only now and then.
    for round in 0..50 {
        let invitation = store
            .invite(&counting(), InvitationOptions::default(), "")
            .unwrap();
        let wins: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| store.redeem(&invitation.secret).is_ok()))
                .collect();
            handles
                .into_iter()
                .map(|handle| usize::from(handle.join().unwrap()))
                .sum()
        });
        assert_eq!(wins, 1, "round {round}");
    }
}

fn an_expired_invitation_is_refused_and_removed(new: New) {
    let (_place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let options = {
        let mut value = InvitationOptions::default();
        value.valid_for = Duration::from_secs(600);
        value.uses = 1;
        value
    };
    let invitation = store.invite(&counting(), options, "").unwrap();
    hand.advance(599);
    assert_eq!(store.invitations().unwrap().len(), 1);
    hand.advance(1);
    assert!(matches!(
        store.redeem(&invitation.secret),
        Err(Error::Expired)
    ));
    assert!(store.invitations().unwrap().is_empty());
}

fn a_revoked_invitation_cannot_be_redeemed(new: New) {
    let (_place, store) = store(new);
    let invitation = store
        .invite(&counting(), InvitationOptions::default(), "")
        .unwrap();
    assert!(store.revoke_invitation(&invitation.id()).unwrap());
    assert!(!store.revoke_invitation(&invitation.id()).unwrap());
    assert!(matches!(
        store.redeem(&invitation.secret),
        Err(Error::NotInvited)
    ));
}

fn an_ended_invitation_is_pruned_and_an_open_one_stays(new: New) {
    let (place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let random = counting();
    let ended = store.invite(&random, options(10, 1), "ended").unwrap();
    let open = store.invite(&random, options(1_000, 2), "open").unwrap();
    hand.advance(10);
    // The ended invitation's end is T0 + 10. A limit earlier than that leaves it.
    let early = UNIX_EPOCH + Duration::from_secs(T0 + 9);
    assert_eq!(store.prune_invitations(early).unwrap(), 0);
    assert_eq!(store.invitations().unwrap().len(), 2);

    let future = UNIX_EPOCH + Duration::from_secs(T0 + 1_000_000);
    assert_eq!(store.prune_invitations(future).unwrap(), 1);
    let left = store.invitations().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, open.id());
    let ended_name = format!("invitations/{}.inv", ended.id());
    assert!(place.storage.read(&ended_name).unwrap().is_none());

    let junk_id = InvitationId::of(&[3; 32]);
    let junk = format!("invitations/{}.inv", junk_id.hex());
    assert!(
        place
            .storage
            .create(&junk, b"not an invitation\n", Access::Default)
            .unwrap()
    );
    assert_eq!(store.prune_invitations(future).unwrap(), 0);
    assert!(place.storage.read(&junk).unwrap().is_some());
    assert_eq!(store.redeem(&open.secret).unwrap().uses, 1);
}

fn a_revocation_mark_stays_until_its_end(new: New) {
    let (place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let random = counting();
    let invitation = store.invite(&random, options(100, 1), "").unwrap();
    let ends = T0 + 100;
    assert!(store.revoke_invitation(&invitation.id()).unwrap());
    let mark = format!("{}.revoked", invitation.id());
    let names = || {
        let mut found = place.storage.list("invitations").unwrap();
        found.sort();
        found
    };
    let text = || {
        let bytes = place
            .storage
            .read(&format!("invitations/{mark}"))
            .unwrap()
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    };
    assert_eq!(names(), vec![mark.clone()]);
    assert_eq!(text(), format!("Expires: {ends}\n"));

    // An empty mark already there is replaced with the end the invitation recorded.
    let again = store.invite(&random, options(100, 1), "").unwrap();
    let again_mark = format!("invitations/{}.revoked", again.id());
    assert!(
        place
            .storage
            .create(&again_mark, b"", Access::Default)
            .unwrap()
    );
    assert!(store.revoke_invitation(&again.id()).unwrap());
    let again_bytes = place.storage.read(&again_mark).unwrap().unwrap();
    assert_eq!(
        String::from_utf8(again_bytes.to_vec()).unwrap(),
        format!("Expires: {ends}\n")
    );

    hand.advance(99);
    let future = UNIX_EPOCH + Duration::from_secs(T0 + 1_000_000);
    assert_eq!(store.prune_invitations(future).unwrap(), 0);
    assert!(names().contains(&mark));
    hand.advance(1);
    assert_eq!(store.prune_invitations(future).unwrap(), 0);
    assert!(!names().iter().any(|name| name.ends_with(".revoked")));
}

fn a_mark_for_an_unknown_invitation_is_kept(new: New) {
    let (place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let id = InvitationId::of(&[9; 32]);
    assert!(!store.revoke_invitation(&id).unwrap());
    let name = format!("invitations/{}.revoked", id.hex());
    assert!(place.storage.read(&name).unwrap().unwrap().is_empty());

    let other = InvitationId::of(&[4; 32]);
    let other_name = format!("invitations/{}.revoked", other.hex());
    assert!(
        place
            .storage
            .create(&other_name, b"old\n", Access::Default)
            .unwrap()
    );
    hand.advance(1_000_000);
    let future = UNIX_EPOCH + Duration::from_secs(T0 + 2_000_000);
    assert_eq!(store.prune_invitations(future).unwrap(), 0);
    assert!(place.storage.read(&name).unwrap().unwrap().is_empty());
    assert!(place.storage.read(&other_name).unwrap().is_some());
}

fn a_pruned_revocation_ends_a_redemption_in_flight(new: New) {
    let place = new();
    let hand = Hand::at(T0);
    let store_slot: Arc<Mutex<Option<TrustStore>>> = Arc::new(Mutex::new(None));
    let id_slot: Arc<Mutex<Option<InvitationId>>> = Arc::new(Mutex::new(None));
    let revoked_reads = Arc::new(AtomicUsize::new(0));
    let storage = {
        let store_slot = Arc::clone(&store_slot);
        let id_slot = Arc::clone(&id_slot);
        let hand = hand.clone();
        let revoked_reads = Arc::clone(&revoked_reads);
        Watched::arc(&place.storage, move |operation, name| {
            if operation == "read"
                && name.ends_with(".revoked")
                && revoked_reads.fetch_add(1, Ordering::SeqCst) == 1
            {
                hand.advance(600);
                let store = store_slot.lock().unwrap().clone().unwrap();
                let id = id_slot.lock().unwrap().unwrap();
                store.revoke_invitation(&id).unwrap();
                let future = UNIX_EPOCH + Duration::from_secs(T0 + 1_000_000);
                store.prune_invitations(future).unwrap();
            }
            Ok(())
        })
    };
    let store = TrustStore::builder()
        .shared_storage(storage)
        .clock(hand.clock())
        .build()
        .unwrap();
    *store_slot.lock().unwrap() = Some(store.clone());
    let invitation = store.invite(&counting(), options(600, 2), "").unwrap();
    *id_slot.lock().unwrap() = Some(invitation.id());
    assert!(matches!(
        store.redeem(&invitation.secret),
        Err(Error::Expired)
    ));
    let stem = invitation.id().hex();
    assert!(
        place
            .storage
            .read(&format!("invitations/{stem}.inv"))
            .unwrap()
            .is_none()
    );
    assert!(
        place
            .storage
            .read(&format!("invitations/{stem}.revoked"))
            .unwrap()
            .is_none()
    );
}

fn a_redeem_that_meets_an_empty_mark_records_the_end(new: New) {
    let place = new();
    let hand = Hand::at(T0);
    let store_slot: Arc<Mutex<Option<TrustStore>>> = Arc::new(Mutex::new(None));
    let id_slot: Arc<Mutex<Option<InvitationId>>> = Arc::new(Mutex::new(None));
    let revoked_reads = Arc::new(AtomicUsize::new(0));
    let storage = {
        let store_slot = Arc::clone(&store_slot);
        let id_slot = Arc::clone(&id_slot);
        let revoked_reads = Arc::clone(&revoked_reads);
        Watched::arc(&place.storage, move |operation, name| {
            if operation == "read"
                && name.ends_with(".revoked")
                && revoked_reads.fetch_add(1, Ordering::SeqCst) == 0
            {
                let store = store_slot.lock().unwrap().clone().unwrap();
                let id = id_slot.lock().unwrap().unwrap();
                // The record is already claimed, so the mark is made with no end.
                assert!(!store.revoke_invitation(&id).unwrap());
            }
            Ok(())
        })
    };
    let store = TrustStore::builder()
        .shared_storage(storage)
        .clock(hand.clock())
        .build()
        .unwrap();
    *store_slot.lock().unwrap() = Some(store.clone());
    let invitation = store
        .invite(&counting(), InvitationOptions::default(), "")
        .unwrap();
    *id_slot.lock().unwrap() = Some(invitation.id());
    assert!(matches!(
        store.redeem(&invitation.secret),
        Err(Error::NotInvited)
    ));
    let stem = invitation.id().hex();
    let mark = place
        .storage
        .read(&format!("invitations/{stem}.revoked"))
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8(mark.to_vec()).unwrap(),
        format!("Expires: {}\n", T0 + 24 * 3600)
    );
    assert!(
        place
            .storage
            .read(&format!("invitations/{stem}.inv"))
            .unwrap()
            .is_none()
    );
}

fn redeeming_revoking_and_pruning_together_keep_the_invitations(new: New) {
    let (_place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    // Each draw is one secret. These invitations are open together, so a counter
    // that steps one byte at a time would repeat a secret after eight draws.
    let next = Arc::new(AtomicU64::new(1));
    let random = Random::from_fn(move |out| {
        out.fill(0);
        out[..8].copy_from_slice(&next.fetch_add(1, Ordering::SeqCst).to_le_bytes());
        Ok(())
    });
    let long = options(3_600, 1);
    let short: Vec<Invitation> = (0..2)
        .map(|_| store.invite(&random, options(2, 1), "").unwrap())
        .collect();
    let untouched: Vec<Invitation> = (0..3)
        .map(|_| store.invite(&random, long.clone(), "").unwrap())
        .collect();
    let made: Vec<Invitation> = (0..6)
        .map(|_| store.invite(&random, options(3_600, 2), "").unwrap())
        .collect();
    let hits: Vec<AtomicUsize> = (0..made.len()).map(|_| AtomicUsize::new(0)).collect();
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                for _ in 0..2 {
                    for (invitation, hit) in made.iter().zip(&hits) {
                        match store.redeem(&invitation.secret) {
                            Ok(_) => {
                                hit.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(Error::NotInvited | Error::Expired) => {}
                            Err(error) => panic!("{}: {error}", invitation.id()),
                        }
                    }
                    std::thread::yield_now();
                }
            });
        }
        scope.spawn(|| {
            for _ in 0..2 {
                for invitation in &made[..3] {
                    store.revoke_invitation(&invitation.id()).unwrap();
                }
                std::thread::yield_now();
            }
        });
        let inviting = store.clone();
        let inviting_random = random.clone();
        scope.spawn(move || {
            for _ in 0..3 {
                inviting.invite(&inviting_random, long.clone(), "").unwrap();
            }
        });
        scope.spawn(|| {
            let future = UNIX_EPOCH + Duration::from_secs(T0 + 1_000_000);
            store.prune_invitations(future).unwrap();
            hand.advance(3);
            store.prune_invitations(future).unwrap();
        });
    });
    for (invitation, hit) in made.iter().zip(&hits) {
        assert!(
            hit.load(Ordering::SeqCst) <= usize::try_from(invitation.uses).unwrap(),
            "{}",
            invitation.id()
        );
    }
    for invitation in &made[..3] {
        assert!(
            store.redeem(&invitation.secret).is_err(),
            "{}",
            invitation.id()
        );
    }
    let open = store.invitations().unwrap();
    for invitation in &untouched {
        assert!(
            open.iter()
                .any(|entry| entry.id == invitation.id() && entry.uses == invitation.uses),
            "{}",
            invitation.id()
        );
    }
    for invitation in &short {
        assert!(
            open.iter().all(|entry| entry.id != invitation.id()),
            "{}",
            invitation.id()
        );
    }
}

fn meaningless_invitation_options_are_errors(new: New) {
    let (_place, store) = store(new);
    let zero_uses = {
        let mut value = InvitationOptions::default();
        value.uses = 0;
        value
    };
    let zero_time = {
        let mut value = InvitationOptions::default();
        value.valid_for = Duration::ZERO;
        value
    };
    for (options, label) in [
        (zero_uses, ""),
        (zero_time, ""),
        (InvitationOptions::default(), "two\nlines"),
        (InvitationOptions::default(), " padded"),
    ] {
        assert!(matches!(
            store.invite(&counting(), options, label),
            Err(Error::InvalidOptions)
        ));
    }
}

fn a_successor_is_promoted_and_the_old_key_retires(new: New) {
    let (_place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let (old, next) = (key("example", 1), key("example", 2));
    store.accept_key(&old).unwrap();
    assert!(store.successor_key(&next.id()).is_none());
    store.announce_successor(&old.id(), &next).unwrap();
    assert_eq!(store.successor_key(&next.id()), Some(next.clone()));
    assert!(!store.is_accepted(&next.id()));
    assert_eq!(
        store
            .successors()
            .unwrap()
            .iter()
            .map(|successor| (successor.old, successor.new, successor.proven))
            .collect::<Vec<_>>(),
        [(old.id(), next.id(), None)]
    );

    store.prove_successor(&next.id()).unwrap();

    assert_eq!(store.promote_successor(&next.id()).unwrap(), old.id());
    assert!(store.is_accepted(&next.id()));
    assert!(store.is_accepted(&old.id()));
    assert!(store.successors().unwrap().is_empty());
    let retires = UNIX_EPOCH + Duration::from_secs(T0 + 24 * 3600);
    assert_eq!(
        store
            .retiring()
            .unwrap()
            .iter()
            .map(|retiring| (retiring.id, retiring.successor, retiring.retires))
            .collect::<Vec<_>>(),
        [(old.id(), Some(next.id()), retires)]
    );
    assert_eq!(
        store.take_rotation_events(),
        [
            RotationEvent::Announced {
                old: old.id(),
                new: next.id()
            },
            RotationEvent::Promoted {
                old: old.id(),
                new: next.id(),
                retires
            }
        ]
    );
    assert!(store.take_rotation_events().is_empty());

    hand.advance(24 * 3600 - 1);
    assert!(store.is_accepted(&old.id()));
    hand.advance(1);
    assert!(!store.is_accepted(&old.id()));
    assert!(store.accepted_key(&old.id()).is_none());
    assert_eq!(store.accepted().unwrap(), [next.id()]);
    // A retiring key announces nothing.
    assert!(matches!(
        store.announce_successor(&old.id(), &key("example", 3)),
        Err(Error::NotAccepted)
    ));
}

fn the_retire_window_is_an_option(new: New) {
    let (_place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store
        .clock(hand.clock())
        .rotation({
            let mut value = RotationOptions::default();
            value.retire_after = Duration::ZERO;
            value.require_approval = true;
            value
        })
        .build()
        .unwrap();
    assert!(store.rotation().require_approval);
    let (old, next) = (key("example", 1), key("example", 2));
    store.accept_key(&old).unwrap();
    store.announce_successor(&old.id(), &next).unwrap();
    store.prove_successor(&next.id()).unwrap();
    store.promote_successor(&next.id()).unwrap();
    assert!(!store.is_accepted(&old.id()));
    assert!(store.is_accepted(&next.id()));
}

fn removing_a_key_drops_its_pending_successor(new: New) {
    let (place, store) = store(new);
    let (old, next) = (key("example", 1), key("example", 2));
    store.accept_key(&old).unwrap();
    store.announce_successor(&old.id(), &next).unwrap();
    assert_eq!(store.remove(&old.id()).unwrap(), [old.id(), next.id()]);
    assert!(store.successor_key(&next.id()).is_none());
    assert!(store.successors().unwrap().is_empty());
    let name = format!("successors/{}.pem", next.id().hex());
    assert!(place.storage.read(&name).unwrap().is_none());
    assert!(matches!(
        store.promote_successor(&next.id()),
        Err(Error::NoSuccessor)
    ));
}

fn a_new_announcement_replaces_the_pending_successor(new: New) {
    let (_place, store) = store(new);
    let (old, first, second) = (key("example", 1), key("example", 2), key("example", 3));
    store.accept_key(&old).unwrap();
    store.announce_successor(&old.id(), &first).unwrap();
    store.announce_successor(&old.id(), &second).unwrap();
    assert!(store.successor_key(&first.id()).is_none());
    assert_eq!(store.successor_key(&second.id()), Some(second));
    assert!(matches!(
        store.announce_successor(&key("example", 9).id(), &first),
        Err(Error::NotAccepted)
    ));
    assert!(matches!(
        store.announce_successor(&old.id(), &old),
        Err(Error::Material)
    ));
}

fn an_accepted_key_cannot_claim_another_keys_successor(new: New) {
    let (_place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let (rotating, other, successor) = (key("example", 1), key("example", 2), key("example", 3));
    store.accept_key(&rotating).unwrap();
    store.accept_key(&other).unwrap();
    store
        .announce_successor(&rotating.id(), &successor)
        .unwrap();
    // The other peer learned the successor and announces it as its own.
    assert!(matches!(
        store.announce_successor(&other.id(), &successor),
        Err(Error::SuccessorTaken)
    ));
    assert_eq!(
        store
            .successors()
            .unwrap()
            .iter()
            .map(|successor| (successor.old, successor.new, successor.proven))
            .collect::<Vec<_>>(),
        [(rotating.id(), successor.id(), None)]
    );
    // Promotion retires the key that announced it, and only that one.
    store.prove_successor(&successor.id()).unwrap();
    assert_eq!(
        store.promote_successor(&successor.id()).unwrap(),
        rotating.id()
    );
    hand.advance(24 * 3600);
    assert!(!store.is_accepted(&rotating.id()));
    assert!(store.is_accepted(&other.id()));
}

fn a_retired_key_that_pairs_again_is_accepted_again(new: New) {
    let (_place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let (old, next) = (key("example", 1), key("example", 2));
    store.accept_key(&old).unwrap();
    store.announce_successor(&old.id(), &next).unwrap();
    store.prove_successor(&next.id()).unwrap();
    store.promote_successor(&next.id()).unwrap();
    hand.advance(24 * 3600);
    assert!(!store.is_accepted(&old.id()));
    // Accepting it again (a new pairing) makes it current, not a silent no-op.
    store.accept_key(&old).unwrap();
    assert!(store.is_accepted(&old.id()));
    assert!(store.retiring().unwrap().is_empty());
    assert!(matches!(
        store.accept_key(&old),
        Err(Error::AlreadyAccepted)
    ));
}

fn a_revocation_wins_over_redemptions_in_flight(new: New) {
    let (_place, store) = store(new);
    let options = {
        let mut value = InvitationOptions::default();
        value.uses = 1_000_000;
        value
    };
    for round in 0..20 {
        let random = counting();
        // A different secret each round: skip the bytes earlier rounds drew.
        for _ in 0..round {
            random.fill(&mut [0u8; 32]).unwrap();
        }
        let invitation = store.invite(&random, options.clone(), "").unwrap();
        let wins = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..300 {
                        if store.redeem(&invitation.secret).is_ok() {
                            wins.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
            // Revoke while redemptions run; the spin is bounded so a lost invitation cannot
            // hang the test.
            for _ in 0..1_000_000 {
                if wins.load(Ordering::SeqCst) >= 3 {
                    break;
                }
                std::thread::yield_now();
            }
            store.revoke_invitation(&invitation.id()).unwrap();
        });
        assert!(
            matches!(store.redeem(&invitation.secret), Err(Error::NotInvited)),
            "round {round}"
        );
        assert!(store.invitations().unwrap().is_empty(), "round {round}");
    }
}

fn a_successor_is_promoted_only_once_proven_unless_allowed(new: New) {
    let (place, store) = builder(new);
    let hand = Hand::at(T0);
    let store = store.clock(hand.clock()).build().unwrap();
    let (old, next) = (key("example", 1), key("example", 2));
    store.accept_key(&old).unwrap();
    store.announce_successor(&old.id(), &next).unwrap();
    assert!(matches!(
        store.promote_successor(&next.id()),
        Err(Error::NotProven)
    ));
    assert_eq!(store.successors().unwrap()[0].proven, None);
    hand.advance(5);
    store.prove_successor(&next.id()).unwrap();
    hand.advance(5);
    store.prove_successor(&next.id()).unwrap();
    // The first proof's time is kept.
    assert_eq!(
        store.successors().unwrap()[0].proven,
        Some(UNIX_EPOCH + Duration::from_secs(T0 + 5))
    );
    assert_eq!(store.promote_successor(&next.id()).unwrap(), old.id());

    // An option promotes without a proof.
    let (old, next) = (key("example", 3), key("example", 4));
    let store = TrustStore::builder()
        .shared_storage(place.storage.clone())
        .clock(hand.clock())
        .rotation({
            let mut value = RotationOptions::default();
            value.allow_unproven = true;
            value
        })
        .build()
        .unwrap();
    store.accept_key(&old).unwrap();
    store.announce_successor(&old.id(), &next).unwrap();
    assert_eq!(store.promote_successor(&next.id()).unwrap(), old.id());
    assert!(matches!(
        store.prove_successor(&key("example", 9).id()),
        Err(Error::NoSuccessor)
    ));
}
