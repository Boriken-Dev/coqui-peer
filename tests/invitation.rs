//! A store that is not a `TrustStore` builds the `Invitation` its `redeem` answers.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use coqui_peer::pair::PairingStore;
use coqui_peer::{Error, Invitation, InvitationId, KeyMaterial, MAX_LABEL, PeerId};

/// Holds open invitations in memory: secret, uses left, label.
struct Memory(Mutex<HashMap<[u8; 32], (u32, String)>>);

impl PairingStore for Memory {
    fn accept_key(&self, _key: &KeyMaterial) -> Result<PeerId, Error> {
        Err(Error::NotInvited)
    }

    fn redeem(&self, secret: &[u8; 32]) -> Result<Invitation, Error> {
        let mut open = self.0.lock().unwrap();
        let (uses, label) = open.get_mut(secret).ok_or(Error::NotInvited)?;
        *uses -= 1;
        let invitation = Invitation::redeemed(
            *secret,
            UNIX_EPOCH + Duration::from_secs(1_800_086_400),
            *uses,
            label,
        )?;
        if *uses == 0 {
            open.remove(secret);
        }
        Ok(invitation)
    }

    fn accepted_key(&self, _id: &PeerId) -> Option<KeyMaterial> {
        None
    }
}

#[test]
fn another_crates_store_answers_redeem_with_an_invitation_it_built() {
    let secret = [7u8; 32];
    let store = Memory(Mutex::new(HashMap::from([(
        secret,
        (2, "tablet".to_owned()),
    )])));

    let first = store.redeem(&secret).unwrap();
    assert_eq!(first.secret, secret);
    assert_eq!(first.uses, 1);
    assert_eq!(first.label, "tablet");
    assert!(first.payload.is_empty());
    // A store that keeps a payload assigns it.
    let mut carried = first.clone();
    carried.payload = b"its own".to_vec();
    assert_eq!(carried.payload, b"its own");
    assert_eq!(
        first.expires,
        UNIX_EPOCH + Duration::from_secs(1_800_086_400)
    );
    assert_eq!(first.id(), InvitationId::of(&secret));

    assert_eq!(store.redeem(&secret).unwrap().uses, 0);
    assert!(matches!(store.redeem(&secret), Err(Error::NotInvited)));
}

#[test]
fn a_label_that_invite_would_refuse_is_refused() {
    let expires = UNIX_EPOCH + Duration::from_secs(1);
    let long = "x".repeat(MAX_LABEL + 1);
    for label in [" padded", "two\nlines", long.as_str()] {
        assert!(
            matches!(
                Invitation::redeemed([0; 32], expires, 1, label),
                Err(Error::InvalidOptions)
            ),
            "{label:?}"
        );
    }
    assert!(Invitation::redeemed([0; 32], expires, 0, "").is_ok());
}
