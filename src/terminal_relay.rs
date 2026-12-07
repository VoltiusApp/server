use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

pub const RELAY_HEADER: &str = "x-voltius-relay";
const KEY_LABEL: &[u8] = b"voltius-terminal-relay-v1";
const VALID_FOR_SECS: i64 = 30;

/// Who a terminal socket belongs to, as established by the instance that authenticated it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SocketIdentity {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub handle: String,
    pub login_session: Option<Uuid>,
    pub invite_token: Option<String>,
    pub resume: bool,
}

#[derive(Serialize, Deserialize)]
struct SignedIdentity {
    #[serde(flatten)]
    who: SocketIdentity,
    exp: i64,
}

fn mac() -> Hmac<Sha256> {
    let mut derive = Hmac::<Sha256>::new_from_slice(&crate::auth::jwt::secret()).expect("HMAC takes any key length");
    derive.update(KEY_LABEL);
    Hmac::<Sha256>::new_from_slice(&derive.finalize().into_bytes()).expect("HMAC takes any key length")
}

pub fn sign(who: &SocketIdentity, now: i64) -> String {
    let signed = SignedIdentity { who: who.clone(), exp: now + VALID_FOR_SECS };
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&signed).expect("an identity always serialises"));
    let mut tag = mac();
    tag.update(payload.as_bytes());
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag.finalize().into_bytes()))
}

/// `None` unless the tag is ours, the identity has not expired and it names `session_id`.
pub fn verify(token: &str, session_id: Uuid, now: i64) -> Option<SocketIdentity> {
    let (payload, tag) = token.split_once('.')?;
    let mut expected = mac();
    expected.update(payload.as_bytes());
    expected.verify_slice(&URL_SAFE_NO_PAD.decode(tag).ok()?).ok()?;
    let signed: SignedIdentity = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    (signed.exp >= now && signed.who.session_id == session_id).then_some(signed.who)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyed() -> std::sync::MutexGuard<'static, ()> {
        let env = crate::test_support::env_lock();
        std::env::set_var("JWT_SECRET", "test-secret");
        env
    }

    fn someone(session_id: Uuid) -> SocketIdentity {
        SocketIdentity {
            session_id,
            user_id: Uuid::new_v4(),
            handle: "someone".into(),
            login_session: Some(Uuid::new_v4()),
            invite_token: Some("link-secret".into()),
            resume: true,
        }
    }

    #[test]
    fn a_signed_identity_round_trips_and_a_tampered_one_is_refused() {
        let _env = keyed();
        let who = someone(Uuid::new_v4());
        let token = sign(&who, 1_000);

        assert_eq!(verify(&token, who.session_id, 1_000), Some(who.clone()));

        let (payload, tag) = token.split_once('.').unwrap();
        let forged = SignedIdentity { who: SocketIdentity { user_id: Uuid::new_v4(), ..who.clone() }, exp: 1_030 };
        let forged = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap());
        assert_eq!(verify(&format!("{forged}.{tag}"), who.session_id, 1_000), None, "a payload swapped under a real tag");
        let mut bent = URL_SAFE_NO_PAD.decode(tag).unwrap();
        bent[0] ^= 1;
        assert_eq!(verify(&format!("{payload}.{}", URL_SAFE_NO_PAD.encode(bent)), who.session_id, 1_000), None);
        assert_eq!(verify(payload, who.session_id, 1_000), None, "no tag at all");
    }

    #[test]
    fn an_expired_identity_is_refused() {
        let _env = keyed();
        let who = someone(Uuid::new_v4());
        let token = sign(&who, 1_000);

        assert!(verify(&token, who.session_id, 1_030).is_some());
        assert_eq!(verify(&token, who.session_id, 1_031), None);
    }

    #[test]
    fn an_identity_for_another_session_is_refused() {
        let _env = keyed();
        let who = someone(Uuid::new_v4());

        assert_eq!(verify(&sign(&who, 1_000), Uuid::new_v4(), 1_000), None);
    }
}
