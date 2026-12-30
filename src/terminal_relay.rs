use std::time::Duration;

use axum::extract::ws::{close_code::RESTART, CloseFrame as ClientClose, Message as ClientMessage, WebSocket};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::HeaderValue,
    protocol::{frame::coding::CloseCode, CloseFrame as OwnerClose, WebSocketConfig},
    Message as OwnerMessage,
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::routes::terminal::{bid_restart, end_socket, READ_BUFFER_BYTES, SILENCE_LIMIT};
use crate::shutdown::Drain;

pub const RELAY_HEADER: &str = "x-voltius-relay";
const KEY_LABEL: &[u8] = b"voltius-terminal-relay-v1";
const VALID_FOR_SECS: i64 = 30;
const CONNECT_WITHIN: Duration = Duration::from_secs(5);
const FAREWELL_WITHIN: Duration = Duration::from_secs(2);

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

pub fn sign(who: &SocketIdentity, now: i64) -> String {
    crate::peers::seal(KEY_LABEL, who, now + VALID_FOR_SECS)
}

/// `None` unless the tag is ours, the identity has not expired and it names `session_id`.
pub fn verify(token: &str, session_id: Uuid, now: i64) -> Option<SocketIdentity> {
    crate::peers::open::<SocketIdentity>(KEY_LABEL, token, now).filter(|who| who.session_id == session_id)
}

fn attach_url(internal_url: &str, session_id: Uuid) -> String {
    let base = internal_url.trim_end_matches('/');
    let base = base.strip_prefix("http").map_or_else(|| base.to_string(), |rest| format!("ws{rest}"));
    format!("{base}/internal/terminal/{session_id}/attach")
}

fn to_client(frame: OwnerMessage) -> Option<ClientMessage> {
    Some(match frame {
        OwnerMessage::Text(text) => ClientMessage::Text(text.as_str().into()),
        OwnerMessage::Binary(data) => ClientMessage::Binary(data),
        OwnerMessage::Ping(data) => ClientMessage::Ping(data),
        OwnerMessage::Pong(data) => ClientMessage::Pong(data),
        OwnerMessage::Close(close) => ClientMessage::Close(close.map(|c| ClientClose { code: c.code.into(), reason: c.reason.as_str().into() })),
        OwnerMessage::Frame(_) => return None,
    })
}

fn to_owner(frame: ClientMessage) -> Option<OwnerMessage> {
    Some(match frame {
        ClientMessage::Text(text) => OwnerMessage::Text(text.as_str().into()),
        ClientMessage::Binary(data) => OwnerMessage::Binary(data),
        ClientMessage::Ping(data) => OwnerMessage::Ping(data),
        ClientMessage::Pong(data) => OwnerMessage::Pong(data),
        ClientMessage::Close(close) => OwnerMessage::Close(close.map(|c| OwnerClose { code: c.code.into(), reason: c.reason.as_str().into() })),
    })
}

trait Frame {
    /// `Some` for a close frame, with its code if it has one.
    fn close_code(&self) -> Option<Option<u16>>;
}

impl Frame for ClientMessage {
    fn close_code(&self) -> Option<Option<u16>> {
        match self {
            ClientMessage::Close(close) => Some(close.as_ref().map(|c| c.code)),
            _ => None,
        }
    }
}

impl Frame for OwnerMessage {
    fn close_code(&self) -> Option<Option<u16>> {
        match self {
            OwnerMessage::Close(close) => Some(close.as_ref().map(|c| u16::from(c.code))),
            _ => None,
        }
    }
}

/// Forwards one direction until a close passes through (its code), either side fails or `from` is silent for `idle` (`None`).
async fn pump<In: Frame, Out, E>(
    from: &mut (impl Stream<Item = Result<In, E>> + Unpin),
    to: &mut (impl Sink<Out> + Unpin),
    convert: fn(In) -> Option<Out>,
    idle: Duration,
) -> Option<u16> {
    while let Ok(Some(Ok(frame))) = tokio::time::timeout(idle, from.next()).await {
        let closing = frame.close_code();
        let delivered = match convert(frame) {
            Some(frame) => to.send(frame).await.is_ok(),
            None => true,
        };
        if let Some(code) = closing {
            return code;
        }
        if !delivered {
            return None;
        }
    }
    None
}

async fn connect(who: &SocketIdentity, internal_url: &str) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, String> {
    let mut request = attach_url(internal_url, who.session_id).into_client_request().map_err(|e| e.to_string())?;
    let identity = HeaderValue::from_str(&sign(who, chrono::Utc::now().timestamp())).map_err(|e| e.to_string())?;
    request.headers_mut().insert(RELAY_HEADER, identity);
    let config = WebSocketConfig::default().read_buffer_size(READ_BUFFER_BYTES);
    let dial = tokio_tungstenite::connect_async_with_config(request, Some(config), false);
    let connecting = tokio::time::timeout(CONNECT_WITHIN, dial);
    let (upstream, _) = connecting.await.map_err(|_| "timed out".to_string())?.map_err(|e| e.to_string())?;
    Ok(upstream)
}

/// Pipes `client` to the owner's internal listener, one pump per direction, until either side closes.
/// Close codes pass through; a side that drops without a close frame is mirrored by dropping the other.
pub async fn relay(mut client: WebSocket, who: SocketIdentity, internal_url: &str, owner: Uuid, drain: &Drain) {
    let (session_id, resume) = (who.session_id, who.resume);
    let upstream = match connect(&who, internal_url).await {
        Ok(upstream) => upstream,
        Err(error) => {
            warn!(session_id = %session_id, owner = %owner, %error, "Could not reach the session's server; closing with 1012");
            end_socket(&mut client, None, Some(RESTART)).await;
            return;
        }
    };
    info!(session_id = %session_id, owner = %owner, "Terminal socket relayed to the session's server");

    let (mut client_tx, mut client_rx) = client.split();
    let (mut owner_tx, mut owner_rx) = upstream.split();
    let ended = tokio::select! {
        () = drain.stopping() => None,
        code = pump(&mut owner_rx, &mut client_tx, to_client, SILENCE_LIMIT) => Some(code),
        code = pump(&mut client_rx, &mut owner_tx, to_owner, SILENCE_LIMIT) => Some(code),
    };
    let code = match ended {
        Some(code) => code,
        None => {
            let restart = OwnerMessage::Close(Some(OwnerClose { code: CloseCode::Restart, reason: "".into() }));
            let _ = tokio::join!(
                tokio::time::timeout(FAREWELL_WITHIN, owner_tx.send(restart)),
                tokio::time::timeout(FAREWELL_WITHIN, bid_restart(&mut client_tx, resume)),
            );
            Some(RESTART)
        }
    };
    info!(session_id = %session_id, owner = %owner, code = ?code, "Terminal relay closed");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::keyed;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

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
        let forged = crate::peers::Sealed { body: SocketIdentity { user_id: Uuid::new_v4(), ..who.clone() }, exp: 1_030 };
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

    #[test]
    fn the_attach_address_follows_the_internal_url_scheme() {
        let id = Uuid::nil();
        assert_eq!(attach_url("http://10.0.0.5:8081/", id), format!("ws://10.0.0.5:8081/internal/terminal/{id}/attach"));
        assert_eq!(attach_url("https://a:8081", id), format!("wss://a:8081/internal/terminal/{id}/attach"));
    }

    #[tokio::test]
    async fn a_side_that_goes_silent_ends_the_pump() {
        let mut silent = futures_util::stream::pending::<Result<ClientMessage, ()>>();
        let mut sink = futures_util::sink::drain::<OwnerMessage>();
        let ended = tokio::time::timeout(
            Duration::from_secs(5),
            pump(&mut silent, &mut sink, to_owner, Duration::from_millis(30)),
        )
        .await;
        assert_eq!(ended, Ok(None));
    }
}
