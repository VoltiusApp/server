use std::time::Duration;

use axum::{
    extract::Request,
    http::{header::CONTENT_LENGTH, Method, StatusCode},
};
use futures_util::StreamExt;

const DRAIN_MAX_BYTES: usize = 8 * 1024 * 1024;
const DRAIN_WITHIN: Duration = Duration::from_secs(10);

/// Reads and discards the body of a refused request, so a proxy still writing it gets the answer instead of a broken pipe.
pub async fn drain_body(req: Request) {
    let empty = req.headers().get(CONTENT_LENGTH).is_some_and(|len| len == "0");
    if empty || matches!(*req.method(), Method::GET | Method::HEAD) {
        return;
    }
    let mut body = req.into_body().into_data_stream();
    let _ = tokio::time::timeout(DRAIN_WITHIN, async {
        let mut read = 0;
        while let Some(Ok(chunk)) = body.next().await {
            read += chunk.len();
            if read > DRAIN_MAX_BYTES {
                return;
            }
        }
    })
    .await;
}

pub async fn refuse(req: Request, status: StatusCode) -> StatusCode {
    drain_body(req).await;
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rate_limit::{RateLimiter, SyncRateLimiter};
    use crate::test_pool_or_skip;
    use axum::{
        middleware::{from_fn, from_fn_with_state},
        routing::{get, put},
        Extension, Router,
    };
    use sqlx::PgPool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    /// The pro_sync stack in front of `put_blob`, with `/health` beside it.
    async fn serve(pool: PgPool) -> std::net::SocketAddr {
        let app = Router::new()
            .route("/v1/sync/blob", put(crate::routes::sync::put_blob))
            .layer(from_fn(crate::auth::require_pro))
            .layer(from_fn(crate::rate_limit::sync_rate_limit))
            .layer(Extension(SyncRateLimiter(RateLimiter::<Uuid>::new(1000, Duration::from_secs(3600)))))
            .layer(from_fn_with_state(pool.clone(), crate::auth::auth_middleware))
            .layer(Extension(crate::sync_notifier::SyncNotifier::new()))
            .route("/health", get(crate::routes::health::health))
            .with_state(pool);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    /// A ~1 MiB blob upload with `/health` pipelined behind it on one connection; everything the server answered.
    async fn upload_then_health(addr: std::net::SocketAddr, token: &str) -> String {
        let body = format!(r#"{{"blob":"{}","device_id":"d"}}"#, "A".repeat(1 << 20));
        let requests = format!(
            "PUT /v1/sync/blob HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}\
             GET /health HTTP/1.1\r\nHost: test\r\n\r\n",
            body.len()
        );
        let (mut reader, mut writer) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        // Hands the writer back so the client never half-closes, which hyper would take as a hang-up.
        let _writing = tokio::spawn(async move {
            let _ = writer.write_all(requests.as_bytes()).await;
            writer
        });
        let mut answered = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = reader.read(&mut buf).await {
                answered.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&answered).contains("ok\n") {
                    return;
                }
            }
        })
        .await;
        String::from_utf8_lossy(&answered).into_owned()
    }

    fn assert_refused_then_served(answered: &str, status: &str) {
        assert!(answered.starts_with(&format!("HTTP/1.1 {status}")), "{answered}");
        assert!(answered.contains("HTTP/1.1 200 OK"), "the connection must survive the refusal: {answered}");
    }

    #[tokio::test]
    async fn a_free_tier_upload_gets_its_402_and_the_connection_survives() {
        let pool = test_pool_or_skip!();
        let user = crate::test_support::seed_user(&pool).await;
        let token = crate::auth::jwt::create_access_token(
            user,
            crate::auth::jwt::PlanClaims::own("free"),
            None,
            false,
            false,
            false,
            true,
            None,
        )
        .unwrap();
        let addr = serve(pool).await;

        assert_refused_then_served(&upload_then_health(addr, &token).await, "402");
    }

    #[tokio::test]
    async fn an_upload_with_a_bad_token_gets_its_401_and_the_connection_survives() {
        let addr = serve(crate::test_support::dead_pool().await).await;

        assert_refused_then_served(&upload_then_health(addr, "not-a-token").await, "401");
    }
}
