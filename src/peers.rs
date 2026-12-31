use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{from_fn, Next},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, KeyInit, Mac};
use metrics_exporter_prometheus::PrometheusHandle;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::Sha256;
use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;

use crate::billing::metrics::{BillingCache, BillingFreshness, BillingSummaryResponse};
use crate::instances::{Instance, Registered};
use crate::observability::Build;

pub const PEER_HEADER: &str = "x-voltius-peer";
const PEER_LABEL: &[u8] = b"voltius-peer-v1";
const STATS_VALID_FOR_SECS: i64 = 30;
const FETCH_WITHIN: Duration = Duration::from_secs(2);
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;
const STATS_PATH: &str = "/internal/stats";
const BILLING_FRESHNESS_PATH: &str = "/internal/billing/freshness";
const BILLING_SUMMARY_PATH: &str = "/internal/billing";

#[derive(Serialize, Deserialize)]
pub(crate) struct Sealed<T> {
    #[serde(flatten)]
    pub(crate) body: T,
    pub(crate) exp: i64,
}

fn mac(label: &[u8]) -> Hmac<Sha256> {
    let mut derive = Hmac::<Sha256>::new_from_slice(&crate::auth::jwt::secret()).expect("HMAC takes any key length");
    derive.update(label);
    Hmac::<Sha256>::new_from_slice(&derive.finalize().into_bytes()).expect("HMAC takes any key length")
}

/// Signs `body` with a key derived from `JWT_SECRET` and `label`, valid until `exp`.
pub(crate) fn seal<T: Serialize>(label: &[u8], body: &T, exp: i64) -> String {
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Sealed { body, exp }).expect("a sealed body always serialises"));
    let mut tag = mac(label);
    tag.update(payload.as_bytes());
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag.finalize().into_bytes()))
}

/// `None` unless the tag is ours for `label` and the token has not expired.
pub(crate) fn open<T: DeserializeOwned>(label: &[u8], token: &str, now: i64) -> Option<T> {
    let (payload, tag) = token.split_once('.')?;
    let mut expected = mac(label);
    expected.update(payload.as_bytes());
    expected.verify_slice(&URL_SAFE_NO_PAD.decode(tag).ok()?).ok()?;
    let sealed: Sealed<T> = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    (sealed.exp >= now).then_some(sealed.body)
}

#[derive(Serialize, Deserialize)]
struct PeerCall {
    from: Uuid,
}

#[derive(Serialize, Deserialize)]
pub struct Stats {
    pub version: String,
    pub sha: String,
    pub pool_size: u32,
    pub pool_idle: u32,
    pub requests_total: u64,
    pub errors_5xx: u64,
    pub metrics: String,
}

#[derive(Serialize)]
pub struct InstanceReport {
    #[serde(flatten)]
    instance: Registered,
    serving: bool,
    #[serde(flatten)]
    stats: Option<Stats>,
    error: Option<String>,
}

/// What this instance tells its peers about itself, and how it asks them about theirs.
#[derive(Clone)]
pub struct Peers {
    pub instance: Arc<Instance>,
    pub billing: BillingCache,
    metrics: PrometheusHandle,
    build: Build,
    client: reqwest::Client,
}

impl Peers {
    pub fn new(instance: Arc<Instance>, metrics: PrometheusHandle, billing: BillingCache, build: Build) -> Self {
        let client = reqwest::Client::builder()
            .timeout(FETCH_WITHIN)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .expect("build the peer HTTP client");
        Self { instance, billing, metrics, build, client }
    }

    pub fn stats(&self, pool: &PgPool) -> Stats {
        let (pool_size, pool_idle) = crate::observability::record_pool(pool);
        let metrics = self.metrics.render();
        let (requests_total, errors_5xx) = request_totals(&metrics);
        Stats {
            version: self.build.version.clone(),
            sha: self.build.sha.clone(),
            pool_size,
            pool_idle,
            requests_total,
            errors_5xx,
            metrics,
        }
    }

    async fn fetch<T: DeserializeOwned>(&self, internal_url: &str, path: &str) -> Result<T, String> {
        let token = seal(PEER_LABEL, &PeerCall { from: self.instance.id() }, chrono::Utc::now().timestamp() + STATS_VALID_FOR_SECS);
        let mut response = self
            .client
            .get(format!("{}{path}", internal_url.trim_end_matches('/')))
            .header(PEER_HEADER, token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("answered {}", response.status()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if body.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(format!("answer over {MAX_ANSWER_BYTES} bytes"));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    /// Every instance with a fresh lease and what it reports, this one read in-process.
    pub async fn reports(&self, pool: &PgPool) -> Result<Vec<InstanceReport>, sqlx::Error> {
        let live = crate::instances::live(pool).await?;
        Ok(futures_util::future::join_all(live.into_iter().map(|instance| async move {
            let serving = instance.id == self.instance.id();
            let fetched = if serving { Ok(self.stats(pool)) } else { self.fetch(&instance.internal_url, STATS_PATH).await };
            let (stats, error) = match fetched {
                Ok(stats) => (Some(stats), None),
                Err(error) => (None, Some(error)),
            };
            InstanceReport { instance, serving, stats, error }
        }))
        .await)
    }

    /// Copies a peer's newer billing cache, or calls Stripe when no instance has tried for 5 minutes.
    pub async fn sync_billing(&self, pool: &PgPool) {
        let own = self.billing.freshness().await;
        let others: Vec<Registered> = match crate::instances::live(pool).await {
            Ok(live) => live.into_iter().filter(|i| i.id != self.instance.id()).collect(),
            Err(e) => {
                warn!(error = %e, "Could not list instances; billing cache compared with none");
                Vec::new()
            }
        };
        let seen: Vec<(String, BillingFreshness)> = futures_util::future::join_all(others.into_iter().map(|peer| async move {
            let freshness = self.fetch::<BillingFreshness>(&peer.internal_url, BILLING_FRESHNESS_PATH).await.ok()?;
            Some((peer.internal_url, freshness))
        }))
        .await
        .into_iter()
        .flatten()
        .collect();

        let latest = seen.iter().fold(own, |latest, (_, freshness)| latest.latest(*freshness));
        if latest.refresh_due(chrono::Utc::now()) {
            let _ = self.billing.refresh(pool).await;
            return;
        }
        for (internal_url, _) in seen.iter().filter(|(_, freshness)| freshness.newer_than(&own)) {
            match self.fetch::<BillingSummaryResponse>(internal_url, BILLING_SUMMARY_PATH).await {
                Ok(summary) => self.billing.adopt(summary).await,
                Err(error) => warn!(%internal_url, %error, "Could not copy a peer's billing cache"),
            }
        }
    }
}

fn request_totals(rendered: &str) -> (u64, u64) {
    rendered
        .lines()
        .filter_map(|line| line.strip_prefix("voltius_http_requests_total{"))
        .filter_map(|rest| {
            let (labels, value) = rest.rsplit_once('}')?;
            let count = value.trim().parse::<f64>().ok()? as u64;
            let server_error = labels.split(',').any(|label| label.starts_with("status=\"5"));
            Some((count, if server_error { count } else { 0 }))
        })
        .fold((0, 0), |(total, errors), (count, failed)| (total + count, errors + failed))
}

async fn stats_handler(State(pool): State<PgPool>, Extension(peers): Extension<Peers>) -> Json<Stats> {
    Json(peers.stats(&pool))
}

async fn billing_freshness_handler(Extension(peers): Extension<Peers>) -> Json<BillingFreshness> {
    Json(peers.billing.freshness().await)
}

async fn billing_summary_handler(Extension(peers): Extension<Peers>) -> Json<BillingSummaryResponse> {
    Json(peers.billing.summary().await)
}

async fn require_peer(request: Request, next: Next) -> Response {
    let token = request.headers().get(PEER_HEADER).and_then(|v| v.to_str().ok());
    if token.and_then(|t| open::<PeerCall>(PEER_LABEL, t, chrono::Utc::now().timestamp())).is_none() {
        warn!(path = %request.uri().path(), "Internal request refused: missing or invalid peer token");
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

pub fn internal_routes(peers: Peers) -> Router<PgPool> {
    Router::new()
        .route(STATS_PATH, get(stats_handler))
        .route(BILLING_FRESHNESS_PATH, get(billing_freshness_handler))
        .route(BILLING_SUMMARY_PATH, get(billing_summary_handler))
        .route_layer(from_fn(require_peer))
        .layer(Extension(peers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::metrics::BillingMetrics;
    use crate::test_support::keyed;
    use chrono::{DateTime, Utc};
    use metrics_exporter_prometheus::PrometheusBuilder;
    use serde_json::Value;

    /// Computed outside this crate: during a rolling deploy the other instance runs an older binary.
    #[test]
    fn a_token_from_another_build_still_opens() {
        let _env = keyed();
        let token = "eyJmcm9tIjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAxIiwiZXhwIjoxMDAwfQ.\
            ACPw4i4q5yytQriJLMZxx3t5EnzqPij7WCJ155HVX-A";
        let from = Uuid::from_u128(1);
        assert_eq!(open::<PeerCall>(PEER_LABEL, token, 1000).map(|call| call.from), Some(from));
        assert_eq!(seal(PEER_LABEL, &PeerCall { from }, 1000), token);
    }

    struct Served {
        peers: Peers,
        addr: std::net::SocketAddr,
    }

    async fn serve(pool: &PgPool, version: &str, requests: &[(&'static str, u64)]) -> Served {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let instance = Instance::serving(format!("http://{addr}"));
        instance.renew(pool).await.unwrap();
        let recorder = PrometheusBuilder::new().add_global_label(crate::observability::INSTANCE_LABEL, instance.id().to_string()).build_recorder();
        metrics::with_local_recorder(&recorder, || {
            for &(status, n) in requests {
                metrics::counter!("voltius_http_requests_total", "method" => "GET", "path" => "/x", "status" => status).increment(n);
            }
        });
        let build = Build { version: version.into(), sha: "test".into() };
        let peers = Peers::new(instance, recorder.handle(), BillingCache::default(), build);
        let app = internal_routes(peers.clone()).with_state(pool.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Served { peers, addr }
    }

    async fn unreachable_instance(pool: &PgPool) -> Arc<Instance> {
        let addr = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let instance = Instance::serving(format!("http://{addr}"));
        instance.renew(pool).await.unwrap();
        instance
    }

    async fn listed(pool: &PgPool, via: &Peers) -> Vec<Value> {
        let reports = via.reports(pool).await.unwrap();
        serde_json::from_value(serde_json::to_value(reports).unwrap()).unwrap()
    }

    fn entry(listed: &[Value], id: Uuid) -> &Value {
        listed.iter().find(|e| e["id"] == id.to_string()).unwrap_or_else(|| panic!("{id} not listed in {listed:?}"))
    }

    #[tokio::test]
    async fn lists_every_live_instance_with_its_own_version_and_totals() {
        let _env = keyed();
        let pool = crate::test_pool_or_skip!();
        let a = serve(&pool, "1.0.0-a", &[("200", 4), ("500", 1)]).await;
        let b = serve(&pool, "1.0.0-b", &[("200", 2), ("404", 1)]).await;

        let listed = listed(&pool, &a.peers).await;
        let (from_a, from_b) = (entry(&listed, a.peers.instance.id()), entry(&listed, b.peers.instance.id()));
        assert_eq!((from_a["version"].as_str(), from_a["requests_total"].as_u64(), from_a["errors_5xx"].as_u64()), (Some("1.0.0-a"), Some(5), Some(1)));
        assert_eq!((from_b["version"].as_str(), from_b["requests_total"].as_u64(), from_b["errors_5xx"].as_u64()), (Some("1.0.0-b"), Some(3), Some(0)));
        assert_eq!((from_a["serving"].as_bool(), from_b["serving"].as_bool()), (Some(true), Some(false)));
        assert!(from_b["metrics"].as_str().unwrap().contains(&format!("server_instance=\"{}\"", b.peers.instance.id())));
        assert!(from_b["error"].is_null());
        assert!(from_b.get("billing").is_none());

        a.peers.instance.deregister(&pool).await;
        b.peers.instance.deregister(&pool).await;
    }

    #[tokio::test]
    async fn an_unreachable_instance_is_listed_with_an_error() {
        let _env = keyed();
        let pool = crate::test_pool_or_skip!();
        let a = serve(&pool, "1.0.0", &[]).await;
        let dead = unreachable_instance(&pool).await;

        let listed = listed(&pool, &a.peers).await;
        let gone = entry(&listed, dead.id());
        assert!(gone["error"].is_string(), "{gone}");
        assert!(gone.get("version").is_none(), "{gone}");
        assert_eq!(entry(&listed, a.peers.instance.id())["version"], "1.0.0");

        a.peers.instance.deregister(&pool).await;
        dead.deregister(&pool).await;
    }

    fn refreshed(mrr_cents: i64, at: DateTime<Utc>) -> BillingSummaryResponse {
        BillingSummaryResponse {
            metrics: Some(BillingMetrics { mrr_cents, ..Default::default() }),
            refreshed_at: Some(at),
            attempted_at: Some(at),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn every_instance_copies_the_newest_billing_cache_without_calling_stripe() {
        let _env = keyed();
        let pool = crate::test_pool_or_skip!();
        let a = serve(&pool, "1.0.0", &[]).await;
        let b = serve(&pool, "1.0.0", &[]).await;
        let fresh = serve(&pool, "1.0.0", &[]).await;
        let now = Utc::now();
        a.peers.billing.adopt(refreshed(100, now - chrono::Duration::minutes(4))).await;
        b.peers.billing.adopt(refreshed(200, now - chrono::Duration::minutes(1))).await;

        for served in [&a, &b, &fresh] {
            served.peers.sync_billing(&pool).await;
        }
        for served in [&a, &b, &fresh] {
            let summary = served.peers.billing.summary().await;
            assert_eq!(summary.metrics.as_ref().map(|m| m.mrr_cents), Some(200));
            assert_eq!(summary.freshness(), b.peers.billing.freshness().await);
            assert_eq!(summary.last_error, None, "Stripe was called");
        }

        for served in [a, b, fresh] {
            served.peers.instance.deregister(&pool).await;
        }
    }

    #[tokio::test]
    async fn internal_routes_refuse_a_caller_without_a_peer_token() {
        let _env = keyed();
        let pool = crate::test_pool_or_skip!();
        let a = serve(&pool, "1.0.0", &[]).await;
        let client = reqwest::Client::new();
        let status = |request: reqwest::RequestBuilder| async move { request.send().await.unwrap().status() };
        let now = Utc::now().timestamp();

        for path in [STATS_PATH, BILLING_FRESHNESS_PATH, BILLING_SUMMARY_PATH] {
            let url = format!("http://{}{path}", a.addr);
            assert_eq!(status(client.get(&url)).await, StatusCode::UNAUTHORIZED);
            assert_eq!(status(client.get(&url).header(PEER_HEADER, "forged.token")).await, StatusCode::UNAUTHORIZED);
            let expired = seal(PEER_LABEL, &PeerCall { from: Uuid::new_v4() }, now - 1);
            assert_eq!(status(client.get(&url).header(PEER_HEADER, expired)).await, StatusCode::UNAUTHORIZED);
            let other_label = seal(b"voltius-terminal-relay-v1", &PeerCall { from: Uuid::new_v4() }, now + 30);
            assert_eq!(status(client.get(&url).header(PEER_HEADER, other_label)).await, StatusCode::UNAUTHORIZED);
            let valid = seal(PEER_LABEL, &PeerCall { from: Uuid::new_v4() }, now + 30);
            assert_eq!(status(client.get(&url).header(PEER_HEADER, valid)).await, StatusCode::OK);
        }

        a.peers.instance.deregister(&pool).await;
    }

    #[test]
    fn request_totals_sum_every_series_and_the_5xx_ones() {
        let rendered = "# TYPE voltius_http_requests_total counter\n\
            voltius_http_requests_total{server_instance=\"x\",method=\"GET\",path=\"/a\",status=\"200\"} 7\n\
            voltius_http_requests_total{server_instance=\"x\",method=\"GET\",path=\"/a\",status=\"503\"} 2\n\
            voltius_http_requests_total{server_instance=\"x\",method=\"GET\",path=\"/5\",status=\"404\"} 1\n\
            voltius_http_request_duration_seconds_count{server_instance=\"x\",method=\"GET\",path=\"/a\"} 9\n";
        assert_eq!(request_totals(rendered), (10, 2));
    }
}
