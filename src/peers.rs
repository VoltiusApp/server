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
use hmac::{Hmac, Mac};
use metrics_exporter_prometheus::PrometheusHandle;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::Sha256;
use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;

use crate::instances::{Instance, Registered};
use crate::lemonsqueezy::{LsCache, LsSummaryResponse};
use crate::observability::Build;

pub const PEER_HEADER: &str = "x-voltius-peer";
const STATS_LABEL: &[u8] = b"voltius-peer-stats-v1";
const STATS_VALID_FOR_SECS: i64 = 30;
const FETCH_WITHIN: Duration = Duration::from_secs(2);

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
    pub lemonsqueezy: LsSummaryResponse,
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
    pub ls: LsCache,
    metrics: PrometheusHandle,
    build: Build,
    client: reqwest::Client,
}

impl Peers {
    pub fn new(instance: Arc<Instance>, metrics: PrometheusHandle, ls: LsCache, build: Build) -> Self {
        let client = reqwest::Client::builder().timeout(FETCH_WITHIN).build().expect("build the peer HTTP client");
        Self { instance, ls, metrics, build, client }
    }

    pub async fn stats(&self, pool: &PgPool) -> Stats {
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
            lemonsqueezy: self.ls.summary().await,
        }
    }

    async fn fetch(&self, internal_url: &str) -> Result<Stats, String> {
        let token = seal(STATS_LABEL, &PeerCall { from: self.instance.id() }, chrono::Utc::now().timestamp() + STATS_VALID_FOR_SECS);
        let response = self
            .client
            .get(format!("{}/internal/stats", internal_url.trim_end_matches('/')))
            .header(PEER_HEADER, token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("answered {}", response.status()));
        }
        response.json().await.map_err(|e| e.to_string())
    }

    /// Every instance with a fresh lease and what it reports, this one read in-process.
    pub async fn reports(&self, pool: &PgPool) -> Result<Vec<InstanceReport>, sqlx::Error> {
        let live = crate::instances::live(pool).await?;
        Ok(futures_util::future::join_all(live.into_iter().map(|instance| async move {
            let serving = instance.id == self.instance.id();
            let fetched = if serving { Ok(self.stats(pool).await) } else { self.fetch(&instance.internal_url).await };
            let (stats, error) = match fetched {
                Ok(stats) => (Some(stats), None),
                Err(error) => (None, Some(error)),
            };
            InstanceReport { instance, serving, stats, error }
        }))
        .await)
    }

    /// The newest Lemon Squeezy data and latest attempt across this instance and every live peer.
    pub async fn newest_ls(&self, pool: &PgPool) -> LsSummaryResponse {
        let mut found = vec![self.ls.summary().await];
        match self.reports(pool).await {
            Ok(reports) => found.extend(reports.into_iter().filter_map(|r| r.stats).map(|s| s.lemonsqueezy)),
            Err(e) => warn!(error = %e, "Could not list instances; Lemon Squeezy summary from this one only"),
        }
        LsSummaryResponse::newest(found)
    }

    /// Adopts a peer's newer Lemon Squeezy data, and calls Lemon Squeezy only when nobody has tried recently.
    pub async fn sync_ls(&self, pool: &PgPool) {
        let newest = self.newest_ls(pool).await;
        if newest.refresh_due(chrono::Utc::now()) {
            let _ = self.ls.refresh().await;
        } else {
            self.ls.adopt(newest).await;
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
    Json(peers.stats(&pool).await)
}

async fn require_peer(request: Request, next: Next) -> Response {
    let token = request.headers().get(PEER_HEADER).and_then(|v| v.to_str().ok());
    if token.and_then(|t| open::<PeerCall>(STATS_LABEL, t, chrono::Utc::now().timestamp())).is_none() {
        warn!("Internal stats refused: missing or invalid peer token");
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

pub fn internal_routes(peers: Peers) -> Router<PgPool> {
    Router::new()
        .route("/internal/stats", get(stats_handler))
        .route_layer(from_fn(require_peer))
        .layer(Extension(peers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lemonsqueezy::LsMetrics;
    use crate::test_support::{env_lock, set_jwt_secret, EnvLockGuard};
    use chrono::{DateTime, Utc};
    use metrics_exporter_prometheus::PrometheusBuilder;
    use serde_json::Value;

    fn keyed() -> EnvLockGuard {
        let env = env_lock();
        set_jwt_secret();
        EnvLockGuard(env)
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
        let recorder = PrometheusBuilder::new().add_global_label("instance", instance.id().to_string()).build_recorder();
        metrics::with_local_recorder(&recorder, || {
            for &(status, n) in requests {
                metrics::counter!("voltius_http_requests_total", "method" => "GET", "path" => "/x", "status" => status).increment(n);
            }
        });
        let build = Build { version: version.into(), sha: "test".into() };
        let peers = Peers::new(instance, recorder.handle(), LsCache::default(), build);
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
        assert!(from_b["metrics"].as_str().unwrap().contains(&format!("instance=\"{}\"", b.peers.instance.id())));
        assert!(from_b["error"].is_null());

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

    fn refreshed(mrr_cents: i64, at: DateTime<Utc>) -> LsSummaryResponse {
        LsSummaryResponse {
            metrics: Some(LsMetrics { mrr_cents, ..Default::default() }),
            refreshed_at: Some(at),
            attempted_at: Some(at),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn the_lemon_squeezy_summary_is_the_newest_whichever_instance_serves_it() {
        let _env = keyed();
        let pool = crate::test_pool_or_skip!();
        let a = serve(&pool, "1.0.0", &[]).await;
        let b = serve(&pool, "1.0.0", &[]).await;
        let fresh = serve(&pool, "1.0.0", &[]).await;
        let now = Utc::now();
        a.peers.ls.adopt(refreshed(100, now - chrono::Duration::minutes(4))).await;
        b.peers.ls.adopt(refreshed(200, now - chrono::Duration::minutes(1))).await;

        for via in [&a.peers, &b.peers, &fresh.peers] {
            let newest = via.newest_ls(&pool).await;
            assert_eq!(newest.metrics.as_ref().map(|m| m.mrr_cents), Some(200));
            assert!(!newest.refresh_due(now));
        }

        fresh.peers.sync_ls(&pool).await;
        assert_eq!(fresh.peers.ls.summary().await.metrics.map(|m| m.mrr_cents), Some(200), "a new instance adopts a peer's data");

        for served in [a, b, fresh] {
            served.peers.instance.deregister(&pool).await;
        }
    }

    #[tokio::test]
    async fn internal_stats_refuse_a_caller_without_a_peer_token() {
        let _env = keyed();
        let pool = crate::test_pool_or_skip!();
        let a = serve(&pool, "1.0.0", &[]).await;
        let url = format!("http://{}/internal/stats", a.addr);
        let client = reqwest::Client::new();
        let status = |request: reqwest::RequestBuilder| async move { request.send().await.unwrap().status() };
        let now = Utc::now().timestamp();

        assert_eq!(status(client.get(&url)).await, StatusCode::UNAUTHORIZED);
        assert_eq!(status(client.get(&url).header(PEER_HEADER, "forged.token")).await, StatusCode::UNAUTHORIZED);
        let expired = seal(STATS_LABEL, &PeerCall { from: Uuid::new_v4() }, now - 1);
        assert_eq!(status(client.get(&url).header(PEER_HEADER, expired)).await, StatusCode::UNAUTHORIZED);
        let other_label = seal(b"voltius-terminal-relay-v1", &PeerCall { from: Uuid::new_v4() }, now + 30);
        assert_eq!(status(client.get(&url).header(PEER_HEADER, other_label)).await, StatusCode::UNAUTHORIZED);
        let valid = seal(STATS_LABEL, &PeerCall { from: Uuid::new_v4() }, now + 30);
        assert_eq!(status(client.get(&url).header(PEER_HEADER, valid)).await, StatusCode::OK);

        a.peers.instance.deregister(&pool).await;
    }

    #[test]
    fn request_totals_sum_every_series_and_the_5xx_ones() {
        let rendered = "# TYPE voltius_http_requests_total counter\n\
            voltius_http_requests_total{instance=\"x\",method=\"GET\",path=\"/a\",status=\"200\"} 7\n\
            voltius_http_requests_total{instance=\"x\",method=\"GET\",path=\"/a\",status=\"503\"} 2\n\
            voltius_http_requests_total{instance=\"x\",method=\"GET\",path=\"/5\",status=\"404\"} 1\n\
            voltius_http_request_duration_seconds_count{instance=\"x\",method=\"GET\",path=\"/a\"} 9\n";
        assert_eq!(request_totals(rendered), (10, 2));
    }
}
