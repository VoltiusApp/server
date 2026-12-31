use super::{config::stripe_secret_key, normalise_stripe_status, SubscriptionState};
use crate::settings::{self, Setting};
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::time::Duration;
use uuid::Uuid;

const API_VERSION: &str = "2025-03-31.basil";
const SIGNATURE_TOLERANCE_SECS: i64 = 300;

#[derive(Debug)]
pub enum StripeError {
    NotConfigured,
    Http(u16),
    Transport,
    Parse,
}

impl From<StripeError> for axum::http::StatusCode {
    fn from(e: StripeError) -> Self {
        match e {
            StripeError::NotConfigured => axum::http::StatusCode::SERVICE_UNAVAILABLE,
            _ => axum::http::StatusCode::BAD_GATEWAY,
        }
    }
}

pub struct CheckoutParams<'a> {
    pub price_id: &'a str,
    pub quantity: u32,
    pub user_id: Uuid,
    pub email: &'a str,
    pub customer_id: Option<&'a str>,
    pub success_url: &'a str,
    pub cancel_url: &'a str,
}

fn base_url() -> String {
    settings::get(Setting::StripeApiBase)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://api.stripe.com".to_string())
}

async fn request(
    method: reqwest::Method,
    path: &str,
    form: Option<&[(&str, String)]>,
) -> Result<Value, StripeError> {
    request_with_idempotency(method, path, form, None).await
}

async fn request_with_idempotency(
    method: reqwest::Method,
    path: &str,
    form: Option<&[(&str, String)]>,
    idempotency_key: Option<&str>,
) -> Result<Value, StripeError> {
    let key = stripe_secret_key().ok_or(StripeError::NotConfigured)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| {
            tracing::warn!(path, "Stripe HTTP client could not be built");
            StripeError::Transport
        })?;
    let mut req = client
        .request(method, format!("{}{}", base_url(), path))
        .bearer_auth(key)
        .header("Stripe-Version", API_VERSION);
    if let Some(f) = form {
        req = req.form(f);
    }
    if let Some(k) = idempotency_key {
        req = req.header("Idempotency-Key", k);
    }
    let resp = req.send().await.map_err(|e| {
        tracing::warn!(
            path,
            timeout = e.is_timeout(),
            connect = e.is_connect(),
            "Stripe API unreachable"
        );
        StripeError::Transport
    })?;
    let status = resp.status();
    if !status.is_success() {
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let message = error_message(&body);
        tracing::warn!(status = status.as_u16(), path, message, "Stripe API error");
        return Err(StripeError::Http(status.as_u16()));
    }
    resp.json().await.map_err(|_| StripeError::Parse)
}

fn error_message(body: &Value) -> String {
    body["error"]["message"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

fn url_field(v: &Value) -> Result<String, StripeError> {
    v["url"]
        .as_str()
        .map(str::to_string)
        .ok_or(StripeError::Parse)
}

pub struct CheckoutSession {
    pub id: String,
    pub url: String,
}

pub async fn create_checkout_session(
    p: CheckoutParams<'_>,
) -> Result<CheckoutSession, StripeError> {
    let uid = p.user_id.to_string();
    let mut f: Vec<(&str, String)> = vec![
        ("mode", "subscription".into()),
        ("managed_payments[enabled]", "true".into()),
        ("line_items[0][price]", p.price_id.into()),
        ("line_items[0][quantity]", p.quantity.to_string()),
        ("client_reference_id", uid.clone()),
        ("subscription_data[metadata][user_id]", uid),
        ("success_url", p.success_url.into()),
        ("cancel_url", p.cancel_url.into()),
    ];
    match p.customer_id {
        Some(c) => f.push(("customer", c.into())),
        None => f.push(("customer_email", p.email.into())),
    }
    let v = request(reqwest::Method::POST, "/v1/checkout/sessions", Some(&f)).await?;
    Ok(CheckoutSession {
        id: v["id"].as_str().ok_or(StripeError::Parse)?.to_string(),
        url: url_field(&v)?,
    })
}

pub async fn get_checkout_session(id: &str) -> Result<Value, StripeError> {
    request(
        reqwest::Method::GET,
        &format!("/v1/checkout/sessions/{id}"),
        None,
    )
    .await
}

/// Stripe answers 400 when the session is no longer open.
pub async fn expire_checkout_session(id: &str) -> Result<(), StripeError> {
    request(
        reqwest::Method::POST,
        &format!("/v1/checkout/sessions/{id}/expire"),
        Some(&[]),
    )
    .await
    .map(|_| ())
}

pub async fn get_subscription(id: &str) -> Result<Value, StripeError> {
    request(
        reqwest::Method::GET,
        &format!("/v1/subscriptions/{id}"),
        None,
    )
    .await
}

pub async fn get_subscription_with_invoice(id: &str) -> Result<Value, StripeError> {
    request(
        reqwest::Method::GET,
        &format!("/v1/subscriptions/{id}?expand%5B%5D=latest_invoice"),
        None,
    )
    .await
}

fn ts(v: &Value) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(v.as_i64()?, 0)
}

pub fn parse_subscription(v: &Value) -> Option<SubscriptionState> {
    let item = &v["items"]["data"][0];
    let cancelled = v["cancel_at_period_end"].as_bool().unwrap_or(false);
    let period_end = ts(&item["current_period_end"]).or_else(|| ts(&v["current_period_end"]));
    Some(SubscriptionState {
        provider: "stripe",
        customer_id: v["customer"].as_str().map(str::to_string),
        subscription_id: v["id"].as_str()?.to_string(),
        price_id: item["price"]["id"].as_str().map(str::to_string),
        product_id: item["price"]["product"].as_str().map(str::to_string),
        status: normalise_stripe_status(v["status"].as_str()?).to_string(),
        cancelled,
        renews_at: if cancelled { None } else { period_end },
        ends_at: ts(&v["ended_at"]).or_else(|| ts(&v["cancel_at"])),
        seat_count: item["quantity"]
            .as_i64()
            .and_then(|q| i32::try_from(q).ok()),
        interval: match item["price"]["recurring"]["interval"].as_str() {
            Some("month") => Some("month"),
            Some("year") => Some("year"),
            _ => None,
        },
    })
}

pub fn subscription_user_id(v: &Value) -> Option<Uuid> {
    Uuid::parse_str(v["metadata"]["user_id"].as_str()?).ok()
}

pub async fn customer_email(customer_id: &str) -> Result<Option<String>, StripeError> {
    let v = request(
        reqwest::Method::GET,
        &format!("/v1/customers/{customer_id}"),
        None,
    )
    .await?;
    Ok(v["email"].as_str().map(str::to_string))
}

async fn invoice_for_payment_intent(pi: &str) -> Result<Option<String>, StripeError> {
    let v = request(
        reqwest::Method::GET,
        &format!(
            "/v1/invoice_payments?payment%5Btype%5D=payment_intent&payment%5Bpayment_intent%5D={pi}"
        ),
        None,
    )
    .await?;
    Ok(v["data"][0]["invoice"].as_str().map(str::to_string))
}

pub struct PaymentSubscription {
    pub subscription_id: String,
    pub billing_reason: Option<String>,
}

/// Subscription behind a charge or dispute object, via its invoice.
pub async fn subscription_for_payment(
    obj: &Value,
) -> Result<Option<PaymentSubscription>, StripeError> {
    let invoice = match (obj["invoice"].as_str(), obj["payment_intent"].as_str()) {
        (Some(inv), _) => Some(inv.to_string()),
        (None, Some(pi)) => invoice_for_payment_intent(pi).await?,
        _ => None,
    };
    let Some(inv) = invoice else { return Ok(None) };
    let v = request(reqwest::Method::GET, &format!("/v1/invoices/{inv}"), None).await?;
    Ok(v["parent"]["subscription_details"]["subscription"]
        .as_str()
        .or_else(|| v["subscription"].as_str())
        .map(|s| PaymentSubscription {
            subscription_id: s.to_string(),
            billing_reason: v["billing_reason"].as_str().map(str::to_string),
        }))
}

pub async fn list_page(path: &str, query: &[(&str, String)]) -> Result<Value, StripeError> {
    let qs = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())))
        .finish();
    request(reqwest::Method::GET, &format!("{path}?{qs}"), None).await
}

pub async fn list_all(
    path: &str,
    query: &[(&str, String)],
    max_pages: usize,
) -> Result<Vec<Value>, StripeError> {
    let mut all: Vec<Value> = Vec::new();
    let mut q = query.to_vec();
    q.push(("limit", "100".into()));
    for page in 1..=max_pages {
        let v = list_page(path, &q).await?;
        let data = v["data"].as_array().cloned().unwrap_or_default();
        let last = data
            .last()
            .and_then(|d| d["id"].as_str())
            .map(str::to_string);
        all.extend(data);
        let (true, Some(last)) = (v["has_more"].as_bool().unwrap_or(false), last) else {
            return Ok(all);
        };
        if page == max_pages {
            tracing::warn!(path, cap = max_pages, "Stripe list truncated at page cap");
            break;
        }
        q.retain(|(k, _)| *k != "starting_after");
        q.push(("starting_after", last));
    }
    Ok(all)
}

/// `sub` is the subscription as Stripe returned it just now.
pub async fn update_quantity(
    sub_id: &str,
    sub: &Value,
    quantity: u32,
    invoice_now: bool,
) -> Result<Value, StripeError> {
    let item_id = sub["items"]["data"][0]["id"]
        .as_str()
        .ok_or(StripeError::Parse)?;
    if let Some(schedule) = schedule_id(sub) {
        release_schedule(schedule).await?;
        tracing::info!(
            subscription_id = sub_id,
            schedule_id = schedule,
            "Schedule released before a seat change"
        );
    }
    let mut f = vec![
        ("items[0][id]", item_id.to_string()),
        ("items[0][quantity]", quantity.to_string()),
    ];
    if invoice_now {
        // Without `payment_behavior`, Stripe applies the seats even when the card is declined.
        f.extend([
            ("proration_behavior", "always_invoice".into()),
            ("payment_behavior", "pending_if_incomplete".into()),
            ("expand[]", "latest_invoice".into()),
        ]);
    } else {
        f.push(("proration_behavior", "create_prorations".into()));
    }
    request(
        reqwest::Method::POST,
        &format!("/v1/subscriptions/{sub_id}"),
        Some(&f),
    )
    .await
}

pub struct UpgradeParams<'a> {
    pub sub_id: &'a str,
    pub item_id: &'a str,
    pub price_id: &'a str,
    pub quantity: u32,
    pub proration_date: i64,
}

pub struct Card {
    pub brand: String,
    pub last4: String,
}

pub async fn preview_upgrade(p: &UpgradeParams<'_>) -> Result<Value, StripeError> {
    let f = [
        ("subscription", p.sub_id.to_string()),
        ("subscription_details[items][0][id]", p.item_id.to_string()),
        (
            "subscription_details[items][0][price]",
            p.price_id.to_string(),
        ),
        (
            "subscription_details[items][0][quantity]",
            p.quantity.to_string(),
        ),
        (
            "subscription_details[proration_behavior]",
            "always_invoice".into(),
        ),
        (
            "subscription_details[proration_date]",
            p.proration_date.to_string(),
        ),
    ];
    request(
        reqwest::Method::POST,
        "/v1/invoices/create_preview",
        Some(&f),
    )
    .await
}

pub async fn apply_upgrade(p: &UpgradeParams<'_>) -> Result<Value, StripeError> {
    let f = [
        ("items[0][id]", p.item_id.to_string()),
        ("items[0][price]", p.price_id.to_string()),
        ("items[0][quantity]", p.quantity.to_string()),
        ("proration_behavior", "always_invoice".into()),
        ("proration_date", p.proration_date.to_string()),
        ("payment_behavior", "pending_if_incomplete".into()),
        ("expand[]", "latest_invoice".into()),
    ];
    let key = format!(
        "upgrade-{}-{}-{}-{}",
        p.sub_id, p.price_id, p.quantity, p.proration_date
    );
    request_with_idempotency(
        reqwest::Method::POST,
        &format!("/v1/subscriptions/{}", p.sub_id),
        Some(&f),
        Some(&key),
    )
    .await
}

pub async fn get_price(id: &str) -> Result<Value, StripeError> {
    request(reqwest::Method::GET, &format!("/v1/prices/{id}"), None).await
}

/// The schedule attached to a subscription, whether expanded or not.
pub fn schedule_id(sub: &Value) -> Option<&str> {
    sub["schedule"]
        .as_str()
        .or_else(|| sub["schedule"]["id"].as_str())
}

/// No idempotency key: a replayed key returns the first schedule even after it was released.
pub async fn create_schedule_from(sub_id: &str) -> Result<Value, StripeError> {
    let f = [("from_subscription", sub_id.to_string())];
    request(
        reqwest::Method::POST,
        "/v1/subscription_schedules",
        Some(&f),
    )
    .await
}

pub struct DowngradePhases<'a> {
    pub schedule_id: &'a str,
    pub start_date: i64,
    pub current_price: &'a str,
    pub current_qty: u32,
    pub period_end: i64,
    pub target_price: &'a str,
    pub target_qty: u32,
    /// The subscription's `metadata`: phase metadata replaces it when a phase starts.
    pub metadata: &'a Value,
}

pub async fn set_downgrade_phases(p: &DowngradePhases<'_>) -> Result<Value, StripeError> {
    let mut f: Vec<(String, String)> = vec![
        ("end_behavior".into(), "release".into()),
        ("proration_behavior".into(), "none".into()),
        ("phases[0][items][0][price]".into(), p.current_price.into()),
        (
            "phases[0][items][0][quantity]".into(),
            p.current_qty.to_string(),
        ),
        ("phases[0][start_date]".into(), p.start_date.to_string()),
        ("phases[0][end_date]".into(), p.period_end.to_string()),
        ("phases[0][proration_behavior]".into(), "none".into()),
        ("phases[1][items][0][price]".into(), p.target_price.into()),
        (
            "phases[1][items][0][quantity]".into(),
            p.target_qty.to_string(),
        ),
        ("phases[1][iterations]".into(), "1".into()),
        ("phases[1][proration_behavior]".into(), "none".into()),
    ];
    for (k, v) in p.metadata.as_object().into_iter().flatten() {
        let v = v.as_str().map_or_else(|| v.to_string(), str::to_string);
        for phase in 0..2 {
            f.push((format!("phases[{phase}][metadata][{k}]"), v.clone()));
        }
    }
    let f: Vec<(&str, String)> = f.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    request(
        reqwest::Method::POST,
        &format!("/v1/subscription_schedules/{}", p.schedule_id),
        Some(&f),
    )
    .await
}

/// Detaches the schedule and keeps the subscription. Never `/cancel`: it cancels the subscription.
pub async fn release_schedule(schedule_id: &str) -> Result<Value, StripeError> {
    request(
        reqwest::Method::POST,
        &format!("/v1/subscription_schedules/{schedule_id}/release"),
        Some(&[]),
    )
    .await
}

fn card_of(pm: &Value) -> Option<Card> {
    Some(Card {
        brand: pm["card"]["brand"].as_str()?.to_string(),
        last4: pm["card"]["last4"].as_str()?.to_string(),
    })
}

async fn resolve_card(pm: &Value) -> Result<Option<Card>, StripeError> {
    match pm {
        Value::String(id) => {
            let v = request(
                reqwest::Method::GET,
                &format!("/v1/payment_methods/{id}"),
                None,
            )
            .await?;
            Ok(card_of(&v))
        }
        Value::Object(_) => Ok(card_of(pm)),
        _ => Ok(None),
    }
}

pub async fn card_on_file(sub: &Value) -> Result<Option<Card>, StripeError> {
    if let Some(card) = resolve_card(&sub["default_payment_method"]).await? {
        return Ok(Some(card));
    }
    let Some(customer) = sub["customer"]
        .as_str()
        .or_else(|| sub["customer"]["id"].as_str())
    else {
        return Ok(None);
    };
    let c = request(
        reqwest::Method::GET,
        &format!("/v1/customers/{customer}"),
        None,
    )
    .await?;
    resolve_card(&c["invoice_settings"]["default_payment_method"]).await
}

pub async fn set_cancel_at_period_end(sub_id: &str, cancel: bool) -> Result<Value, StripeError> {
    let f = [("cancel_at_period_end", cancel.to_string())];
    request(
        reqwest::Method::POST,
        &format!("/v1/subscriptions/{sub_id}"),
        Some(&f),
    )
    .await
}

pub async fn cancel_now(sub_id: &str) -> Result<(), StripeError> {
    request(
        reqwest::Method::DELETE,
        &format!("/v1/subscriptions/{sub_id}"),
        None,
    )
    .await
    .map(|_| ())
}

pub async fn create_portal_session(
    customer_id: &str,
    return_url: &str,
) -> Result<String, StripeError> {
    let f = [
        ("customer", customer_id.to_string()),
        ("return_url", return_url.to_string()),
    ];
    let v = request(
        reqwest::Method::POST,
        "/v1/billing_portal/sessions",
        Some(&f),
    )
    .await?;
    url_field(&v)
}

pub fn verify_signature(body: &[u8], header: &str, secret: &str, now: i64) -> bool {
    let mut t: Option<i64> = None;
    let mut sigs: Vec<Vec<u8>> = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => t = v.parse().ok(),
            Some(("v1", v)) => {
                if let Ok(b) = hex::decode(v) {
                    sigs.push(b);
                }
            }
            _ => {}
        }
    }
    let Some(t) = t else { return false };
    if (now - t).abs() > SIGNATURE_TOLERANCE_SECS {
        return false;
    }
    sigs.iter().any(|sig| {
        let Ok(mut m) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
            return false;
        };
        m.update(format!("{t}.").as_bytes());
        m.update(body);
        m.verify_slice(sig).is_ok()
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_support::{env_lock, EnvLockGuard};
    use axum::{extract::State, http::HeaderMap, routing::any, Router};
    use std::sync::{Arc, Mutex};

    pub(crate) type Captured = Arc<Mutex<Vec<(String, HeaderMap, String)>>>;

    pub(crate) async fn mock(status: u16, reply: &'static str) -> (String, Captured) {
        let cap: Captured = Arc::default();
        async fn h(
            State((cap, status, reply)): State<(Captured, u16, &'static str)>,
            uri: axum::http::Uri,
            headers: HeaderMap,
            body: String,
        ) -> (axum::http::StatusCode, String) {
            cap.lock()
                .unwrap()
                .push((uri.path().to_string(), headers, body));
            (
                axum::http::StatusCode::from_u16(status).unwrap(),
                reply.to_string(),
            )
        }
        let app = Router::new()
            .route("/{*p}", any(h))
            .with_state((cap.clone(), status, reply));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), cap)
    }

    type Routes = Arc<Vec<(String, u16, String)>>;

    /// Mock answering per path; unknown paths get 404. Captures "METHOD path?query".
    pub(crate) async fn mock_routes(routes: Vec<(String, String)>) -> (String, Captured) {
        mock_routes_with_status(routes.into_iter().map(|(p, r)| (p, 200, r)).collect()).await
    }

    /// Like `mock_routes`; a key with `?` matches by path-and-query prefix. First match wins.
    pub(crate) async fn mock_routes_with_status(
        routes: Vec<(String, u16, String)>,
    ) -> (String, Captured) {
        let cap: Captured = Arc::default();
        async fn h(
            State((cap, routes)): State<(Captured, Routes)>,
            method: axum::http::Method,
            uri: axum::http::Uri,
            headers: HeaderMap,
            body: String,
        ) -> (axum::http::StatusCode, String) {
            let pq = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
            cap.lock()
                .unwrap()
                .push((format!("{method} {pq}"), headers, body));
            let hit = routes.iter().find(|(p, _, _)| {
                p == uri.path() || (p.contains('?') && pq.starts_with(p.as_str()))
            });
            match hit {
                Some((_, status, reply)) => (
                    axum::http::StatusCode::from_u16(*status).unwrap(),
                    reply.clone(),
                ),
                None => (
                    axum::http::StatusCode::NOT_FOUND,
                    r#"{"error":{}}"#.to_string(),
                ),
            }
        }
        let app = Router::new()
            .route("/{*p}", any(h))
            .with_state((cap.clone(), Arc::new(routes)));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), cap)
    }

    fn setup(base: &str) {
        std::env::set_var("STRIPE_API_BASE", base);
        std::env::set_var("STRIPE_SECRET_KEY", "sk_test_x");
    }

    fn teardown() {
        std::env::remove_var("STRIPE_API_BASE");
        std::env::remove_var("STRIPE_SECRET_KEY");
    }

    pub(crate) fn form(body: &str) -> Vec<(String, String)> {
        url::form_urlencoded::parse(body.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    pub(crate) fn has(f: &[(String, String)], k: &str, v: &str) -> bool {
        f.iter().any(|(a, b)| a == k && b == v)
    }

    fn params<'a>(customer: Option<&'a str>, uid: Uuid) -> CheckoutParams<'a> {
        CheckoutParams {
            price_id: "price_1",
            quantity: 3,
            user_id: uid,
            email: "a@b.c",
            customer_id: customer,
            success_url: "https://x/ok",
            cancel_url: "https://x/no",
        }
    }

    #[tokio::test]
    async fn checkout_posts_managed_payments_form() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock(
            200,
            r#"{"id":"cs_1","url":"https://checkout.stripe.com/c/1"}"#,
        )
        .await;
        setup(&base);
        let uid = Uuid::new_v4();
        let session = create_checkout_session(params(None, uid)).await.unwrap();
        teardown();
        assert_eq!(session.id, "cs_1");
        assert_eq!(session.url, "https://checkout.stripe.com/c/1");
        let c = cap.lock().unwrap();
        let (path, h, body) = &c[0];
        assert_eq!(path, "/v1/checkout/sessions");
        assert_eq!(h["authorization"], "Bearer sk_test_x");
        assert_eq!(h["stripe-version"], "2025-03-31.basil");
        let f = form(body);
        let u = uid.to_string();
        for (k, v) in [
            ("mode", "subscription"),
            ("managed_payments[enabled]", "true"),
            ("line_items[0][price]", "price_1"),
            ("line_items[0][quantity]", "3"),
            ("client_reference_id", u.as_str()),
            ("subscription_data[metadata][user_id]", u.as_str()),
            ("customer_email", "a@b.c"),
            ("success_url", "https://x/ok"),
            ("cancel_url", "https://x/no"),
        ] {
            assert!(has(&f, k, v), "missing {k}={v} in {body}");
        }
        assert!(!f.iter().any(|(k, _)| k == "customer"));
    }

    #[tokio::test]
    async fn checkout_uses_customer_when_known() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock(200, r#"{"id":"cs_1","url":"u"}"#).await;
        setup(&base);
        create_checkout_session(params(Some("cus_9"), Uuid::new_v4()))
            .await
            .unwrap();
        teardown();
        let f = form(&cap.lock().unwrap()[0].2);
        assert!(has(&f, "customer", "cus_9"));
        assert!(!f.iter().any(|(k, _)| k == "customer_email"));
    }

    #[tokio::test]
    async fn update_quantity_sends_item_id_and_proration() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock(200, r#"{"id":"sub_1"}"#).await;
        setup(&base);
        let sub = serde_json::json!({"id": "sub_1", "items": {"data": [{"id": "si_7"}]}});
        update_quantity("sub_1", &sub, 5, true).await.unwrap();
        update_quantity("sub_1", &sub, 2, false).await.unwrap();
        teardown();
        let c = cap.lock().unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].0, "/v1/subscriptions/sub_1");
        let a = form(&c[0].2);
        assert!(has(&a, "items[0][id]", "si_7"));
        assert!(has(&a, "items[0][quantity]", "5"));
        assert!(has(&a, "proration_behavior", "always_invoice"));
        assert!(has(&a, "payment_behavior", "pending_if_incomplete"));
        let b = form(&c[1].2);
        assert!(has(&b, "items[0][quantity]", "2"));
        assert!(has(&b, "proration_behavior", "create_prorations"));
        assert!(!b.iter().any(|(k, _)| k == "payment_behavior"));
    }

    fn upgrade<'a>() -> UpgradeParams<'a> {
        UpgradeParams {
            sub_id: "sub_1",
            item_id: "si_1",
            price_id: "price_t",
            quantity: 3,
            proration_date: 1800000000,
        }
    }

    #[tokio::test]
    async fn preview_upgrade_posts_subscription_details() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock(200, r#"{"amount_due":5395}"#).await;
        setup(&base);
        let v = preview_upgrade(&upgrade()).await.unwrap();
        teardown();
        assert_eq!(v["amount_due"], 5395);
        let c = cap.lock().unwrap();
        assert_eq!(c[0].0, "/v1/invoices/create_preview");
        assert!(c[0].1.get("idempotency-key").is_none());
        let f = form(&c[0].2);
        for (k, v) in [
            ("subscription", "sub_1"),
            ("subscription_details[items][0][id]", "si_1"),
            ("subscription_details[items][0][price]", "price_t"),
            ("subscription_details[items][0][quantity]", "3"),
            ("subscription_details[proration_behavior]", "always_invoice"),
            ("subscription_details[proration_date]", "1800000000"),
        ] {
            assert!(has(&f, k, v), "missing {k}={v}");
        }
    }

    #[tokio::test]
    async fn apply_upgrade_swaps_price_and_invoices_now() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock(200, r#"{"id":"sub_1"}"#).await;
        setup(&base);
        apply_upgrade(&upgrade()).await.unwrap();
        teardown();
        let c = cap.lock().unwrap();
        assert_eq!(c[0].0, "/v1/subscriptions/sub_1");
        assert_eq!(
            c[0].1["idempotency-key"],
            "upgrade-sub_1-price_t-3-1800000000"
        );
        let f = form(&c[0].2);
        for (k, v) in [
            ("items[0][id]", "si_1"),
            ("items[0][price]", "price_t"),
            ("items[0][quantity]", "3"),
            ("proration_behavior", "always_invoice"),
            ("proration_date", "1800000000"),
            ("payment_behavior", "pending_if_incomplete"),
            ("expand[]", "latest_invoice"),
        ] {
            assert!(has(&f, k, v), "missing {k}={v}");
        }
    }

    #[tokio::test]
    async fn get_price_fetches_price() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock(200, r#"{"id":"price_t","currency":"usd"}"#).await;
        setup(&base);
        let v = get_price("price_t").await.unwrap();
        teardown();
        assert_eq!(v["currency"], "usd");
        assert_eq!(cap.lock().unwrap()[0].0, "/v1/prices/price_t");
    }

    #[tokio::test]
    async fn schedule_helpers_post_spike_fields() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock_routes(vec![
            (
                "/v1/subscription_schedules".into(),
                r#"{"id":"sub_sched_1"}"#.into(),
            ),
            (
                "/v1/subscription_schedules/sub_sched_1".into(),
                r#"{"id":"sub_sched_1"}"#.into(),
            ),
            (
                "/v1/subscription_schedules/sub_sched_1/release".into(),
                r#"{"id":"sub_sched_1","status":"released"}"#.into(),
            ),
        ])
        .await;
        setup(&base);
        create_schedule_from("sub_1").await.unwrap();
        set_downgrade_phases(&DowngradePhases {
            schedule_id: "sub_sched_1",
            start_date: 1796556376,
            current_price: "price_t",
            current_qty: 3,
            period_end: 1799234776,
            target_price: "price_p",
            target_qty: 1,
            metadata: &serde_json::json!({"user_id": "u-1", "t6_nudge": "x"}),
        })
        .await
        .unwrap();
        release_schedule("sub_sched_1").await.unwrap();
        teardown();
        let c = cap.lock().unwrap();
        let paths: Vec<&str> = c.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(
            paths,
            [
                "POST /v1/subscription_schedules",
                "POST /v1/subscription_schedules/sub_sched_1",
                "POST /v1/subscription_schedules/sub_sched_1/release",
            ]
        );
        assert!(c[0].1.get("idempotency-key").is_none());
        assert_eq!(
            form(&c[0].2),
            [("from_subscription".into(), "sub_1".into())]
        );
        let f = form(&c[1].2);
        for (k, v) in [
            ("end_behavior", "release"),
            ("proration_behavior", "none"),
            ("phases[0][items][0][price]", "price_t"),
            ("phases[0][items][0][quantity]", "3"),
            ("phases[0][start_date]", "1796556376"),
            ("phases[0][end_date]", "1799234776"),
            ("phases[0][proration_behavior]", "none"),
            ("phases[1][items][0][price]", "price_p"),
            ("phases[1][items][0][quantity]", "1"),
            ("phases[1][iterations]", "1"),
            ("phases[1][proration_behavior]", "none"),
        ] {
            assert!(has(&f, k, v), "missing {k}={v}");
        }
        for k in [
            "phases[0][metadata][user_id]",
            "phases[1][metadata][user_id]",
        ] {
            assert!(has(&f, k, "u-1"), "missing {k}");
        }
        assert!(has(&f, "phases[1][metadata][t6_nudge]", "x"));
        assert_eq!(f.len(), 15);
        assert!(!f.iter().any(|(k, _)| k.contains("duration")));
        assert!(c[1].1.get("idempotency-key").is_none());
    }

    #[test]
    fn schedule_id_reads_plain_or_expanded() {
        assert_eq!(
            schedule_id(&serde_json::json!({"schedule": "sub_sched_1"})),
            Some("sub_sched_1")
        );
        assert_eq!(
            schedule_id(&serde_json::json!({"schedule": {"id": "sub_sched_2"}})),
            Some("sub_sched_2")
        );
        assert_eq!(schedule_id(&serde_json::json!({"schedule": null})), None);
    }

    const PM_VISA: &str = r#"{"id":"pm_1","card":{"brand":"visa","last4":"4242"}}"#;

    #[tokio::test]
    async fn card_on_file_prefers_subscription_default() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) =
            mock_routes(vec![("/v1/payment_methods/pm_1".into(), PM_VISA.into())]).await;
        setup(&base);
        let sub = serde_json::json!({"customer":"cus_1","default_payment_method":"pm_1"});
        let card = card_on_file(&sub).await.unwrap().unwrap();
        let expanded = serde_json::json!({"default_payment_method":
            {"id":"pm_2","card":{"brand":"mastercard","last4":"4444"}}});
        let card2 = card_on_file(&expanded).await.unwrap().unwrap();
        teardown();
        assert_eq!((card.brand.as_str(), card.last4.as_str()), ("visa", "4242"));
        assert_eq!(card2.last4, "4444");
        let c = cap.lock().unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, "GET /v1/payment_methods/pm_1");
    }

    #[tokio::test]
    async fn card_on_file_falls_back_to_customer() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock_routes(vec![
            (
                "/v1/customers/cus_1".into(),
                r#"{"invoice_settings":{"default_payment_method":"pm_1"}}"#.into(),
            ),
            ("/v1/payment_methods/pm_1".into(), PM_VISA.into()),
        ])
        .await;
        setup(&base);
        let sub = serde_json::json!({"customer":"cus_1","default_payment_method":null});
        let card = card_on_file(&sub).await;
        teardown();
        assert_eq!(card.unwrap().unwrap().last4, "4242");
        let c = cap.lock().unwrap();
        assert_eq!(c[0].0, "GET /v1/customers/cus_1");
        assert_eq!(c[1].0, "GET /v1/payment_methods/pm_1");
    }

    #[tokio::test]
    async fn card_on_file_none_when_absent() {
        let _g = EnvLockGuard(env_lock());
        let (base, _) = mock_routes(vec![(
            "/v1/customers/cus_1".into(),
            r#"{"invoice_settings":{"default_payment_method":null}}"#.into(),
        )])
        .await;
        setup(&base);
        let with_customer = card_on_file(&serde_json::json!({"customer":"cus_1"})).await;
        let bare = card_on_file(&serde_json::json!({})).await;
        teardown();
        assert!(with_customer.unwrap().is_none());
        assert!(bare.unwrap().is_none());
    }

    #[tokio::test]
    async fn set_cancel_at_period_end_posts_flag() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock(200, r#"{"id":"sub_1"}"#).await;
        setup(&base);
        set_cancel_at_period_end("sub_1", true).await.unwrap();
        teardown();
        let c = cap.lock().unwrap();
        assert_eq!(c[0].0, "/v1/subscriptions/sub_1");
        assert!(has(&form(&c[0].2), "cancel_at_period_end", "true"));
    }

    #[tokio::test]
    async fn http_error_maps_to_502_and_missing_key_to_503() {
        let _g = EnvLockGuard(env_lock());
        let (base, _) = mock(402, r#"{"error":{}}"#).await;
        setup(&base);
        let e = get_subscription("sub_1").await.unwrap_err();
        assert!(matches!(e, StripeError::Http(402)));
        assert_eq!(axum::http::StatusCode::from(e), 502);
        std::env::remove_var("STRIPE_SECRET_KEY");
        let e = get_subscription("sub_1").await.unwrap_err();
        teardown();
        assert!(matches!(e, StripeError::NotConfigured));
        assert_eq!(axum::http::StatusCode::from(e), 503);
    }

    #[tokio::test]
    async fn subscription_for_payment_follows_invoice() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock_routes(vec![
            (
                "/v1/invoice_payments".into(),
                r#"{"data":[{"invoice":"in_1"}]}"#.into(),
            ),
            (
                "/v1/invoices/in_1".into(),
                r#"{"billing_reason":"subscription_cycle","parent":{"subscription_details":{"subscription":"sub_9"}}}"#.into(),
            ),
            (
                "/v1/invoices/in_2".into(),
                r#"{"subscription":"sub_8"}"#.into(),
            ),
        ])
        .await;
        setup(&base);
        let via_pi = subscription_for_payment(&serde_json::json!({"payment_intent": "pi_1"})).await;
        let via_invoice = subscription_for_payment(&serde_json::json!({"invoice": "in_2"})).await;
        let none = subscription_for_payment(&serde_json::json!({"id": "ch_1"})).await;
        teardown();
        let via_pi = via_pi.unwrap().unwrap();
        assert_eq!(via_pi.subscription_id, "sub_9");
        assert_eq!(via_pi.billing_reason.as_deref(), Some("subscription_cycle"));
        let via_invoice = via_invoice.unwrap().unwrap();
        assert_eq!(via_invoice.subscription_id, "sub_8");
        assert_eq!(via_invoice.billing_reason, None);
        assert!(none.unwrap().is_none());
        let c = cap.lock().unwrap();
        assert_eq!(
            c[0].0,
            "GET /v1/invoice_payments?payment%5Btype%5D=payment_intent&payment%5Bpayment_intent%5D=pi_1"
        );
        assert_eq!(c[0].1["stripe-version"], API_VERSION);
        assert_eq!(c.len(), 3);
    }

    #[tokio::test]
    async fn get_subscription_with_invoice_expands_latest_invoice() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock_routes(vec![(
            "/v1/subscriptions/sub_1".into(),
            r#"{"id":"sub_1","latest_invoice":{"hosted_invoice_url":"https://pay"}}"#.into(),
        )])
        .await;
        setup(&base);
        let v = get_subscription_with_invoice("sub_1").await;
        teardown();
        assert_eq!(
            v.unwrap()["latest_invoice"]["hosted_invoice_url"],
            "https://pay"
        );
        let c = cap.lock().unwrap();
        assert_eq!(
            c[0].0,
            "GET /v1/subscriptions/sub_1?expand%5B%5D=latest_invoice"
        );
        assert_eq!(c[0].1["stripe-version"], API_VERSION);
    }

    #[tokio::test]
    async fn list_all_paginates_with_starting_after_and_caps() {
        let _g = EnvLockGuard(env_lock());
        let (base, cap) = mock_routes(vec![(
            "/v1/things".into(),
            r#"{"has_more":true,"data":[{"id":"x1"},{"id":"x2"}]}"#.into(),
        )])
        .await;
        setup(&base);
        let all = list_all("/v1/things", &[("status", "all".into())], 3).await;
        teardown();
        assert_eq!(all.unwrap().len(), 6);
        let c = cap.lock().unwrap();
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].0, "GET /v1/things?status=all&limit=100");
        assert_eq!(
            c[1].0,
            "GET /v1/things?status=all&limit=100&starting_after=x2"
        );
    }

    #[test]
    fn parse_subscription_reads_item_period_end() {
        let v = serde_json::json!({
            "id": "sub_1", "customer": "cus_1", "status": "active",
            "cancel_at_period_end": false, "ended_at": null, "cancel_at": null,
            "metadata": {"user_id": "7b0e1c1e-0000-4000-8000-000000000001"},
            "items": {"data": [{"id": "si_1", "quantity": 4, "current_period_end": 1800000000,
                "price": {"id": "price_1", "product": "prod_1"}}]}
        });
        let s = parse_subscription(&v).unwrap();
        assert_eq!(s.provider, "stripe");
        assert_eq!(s.subscription_id, "sub_1");
        assert_eq!(s.customer_id.as_deref(), Some("cus_1"));
        assert_eq!(s.price_id.as_deref(), Some("price_1"));
        assert_eq!(s.product_id.as_deref(), Some("prod_1"));
        assert_eq!(s.seat_count, Some(4));
        assert_eq!(s.status, "active");
        assert!(!s.cancelled);
        assert_eq!(s.renews_at.unwrap().timestamp(), 1800000000);
        assert!(s.ends_at.is_none());
        assert!(subscription_user_id(&v).is_some());

        let mut c = v.clone();
        c["cancel_at_period_end"] = true.into();
        c["cancel_at"] = 1800000000.into();
        let s = parse_subscription(&c).unwrap();
        assert!(s.cancelled);
        assert!(s.renews_at.is_none());
        assert_eq!(s.ends_at.unwrap().timestamp(), 1800000000);

        let mut t = v.clone();
        t["items"]["data"][0]
            .as_object_mut()
            .unwrap()
            .remove("current_period_end");
        t["current_period_end"] = 1700000000.into();
        assert_eq!(
            parse_subscription(&t)
                .unwrap()
                .renews_at
                .unwrap()
                .timestamp(),
            1700000000
        );
    }

    #[test]
    fn error_message_is_sanitized_and_capped() {
        let long = format!("No such customer\n\u{1b}[31m{}", "x".repeat(300));
        let m = error_message(&serde_json::json!({"error": {"message": long}}));
        assert!(m.starts_with("No such customer[31m"));
        assert_eq!(m.chars().count(), 200);
        assert_eq!(error_message(&serde_json::json!({"error": {}})), "");
    }

    pub fn fresh_secret() -> String {
        format!("whsec_{}", hex::encode(crate::random::os_bytes::<24>()))
    }

    #[test]
    fn verify_signature_accepts_valid_rejects_tampered_and_stale() {
        let body = br#"{"a":1}"#;
        let sign = |t: i64, secret: &str| {
            let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
            m.update(format!("{t}.").as_bytes());
            m.update(body);
            hex::encode(m.finalize().into_bytes())
        };
        let (secret, other) = (fresh_secret(), fresh_secret());
        let t = 1_000_000;
        let hdr = format!("t={t},v1=deadbeef,v1={}", sign(t, &secret));
        assert!(verify_signature(body, &hdr, &secret, t));
        assert!(verify_signature(body, &hdr, &secret, t + 300));
        assert!(!verify_signature(body, &hdr, &secret, t + 301));
        assert!(!verify_signature(body, &hdr, &other, t));
        assert!(!verify_signature(b"{\"a\":2}", &hdr, &secret, t));
        assert!(!verify_signature(body, "garbage", &secret, t));
    }
}
