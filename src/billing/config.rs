//! Stripe billing configuration.

use crate::settings::{self, Setting};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Pro,
    Teams,
    Business,
}

impl Plan {
    pub fn as_tier(&self) -> &'static str {
        match self {
            Plan::Pro => "pro",
            Plan::Teams => "teams",
            Plan::Business => "business",
        }
    }

    pub fn parse(s: &str) -> Option<Plan> {
        match s {
            "pro" => Some(Plan::Pro),
            "teams" => Some(Plan::Teams),
            "business" => Some(Plan::Business),
            _ => None,
        }
    }

    pub fn per_seat(&self) -> bool {
        !matches!(self, Plan::Pro)
    }
}

const PLANS: [Plan; 3] = [Plan::Pro, Plan::Teams, Plan::Business];

fn nonblank(setting: Setting) -> Option<String> {
    settings::get(setting)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn price_setting(plan: Plan, yearly: bool) -> Setting {
    match (plan, yearly) {
        (Plan::Pro, false) => Setting::BillingPriceProMonthly,
        (Plan::Pro, true) => Setting::BillingPriceProYearly,
        (Plan::Teams, false) => Setting::BillingPriceTeamsMonthly,
        (Plan::Teams, true) => Setting::BillingPriceTeamsYearly,
        (Plan::Business, false) => Setting::BillingPriceBusinessMonthly,
        (Plan::Business, true) => Setting::BillingPriceBusinessYearly,
    }
}

fn product_setting(plan: Plan) -> Setting {
    match plan {
        Plan::Pro => Setting::BillingProductPro,
        Plan::Teams => Setting::BillingProductTeams,
        Plan::Business => Setting::BillingProductBusiness,
    }
}

pub fn price_id_for(plan: Plan, yearly: bool) -> Option<String> {
    nonblank(price_setting(plan, yearly))
}

pub fn tier_for(price_id: Option<&str>, product_id: Option<&str>) -> Option<&'static str> {
    if let Some(price) = price_id.map(str::trim).filter(|p| !p.is_empty()) {
        for plan in PLANS {
            for yearly in [false, true] {
                if price_id_for(plan, yearly).as_deref() == Some(price) {
                    return Some(plan.as_tier());
                }
            }
        }
    }
    let product = product_id.map(str::trim).filter(|p| !p.is_empty())?;
    PLANS.into_iter().find_map(|plan| {
        let list = nonblank(product_setting(plan))?;
        list.split(',')
            .any(|p| p.trim() == product)
            .then(|| plan.as_tier())
    })
}

pub fn stripe_secret_key() -> Option<String> {
    nonblank(Setting::StripeSecretKey)
}

pub fn stripe_webhook_secret() -> Option<String> {
    nonblank(Setting::StripeWebhookSecret)
}

pub fn startup_misconfiguration() -> Option<&'static str> {
    (nonblank(Setting::LemonsqueezyApiKey).is_some() && stripe_secret_key().is_none()).then_some(
        "LEMONSQUEEZY_API_KEY is set but STRIPE_SECRET_KEY is not: refusing to start as self-hosted",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::env_lock;

    const VARS: [&str; 12] = [
        "BILLING_PRICE_PRO_MONTHLY",
        "BILLING_PRICE_PRO_YEARLY",
        "BILLING_PRICE_TEAMS_MONTHLY",
        "BILLING_PRICE_TEAMS_YEARLY",
        "BILLING_PRICE_BUSINESS_MONTHLY",
        "BILLING_PRICE_BUSINESS_YEARLY",
        "BILLING_PRODUCT_PRO",
        "BILLING_PRODUCT_TEAMS",
        "BILLING_PRODUCT_BUSINESS",
        "STRIPE_SECRET_KEY",
        "LEMONSQUEEZY_API_KEY",
        "STRIPE_WEBHOOK_SECRET",
    ];

    fn clear() {
        for v in VARS {
            std::env::remove_var(v);
        }
    }

    #[test]
    fn tier_for_matches_configured_prices() {
        let _g = env_lock();
        clear();
        std::env::set_var("BILLING_PRICE_TEAMS_YEARLY", "price_ty");
        assert_eq!(tier_for(Some("price_ty"), None), Some("teams"));
        clear();
    }

    #[test]
    fn tier_for_falls_back_to_product_list() {
        let _g = env_lock();
        clear();
        std::env::set_var("BILLING_PRODUCT_PRO", "prod_a, prod_b");
        assert_eq!(tier_for(Some("price_unknown"), Some("prod_b")), Some("pro"));
        clear();
    }

    #[test]
    fn tier_for_unknown_is_none() {
        let _g = env_lock();
        clear();
        std::env::set_var("BILLING_PRICE_PRO_MONTHLY", "price_pm");
        std::env::set_var("BILLING_PRODUCT_PRO", "prod_a");
        assert_eq!(tier_for(Some("price_x"), Some("prod_x")), None);
        assert_eq!(tier_for(None, None), None);
        clear();
    }

    #[test]
    fn price_id_for_empty_env_is_none() {
        let _g = env_lock();
        clear();
        assert_eq!(price_id_for(Plan::Pro, false), None);
        std::env::set_var("BILLING_PRICE_PRO_MONTHLY", "  ");
        assert_eq!(price_id_for(Plan::Pro, false), None);
        clear();
    }

    #[test]
    fn startup_refuses_ls_key_without_stripe_key() {
        let _g = env_lock();
        clear();
        assert!(startup_misconfiguration().is_none());
        std::env::set_var("LEMONSQUEEZY_API_KEY", "ls");
        assert!(startup_misconfiguration().is_some());
        std::env::set_var("STRIPE_SECRET_KEY", "sk");
        assert!(startup_misconfiguration().is_none());
        clear();
    }

    #[test]
    fn plan_parse_and_seats() {
        assert_eq!(Plan::parse("teams"), Some(Plan::Teams));
        assert_eq!(Plan::parse("free"), None);
        assert!(!Plan::Pro.per_seat());
        assert!(Plan::Business.per_seat());
    }

    #[test]
    fn self_hosted_follows_stripe_key() {
        let _g = env_lock();
        clear();
        assert!(crate::self_host::self_hosted_from_env());
        std::env::set_var("STRIPE_SECRET_KEY", "sk");
        assert!(!crate::self_host::self_hosted_from_env());
        clear();
        drop(_g);
        let _h = crate::test_support::BillingMode::hosted();
        assert!(!crate::self_host::is_self_hosted());
        assert!(stripe_secret_key().is_some());
    }
}
