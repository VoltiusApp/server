#!/usr/bin/env bash
[[ "$(cat ~/.stripe-test/sk_test)" == sk_test_* ]] || { echo "refusing: not a sandbox key" >&2; exit 1; }
# DESTRUCTIVE in the sandbox: swaps the sub to Teams and back
# usage: upgrade-spike.sh <sub_id> <teams_monthly_price> [qty]
set -u
SUB=$1; PRICE=$2; QTY=${3:-3}
K=$(cat ~/.stripe-test/sk_test)
call(){ out=$1; shift; curl -s -u "$K:" -H "Stripe-Version: 2025-03-31.basil" "$@" > "$out"; echo "$out: $(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get("error") or "ok")' "$out")"; }
S=$(curl -s -u "$K:" -H "Stripe-Version: 2025-03-31.basil" https://api.stripe.com/v1/subscriptions/$SUB)
echo "$S" > /tmp/spike-sub-before.json
CUS=$(echo "$S" | python3 -c 'import json,sys;print(json.load(sys.stdin)["customer"])')
ITEM=$(echo "$S" | python3 -c 'import json,sys;print(json.load(sys.stdin)["items"]["data"][0]["id"])')
OLD=$(echo "$S" | python3 -c 'import json,sys;print(json.load(sys.stdin)["items"]["data"][0]["price"]["id"])')
curl -s -u "$K:" -H "Stripe-Version: 2025-03-31.basil" https://api.stripe.com/v1/customers/$CUS > /tmp/spike-customer.json
PD=$(date +%s)
echo "(a)(c)(e) preview"
call /tmp/spike-preview.json https://api.stripe.com/v1/invoices/create_preview -d customer=$CUS -d subscription=$SUB -d "subscription_details[items][0][id]=$ITEM" -d "subscription_details[items][0][price]=$PRICE" -d "subscription_details[items][0][quantity]=$QTY" -d "subscription_details[proration_date]=$PD" -d "subscription_details[proration_behavior]=always_invoice"
echo "(b)(c)(d) swap pending_if_incomplete"
call /tmp/spike-swap.json https://api.stripe.com/v1/subscriptions/$SUB -d "items[0][id]=$ITEM" -d "items[0][price]=$PRICE" -d "items[0][quantity]=$QTY" -d proration_date=$PD -d proration_behavior=always_invoice -d payment_behavior=pending_if_incomplete
echo "swap back"
call /tmp/spike-swapback.json https://api.stripe.com/v1/subscriptions/$SUB -d "items[0][id]=$ITEM" -d "items[0][price]=$OLD" -d "items[0][quantity]=1" -d proration_behavior=none
