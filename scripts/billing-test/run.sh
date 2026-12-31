# usage: run.sh start|stop
# Stripe sandbox stack for the billing release gate. Needs the test key in ~/.stripe-test/sk_test and the stripe CLI in ~/.stripe-test/stripe. Never use live keys.
set -e
export PATH="$HOME/.cargo/bin:$PATH"
D=~/.stripe-test
W=~/fourretout/voltius-dev/wt-stripe
if [ "$1" = stop ]; then
  pkill -f "$D/stripe listen" || true
  pkill -f "wt-stripe/target/debug/voltius" || true
  exit 0
fi
K=$(cat $D/sk_test)
WHSEC=$($D/stripe listen --api-key "$K" --print-secret 2>/dev/null)
cat > $D/env <<ENV
STRIPE_SECRET_KEY=$K
STRIPE_WEBHOOK_SECRET=$WHSEC
DATABASE_URL=postgres://voltius:voltius@127.0.0.1:55432/voltius_t10
JWT_SECRET=t10-jwt-secret-not-prod
PORT=18099
RUST_LOG=info
BILLING_PRICE_PRO_MONTHLY=price_1UjSr5EhMj99zb8wp0j4y2FT
BILLING_PRICE_PRO_YEARLY=price_1UjSr5EhMj99zb8w6NZlYkDy
BILLING_PRICE_TEAMS_MONTHLY=price_1UjSr6EhMj99zb8w4ophOHqy
BILLING_PRICE_TEAMS_YEARLY=price_1UjSr5EhMj99zb8wmxnZXrI4
BILLING_PRICE_BUSINESS_MONTHLY=price_1UjSr7EhMj99zb8wEXw9hNl4
BILLING_PRICE_BUSINESS_YEARLY=price_1UjSrAEhMj99zb8wUjPgkZ1Y
BILLING_PRODUCT_PRO=ls-993532-d165f1fa-3cb9-4d44-a918-82509d57710d,ls-993534-e5f587b8-57b9-44d9-9e4b-6b8c24b071cf
BILLING_PRODUCT_TEAMS=ls-1357583-d333ad70-1ea4-4c05-90e5-e58f7cd23413,ls-1357592-6d174c37-f07d-4307-aac5-d84ffdda13ce
BILLING_PRODUCT_BUSINESS=ls-1357596-634ec004-f7dc-4cd3-bcc7-ddf3e5ea7214,ls-1357639-ad079470-cee5-40cc-a753-47ee7da018ee
BILLING_RETURN_URL=https://example.invalid/account
ENV
chmod 600 $D/env
BIN=$(ls $W/target/debug/voltius* | grep -vE '\.d$' | head -1)
echo "bin=$BIN"
( set -a; . $D/env; set +a; cd $W; nohup "$BIN" > /tmp/t10-server.log 2>&1 & )
nohup $D/stripe listen --api-key "$K" --events checkout.session.completed,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted,charge.refunded,charge.dispute.closed --forward-to localhost:18099/v1/webhooks/stripe > /tmp/t10-listen.log 2>&1 &
sleep 8
tail -5 /tmp/t10-server.log; tail -3 /tmp/t10-listen.log
