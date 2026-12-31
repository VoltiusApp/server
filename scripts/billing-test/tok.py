import base64, hashlib, hmac, json, sys, time
def b(x): return base64.urlsafe_b64encode(x).rstrip(b"=")
uid, tier = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "free")
now = int(time.time())
c = {"sub": uid, "iat": now, "exp": now + 3600, "kind": "access", "tier": tier, "trial_ends_at": None,
     "trial_used": False, "is_admin": False, "is_banned": False, "email_verified": True, "ver": 0, "billing_tier": tier}
h = b(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + b"." + b(json.dumps(c).encode())
print((h + b"." + b(hmac.new(b"t10-jwt-secret-not-prod", h, hashlib.sha256).digest())).decode())
