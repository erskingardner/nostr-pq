#!/usr/bin/env python3
"""Generate is_off_secp256k1 cases with a direct Euler-criterion evaluation (no EC library)."""
import hashlib, json, os
P = 2**256 - 2**32 - 977

def is_off(b: bytes) -> bool:
    x = int.from_bytes(b, "big")
    return x >= P or pow((x**3 + 7) % P, (P - 1) // 2, P) == P - 1

edge = [0, 1, 2, 7, P - 2, P - 1, P, P + 1, 2**256 - 1]
cases = [x.to_bytes(32, "big") for x in edge]
cases += [hashlib.sha256(b"nostr-pq-kat/offcurve/%d" % i).digest() for i in range(200)]
out = [{"x": c.hex(), "off_curve": is_off(c)} for c in cases]
json.dump(out, open(os.path.join(os.path.dirname(__file__), "data", "offcurve.json"), "w"), indent=1)
print(sum(o["off_curve"] for o in out), "off-curve of", len(out))
