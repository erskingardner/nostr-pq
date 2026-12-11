#!/usr/bin/env python3
"""Subset upstream known-answer tests down to the parameter sets this project uses.

Writes small JSON files into kat/data/ so both the Rust and TypeScript KAT runners
can check the third-party primitives we compose. Nothing here is ours: every value
comes from an upstream source recorded in kat/data/SOURCES.json.

Usage:
  kat/extract.py <ACVP-Server checkout> <bip340.csv> <bip39 vectors.json> \
                 <wycheproof hkdf_sha512_test.json> <draft-connolly-cfrg-xwing-kem-11.txt>
"""
import csv, json, re, sys, os

OUT = os.path.join(os.path.dirname(__file__), "data")


def acvp(root, name):
    with open(os.path.join(root, "gen-val/json-files", name, "internalProjection.json")) as f:
        return json.load(f)["testGroups"]


def keep(groups, pred, fields):
    out = []
    for g in groups:
        meta = {k: v for k, v in g.items() if k != "tests"}
        if not pred(meta):
            continue
        out.append({**meta, "tests": [{k: t[k] for k in fields if k in t} for t in g["tests"]]})
    return out


def write(name, obj):
    with open(os.path.join(OUT, name), "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")


def xwing_vectors(path):
    """Parse Appendix C of the X-Wing draft text (hex wrapped across lines and page breaks)."""
    text = open(path).read()
    start = text.rindex("Appendix C.  Test vectors")  # skip the table of contents
    end = text.index("Appendix D.  Example of use in X.509", start)
    body = text[text.index("\nseed ", start):end]
    # Drop page footers/headers.
    body = re.sub(r"\n[^\n]*\[Page \d+\]\n\f?\n?Internet-Draft[^\n]*\n", "\n", body)
    vectors, cur, field = [], {}, None
    for line in body.splitlines():
        m = re.match(r"^(seed|sk|pk|eseed|ct|ss)\s*([0-9a-f]*)\s*$", line)
        if m:
            field = m.group(1)
            if field == "seed" and cur:
                vectors.append(cur)
                cur = {}
            cur[field] = m.group(2)
            continue
        m = re.match(r"^\s+([0-9a-f]+)\s*$", line)
        if m and field:
            cur[field] += m.group(1)
    vectors.append(cur)
    for v in vectors:
        assert len(v["seed"]) == 64 and len(v["pk"]) == 2 * 1216 and len(v["ct"]) == 2 * 1120, v.keys()
        assert len(v["eseed"]) == 128 and len(v["ss"]) == 64
    return vectors


def main():
    acvp_root, bip340, bip39, hkdf, xwing = sys.argv[1:6]
    os.makedirs(OUT, exist_ok=True)

    is_slh = lambda m: m.get("parameterSet") == "SLH-DSA-SHA2-256s"
    write("slh-dsa-sha2-256s.json", {
        "keyGen": keep(acvp(acvp_root, "SLH-DSA-keyGen-FIPS205"), is_slh,
                       ["tcId", "skSeed", "skPrf", "pkSeed", "sk", "pk"]),
        # Only the "external / pure" interface: that is the FIPS 205 slh_sign with a context string.
        "sigGen": keep(acvp(acvp_root, "SLH-DSA-sigGen-FIPS205"),
                       lambda m: is_slh(m) and m["signatureInterface"] == "external" and m["preHash"] == "pure",
                       ["tcId", "sk", "pk", "additionalRandomness", "message", "context", "signature"]),
        "sigVer": keep(acvp(acvp_root, "SLH-DSA-sigVer-FIPS205"),
                       lambda m: is_slh(m) and m["signatureInterface"] == "external" and m["preHash"] == "pure",
                       ["tcId", "testPassed", "pk", "message", "context", "signature", "reason"]),
    })

    for level in ("44", "65", "87"):
        is_mldsa = lambda m, level=level: m.get("parameterSet") == "ML-DSA-" + level
        pure = lambda m, is_mldsa=is_mldsa: is_mldsa(m) and m["signatureInterface"] == "external" \
            and m["preHash"] == "pure" and not m.get("externalMu", False)
        write(f"ml-dsa-{level}.json", {
            "keyGen": keep(acvp(acvp_root, "ML-DSA-keyGen-FIPS204"), is_mldsa, ["tcId", "seed", "pk", "sk"]),
            "sigGen": keep(acvp(acvp_root, "ML-DSA-sigGen-FIPS204"), pure,
                           ["tcId", "message", "rnd", "pk", "sk", "context", "signature"]),
            "sigVer": keep(acvp(acvp_root, "ML-DSA-sigVer-FIPS204"), pure,
                           ["tcId", "testPassed", "pk", "message", "context", "signature", "reason"]),
        })

    is_kem = lambda m: m.get("parameterSet") == "ML-KEM-768"
    write("ml-kem-768.json", {
        "keyGen": keep(acvp(acvp_root, "ML-KEM-keyGen-FIPS203"), is_kem, ["tcId", "d", "z", "ek", "dk"]),
        "encapDecap": keep(acvp(acvp_root, "ML-KEM-encapDecap-FIPS203"),
                           lambda m: is_kem(m) and m["function"] in ("encapsulation", "decapsulation"),
                           ["tcId", "testPassed", "ek", "dk", "c", "k", "m", "reason"]),
    })

    with open(bip340) as f:
        rows = list(csv.DictReader(f))
    write("bip340.json", [
        {"index": int(r["index"]), "secret_key": r["secret key"].lower(), "public_key": r["public key"].lower(),
         "aux_rand": r["aux_rand"].lower(), "message": r["message"].lower(), "signature": r["signature"].lower(),
         "valid": r["verification result"] == "TRUE", "comment": r["comment"]}
        for r in rows])

    with open(bip39) as f:
        en = json.load(f)["english"]
    # Each row: [entropy, mnemonic, seed (passphrase "TREZOR"), xprv]
    write("bip39.json", {"passphrase": "TREZOR",
                         "vectors": [{"entropy": r[0], "mnemonic": r[1], "seed": r[2]} for r in en]})

    with open(hkdf) as f:
        h = json.load(f)
    write("hkdf-sha512.json", [t for g in h["testGroups"] for t in g["tests"]])

    write("x-wing.json", xwing_vectors(xwing))


if __name__ == "__main__":
    main()
