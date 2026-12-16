# Relay policy plugin

`pq-policy` (`rust/src/bin/pq-policy.rs`) applies the relay rules of wire §11 (R1–R9) as a
write-policy plugin. strfry and wok speak the same plugin protocol: one JSON request per line
on stdin, one verdict per line on stdout, one request at a time from the relay's single writer
thread. So one binary serves both.

```text
pq-policy [--state FILE] [--kind N] [--require-known-state] [--reject-unsupported]
          [--hot-algs ALG,...] [--sunset ALG=UNIX_TIME]...
```

`--hot-algs` lists the hot algorithms whose signatures the plugin verifies. The default is all
four; `schnorr-secp256k1` and `ml-dsa-44` are always included, so `--hot-algs ml-dsa-65` means
"not ML-DSA-87". Key-states with any of the four are accepted either way.

| Input | Verdict | Message |
| --- | --- | --- |
| key-state fails §9.1 | reject (R1) | `invalid: pq key-state: <code>` |
| key-state below the current state | reject (R2) | `blocked: pq key-state downgrade` |
| same `(epoch, seq)`, different digest | reject (R3) | `blocked: pq key-state fork` |
| newer key-state that drops a revocation | reject (R3) | `blocked: pq key-state drops a revocation` |
| accepted or duplicate key-state | accept (R4) | |
| daily event `invalid:*` | reject (R5) | `invalid: pq <code>` |
| daily event `unverified` | reject (R6) | `blocked: pq unverified` |
| `valid`, `valid_historical` | accept (R7) | |
| `need_state` | accept, or reject with `--require-known-state` (R8) | `blocked: pq key-state unknown to this relay` |
| `unsupported` (a `pqsig` by an algorithm outside `--hot-algs`) | accept, or reject with `--reject-unsupported` (R8) | `blocked: pq signature algorithm not supported by this relay` |
| `not_pq` | accept (R9) | |

- **Clock and receipt times:** `now` is the request's `receivedAt`, the relay's clock. For every
  valid key-state, the plugin records `receivedAt` as its receipt time in the tracker and in
  `--state` (`{"received_at": <u64>, "event": <event>}`), so earliest-claim conflict resolution
  and post-sunset bindings (§7.6, §10.3) work across restarts without an OpenTimestamps oracle.
  For daily events, a write-policy plugin cannot cleanly record historical receipt times across
  restarts without duplicating the relay's entire event-id index (and relays deduplicate already-
  stored events before calling the plugin), so daily events use only the current request's
  `receivedAt`. As a result, a revoked key's newly submitted event without an OTS anchor is
  `unverified` and rejected (R6), while events the relay already accepted before revocation stay
  stored.
- **State across restarts:** without `--state`, a restart forgets every identity and its
  home-copy receipt times. With it, the plugin appends each §9.1-valid key-state together with
  its `received_at` and replays the file on start.
- **Logs:** one line per key-state and per attributed event, on stderr, which both relays put
  in their own logs.

The relay still applies its own checks before and after the plugin. A copy it already stores is
answered as a duplicate without asking the plugin, and NIP-01 replaceable semantics keep one
key-state per `(pubkey, kind)`.

## Size floor (R10)

A key-state is about 42 KB, almost all of it the SLH-DSA `rootsig`. With 30 ML-DSA-44 hot keys
it is 96 KB, and with 512 (the limit) 958 KB. A relay claiming support MUST accept events of at
least 1 MiB (wire R10). That is a relay requirement, not a size cap: a state with hundreds of
ML-DSA-65 or -87 keys is valid and can reach 1.83 MB (measured in
[`bench/RESULTS.md`](../bench/RESULTS.md)).

| Relay | Default max event | Default max WebSocket message | Setting used here |
| --- | --- | --- | --- |
| strfry `4cd3cf6` | 65,536 | 131,072 | 1,048,576 and 2,097,152 (`strfry/strfry.conf`) |
| wok `43129c3` | 1,048,576 | 2,097,152 | defaults |

## wok

```sh
cargo build --release -p wok-cli            # in the wok checkout
cat > wok.toml <<EOF
[relay]
bind = "127.0.0.1"
port = 7778
write_policy_plugin = "/abs/path/to/rust/target/release/pq-policy --state /abs/path/policy.jsonl"
EOF
wok relay -c wok.toml
```

`demo/run.sh` does this for you in a temporary directory.

## strfry (Docker)

`strfry/Dockerfile` builds strfry at the pinned upstream commit, with the plugin as a static
musl binary. `strfry/strfry.conf` is upstream's file with six changes, listed in its header.

```sh
docker build -f relay/strfry/Dockerfile -t nostr-pq-strfry .     # from the repo root
docker run --rm -p 127.0.0.1:7779:7777 nostr-pq-strfry
RELAY=ws://127.0.0.1:7779 demo/run.sh
```

The policy state lives in `/app/state` in the container. Mount a volume there to keep it.

**`#Q` tag indexing and `requireAuthorOrTag`.** Both strfry (`4cd3cf6`) and wok (`43129c3`)
index the single-letter `Q` tag by default, so `{"#Q": [pq_id]}` and
`{"kinds": [10203], "#Q": [pq_id]}` return the identity's events and key-states across all
devices and hosting keys (confirmed in `demo/run.sh`). However, strfry's optional
`relay.filterValidation.requireAuthorOrTag` (off by default and in `strfry.conf`) hard-codes
`authors`, `#p` and `#e` only: when `filterValidation.enabled = true` and
`requireAuthorOrTag = true`, strfry rejects both `{"#Q": [pq_id]}` and
`{"kinds": [10203], "#Q": [pq_id]}` with `CLOSED: ERROR: bad req: filter validation failed:
filter must have exactly one author, p tag, or e tag`. Operators enabling `filterValidation`
for nostr-pq must leave `requireAuthorOrTag = false`.

**Local relays only.** Kind 10203 collides with a different format (PR #2434) on the live
network. Bind to `127.0.0.1`, and pass `--kind` to both `naq` and `pq-policy` to try another
kind.
