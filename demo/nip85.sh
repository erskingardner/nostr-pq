#!/bin/sh
# Standalone NIP-85 (kind: 30382) PQ aggregation demo against a real local relay.
#
#   demo/nip85.sh                            start wok on 127.0.0.1:7780, run, stop
#   RELAY=ws://127.0.0.1:7779 demo/nip85.sh  use a relay you started (e.g. strfry)
#
# Demonstrates that a tiny standalone service reading from an unmodified NIP-01 relay
# can aggregate PQ identities' followers (deduplicated across keys/devices), post counts
# (dropping revoked/unverified keys), replaceable events, and compact cold-start state
# summaries as standard NIP-85 kind: 30382 Trusted Assertions.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
KIND=${KIND:-10203}
work=$(mktemp -d "${TMPDIR:-/tmp}/nostr-pq-nip85.XXXXXX")
echo "work dir: $work"

(cd "$root/rust" && cargo build -q --release --bin naq --bin pq-policy --bin pq-nip85)
bin="$root/rust/target/release"
naq() { "$bin/naq" "$@" --kind "$KIND"; }
command -v nak >/dev/null || { echo "needs nak on PATH"; exit 1; }

start_wok() {
  WOK=${WOK:-$(command -v wok || echo "$root/../wok/target/release/wok")}
  [ -x "$WOK" ] || { echo "no wok binary; set WOK=/path/to/wok or RELAY=ws://..."; exit 1; }
  cat >"$work/wok.toml" <<EOF
[relay]
bind = "127.0.0.1"
port = 7780
write_policy_plugin = "$bin/pq-policy --kind $KIND --state $work/policy-state.jsonl"
[database]
path = "$work/wok-db"
EOF
  "$WOK" relay -c "$work/wok.toml" >>"$work/wok.log" 2>&1 &
  wok_pid=$!
  for _ in $(seq 50); do nc -z 127.0.0.1 7780 2>/dev/null && return; sleep 0.2; done
  echo "wok didn't start; see $work/wok.log"; exit 1
}
if [ -z "${RELAY:-}" ]; then
  RELAY=ws://127.0.0.1:7780
  start_wok
  trap 'kill $wok_pid 2>/dev/null' EXIT
fi
echo "relay: $RELAY"

fails=0
pub() { nak event "$RELAY" <"$1" >/dev/null 2>&1; }
field() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))$2)" "$1"; }
check_tag() {
  step=$1; file=$2; want=$3
  got=$(python3 -c '
import json, sys
ev = json.load(open(sys.argv[1]))
name, *rest = sys.argv[2].split("=")
val = "=".join(rest)
matches = [t for t in ev["tags"] if t[0] == name]
print(",".join(":".join(t[1:]) for t in matches))
' "$file" "$want")
  expect="${want#*=}"
  case "$got" in
    *"$expect"*) mark=pass ;;
    *) mark=FAIL; fails=$((fails + 1)) ;;
  esac
  printf '%-4s  %-52s %s\n' "$mark" "$step" "$got"
}

cd "$work"
echo
echo "== 1. Alice (PQ: npub + phone + PQ laptop), Bob (PQ), Carol (legacy) publish to the relay"
nak key generate </dev/null >alice.sec
alice_npub=$(nak key public <alice.sec)
naq genesis --signer a-signer.json --backup a-backup.json --home-secret "$(cat alice.sec)" --kem --chain-len 3 >a-ks0.json
pub a-ks0.json
alice_pq=$(field a-backup.json "['pq_id']")

naq device --out a-phone.json >/dev/null
naq device --out a-laptop.json --ml-dsa >/dev/null
naq authorize --signer a-signer.json --device a-phone.json >a-ks1.json
pub a-ks1.json
naq authorize --signer a-signer.json --device a-laptop.json --key ml-dsa >a-ks2.json
pub a-ks2.json

# Phone posts a note and a profile, then is stolen & revoked; laptop posts a PQ note and profile.
now=$(date +%s)
naq note --device a-phone.json --created-at $((now - 20)) --content "note from phone before theft" >a-n-phone.json
pub a-n-phone.json
naq note --device a-phone.json --event-kind 0 --created-at $((now - 15)) --content '{"name":"Alice (phone)"}' >a-p0-phone.json
pub a-p0-phone.json
naq revoke --signer a-signer.json --device a-phone.json >a-ks3.json
pub a-ks3.json

naq rotate --signer a-signer.json --backup a-backup.json --new-home >a-ks4.json
pub a-ks4.json
alice_home1=$(field a-ks4.json "['pubkey']")

naq note --device a-laptop.json --key ml-dsa --content "gm, post-quantum" >a-n-laptop.json
pub a-n-laptop.json
naq note --device a-laptop.json --key ml-dsa --event-kind 0 --content '{"name":"Alice (PQ)"}' >a-p0-laptop.json
pub a-p0-laptop.json

# Bob (PQ) follows Alice's old npub, new home, AND pq_id (5th element) -> must count once.
nak key generate </dev/null >bob.sec
naq genesis --signer b-signer.json --backup b-backup.json --home-secret "$(cat bob.sec)" --chain-len 2 >b-ks0.json
pub b-ks0.json
nak event -k 3 --sec "$(cat bob.sec)" \
  -t "p=$alice_npub" \
  -t "p=$alice_home1" \
  -t "p=$alice_npub;;;$alice_pq" </dev/null >b-k3.json
pub b-k3.json

# Carol (legacy, non-PQ) follows Alice's old npub -> resolves via persistent binding even after home moved!
nak key generate </dev/null >carol.sec
nak event -k 3 --sec "$(cat carol.sec)" -t "p=$alice_npub" </dev/null >c-k3.json
pub c-k3.json

echo
echo "== 2. Standalone pq-nip85 service reads from the relay and publishes kind: 30382 assertions"
nak key generate </dev/null >svc.sec
svc_pub=$(nak key public <svc.sec)
nak req -k "$KIND" -k 0 -k 1 -k 3 "$RELAY" 2>/dev/null \
  | "$bin/pq-nip85" --service-secret "$(cat svc.sec)" --kind "$KIND" --duplicate-home >assertions.jsonl

while IFS= read -r line; do
  [ -n "$line" ] || continue
  echo "$line" | nak event "$RELAY" >/dev/null 2>&1
done <assertions.jsonl

echo
echo "== 3. Client queries NIP-85 kind: 30382 by pq_id (and legacy duplicate by current home)"
nak req -k 30382 -a "$svc_pub" -d "$alice_pq" "$RELAY" 2>/dev/null | head -n 1 >ta-pq.json
nak req -k 30382 -a "$svc_pub" -d "$alice_home1" "$RELAY" 2>/dev/null | head -n 1 >ta-home.json

ta_bytes=$(wc -c <ta-pq.json | tr -d ' ')
ks_bytes=$(wc -c <a-ks4.json | tr -d ' ')
echo "assertion size: ${ta_bytes} B (vs key-state: ${ks_bytes} B)"

check_tag "d tag is Alice's pq_id" ta-pq.json "d=$alice_pq"
check_tag "followers=2 (Bob deduped + Carol via old npub)" ta-pq.json "followers=2"
check_tag "rank=100" ta-pq.json "rank=100"
check_tag "post_cnt=1 (revoked phone note excluded)" ta-pq.json "post_cnt=1"
check_tag "pq_state points to epoch 1 seq 4 + new home" ta-pq.json "pq_state=1:4:$alice_home1"
check_tag "pq_replaceable kind:0 points to PQ laptop profile" ta-pq.json "pq_replaceable=0:$(field a-p0-laptop.json "['id']")"
check_tag "legacy duplicate d tag is Alice's current home" ta-home.json "d=$alice_home1"
check_tag "legacy duplicate carries same followers=2" ta-home.json "followers=2"

echo
if [ "$fails" -eq 0 ]; then
  echo "nip85 demo: all checks passed"
else
  echo "nip85 demo: $fails check(s) FAILED"
  exit 1
fi
