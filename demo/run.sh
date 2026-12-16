#!/bin/sh
# Local demo: an identity's life on a relay that runs the pq-policy plugin (wire §11).
#
#   demo/run.sh                          start wok on 127.0.0.1:7778 with the plugin, run, stop
#   RELAY=ws://127.0.0.1:7779 demo/run.sh   use a relay you started (e.g. the strfry container)
#
# Every step checks the relay's answer, so this is also an integration test. Needs nak
# (github.com/fiatjaf/nak) and python3. Uses generated keys only; never point RELAY at a
# public relay (kind 10203 collides with another format there).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
KIND=${KIND:-10203}
work=$(mktemp -d "${TMPDIR:-/tmp}/nostr-pq-demo.XXXXXX")
echo "work dir: $work"

(cd "$root/rust" && cargo build -q --release --bin naq --bin pq-policy)
bin="$root/rust/target/release"
naq() { "$bin/naq" "$@" --kind "$KIND"; }
command -v nak >/dev/null || { echo "needs nak on PATH"; exit 1; }

start_wok() {
  WOK=${WOK:-$(command -v wok || echo "$root/../wok/target/release/wok")}
  [ -x "$WOK" ] || { echo "no wok binary; set WOK=/path/to/wok or RELAY=ws://..."; exit 1; }
  cat >"$work/wok.toml" <<EOF
[relay]
bind = "127.0.0.1"
port = 7778
write_policy_plugin = "$bin/pq-policy --kind $KIND --state $work/policy-state.jsonl"
[database]
path = "$work/wok-db"
EOF
  "$WOK" relay -c "$work/wok.toml" >>"$work/wok.log" 2>&1 &
  wok_pid=$!
  for _ in $(seq 50); do nc -z 127.0.0.1 7778 2>/dev/null && return; sleep 0.2; done
  echo "wok didn't start; see $work/wok.log"; exit 1
}
if [ -z "${RELAY:-}" ]; then
  RELAY=ws://127.0.0.1:7778
  start_wok
  trap 'kill $wok_pid 2>/dev/null' EXIT
fi
echo "relay: $RELAY"

# publish STEP FILE EXPECT: EXPECT is "ok" or a substring of the rejection message.
fails=0
publish() {
  out=$(nak event "$RELAY" <"$2" 2>&1 >/dev/null | grep '^publishing' || true)
  case "$out" in
    *success*) got=ok ;;
    *failed:*) got=$(echo "$out" | sed 's/.*failed: msg: //') ;;
    *) got="?: $out" ;;
  esac
  case "$3:$got" in
    ok:ok) mark=pass ;;
    ok:*) mark=FAIL ;;
    *:ok) mark=FAIL ;;
    *) case "$got" in *"$3"*) mark=pass ;; *) mark=FAIL ;; esac ;;
  esac
  [ $mark = pass ] || fails=$((fails + 1))
  printf '%-4s  %-52s %s\n' "$mark" "$1" "$got"
}
field() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))$2)" "$1"; }
check_resolved() {
  step=$1; expect=$2; shift 2
  got=$(cat "$@" | naq resolve | python3 -c 'import json,sys; lines=[json.loads(l) for l in sys.stdin if l.strip()]; print(lines[0]["content"] if len(lines)==1 else f"count={len(lines)}")')
  case "$got" in *"$expect"*) mark=pass ;; *) mark=FAIL; fails=$((fails + 1)) ;; esac
  printf '%-4s  %-52s %s\n' "$mark" "$step" "$got"
}
check_req() {
  step=$1; expect_id=$2; shift 2
  ids=$(nak req "$@" "$RELAY" 2>/dev/null | python3 -c 'import json,sys; print("\n".join(json.loads(l)["id"] for l in sys.stdin if l.strip()))')
  case "$ids" in
    *"$expect_id"*) mark=pass; got="found ${expect_id%"${expect_id#????????????????}"}…" ;;
    *) mark=FAIL; fails=$((fails + 1)); got="missing ${expect_id%"${expect_id#????????????????}"}…" ;;
  esac
  printf '%-4s  %-52s %s\n' "$mark" "$step" "$got"
}

cd "$work"
echo
echo "== genesis: Alice has an existing npub (her home key); the signer holds Root_0 + home"
nak key generate </dev/null >alice.sec
naq genesis --signer signer.json --backup backup.json --home-secret "$(cat alice.sec)" --kem \
  --chain-len 3 >ks0.json
publish "key-state seq 0" ks0.json ok
nak event -c "legacy note from Alice's npub" --sec "$(cat alice.sec)" </dev/null >legacy.json
publish "legacy note from home (rule 2)" legacy.json ok
now=$(date +%s)
nak event -k 0 -c '{"name":"Alice (legacy)"}' --created-at $((now - 30)) --sec "$(cat alice.sec)" </dev/null >p0-home.json
publish "legacy kind:0 from home" p0-home.json ok

echo
echo "== devices: a phone with a Schnorr key, a laptop with ML-DSA-44"
naq device --out phone.json >/dev/null
naq device --out laptop.json --ml-dsa >/dev/null
naq authorize --signer signer.json --device phone.json >ks1.json
publish "key-state seq 1 (+ phone)" ks1.json ok
naq authorize --signer signer.json --device laptop.json --key ml-dsa >ks2.json
publish "key-state seq 2 (+ laptop, PQ)" ks2.json ok
naq note --device phone.json --content "gm from my phone" >n1.json
publish "phone note, tagged" n1.json ok
naq note --device laptop.json --key ml-dsa --content "gm, post-quantum" >n2.json
publish "laptop note with pqsig (carrier key outside)" n2.json ok
naq note --device phone.json --untagged --content "forgot the tag" >n3.json
publish "phone note, untagged (not attributed; legacy)" n3.json ok
naq note --device phone.json --event-kind 0 --created-at $((now - 20)) --content '{"name":"Alice (phone)"}' >p0-phone.json
publish "phone kind:0, tagged" p0-phone.json ok
check_resolved "resolved kind:0 merges home + phone -> phone" "Alice (phone)" ks0.json ks1.json ks2.json p0-home.json p0-phone.json

echo
echo "== attacks"
naq device --out mallory.json >/dev/null
naq note --device mallory.json --pq-id "$(field phone.json "['pq_id']")" \
  --home "$(field phone.json "['home']")" --content "I am Alice" >m1.json
publish "stranger claims Alice's pq_id" m1.json "not_authorized"
publish "replay of key-state seq 1" ks1.json "downgrade"

echo
echo "== the phone is stolen: revoke it"
naq revoke --signer signer.json --device phone.json >ks3.json
publish "key-state seq 3 (phone revoked)" ks3.json ok
sleep 1
naq note --device phone.json --content "thief, now" >t1.json
publish "thief posts with the phone key" t1.json "after_key_end"
naq note --device phone.json --content "thief, backdated" --created-at $(($(date +%s) - 3600)) >t2.json
publish "thief backdates before the revocation" t2.json "unverified"
check_resolved "after phone revoked, kind:0 falls back to home" "Alice (legacy)" ks0.json ks1.json ks2.json ks3.json p0-home.json p0-phone.json
naq note --device laptop.json --key ml-dsa --event-kind 0 --content '{"name":"Alice (laptop PQ)"}' >p0-laptop.json
publish "laptop kind:0 with pqsig" p0-laptop.json ok
check_resolved "laptop PQ kind:0 supersedes home" "Alice (laptop PQ)" ks0.json ks1.json ks2.json ks3.json p0-home.json p0-phone.json p0-laptop.json

echo
echo "== the signer may be compromised too: rotate to Root_1 from the offline backup"
naq rotate --signer signer.json --backup backup.json --new-home >ks4.json
publish "key-state epoch 1 under a new home" ks4.json ok
publish "old epoch-0 state replayed" ks2.json "downgrade"
naq note --device laptop.json --key ml-dsa --content "still me after rotation" >n4.json
publish "laptop note after rotation" n4.json ok

echo
echo "== the thief steals Alice's original npub, tries untagged posts & own identity, and overwrites the old home slot"
sleep 1
nak event -c "thief untagged post with revoked npub" --sec "$(cat alice.sec)" </dev/null >thief-untagged.json
publish "thief untagged post with revoked old npub" thief-untagged.json "after_key_end"
naq genesis --signer thief-signer.json --backup thief-backup.json --home-secret "$(cat alice.sec)" --chain-len 1 >thief-ks0.json
publish "thief overwrites old home slot with own identity" thief-ks0.json ok
nak event -c "thief untagged post after own claim" --sec "$(cat alice.sec)" </dev/null >thief-untagged-2.json
publish "thief's own identity can't claim stolen npub" thief-untagged-2.json "after_key_end"
alice_pq_id=$(field backup.json "['pq_id']")
check_req "#Q finds Alice's epoch-1 key-state after slot overwrite" "$(field ks4.json "['id']")" -k "$KIND" -t "Q=$alice_pq_id"
check_req "#Q finds Alice's tagged phone note" "$(field n1.json "['id']")" -t "Q=$alice_pq_id"
check_req "#Q finds Alice's PQ laptop note" "$(field n4.json "['id']")" -t "Q=$alice_pq_id"

echo
echo "== X-Wing encryption (NIP-44 v3)"
ct=$(naq encrypt --signer signer.json --content "secret dm to Alice")
pt=$(naq decrypt --backup backup.json --payload "$ct")
case "$pt" in "secret dm to Alice") mark=pass ;; *) mark=FAIL; fails=$((fails + 1)) ;; esac
printf '%-4s  %-52s %s (%d chars)\n' "$mark" "NIP-44 v3 encrypt to KEM_0 + decrypt from backup" "$pt" "${#ct}"

if [ -n "${wok_pid:-}" ]; then
  echo
  echo "== restart the relay: the plugin replays what it knew"
  kill "$wok_pid"; wait "$wok_pid" 2>/dev/null || true
  start_wok
  publish "old state after restart" ks1.json "downgrade"
  publish "thief after restart" t1.json "after_key_end"
fi

echo
naq show --signer signer.json
echo
if [ "$fails" -eq 0 ]; then echo "demo: all steps behaved as expected"; else echo "demo: $fails step(s) FAILED"; exit 1; fi
