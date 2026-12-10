// Cold start for N authors against a local relay: publish their key-states, then time a fresh
// client fetching them all and verifying them with the TypeScript implementation.
//   node coldstart.mjs ws://127.0.0.1:7778 data/authors-states.jsonl data/authors-notes.jsonl
// Run `cargo run --release -- gen-authors 1000 …` first. Local relays only.
import { readFileSync, writeFileSync } from 'node:fs';
import { Verifier, defaultConfig } from '../ts/src/index.ts';

const [url, statesPath, notesPath] = process.argv.slice(2);
const lines = (p) => readFileSync(p, 'utf8').split('\n').filter(Boolean);
const states = lines(statesPath).map((l) => JSON.parse(l));
const notes = lines(notesPath).map((l) => JSON.parse(l));

function connect() {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.onopen = () => resolve(ws);
    ws.onerror = reject;
  });
}

// 1. Publish (not part of the cold start; the relay runs pq-policy on each).
{
  const ws = await connect();
  const pending = new Map();
  ws.onmessage = (m) => {
    const [type, id, ok, msg] = JSON.parse(m.data);
    if (type === 'OK' && pending.has(id)) {
      pending.get(id)(ok ? null : msg);
      pending.delete(id);
    }
  };
  const t = performance.now();
  const errors = (await Promise.all([...states, ...notes].map((ev) => new Promise((done) => {
    pending.set(ev.id, done);
    ws.send(JSON.stringify(['EVENT', ev]));
  })))).filter((e) => e && !e.startsWith('duplicate'));
  console.log(`published ${states.length} key-states + ${notes.length} notes in ${((performance.now() - t) / 1000).toFixed(2)} s` +
    (errors.length ? `, ${errors.length} rejected: ${errors[0]}` : ''));
  ws.close();
}

// 2. Cold start: a fresh connection fetches every key-state (batches of 250 authors).
const authors = states.map((e) => e.pubkey);
const ws = await connect();
let bytes = 0;
const fetched = [];
const t0 = performance.now();
for (let i = 0; i < authors.length; i += 250) {
  const sub = `ks${i}`;
  await new Promise((done) => {
    ws.onmessage = (m) => {
      bytes += Buffer.byteLength(m.data);
      const msg = JSON.parse(m.data);
      if (msg[0] === 'EVENT' && msg[1] === sub) fetched.push(msg[2]);
      if ((msg[0] === 'EOSE' || msg[0] === 'CLOSED') && msg[1] === sub) done();
    };
    ws.send(JSON.stringify(['REQ', sub, { kinds: [10203], authors: authors.slice(i, i + 250), limit: 250 }]));
  });
  ws.send(JSON.stringify(['CLOSE', sub]));
}
const tFetch = performance.now() - t0;
ws.close();

// 3. Verify with the TypeScript implementation (one thread).
const v = new Verifier(defaultConfig());
const t1 = performance.now();
const results = fetched.map((e) => v.offerKeyState(e));
const tVerify = performance.now() - t1;
const accepted = results.filter((r) => r === 'accepted').length;
const t2 = performance.now();
const valid = notes.filter((n) => v.verifyDaily(n, n.created_at + 60).outcome === 'valid').length;
const tNotes = performance.now() - t2;

writeFileSync('data/fetched-states.jsonl', fetched.map((e) => JSON.stringify(e)).join('\n') + '\n');
console.log(JSON.stringify({
  authors: authors.length,
  fetched: fetched.length,
  bytes_received: bytes,
  fetch_ms: Math.round(tFetch),
  ts_verify_ms: Math.round(tVerify),
  ts_verify_ms_per_author: +(tVerify / fetched.length).toFixed(3),
  accepted,
  notes_valid: valid,
  ts_notes_ms: Math.round(tNotes),
}, null, 2));
