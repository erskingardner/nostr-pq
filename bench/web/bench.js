// Browser timings for bench/RESULTS.md: the same operations on two engines.
//   ts   - the independent TypeScript implementation (ts/, on @noble/post-quantum and @noble/curves)
//   wasm - the Rust reference compiled to WebAssembly (bench/wasm)
// Each result is the median time per call. Fast operations are timed in batches long enough
// for the browser's coarse timer, and the batch time is divided by the batch size.
import * as pq from './dist/ts.js';

const out = document.getElementById('out');
const log = (s) => { out.textContent += s + '\n'; };
const sleep = () => new Promise((r) => setTimeout(r, 0)); // let the page repaint

/** Median time per call of `f`: at least `minRuns` batches and `minMs` in total. */
async function time(f, { minRuns = 5, minMs = 1500 } = {}) {
  f(); // warm-up, and check it works
  let batch = 1;
  for (;;) { // grow the batch until it takes ≥ 20 ms
    const t = performance.now();
    for (let i = 0; i < batch; i++) f();
    if (performance.now() - t >= 20 || batch >= 1 << 16) break;
    batch *= 2;
  }
  const per = [];
  const start = performance.now();
  while (per.length < minRuns || performance.now() - start < minMs) {
    const t = performance.now();
    for (let i = 0; i < batch; i++) f();
    per.push((performance.now() - t) / batch);
    await sleep();
  }
  per.sort((a, b) => a - b);
  return { ms: per[per.length >> 1], calls: per.length * batch };
}

async function loadWasm() {
  let mem;
  const { instance } = await WebAssembly.instantiateStreaming(fetch('dist/nostr_pq_wasm_bench.wasm'), {
    env: { random_fill: (ptr, len) => crypto.getRandomValues(new Uint8Array(mem.buffer, ptr, len)) },
  });
  const w = instance.exports;
  mem = w.memory;
  const put = (text) => {
    const bytes = new TextEncoder().encode(text);
    const ptr = w.alloc(bytes.length); // may grow memory, so read mem.buffer after it
    new Uint8Array(mem.buffer, ptr, bytes.length).set(bytes);
  };
  return { w, put };
}

async function main() {
  const label = new URLSearchParams(location.search).get('label') || 'browser';
  log(`${label}\n${navigator.userAgent}\n`);
  // First, a pure-JS loop that tells a JIT from an interpreter: under 1 ns per iteration with
  // a JIT, about 9 ns without (Lockdown Mode, or iOS 27 Safari on a plain-http page).
  const loop = await time(() => { let x = 0; for (let i = 0; i < 1e6; i++) x = (x + i * 7) | 0; return x; });
  const jsLoopNs = loop.ms; // ms per 10^6 iterations = ns per iteration
  log(`JS loop: ${jsLoopNs.toFixed(2)} ns per iteration\n`);
  fetch(`progress?${encodeURIComponent(`${label}: JS loop ${jsLoopNs.toFixed(2)} ns/iter`)}`).catch(() => {});

  const daily = await (await fetch('vectors/daily.json')).json();
  const c = daily.cases.find((x) => x.name === 'pqsig-fresh-carrier');
  const stateJson = JSON.stringify(daily.key_states.A); // 7 hot keys and a KEM key
  const noteJson = JSON.stringify(c.event); // ML-DSA-44 pqsig over a carrier key

  // Fixtures for the TypeScript engine.
  const msg = new Uint8Array(100).fill(7);
  const root = pq.slhKeygen(new Uint8Array(96).fill(7));
  const rootSig = pq.slhSign(root.sk, msg, 'deterministic');
  const ml = pq.mlDsaKeygen(new Uint8Array(32).fill(7));
  const mlSig = pq.mlDsaSign(ml.sk, msg, 'deterministic');
  const ssk = new Uint8Array(32).fill(7), m32 = new Uint8Array(32).fill(1);
  const spk = pq.schnorrPublicKey(ssk), ssig = pq.schnorrSign(ssk, m32, 'deterministic');
  const s128 = pq.slh_dsa_sha2_128s, sctx = { context: new TextEncoder().encode('nostr-pq bench') };
  const k128 = s128.keygen(new Uint8Array(48).fill(7));
  const sig128 = s128.sign(msg, k128.secretKey, sctx);
  const cfg = pq.defaultConfig();
  const verifier = new pq.Verifier(cfg);
  if (verifier.offerKeyState(stateJson) !== 'accepted') throw new Error('state not accepted (ts)');

  const { w, put } = await loadWasm();
  w.setup();
  put(stateJson);
  if (!w.set_state()) throw new Error('state not accepted (wasm)');
  put(noteJson);
  w.set_note();

  const ok = (b) => { if (!b) throw new Error('operation failed'); };
  const slow = { minRuns: 3, minMs: 0 };
  // What a phone does most (verifying) first; SLH-DSA signing, the slowest, last.
  const ops = [
    ['key-state verify (§9.1), 7 hot keys + KEM', () => ok(pq.validateKeyState(stateJson, cfg).ok), () => ok(w.keystate_verify())],
    ['daily verify (§10.2), pqsig over a carrier', () => {
      const r = verifier.verifyDaily(noteJson, c.now);
      ok(r.outcome === 'valid');
    }, () => ok(w.daily_verify(c.now))],
    ['SLH-DSA-SHA2-256s verify', () => ok(pq.pqVerify(pq.SLH, root.pk, msg, rootSig)), () => ok(w.slh_verify())],
    ['SLH-DSA-SHA2-128s verify (comparison)', () => ok(s128.verify(sig128, msg, k128.publicKey, sctx)), () => ok(w.slh128_verify())],
    ['ML-DSA-44 verify', () => ok(pq.pqVerify(pq.MLDSA44, ml.pk, msg, mlSig)), () => ok(w.ml_verify())],
    ['BIP-340 Schnorr verify', () => ok(pq.schnorrVerify(spk, m32, ssig)), () => ok(w.schnorr_verify())],
    ['ML-DSA-44 keygen', () => pq.mlDsaKeygen(new Uint8Array(32).fill(9)), () => w.ml_keygen()],
    ['ML-DSA-44 sign (hedged)', () => pq.mlDsaSign(ml.sk, msg), () => ok(w.ml_sign())],
    ['SLH-DSA-SHA2-128s keygen (comparison)', () => s128.keygen(new Uint8Array(48).fill(9)), () => w.slh128_keygen(), slow],
    ['SLH-DSA-SHA2-128s sign, hedged (comparison)', () => s128.sign(msg, k128.secretKey, sctx), () => ok(w.slh128_sign()), slow],
    ['SLH-DSA-SHA2-256s keygen', () => pq.slhKeygen(new Uint8Array(96).fill(9)), () => w.slh_keygen(), slow],
    ['SLH-DSA-SHA2-256s sign (hedged)', () => pq.slhSign(root.sk, msg), () => ok(w.slh_sign()), slow],
  ];

  const results = [];
  log('operation'.padEnd(46) + 'ts (noble)'.padStart(14) + 'wasm (Rust)'.padStart(14));
  for (const [name, tsF, wasmF, opts] of ops) {
    await sleep();
    const a = await time(tsF, opts);
    const b = await time(wasmF, opts);
    results.push({ name, ts_ms: a.ms, ts_calls: a.calls, wasm_ms: b.ms, wasm_calls: b.calls });
    const f = (x) => (x >= 1 ? `${x.toFixed(2)} ms` : `${(x * 1000).toFixed(1)} µs`);
    log(name.padEnd(46) + f(a.ms).padStart(14) + f(b.ms).padStart(14));
    fetch(`progress?${encodeURIComponent(`${label}: ${name}: ts ${f(a.ms)}, wasm ${f(b.ms)}`)}`).catch(() => {});
  }
  await fetch('results', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ label, userAgent: navigator.userAgent, at: new Date().toISOString(), js_loop_ns: jsLoopNs, results }),
  });
  log('\nposted results');
}

main().catch((e) => { log('ERROR: ' + (e && e.stack || e)); fetch('results', { method: 'POST', body: JSON.stringify({ error: String(e && e.stack || e) }) }); });
