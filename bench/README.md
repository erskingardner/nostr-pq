# Benchmarks

Results are in [RESULTS.md](RESULTS.md). Everything here runs locally with generated keys.

| Path | What it measures |
| --- | --- |
| `src/main.rs` | native (Rust reference): event sizes, timings, 128s against 256s, the 1,000-author corpus |
| `coldstart.mjs` | publish the corpus to a local relay, fetch it as a fresh client, verify with `ts/` |
| `wasm/` | the Rust reference as a WebAssembly module (plain C ABI, no bindings generator) |
| `web/` | a browser page timing `ts/` (noble) and `wasm/` side by side, and a server that collects results |

## Native

```sh
cargo run --release -- sizes
cargo run --release -- timings
cargo run --release -- slh-params   # SLH-DSA-SHA2-128s against 256s (comparison for XX.md)
cargo run --release -- gen-authors 1000 data/authors-states.jsonl data/authors-notes.jsonl
cargo run --release -- verify data/authors-states.jsonl data/authors-notes.jsonl
```

Run `timings` on an otherwise idle machine: under load, SLH-DSA signing measured 46% slower.

## Cold start

Start a local wok with the plugin, as `demo/run.sh` does. Raise its per-address event budget
for the bulk publish (`[relay.abuse] event_rate_per_second` and `event_burst`), then run:

```sh
node coldstart.mjs ws://127.0.0.1:7778 data/authors-states.jsonl data/authors-notes.jsonl
cargo run --release -- verify data/fetched-states.jsonl data/authors-notes.jsonl
```

## Browser and phone

```sh
cd web
npm install && npm run build     # builds wasm/ for wasm32 and bundles ts/ with esbuild
npm run serve                    # prints http://<LAN address>:8790/?label=…
```

Open the printed URL with a `label`, for example `?label=iphone-16e-safari`. Results are posted
to `web/results/<label>-<time>.json`.

- **Building the WASM module:** libsecp256k1 is C, so it needs a clang that targets wasm32. On
  macOS that's Homebrew LLVM (`wasm/.cargo/config.toml`).
- **Randomness:** it comes from the page's `crypto.getRandomValues`, through getrandom's
  custom backend.
- **Phone JIT:** iOS 27 Safari runs plain-`http://` pages (other than localhost) without its
  JIT, 20–100× slower. Serve the page over HTTPS, or turn off the matching flag under
  Settings → Apps → Safari → Advanced → Feature Flags for the run. The page's first line, a JS
  loop, tells you which you got: under 1 ns per iteration with the JIT, about 9 ns without.
- **Phone:** keep it unlocked with the tab in front, because iOS suspends background tabs.
  Over plain HTTP the page isn't a secure context, so it can't hold a wake lock. On macOS, allow
  `node` through the firewall prompt the first time.
- **Opening the page on a USB-connected iPhone:**

  ```sh
  xcrun devicectl device process launch --device <UDID> \
    --payload-url 'http://<mac LAN address>:8790/?label=…' com.apple.mobilesafari
  ```
