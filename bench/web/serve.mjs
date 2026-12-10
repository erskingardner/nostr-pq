// Serves the bench page and collects results. Binds to all interfaces so a phone on the same
// network can load it; stop it when done. Serves only this directory and ../../vectors.
//   node serve.mjs [port]     results go to results/<label>-<time>.json
import { createServer } from 'node:http';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { join, normalize, extname } from 'node:path';
import { networkInterfaces } from 'node:os';

const here = new URL('.', import.meta.url).pathname;
const roots = { '/vectors/': join(here, '../../vectors/'), '/': here };
const types = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.wasm': 'application/wasm' };
const port = Number(process.argv[2] || 8790);

createServer(async (req, res) => {
  const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (path === '/progress') return console.log(decodeURIComponent(req.url.split('?')[1] || '')), res.end();
  console.log(`${req.socket.remoteAddress} ${req.method} ${path}`);
  if (req.method === 'POST' && path === '/results') {
    let body = '';
    for await (const chunk of req) body += chunk;
    const r = JSON.parse(body);
    await mkdir(join(here, 'results'), { recursive: true });
    const file = join(here, 'results', `${(r.label || 'error').replace(/\W+/g, '-')}-${Date.now()}.json`);
    await writeFile(file, JSON.stringify(r, null, 2) + '\n');
    console.log(`results: ${file}`);
    return res.end('ok');
  }
  const [prefix, dir] = Object.entries(roots).find(([p]) => path.startsWith(p));
  const rel = normalize(path.slice(prefix.length) || 'index.html');
  if (rel.startsWith('..') || rel.includes('node_modules')) return res.writeHead(404).end();
  try {
    const data = await readFile(join(dir, rel));
    res.writeHead(200, { 'content-type': types[extname(rel)] || 'application/octet-stream', 'cache-control': 'no-store' });
    res.end(data);
  } catch {
    res.writeHead(404).end();
  }
}).listen(port, () => {
  const ips = Object.values(networkInterfaces()).flat().filter((i) => i.family === 'IPv4' && !i.internal);
  for (const i of ips) console.log(`http://${i.address}:${port}/?label=…`);
  console.log(`http://localhost:${port}/?label=…`);
});
