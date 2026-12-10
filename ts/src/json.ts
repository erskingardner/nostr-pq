// A strict RFC 8259 JSON parser for untrusted event text.
//
// JSON.parse is not usable for validation here (§1.4, §9.1 step 1): it accepts lone UTF-16
// surrogates from `\ud800` escapes, silently rounds integers beyond 2^53, turns `1.0` / `1e3` into
// integers, and keeps the last of duplicate keys. This parser keeps those distinctions:
// - every number is kept as its literal text (`JsonNumber`), so callers can apply §9.1's
//   plain-digit rule (`^(0|[1-9][0-9]*)$`) and exact range checks;
// - strings with unpaired surrogates, and objects with duplicate keys, are errors.

export class JsonNumber {
  readonly text: string;
  constructor(text: string) { this.text = text; }
}
export type Json = null | boolean | string | JsonNumber | Json[] | { [k: string]: Json };

export class JsonError extends Error {}

export function parseJsonStrict(text: string): Json {
  let i = 0;
  const fail = (why: string): never => { throw new JsonError(`${why} at ${i}`); };
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
  const expect = (lit: string) => { if (text.startsWith(lit, i)) i += lit.length; else fail(`expected ${lit}`); };

  function value(depth: number): Json {
    if (depth > 64) fail('nesting too deep');
    ws();
    const c = text[i];
    if (c === '{') return object(depth);
    if (c === '[') return array(depth);
    if (c === '"') return string();
    if (c === 't') { expect('true'); return true; }
    if (c === 'f') { expect('false'); return false; }
    if (c === 'n') { expect('null'); return null; }
    return number();
  }

  function object(depth: number): { [k: string]: Json } {
    const out: { [k: string]: Json } = Object.create(null);
    i++; ws();
    if (text[i] === '}') { i++; return out; }
    for (;;) {
      ws();
      if (text[i] !== '"') fail('expected key');
      const k = string();
      if (Object.prototype.hasOwnProperty.call(out, k)) fail(`duplicate key ${k}`);
      ws(); expect(':');
      out[k] = value(depth + 1);
      ws();
      if (text[i] === ',') { i++; continue; }
      expect('}');
      return out;
    }
  }

  function array(depth: number): Json[] {
    const out: Json[] = [];
    i++; ws();
    if (text[i] === ']') { i++; return out; }
    for (;;) {
      out.push(value(depth + 1));
      ws();
      if (text[i] === ',') { i++; continue; }
      expect(']');
      return out;
    }
  }

  function string(): string {
    i++; // opening quote
    let s = '';
    for (;;) {
      if (i >= text.length) fail('unterminated string');
      const c = text[i++];
      if (c === '"') break;
      if (c < ' ') fail('raw control character in string');
      if (c !== '\\') { s += c; continue; }
      const e = text[i++];
      const simple: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
      if (e in simple) s += simple[e];
      else if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(text.slice(i, i + 4))) { s += String.fromCharCode(parseInt(text.slice(i, i + 4), 16)); i += 4; }
      else fail('bad escape');
    }
    if (!s.isWellFormed()) fail('unpaired surrogate');
    return s;
  }

  function number(): JsonNumber {
    const m = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) return fail('unexpected token');
    i += m[0].length;
    return new JsonNumber(m[0]);
  }

  const v = value(0);
  ws();
  if (i !== text.length) fail('trailing data');
  return v;
}
