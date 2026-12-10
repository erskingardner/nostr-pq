// The TypeScript implementation, bundled for the browser (npm run build -> dist/ts.js).
export * from '../../ts/src/index.ts';
// Noble's SLH-DSA parameter sets, to time 128s next to the protocol's 256s.
export { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
