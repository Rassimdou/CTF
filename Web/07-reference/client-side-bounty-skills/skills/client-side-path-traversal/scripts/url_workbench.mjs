#!/usr/bin/env node
// Offline model of a selected decode stage followed by WHATWG URL resolution.
// It sends no requests. The target router and server must be observed separately.
const args = process.argv.slice(2);
const opts = { base: 'https://example.test/', prefix: '/api/items/', suffix: '', decode: '0' };
for (let i = 0; i < args.length; i += 2) {
  const key = args[i]?.replace(/^--/, '');
  if (!(key in opts) || args[i + 1] === undefined) {
    console.error('Usage: node url_workbench.mjs [--base URL] [--prefix PATH] [--suffix TEXT] [--decode 0|1|2]');
    process.exit(2);
  }
  opts[key] = args[i + 1];
}
const rounds = Number(opts.decode);
if (![0, 1, 2].includes(rounds)) {
  console.error('--decode must be 0, 1, or 2');
  process.exit(2);
}
const probes = ['../probe', '..%2Fprobe', '%2E%2E%2Fprobe', '..%252Fprobe', '..%5Cprobe', '../probe?x='];
for (const raw of probes) {
  let value = raw;
  try {
    for (let n = 0; n < rounds; n++) value = decodeURIComponent(value);
    const constructed = opts.prefix + value + opts.suffix;
    const resolved = new URL(constructed, opts.base);
    console.log(JSON.stringify({ raw, decoded: value, constructed, resolved: resolved.href }));
  } catch (error) {
    console.log(JSON.stringify({ raw, error: error.message }));
  }
}
