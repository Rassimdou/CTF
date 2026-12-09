#!/usr/bin/env node
// Model a chosen decode stage, URL validation, and a second navigation parse.
// This is offline and does not implement any target router or browser policy.

const usage = 'Usage: node navigation_matrix.mjs --base URL --value INPUT [--value INPUT ...] [--decode 0|1|2] [--replay pathname|href]';
const args = process.argv.slice(2);
const options = {base: null, values: [], decode: '0', replay: 'pathname'};

for (let i = 0; i < args.length; i += 2) {
  const flag = args[i];
  const value = args[i + 1];
  if (value === undefined) {
    console.error(usage);
    process.exit(2);
  }
  if (flag === '--value') options.values.push(value);
  else if (flag === '--base' && options.base === null) options.base = value;
  else if (flag === '--decode') options.decode = value;
  else if (flag === '--replay') options.replay = value;
  else {
    console.error(usage);
    process.exit(2);
  }
}

let base;
try {
  base = new URL(options.base);
} catch {
  console.error('--base must be an absolute HTTP(S) URL');
  process.exit(2);
}
if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password ||
    !options.values.length || options.values.length > 20 ||
    options.values.some(value => value.length > 2048) ||
    !['0', '1', '2'].includes(options.decode) ||
    !['pathname', 'href'].includes(options.replay)) {
  console.error(usage);
  process.exit(2);
}

for (const raw of options.values) {
  const result = {raw, decode_rounds: Number(options.decode), replay_field: options.replay};
  try {
    let decoded = raw;
    for (let n = 0; n < Number(options.decode); n++) decoded = decodeURIComponent(decoded);
    const first = new URL(decoded, base);
    const replayInput = options.replay === 'pathname'
      ? first.pathname + first.search + first.hash : first.href;
    const replayed = new URL(replayInput, base);
    Object.assign(result, {
      decoded, first_href: first.href, first_protocol: first.protocol,
      first_origin: first.origin, first_pathname: first.pathname,
      first_same_origin: first.origin === base.origin,
      replay_input: replayInput, replayed_href: replayed.href,
      replayed_origin: replayed.origin, replayed_same_origin: replayed.origin === base.origin,
    });
  } catch (error) {
    result.error = error.name;
  }
  console.log(JSON.stringify(result));
}
