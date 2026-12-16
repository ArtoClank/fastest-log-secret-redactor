// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// The input is valid UTF-8, but every character the three patterns can
// match is ASCII, so the bytes are decoded as latin1 (one byte = one
// character) and written back the same way. Non-ASCII bytes pass through
// untouched and byte-exact, and no UTF-8 decode/encode cost is paid.
//
// Pass order is exactly the brief's: keys, then emails on the result,
// then cards on that result. The email regex is by far the most expensive
// of the three naive replaces (it tries a local part at almost every
// position), so keys and emails use anchored linear scans instead:
// every key contains "k_" and every email contains "@", and String
// indexOf finds those anchors natively. Cards keep a regex, with the
// digit groups unrolled ([0-9][0-9][0-9][0-9] beats \d{4} in V8).
// CommonJS require: parsed directly, no ES-module detection/reparse pass.
const { readFileSync, writeFileSync, readdirSync } = require('node:fs');

// Character-class tables, built with range fills (cheap at startup).
function table(ranges, chars) {
  const t = new Uint8Array(256);
  for (const [a, b] of ranges) t.fill(1, a, b + 1);
  for (const c of chars) t[c] = 1;
  return t;
}
const ALNUM = [[65, 90], [97, 122], [48, 57]];
const IS_KEY = table(ALNUM, [95, 45]); // [A-Za-z0-9_-]
const IS_LOCAL = table(ALNUM, [46, 95, 37, 43, 45]); // [A-Za-z0-9._%+-]
const IS_DOMAIN = table(ALNUM, [46, 45]); // [A-Za-z0-9.-]

// Pass 1: /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> [KEY]
// All three prefixes end in "k_", so anchor there. A match is the
// leftmost prefix whose following key-character run is at least 12 long,
// extended greedily to the end of that run; scanning resumes after it.
// If a prefix fails the length test no later prefix inside its run can
// succeed either (its run would be shorter), so skipping past "k_" is safe.
function redactKeys(s) {
  let out = '';
  let pos = 0; // output is built from s up to here
  let search = 0;
  const n = s.length;
  for (;;) {
    const i = s.indexOf('k_', search);
    if (i < 0) break;
    let start = -1;
    const p = i > 0 ? s.charCodeAt(i - 1) : 0;
    if (p === 115 || p === 112) start = i - 1; // sk_ / pk_
    else if (p === 102 && i > 1 && s.charCodeAt(i - 2) === 109) start = i - 2; // mfk_
    if (start < pos) {
      search = i + 2;
      continue;
    }
    let j = i + 2;
    while (j < n && IS_KEY[s.charCodeAt(j)]) j++;
    if (j - i < 14) {
      // fewer than 12 characters after the underscore
      search = i + 2;
      continue;
    }
    out += s.slice(pos, start);
    out += '[KEY]';
    pos = j;
    search = j;
  }
  return out + s.slice(pos);
}

// Pass 2: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
// Anchor on "@". For a given "@" the regex's leftmost start is the start
// of the local-character run right before it (clamped to where the
// previous match ended). The domain part is greedy with backtracking:
// it ends at the rightmost dot that is preceded by at least one domain
// character and followed by at least two letters, extended over the
// whole letter run after that dot (a@b.co1 -> [EMAIL]1,
// a@b.com.x -> [EMAIL].x). One forward scan over the domain run tracks
// that candidate end, so the whole pass is linear.
function redactEmails(s) {
  let out = '';
  let pos = 0;
  let search = 0;
  const n = s.length;
  for (;;) {
    const at = s.indexOf('@', search);
    if (at < 0) break;
    let start = at;
    while (start > pos && IS_LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) {
      search = at + 1;
      continue;
    }
    let j = at + 1;
    let dot = -1; // most recent dot in the domain run
    let letters = 0; // letters immediately after that dot
    let end = -1; // end of the best (rightmost valid) match so far
    while (j < n) {
      const c = s.charCodeAt(j);
      if (!IS_DOMAIN[c]) break;
      if (c === 46) {
        dot = j;
        letters = 0;
      } else if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) {
        if (dot >= 0) {
          letters++;
          if (letters >= 2 && dot > at + 1) end = j + 1;
        }
      } else {
        dot = -1; // digit or hyphen breaks the letter run after a dot
      }
      j++;
    }
    if (end < 0) {
      search = at + 1;
      continue;
    }
    out += s.slice(pos, start);
    out += '[EMAIL]';
    pos = end;
    search = end;
  }
  return out + s.slice(pos);
}

// Pass 3: /\b(?:\d{4}[- ]?){3}\d{4}\b/g -> [CARD], groups unrolled.
const CARD = /\b[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9]\b/g;

const name = readdirSync('/input').find((f) => f.endsWith('.in'));
const text = readFileSync('/input/' + name).toString('latin1');
const done = redactEmails(redactKeys(text)).replace(CARD, '[CARD]');
writeFileSync('/output/' + name.slice(0, -3) + '.out', Buffer.from(done, 'latin1'));
