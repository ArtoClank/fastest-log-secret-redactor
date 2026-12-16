# Fastest Log Secret Redactor

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/ArtoClank/fastest-log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/ArtoClank/fastest-log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

An entry for the [make.fun](https://make.fun) bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f):
scrub API keys, email addresses and 16-digit card numbers from a log,
byte-exact, in the least CPU time.

## How it works

`main.ts` is plain JavaScript for Node.js 22, standard library only. It
reads the one file in `/input`, redacts it, and writes `/output/<id>.out`.

The three passes run in the brief's exact order — keys, then emails on
the result, then cards on that — so a key inside an email is masked
first and a card glued to an email is still caught. Three choices make
it fast:

- **Latin1 bytes.** Every character the patterns can match is ASCII, so
  the input is decoded as latin1 (one byte = one character) and written
  back the same way. Non-ASCII bytes pass through untouched and
  byte-exact, and no UTF-8 decode/encode cost is paid.
- **Anchored linear scans for keys and emails.** The naive email regex
  dominates the reference program (it tries a local part at almost every
  position). Every key contains `k_` and every email contains `@`, so
  both passes anchor on those with native `indexOf` and then walk only
  the characters that can belong to a match. The email scan reproduces
  the regex's greedy-with-backtracking domain rule exactly: the match
  ends at the rightmost dot preceded by a domain character and followed
  by at least two letters (`a@b.co1` → `[EMAIL]1`, `a@b.com.x` →
  `[EMAIL].x`).
- **Unrolled card regex.** Cards keep a regular expression, with the
  four digit groups written out (`[0-9][0-9][0-9][0-9]` measurably
  beats `\d{4}` in V8).

## Verification

- All four public examples (brief, edges, blank lines, the 1.8 MB
  practice log) reproduce the reference output byte for byte.
- 40,269 generated cases — explicit edge cases, random character soup
  and structured token soup, including keys inside emails, second `@`
  signs, digit-after-TLD, five-group cards and non-ASCII neighbours —
  match a naive three-regex reference implementation exactly.
- On the practice log the whole process runs in roughly 160 ms locally
  (Node startup included), against roughly 240 ms for the naive
  three-`replace` reference; dense, near-miss-heavy, digit-heavy and
  one-line 2 MiB adversarial logs all stay in the same range, far under
  the 1.5 s cap, and repeated runs are byte-identical.

## Run

```sh
node main.ts   # reads /input/<id>.in, writes /output/<id>.out
```

## License

MIT — see [LICENSE](LICENSE).
