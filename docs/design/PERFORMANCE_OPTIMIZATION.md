# Performance Optimization — Scan Memory Usage

**Status:** Proposal
**Date:** 2026-11-30
**Scope:** Per-scan memory usage, especially Aho-Corasick candidate accumulation
**Related:** [Concurrent Scans](./CONCURRENT_SCANS.md) · [String Matching Engine](../developer/STRING_MATCHING_ENGINE.md) · [Scan Output Reference](../developer/SCAN_OUTPUT_REFERENCE.md) · [Performance Profiling](../developer/PERFORMANCE_PROFILING.md)

---

## 1. Summary

A GC-stabilized memory profile shows that the earlier “~10× the buffer” estimate is not a
general multiplier. Live memory after garbage collection is workload-dependent:

| Workload | Intercept live after GC | Total live after GC | Finding |
|---|---:|---:|---|
| Literal text, no matches | `0.00×` | `~1.00×` | Only the caller buffer remains |
| Regex, full-buffer scan | `~1.88×` | `~2.88×` | Decoded text remains in the `decodedBuffers` WeakMap |
| Hex string | `0.00×` | `~1.00×` | Hex conversion is transient, not retained |
| Repetitive input | `~65–70×` | `~66–71×` | Unbounded AC candidates and simple matches |

The repetitive-input result is the critical issue: Aho-Corasick (`AC`) emits one candidate per
occurrence, and `buildStringMatches()` stores every simple match. `maxMatches` is not applied to
that path. A 1 MB buffer of a repeated one-byte string produced **1,048,576 matches**; 16 MB
exhausted a 4 GB heap.

The core fix is to make `maxMatches` a real per-string cap at the point candidates are produced
and accumulated, not only in the matcher implementations.

---

## 2. Measurement method

All numbers below were measured on Node 26 / macOS using isolated child processes:

1. Compile the rule and warm up the automaton.
2. Force GC (`global.gc()`), then record the baseline.
3. Allocate the input buffer and force GC again.
4. Run `scan()` and retain the returned result.
5. Force GC again.
6. Measure `heapUsed + arrayBuffers`, excluding process RSS and compile/setup memory.

The caller buffer is subtracted from “Intercept live.” RSS and `heapTotal` were deliberately not
used as the primary metric because they include process overhead and heap pages retained after
transient allocations.

### Measured live memory

| Workload | Buffer | Intercept live | Total live | Intercept / buffer |
|---|---:|---:|---:|---:|
| Literal text, no matches | 1 MB | 0.00 MB | 1.01 MB | 0.00× |
| Literal text, no matches | 4 MB | 0.00 MB | 4.01 MB | 0.00× |
| Literal text, no matches | 16 MB | 0.00 MB | 16.01 MB | 0.00× |
| Literal text, no matches | 64 MB | 0.00 MB | 64.01 MB | 0.00× |
| Regex, full-buffer scan | 1 MB | 1.89 MB | 2.89 MB | 1.89× |
| Regex, full-buffer scan | 4 MB | 7.53 MB | 11.54 MB | 1.88× |
| Regex, full-buffer scan | 16 MB | 30.13 MB | 46.13 MB | 1.88× |
| Hex string | 1 MB | 0.00 MB | 1.01 MB | 0.00× |
| Hex string | 4 MB | 0.00 MB | 4.01 MB | 0.00× |
| Hex string | 16 MB | 0.00 MB | 16.01 MB | 0.00× |
| Repetitive input | 1 MB | 67.96 MB | 68.96 MB | 67.96× |
| Repetitive input | 2 MB | 140.83 MB | 142.83 MB | 70.42× |
| Repetitive input | 4 MB | 259.22 MB | 263.22 MB | 64.81× |
| Repetitive input | 16 MB | — | — | OOM at 4 GB heap |

Notes:

- **Regex:** the extra `~1.88N` is the decoded UTF-16 text retained by the
  `decodedBuffers` WeakMap while the caller keeps the input buffer alive.
- **Hex:** there is no retained heap after GC, but the transient
  `Array.from(data).map(toHex).join("")` expansion still raises `heapTotal` by roughly
  **46 / 61 / 61 MB** for 1 / 4 / 16 MB buffers. GC-stabilized live bytes understate this
  allocation churn.
- **Repetitive input:** the 1 MB scan returned one result string with `count`, `matches`, and
  `offsets` all equal to **1,048,576**. That is retained output, not just transient garbage.

---

## 3. Root cause

The scan pipeline is:

```text
AhoCorasick.search(data)      // all candidates
  → deduplicateCandidates()
  → verifyCandidates()
  → buildStringMatches()      // result count/matches/offsets
  → evaluateConditions()
```

The unbounded allocation happens in two places:

### 3.1 `AhoCorasick.search()` emits every occurrence

`src/ahocorasickEngine.mjs` pushes one candidate for every non-duplicate atom hit:

```js
for (let k = 0; k < outputs.length; k++) {
  // ...
  results.push({
    id: output.id,
    varName: output.varName,
    offset,
    index,
    xorKey: output.xorKey,
    matcher: output.matcher,
  });
}
```

For repetitive input, this is `O(buffer length)` candidate objects before any consumer can apply a
limit.

### 3.2 `buildStringMatches()` does not cap simple AC matches

For verified candidates without a `matches` array, the simple path pushes every candidate:

```js
matchInfo.matched = true;
matchInfo.count += 1;
matchInfo.matches.push({ offset: candidate.offset, length: candidate.length || 0 });
matchInfo.offsets.push(candidate.offset);
```

The `maxMatches` cap is applied to the fallback matcher path and to candidate `matches` arrays,
but not to this simple AC path. The result is an unbounded returned result.

`MAX_MATCHES` is currently 100 in `src/yaraStringMatch.mjs`. The documentation already says
`count` and `matches` are capped; `STRING_MATCHING_ENGINE.md` separately notes that literal text
matches are currently uncapped. This fix brings the implementation in line with the output
documentation.

---

## 4. Fix proposal

### 4.1 Goal

Bound per-scan candidate and result memory by the configured per-string `maxMatches`, while
preserving matching correctness for normal inputs:

```text
per-scan candidate memory ≈ O(number_of_strings × maxMatches)
per-scan result memory    ≈ O(number_of_strings × maxMatches)
```

The input buffer, transient regex decode, and transient hex conversion remain separate costs.

### 4.2 Step 1 — Cap candidates inside AC search

Pass the per-string limit into `AhoCorasick.search()` and stop adding candidates once that
string has reached the cap.

Recommended implementation detail: assign each `(rule.id, varName)` pair a numeric
`stringId` while building the automaton, and carry it on every trie output. Then the search loop
can use a `Uint32Array(stringCount)` counter without allocating a key string per candidate:

```js
search(text, maxMatches = Infinity) {
  // ...
  const counts = new Uint32Array(this.stringCount);

  // ...
  const stringId = output.stringId;
  if (maxMatches !== Infinity && counts[stringId] >= maxMatches) continue;
  counts[stringId] += 1;
  results.push({ ... });
}
```

This caps raw candidates per string, not per pattern. A string that expands into multiple patterns
(wide, base64, XOR, or other variants) still cannot exceed the configured cap in total.

`search(text)` without a limit should retain the current behavior for direct callers/tests. The
scanner passes `this.maxMatches` at scan time.

Optional early-exit: track how many strings have reached the cap and stop scanning when all have.
This avoids scanning the rest of a repetitive buffer after the relevant output is already
exhausted. Strings with no candidates never reach the cap, so this is an optimization only.

### 4.3 Step 2 — Cap result accumulation in `buildStringMatches()`

Even with capped AC candidates, the result builder must enforce the cap so multi-pattern strings
and candidate `matches` arrays cannot exceed it. Use the existing `matchInfo.count` as the source
of truth:

```js
const remaining = maxMatches - matchInfo.count;
if (remaining <= 0) continue;

const kept = matches.length > remaining ? matches.slice(0, remaining) : matches;
matchInfo.matched = true;
matchInfo.count += kept.length;
matchInfo.matches.push(...kept);
matchInfo.offsets.push(...kept.map((m) => m.offset));
```

Apply the same `remaining` check to:

- the simple AC candidate branch
- the candidate `matches` branch
- the fallback matcher branch

This guarantees `count`, `matches`, and `offsets` stay synchronized and capped per string.

### 4.4 Step 3 — Avoid false negatives from prefix candidates

Capping raw AC candidates can cause a false negative when a regex has a literal prefix that
matches many times but only later candidates satisfy the full regex. Text literals normally
verify exactly at the candidate offset, so their risk is low. Regex literal prefixes can produce
false candidates.

Two implementation options:

**Option A — simple candidate cap (minimal change)**

Cap candidates before verification. This bounds memory with a small change, but a string whose
first `maxMatches` prefix candidates fail verification may miss a later real match. Record a
diagnostic when the cap is hit so callers can detect truncation.

**Option B — verify while searching (correct semantics)**

Expose AC candidates as a generator, or accept a candidate callback, and verify each candidate
before counting it against the per-string cap. Stop after `maxMatches` **verified** matches:

```text
for each AC candidate:
  verify candidate
  if not a match: continue
  if verified count for string == maxMatches: skip/stop
  keep verified candidate
```

This is the recommended long-term behavior if regex false negatives are unacceptable. It is more
code because verification moves into the candidate-consumption loop, but it preserves `maxMatches`
as “the first N verified matches” rather than “the first N prefix hits.”

A generator has per-candidate overhead; benchmark it against the current `search()` before
choosing it. A callback that returns a keep/drop decision may be cheaper.

### 4.5 Step 4 — Diagnostics and observable behavior

When a string hits the cap, add one diagnostic per string to the per-scan diagnostics, for example:

```js
{
  code: "match-cap-reached",
  severity: "info",
  rule: rule.name,
  string: varName,
  message: `String ${varName} in rule "${rule.name}" reached maxMatches (${maxMatches}); additional matches were not recorded`,
}
```

This is important because the result is intentionally truncated. Do not emit one diagnostic per
occurrence.

Behavior changes to document:

- Literal text matches now honor `maxMatches`; previously they were uncapped.
- `count`, `matches`, and `offsets` are capped consistently per string.
- `maxMatches = 0` produces no matches for AC-backed strings.
- With Option A, regex literal-prefix strings may report fewer verified matches than the input
  contains when the candidate cap is reached.

---

## 5. Tests and benchmarks

### Correctness tests

| # | Test | Expected |
|---|---|---|
| 1 | Literal text repeated 1,048,576 times | `count === maxMatches`; `matches.length === maxMatches`; `offsets.length === maxMatches` |
| 2 | `maxMatches = 0` | no matches |
| 3 | `maxMatches = 250` | cap follows the configured value |
| 4 | Multi-pattern string (wide/base64/XOR) on repetitive input | total per string ≤ `maxMatches`, not per pattern |
| 5 | Regex literal prefix with false prefix hits followed by a real match | Option B: real match found; Option A: document the truncation |
| 6 | Hex and prefixless regex after the change | existing caps remain intact |
| 7 | Normal mixed rules | results identical to the pre-change output |
| 8 | `maxMatches` changed after compile | new value is used on the next scan |
| 9 | Concurrent repetitive scans | each scan stays bounded and returns its own capped result |

### Memory benchmark

Capture GC-stabilized live memory for:

- literal text: 1, 4, 16, 64 MB
- repetitive input: 1, 2, 4, 16 MB
- regex: 1, 4, 16 MB
- hex: 1, 4, 16 MB

Expected after the fix:

- literal/repetitive Intercept live memory approaches `O(maxMatches)`, not `O(buffer length)`
- 16 MB repetitive input no longer OOMs
- regex decoded text remains `~1.88×` unless the `decodedBuffers` cache is changed
- hex remains live-cheap after GC but still has transient allocation churn

Also retain the existing serial-vs-concurrent throughput benchmark to confirm the cap does not
regress CPU-bound scanning.

---

## 6. Secondary memory costs

These are separate from the AC cap and should be handled independently.

### 6.1 `decodedBuffers` WeakMap

The regex cache retains decoded UTF-16 text while the caller holds the input buffer: `~1.88N`
live overhead. Options:

- keep the cache for repeated scans and accept the retained memory
- clear the cache entry at the end of each scan (re-decode on repeated scans)
- use a bounded cache (for example, one entry per active scan)

The trade-off is CPU time for repeated scans versus retained memory.

### 6.2 Hex conversion

`Array.from(data).map(toHex).join("")` creates an intermediate array of boxed bytes, an array of
short strings, and a `2N` result. It is transient after GC, but it drives heap growth and GC
pressure. A direct byte-to-hex loop or a chunked string builder would reduce the churn without
changing output.

### 6.3 Fallback matcher limits

Hex and prefixless regex matchers already stop at `maxMatches`, but the surrounding result
builder should still use the shared remaining-cap logic from §4.3 so all paths behave identically.

---

## 7. Recommendation

Implement the AC cap and the `buildStringMatches()` cap together. They are the smallest change that
eliminates the observed OOM and the `~65–70×` repetitive-input usage.

Start with **Option A** for the smallest memory fix, but add the truncation diagnostic and the
false-prefix regression test. If the regex false-negative trade-off is unacceptable, implement
**Option B** (verify inline or via a generator) before shipping the cap as the public behavior.

The 10× estimate should be removed from the design assumptions. The realistic statement is:

> Per-scan live memory is dominated by the caller buffer for ordinary literal scans, by retained
> decoded text for regex scans, and by uncaught AC candidate/match accumulation for repetitive
> inputs. The latter must be bounded by `maxMatches`.
