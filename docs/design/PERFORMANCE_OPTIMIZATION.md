# Performance Optimization — Scan Memory Usage

**Status:** Implemented — AC candidate cap set to `maxMatches × 5`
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

**Implemented:** AC candidates are capped at `maxMatches × 5` per string, and result accumulation
is capped at `maxMatches`. The 5× budget gives verification room for regex literal-prefix false
positives without allowing candidate memory to grow with the input.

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

### 3.3 How YARA handles this

YARA does **not** materialize the AC candidate stream. In
[`libyara/scanner.c`](https://github.com/VirusTotal/yara/blob/master/libyara/scanner.c), each
atom hit immediately calls `yr_scan_verify_match()`; only verified matches reach
`libyara/scan.c` and `_yr_scan_add_match_to_list()`. Raw AC hits are therefore transient and do
not grow an O(buffer length) candidate array.

YARA does apply a hard cap, but on **verified matches per string**:

- [`libyara/include/yara/limits.h`](https://github.com/VirusTotal/yara/blob/master/libyara/include/yara/limits.h)
  defines `YR_MAX_STRING_MATCHES` as `1_000_000`.
- `_yr_scan_add_match_to_list()` returns `ERROR_TOO_MANY_MATCHES` when the per-string match list
  is full.
- `yr_scan_verify_match()` converts that into `CALLBACK_MSG_TOO_MANY_MATCHES`. If the callback
  returns `CALLBACK_CONTINUE`, YARA temporarily disables that string and continues; otherwise the
  scan aborts with `ERROR_TOO_MANY_MATCHES`.
- The CLI prints “too many matches for … results for this rule may be incorrect” and continues by
  default; `--ignore-warnings` suppresses it and `--fail-on-warnings` aborts.
- `YR_SLOW_STRING_MATCHES` (`600_000`) triggers a `CALLBACK_MSG_TOO_SLOW_SCANNING` warning before
  the hard cap.

YARA also marks strings as single-match by default and clears that flag when `#`, `@`, or `!`
operators require all matches. `SCAN_FLAGS_FAST_MODE` (`yara -f`) uses that flag to skip later
hits after the first match; normal mode still retains verified matches up to the cap.

**Implication for Intercept:** YARA’s 1,000,000 cap is a high hard safety limit on *verified*
matches, not a raw AC-candidate cap. Intercept’s `maxMatches` (default 100) is already a much
smaller output limit, so capping verified matches at `maxMatches` is closest to YARA semantics.
Capping raw candidates first is simpler and bounds memory sooner, but can create false negatives
for regex literal-prefix false positives; see §4.4.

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

Implemented detail: each `(rule.id, varName)` pair gets a numeric `stringId` while building the
automaton, carried on every trie output. The search loop uses a `Uint32Array(stringCount)` counter
without allocating a key string per candidate:

```js
search(text, candidateCap = Infinity) {
  // ...
  const counts = Number.isFinite(candidateCap)
    ? new Uint32Array(this.stringCount)
    : null;

  // ...
  if (counts !== null) {
    if (counts[output.stringId] >= candidateCap) continue;
    counts[output.stringId] += 1;
  }

  results.push({ ... });
}
```

This caps raw candidates per string, not per pattern. A string that expands into multiple patterns
(wide, base64, XOR, or other variants) still cannot exceed the configured cap in total.

`search(text)` without a limit retains the current behavior for direct callers/tests. The scanner
passes `this.maxMatches * AC_CANDIDATE_CAP_FACTOR` at scan time, where
`AC_CANDIDATE_CAP_FACTOR` is **5**.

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

**Implemented choice: Option A with 5× overfetch.** The scanner generates up to
`maxMatches × 5` raw candidates per string, then verifies them. This gives verification room to
discard false prefix hits without allowing unbounded candidate memory. The returned result is
still capped at `maxMatches`.

Residual risk: if more than 5× `maxMatches` prefix hits fail verification before the first real
match, the real match is missed. This is accepted for now. The new test covers the intended case
(4 false prefix hits followed by a real match at `maxMatches = 1`). If this residual risk becomes
unacceptable, the follow-up is verify-while-searching: emit candidates as a generator or callback,
verify each before counting it, and stop after `maxMatches` verified matches. A generator has
per-candidate overhead; benchmark it before switching.

### 4.5 Observable behavior and follow-ups

A `match-cap-reached` diagnostic is a sensible follow-up, but is not implemented in this change.
The cap is currently observable through `count`/`matches`/`offsets`; do not emit one diagnostic
per occurrence when it is added.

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
| 5 | Regex literal prefix with 4 false hits followed by a real match at `maxMatches = 1` | implemented: real match found using the 5× candidate budget |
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

Hex and prefixless regex matchers already stop at `maxMatches`, and the result builder now uses
the shared remaining-cap logic from §4.3 so all paths behave identically.

---

## 7. Implemented result

The AC candidate cap and the `buildStringMatches()` cap are implemented together:

- `AhoCorasick.search()` caps raw candidates per string at `maxMatches × 5`.
- `buildStringMatches()` caps `count`, `matches`, and `offsets` per string at `maxMatches`.
- The new match-cap tests cover literal text, `maxMatches` changes, `maxMatches = 0`, and a regex
  literal-prefix case with false hits before the real match.

GC-stabilized verification of the repetitive-input case:

| Buffer | Before (live Intercept) | After (live Intercept) |
|---|---:|---:|
| 1 MB | ~68 MB | ~0.08 MB |
| 4 MB | ~259 MB | ~0.08 MB |
| 16 MB | OOM at 4 GB heap | ~0.08 MB |

Each capped scan still reports `count = 100` with 100 matches and offsets; memory no longer scales
with the number of occurrences.

Residual risk: a regex literal-prefix string with more than 5× `maxMatches` failed prefix hits
before the first real match can still miss that match. Verify-while-searching remains the
follow-up if that trade-off becomes unacceptable.

The 10× estimate is superseded. The realistic statement is:

> Per-scan live memory is dominated by the caller buffer for ordinary literal scans, by retained
> decoded text for regex scans, and by AC candidate/match accumulation for repetitive inputs. The
> latter is now bounded by `maxMatches × 5` candidates and `maxMatches` output matches per string.

---

## 8. Additional performance hotspots (diagnostics only)

No core scanner path performs disk or network I/O; callers supply buffers and the scanner works
in memory. Custom modules can add I/O, but that is outside the scanner’s control. The remaining
observed hotspots are CPU and memory costs.

Measurements below are indicative (Node 26/macOS, timing instrumentation enabled) and are intended
to prioritize follow-up work, not as hard gates.

**Implemented since this inventory:** rule condition ASTs are parsed during compilation and
cached on the compiled rule, and normal rules now collect `usedModules` at compile time so PE,
ELF, and custom modules are only initialized when a rule references them. In the probes below:

- condition parsing dropped from `7.2 ms` to `0 ms` after the first scan (`11.9 ms` → `1.8 ms`)
- an unused 10 ms custom module no longer runs (`12.9 ms` → `0.16 ms`)
- PE/ELF parsing is skipped when the rule set does not reference it

| Priority | Hotspot | Type | Evidence | Suggested follow-up |
|---|---|---|---|---|
| **Done** | Rule condition AST was parsed per rule on every scan | CPU | 500 simple rules, 64 KB buffer: first scan total `10.19 ms`; `evaluateConditions` `8.09 ms`; `conditionParsing` `6.16 ms` (~60%). See [`evaluateRuleCondition`](../../src/interceptScanner.mjs) and [`parseConditionToAST`](../../src/yaraConditionParser.mjs). | Implemented: cached on `rule.conditionAST`. Repeat scans now show `0 ms` parsing and total `~1.8 ms` in the same probe. |
| **Done** | PE and ELF were auto-parsed even when no rule referenced `pe` or `elf` | CPU | Before: 1 KB PE total `7.25 ms`, `modules.pe` `5.42 ms`; 512 B ELF total `7.56 ms`, `modules.elf` `6.93 ms` with no module reference. After: `1.21 ms` for the PE sample and `0.12 ms` for the ELF sample, with `modules.pe`/`modules.elf` both `0`. See [`evaluateConditions`](../../src/interceptScanner.mjs) and the compile-time `usedModules` collection in [`yaraRuleCompiler.mjs`](../../src/yaraRuleCompiler.mjs). | Implemented: only parse when a compiled rule references `pe`, `elf`, or `entrypoint`; the compiler expands `entrypoint` into both binary dependencies, so the scanner has no separate binary special case. |
| **Done** | Every custom module was initialized on every scan, even if unused | CPU / memory | Before: a module with a 10 ms `initialize()` but no rule reference made a scan take `12.9 ms` (`11.17 ms` in that module). After: `0.16 ms`, with the unused module not loaded or initialized. See the custom-module loop in [`evaluateConditions`](../../src/interceptScanner.mjs). | Implemented: normal rules collect `usedModules` at compile time; only referenced custom modules are loaded and initialized. |
| **High** | Hex strings build a full hex copy of the buffer | CPU / memory | 1 / 4 / 16 MB hex scans: total `91.6 / 426.6 / 1601.3 ms`; `buildMatches` was `86.9 / 414.9 / 1558.0 ms` (~95–97%). Transient `heapTotal` grew by ~46 / 61 / 61 MB. See the hex matcher in [`yaraStringMatch.mjs`](../../src/yaraStringMatch.mjs). | Replace `Array.from(data).map(toHex).join("")` with a direct/chunked byte-to-hex builder. This removes the boxed byte array and N short strings, reducing both CPU and GC churn. |
| **Medium** | AC transitions use per-node `Map` lookups | CPU | 800 strings / 1 MB random buffer: total `7.26 ms`; `acSearch` `4.07 ms` (~56%), plus `buildAutomaton` `1.33 ms` on the first scan. See [`ahocorasickEngine.mjs`](../../src/ahocorasickEngine.mjs). | Consider a flat typed-array transition table instead of `Map` per node; benchmark against the current implementation before changing. |
| **Medium** | Regex scans retain full decoded UTF-16 text in a global `WeakMap` | Memory | `~1.88×` the buffer live after GC for a full-buffer regex scan; see §2. See [`decodedBuffers`](../../src/yaraStringMatch.mjs). | Decide between retaining the cache for repeated scans and clearing/bounding it per scan. A non-ASCII match can also build an O(N) `byteOf` index. |
| **Medium** | Module data is deeply cloned into every scan result | CPU / memory | `evaluateConditions()` copies non-function module properties and recursively removes `raw_data`/`data` via `removeKeyDeep()` for every scan. See [`interceptScanner.mjs`](../../src/interceptScanner.mjs). | Avoid cloning module objects unless the caller requests module output, or copy only the small requested fields. |
| **Medium** | Compile-time atom expansion | CPU / memory | `generateCaseVariants()` can create up to `2^atomLength` nocase variants; XOR ranges can create one atom per key (for example `xor(0-255)`); `buildFailures()` concatenates failure outputs. See [`ahocorasickEngine.mjs`](../../src/ahocorasickEngine.mjs). | Add compile-time caps or diagnostics for large XOR ranges/nocase variant counts, and measure atom count and compile time for the production rule set. |
| **Low** | AC scan continues after all strings reach the candidate cap | CPU | Repetitive inputs still traverse the full buffer; the 5× cap bounds candidates but does not stop the scan. | Track how many AC-backed strings have reached the cap and exit early when all are exhausted. Strings with no candidates prevent early exit, so this is an optimization, not a guarantee. |
| **Low** | Filter path hashes and byte-compares every candidate buffer | CPU | `hashBytes()` plus a full byte comparison is performed on each filter-cache hit; candidate counts are now bounded by `maxMatches × 5`. See [`interceptScanner.mjs`](../../src/interceptScanner.mjs). | Keep unless profiling shows filter-heavy scans are hot; consider stronger keys or bounded per-scan caches. |

### Priority recommendation

Condition AST caching, used-module tracking, and lazy PE/ELF/custom-module initialization are
implemented. Hex conversion remains the largest single-scan CPU/GC cost for hex rules, while the
regex decoded-text cache is primarily a memory trade-off. AC transition flattening is the next
CPU candidate.
