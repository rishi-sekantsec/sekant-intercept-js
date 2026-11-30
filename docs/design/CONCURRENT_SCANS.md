# Concurrent Scans — Design

**Status:** Implemented (Phase 1)
**Date:** 2026-11-30
**Codebase:** `sekant-intercept-js` (v1.1.0)
**Related:** [Architecture Overview](../developer/0_GENERAL_OVERVIEW.md) · [String Filter Rules](./STRING_FILTER_RULES.md) · [Scan Output Reference](../developer/SCAN_OUTPUT_REFERENCE.md) · [Performance Profiling](../developer/PERFORMANCE_PROFILING.md)

---

## 1. Summary

Concurrent `scan()` calls on one `InterceptScanner` must be correct, use the same rule set, add no
compiled-state duplication, and keep the public API unchanged.

Today they are not correct. `scan()` is `async` and interleaves at many `await` points, while
per-scan working state (filter diagnostics and caches) lives on the instance. Two overlapping
scans overwrite each other's state, and a recompile during a scan corrupts rule attribution.
Custom modules are assumed stateless (the documented pattern); module-side concurrency is out of
scope.

The fix is deliberately small:

| Change | Size |
|---|---|
| Move the three per-scan fields into a plain `scanState` object passed through the filter helpers | mechanical, one file |
| Throw if rules are mutated while any scan is in flight | ~10 lines |
| Allocate the Aho-Corasick search scratch per search instead of per automaton | ~5 lines |
| Snapshot `modules` / `autoParsePE` / `autoParseELF` / `maxFileSize` at scan entry | a few locals |
| Verify buffer bytes in `filterModuleCache` (pre-existing collision bug) | ~5 lines |

One new export, `ScanInProgressError`; no new methods or options. It is thrown when a caller mutates
rules during a scan — a case that today silently corrupts results.

**Throughput:** concurrency in a single JavaScript thread does **not** create CPU parallelism. It
removes the correctness barrier and lets *asynchronous* phases overlap (custom module I/O, and to
a much smaller degree WebCrypto digests). Measured on the current code (Node 26, macOS), for a
fixed batch of 8 scans:

| Workload | Serial | K=8 concurrent | Speedup |
|---|---|---|---|
| CPU-bound: 800 strings, 1 MB buffers | 48.2 ms | 48.4 ms | **1.00×** |
| 20 ms async custom module* | 170.4 ms | 21.8 ms | **7.82×** |
| `hash.sha256` over 4 MB buffers | 151.6 ms | 132.3 ms | **1.15×** |

\* An async, stateless `initialize` overlaps across scans.

So the win is real but workload-dependent: large for module I/O, negligible for matching, modest
for WebCrypto. §9.2 turns these into a repeatable benchmark with regression gates.

---

## 2. Scope

### Goals

| ID | Goal |
|----|------|
| G1 | **Correctness** — overlapping scans on one scanner never affect each other's results. |
| G2 | **Concurrency** — overlapping `Promise.all` scans run correctly and may overlap their `await`s; the throughput effect is measured, not assumed (§9.2). |
| G3 | **Same rule set** — every concurrent scan uses the exact rules present when it started. |
| G4 | **Low memory** — one copy of compiled state; per-scan allocations die with the scan. |
| G5 | **Minimal change** — no public API redesign; no program/context/worker abstractions. |

### Non-goals

- Worker threads / Web Workers, `SharedArrayBuffer`, transferables. (Real CPU parallelism is a
  separate, later effort; this design keeps the single-isolate semantics correct first.)
- New APIs: `scanDetailed()`, `compileToProgram()`, abort signals, queue/backpressure options.
- Streaming or chunked scanning.
- Multi-versioned rule sets or hot reload. Concurrent scans use one rule set; changing rules while
  any scan is in flight is an error.
- Custom module statefulness and synchronization. Modules are assumed to follow the documented
  stateless pattern (§6.5).
- Changing YARA semantics, evaluation order, or result shape.

---

## 3. Diagnosis

Pipeline (see [Architecture Overview](../developer/0_GENERAL_OVERVIEW.md)):

```
compile() ──► parse rules ──► compile strings ──► (lazy) Aho-Corasick automaton
scan(data) ─► AC search ─► dedupe ─► verify ─► build matches (+reject filters)
           ─► evaluate conditions (+PE/ELF/math/hash/custom modules) ─► attach diagnostics
```

### 3.1 Every mutable field on `InterceptScanner`

`src/interceptScanner.mjs` (constructor at line 130):

| Field | Written by | Read during scan | Lifetime intended | Concurrency impact |
|---|---|---|---|---|
| `compiledRules` | `compile`, `clearRules` | `verifyCandidates`, `buildStringMatches`, `evaluateConditions`, `getStats` | rule set | **Must not change while a scan is in flight; ids are positional (`rule.id = index + 1`), so mutation would misattribute candidates. Mutation must throw.** |
| `compiledFilterRules` | `compile`, `clearRules` | `validateFilterRegistry`, `rebuildFilterIndex` | rule set | Same — mutation must throw while scanning |
| `filterIndex` | `rebuildFilterIndex`, `clearRules` | `isRejectedMatch`, `scanFilterRules` | rule set | Same — mutation must throw while scanning |
| `filterDiagnostics` | `compile` | `attachResultDiagnostics` | rule set | Same — mutation must throw while scanning |
| `needsCandidateDedupe` | `compile` | `scan` | rule set | Rule-set dependent; fixed per rule set |
| `ac` | lazy in `scan`, reset in `compile`/`clearRules` | `scan` | rule set | **Built from the rule set; a recompile while scanning must throw instead of invalidating it** |
| `modules` | `setModules` | `evaluateConditions`, `createFilterModules`, `getAvailableModuleNames` | config | **Mutable registry; PE/ELF instances can be buffer-bound and shared across scans.** Read once per scan. |
| `customModules` | constructor | `clear` | instance | Reference only |
| `matchLimits` | constructor; `maxMatches` setter | via matcher closures | config | **Live cap shared by every compiled matcher; changing it mid-scan changes the scan** |
| `includeCaptures` | constructor | compile-time | rule set | Immutable after compile (fine) |
| `autoParsePE`, `autoParseELF` | public fields | `evaluateConditions` | config | Publicly mutable mid-scan → read once at entry |
| `maxFileSize` | `setMaxFileSize` | `evaluateConditions`, `evaluateRuleCondition`, filter facts | config | Mutable mid-scan → read once at entry |
| `filterScanDiagnostics` | `resetFilterScanState`, filter path | `attachResultDiagnostics` | **per scan** | **Shared; reset by any scan start** |
| `filterDecisionCache` | `resetFilterScanState`, `getFilterDecision` | `getFilterDecision` | **per scan** | **Shared; reset by any scan start** |
| `filterModuleCache` | `resetFilterScanState`, `createFilterModules` | `createFilterModules` | **per scan** | **Shared; reset by any scan start; not content-verified** |
| `timingTracker.lastTiming.scan` | `finalizeScan` | `getTiming` | per scan (last one) | **Last writer wins** |

Per-scan locals that are already correct: `ruleMatches`, `ruleMatchStatus` (dependent rules),
`matchedRules` result array, `scanTiming` object, `metadata`.

### 3.2 Module-level (cross-instance) mutable state

| Location | State | Verdict |
|---|---|---|
| `src/ahocorasickEngine.mjs:126-127,275-320` | `this.groupCount`, `this.lastOffsets` scratch buffer mutated by `search()` | **Automaton is not re-entrant.** Safe today only because `search()` is one synchronous call. |
| `src/yaraStringMatch.mjs` regex/hex matchers | `re`, `reAt`, hex `regex`, and their `lastIndex` | Safe today only because a matcher invocation is synchronous and resets `lastIndex` on entry. An `await` inside a matcher would break every scan sharing it. |
| `src/yaraStringMatch.mjs:193-196` | `decodedBuffers`, `asciiBuffers` (`WeakMap` keyed by buffer) | Safe: keyed by buffer identity; cross-scan hits are a benign cache. |
| `src/yaraConditionsMatch.mjs:166` | `compiledRegexCache` (`WeakMap` keyed by AST node) | Safe: `g`/`y` stripped, `test()` is stateless. |
| `src/hashModule.mjs`, `src/mathModule.mjs` | Factory returns closures over the buffer | Safe: per-call instance. |
| `src/peModule.mjs`, `src/elfModule.mjs` | All parse state is local | Safe: per-call instance. |
| `src/interceptCustomModules.mjs` | `BaseCustomModule` instance state | **Assumed stateless** (see §6.5). The scanner does not synchronize module calls. |

### 3.3 Why interleaving is pervasive, not rare

`scan()` is `async` and awaits in every phase:

- `buildStringMatches()` awaits `filterMatches()` per candidate (~lines 350, 406).
- `evaluateConditions()` awaits PE/ELF parsing (`parsePEYara`, `parseELFYaraFull`), and custom
  module `load()` / `initialize()` (lines 805, 828, 882, 903).
- `evaluateRuleCondition()` awaits `evaluateCondition()`, and **`ConditionEvaluator.evaluateNode`
  is `async` for every AST node**, so a condition with 20 nodes yields ~20 times.
- `hash.*` module calls await `crypto.subtle.digest`.

So any two overlapping scans interleave constantly. This is not a rare race.

### 3.4 Evidence: minimal reproduction

```js
import { InterceptScanner } from './src/interceptScanner.mjs';

const s = new InterceptScanner();
s.compile(`
  filter rule reject_aaa { strings: $a = "aaa" condition: $a }
  filter rule reject_bbb { strings: $b = "bbb" condition: $b }
  rule R {
    strings:
      $x = "aaa" reject(reject_aaa)
      $y = "bbb" reject(reject_bbb)
    condition: any of them
  }`);

const A = new TextEncoder().encode('aaa ' + 'z'.repeat(100));
const B = new TextEncoder().encode('bbb ' + 'z'.repeat(100));

const [ra, rb] = await Promise.all([s.scan(A), s.scan(B)]);
```

Observed (Node 26):

```
A diagnostics: filter-rejection-count:reject_bbb
B diagnostics: filter-rejection-count:reject_bbb     // reject_aaa lost for A
```

Sequential execution is correct:

```
sequential A: filter-rejection-count:reject_aaa
sequential B: filter-rejection-count:reject_bbb
```

The existing test **"6.2 filter verdicts do not leak across scans"** asserts exactly the property
that concurrency breaks — it only covers sequential scans.

---

## 4. Concurrency model

- One isolate, one JS thread. “Concurrency” means overlapping `async` scans interleaving at `await`
  points. CPU-bound work remains serial and blocks the event loop; that is unchanged and out of
  scope.
- **Guarantees after the fix:**
  1. Each scan gets its own state object (diagnostics, filter caches).
  2. Each scan snapshots the config and module registry at entry.
  3. The rule set is immutable for the duration of every scan; mutating it throws.
  4. Matchers and the automaton are shared but safe because their calls are synchronous and use
     no automaton-owned scratch.
- Concurrency does not need versioned programs: because rule mutation is rejected while scans run,
  there is only ever **one** rule set in use. That removes any need for copy-on-write rules,
  program objects, or atomic swaps.

### 4.1 What concurrency can and cannot make faster

Only phases that actually `await` real asynchronous work can overlap. Everything else is
synchronous CPU work; overlapping scans simply take turns on the one thread, and a long synchronous
phase blocks every other scan.

| Phase | Async or sync | Can overlap across scans? |
|---|---|---|
| Aho-Corasick search, dedupe, verification | sync | No — one thread, blocking |
| String-match building, condition evaluation | sync (microtask `await`s only) | No CPU gain; merely interleaves |
| `hash.sha1` / `hash.sha256` (`crypto.subtle.digest`) | async, off-thread | **Yes** |
| PE/ELF section SHA-1/SHA-256 (`digestHex`) | async, off-thread | **Yes** |
| Custom module `load()` / `initialize()` (network, DB) | async, user code | **Yes** — modules are assumed stateless (§6.5) |
| `hash.md5` (SparkMD5), `math.*` | sync | No |

The achievable wall-clock reduction is bounded by the asynchronous fraction (Amdahl):

```
speedup(N) ≤ 1 / (1 - p + p / N)
```

where `p` is the share of time spent in overlappable async work and `N` is the number of
in-flight scans. Consequences:

- **CPU-bound rules (`p ≈ 0`):** speedup ≈ 1.0. Expect parity; do not promise improvement.
- **PE/ELF/hash-heavy rules:** modest and implementation-dependent. Measured 1.14–1.17× for
  SHA-256 at 1/4/16 MB on Node 26/macOS; the digest offload does not scale linearly with cores.
- **Custom modules with real I/O latency:** the largest win — if `initialize` dominates, N scans
  finish in roughly one latency instead of N. This relies on the stateless-module assumption
  (§6.5); a module that keeps per-scan state on `this` is out of scope.

Two costs come with interleaving:

1. **Peak memory scales with in-flight scans** — each scan holds its buffer, decoded text, hex
   string, candidates, and filter caches. Unbounded `Promise.all` over large inputs can reduce
   throughput through GC pressure. Callers control concurrency with their own semaphore; no
   library option is added.
2. **Tail latency can worsen** — a long synchronous search blocks every other in-flight scan.

**Where the per-scan multiplier comes from** (N = buffer size):

| Allocation | Rough size | Notes |
|---|---|---|
| Caller buffer | `N` | retained for the scan |
| Decoded text (`decodedBuffers`) | `1–2N` | `TextDecoder` output; ASCII ~`N`, invalid UTF-8 ~`2N`; global `WeakMap` keyed by buffer, so it can outlive the scan while the buffer is alive |
| Hex conversion | 0 or ~`20–35N` transient | only when a hex matcher runs: `Array.from(data).map(toHex).join("")` materializes an SMI array, an array of N short strings, then the `2N` result |
| Candidate/match arrays | data-dependent | one AC candidate per occurrence (~50–70 bytes each), plus verification copies; a repetitive input can dominate |
| PE/ELF parsing + hashes | ~`1–2N` transient | section views; WebCrypto native copies; `hash.md5` copies the buffer via `ArrayBuffer.slice` |
| Filter caches | `O(candidates)` | key strings plus `subarray` views; views retain the parent buffer, no per-entry copy |
| Returned matches | `O(matches)` | lives until the caller drops the result |

The earlier “8–12× typical” estimate was not reproduced. GC-stabilized live measurements show
that the multiplier is workload-dependent and can be both much lower and much higher
(see [Performance Optimization](./PERFORMANCE_OPTIMIZATION.md)):

| Workload | Intercept live after GC | Total live after GC | Notes |
|---|---|---|---|
| Literal text, no matches | `0.00N` | `1.00N` (buffer only) | No retained per-scan heap |
| Regex with full-buffer scan | `~1.88N` | `~2.88N` | Decoded text is retained in the `decodedBuffers` WeakMap while the buffer is alive |
| Hex string | `0.00N` | `1.00N` | Hex conversion is transient; post-GC live bytes are just the buffer |
| Repetitive input, 1–4 MB | `~65–70N` | `~66–71N` | Unbounded AC candidate/simple-match accumulation; 16 MB OOM at a 4 GB heap |

Measured on Node 26/macOS in isolated processes: warm up, force GC, allocate the buffer, force GC,
scan while retaining the returned result, then force GC again; report
`heapUsed + arrayBuffers` deltas and exclude process RSS. Hex is live-cheap after GC but still
allocates heavily transiently: 1/4/16 MB buffers expanded `heapTotal` by ~46/61/61 MB. The
repetitive row measures the pre-fix behavior; it is now capped at `maxMatches × 5` candidates and
`maxMatches` returned matches per string (see [Performance Optimization](./PERFORMANCE_OPTIMIZATION.md)).

Reference measurement (Node 26, macOS; median of 5, batch of 8 scans, using stateless modules as
assumed by the design):

| Workload | Serial K=1 | K=2 | K=4 | K=8 |
|---|---|---|---|---|
| 800 strings / 1 MB buffers | 48.2 ms | 48.9 ms (0.98×) | 48.3 ms (1.00×) | 48.4 ms (1.00×) |
| 20 ms async module | 170.4 ms | 84.4 ms (2.02×) | 42.4 ms (4.02×) | 21.8 ms (7.82×) |
| `hash.sha256` / 4 MB | 151.6 ms | 136.2 ms (1.11×) | 134.8 ms (1.12×) | 132.3 ms (1.15×) |

These expectations are encoded, with wider bounds, in §9.2.

---

## 5. Options

| Option | Verdict | Why |
|---|---|---|
| **O1. One scanner per in-flight scan (documentation only)** | Rejected | Leaves the library incorrect for the natural singleton usage; duplicates compiled rules and automata; callers must remember an invisible rule. |
| **O2. Mutex/queue serializing `scan()`** | Rejected | Correct but provides no concurrency; re-entrant scans can deadlock; added latency for no benefit. |
| **O3. Per-scan state threaded through the pipeline, rules immutable while scanning** | **Accepted** | Small, local changes; no public API change; keeps one copy of compiled state. |
| **O4. Pure program object (`compile()` → `program.scan()`)** | Rejected | It is O3 with a new public API. The only thing it adds is a second way to hold rules, which conflicts with the chosen “one rule set, mutation throws” model. No correctness or memory benefit for the stated goals. |
| **O5. Worker pool** | Out of scope | Real CPU parallelism is orthogonal; it needs transferables, worker lifecycle, and a new entry point. Correct single-isolate concurrency comes first. |

O3 vs O4 in one sentence: O4 changes *who owns the rule set* (an exported program object); O3
keeps the existing `InterceptScanner` as the owner and simply stops storing per-scan state on it.
Given the rule-mutation guard, O4 adds API surface without adding capability.

---

## 6. Proposed solution

### 6.1 Per-scan state object

Move the three per-scan fields into a plain object created at the start of `scan()` (and
`scanFilterRules()`), passed to the helpers that need it:

```js
function createScanState() {
  return {
    diagnostics: { oversized: new Map(), errors: new Map(), rejections: new Map() },
    filterDecisionCache: new Map(),
    filterModuleCache: new Map(),
  };
}
```

Affected methods gain a `state` parameter (internal only):

```text
buildStringMatches(verified, rules, data, metadata, state)
filterMatches(strDef, matches, data, metadata, context, state)
isRejectedMatch(strDef, match, data, metadata, context, state)
getFilterDecision(filter, buffer, metadata, state)
evaluateFilterRule(filter, buffer, metadata, state)
createFilterModules(filter, buffer, metadata, state)
recordFilterError(name, error, state)
attachResultDiagnostics(results, state)
```

- `resetFilterScanState()`, `ensureFilterScanDiagnostics()`, and the three `this.filter*` fields are
  deleted. A scan can no longer observe or clear another scan's state.
- `attachResultDiagnostics(results, state)` merges compile-time `this.filterDiagnostics` (stable
  while scanning, because compile throws) with `state.diagnostics`.

### 6.2 Rule mutation guard

```js
// exported from the package root
export class ScanInProgressError extends Error {
  code = 'SCAN_IN_PROGRESS';
  constructor(activeScans) {
    super(`Cannot modify rules while ${activeScans} scan(s) are in progress`);
    this.activeScans = activeScans;
  }
}
```

- `constructor`: `this.activeScans = 0`.
- `scan()` / `scanFilterRules()`: increment at the top (before the first `await`), decrement in
  `finally`.
- `compile()`, `clearRules()`, and `clear()`: first statement is
  `if (this.activeScans > 0) throw new ScanInProgressError(this.activeScans);`
  `addRules()` is covered because it delegates to `compile()`.
- The check runs **before** any parsing or array mutation, so a rejected compile leaves the
  scanner unchanged.
- Export the class from `src/index.js` so callers can use `instanceof`; `error.code ===
  'SCAN_IN_PROGRESS'` remains the stable contract across bundles.
- Because `compile()` is synchronous and the runtime is single-threaded, an idle compile completes
  before any new scan can start; the counter is the only guard needed.

Result: concurrent scans share the exact same rules, and “which rules did this scan use?” has one
answer.

### 6.3 Aho-Corasick scratch

`search()` currently writes `this.lastOffsets` (and calls `resetGroupState()`). Make the scratch
local to the call:

```js
search(text) {
  const lastOffsets = new Float64Array(this.groupCount).fill(-1);
  // ... existing traversal uses lastOffsets ...
}
```

(`Float64Array` kept for identical offset semantics; `groupCount × 8` bytes per in-flight scan is
negligible, and it is freed when the search returns.) `lastOffsets` and `resetGroupState()` are
removed from the class. This makes the automaton read-only after construction, so concurrent
searches cannot interfere.

### 6.4 Config and module snapshot at entry

`scan()` reads these once and passes the values down instead of re-reading `this` mid-scan:

```js
const modules = { ...this.modules };           // snapshot, even if the caller mutates the old object
const autoParsePE = this.autoParsePE;
const autoParseELF = this.autoParseELF;
const maxFileSize = this.maxFileSize;
```

`evaluateConditions`, `evaluateRuleCondition`, `createFilterModules`, and
`buildStringMatches` use these parameters. `setModules()` / `setMaxFileSize()` during a scan then
affect only subsequent scans. The shallow copy matters because `setModules()` stores the object the
caller passed; without it, an in-place mutation of that object would leak into a running scan.

`maxMatches` is the exception: compiled matchers capture the limits object at compile time, so
changing it mid-scan still affects the scan. Document that it must be configured before scanning.
(Threading a limit through every matcher call is possible but is not needed for concurrency
correctness when the value is not mutated.)

A caller-supplied `pe`/`elf` instance is buffer-bound; provide it per scan, or let
`autoParsePE`/`autoParseELF` create it.

### 6.5 Custom modules — assumed stateless

Modules are assumed to follow the documented pattern: `initialize(data, metadata)` keeps no
per-scan state on the instance and returns interim results; `createModule(interimResults)` returns a
per-scan object. Under that assumption, concurrent scans share one module instance safely, an async
`initialize` overlaps across scans (7.82× in §4.1), and the scanner needs no locks, factories, or
module-specific code.

`load()` remains one-time shared setup. Overlapping first scans may call it concurrently, so module
authors must make it idempotent and concurrency-safe; the scanner does not serialize it.

Modules that keep per-scan state on `this` are out of scope and not concurrency-safe.

### 6.6 Matchers stay synchronous

No code change: the shared regex/hex matchers reset `lastIndex` on entry and are safe under
interleaving **only because a matcher call never yields**. Add a comment stating the invariant and
a test that guards it (see T7). Do not introduce `await` inside matcher implementations.

### 6.7 `filterModuleCache` verification

The cache currently keys on `moduleName:length:FNV32` and stores only the module object, so two
different buffers with colliding keys share a module built from the wrong bytes. Store the buffer
and verify it, mirroring `filterDecisionCache`:

```js
const cached = state.filterModuleCache.get(cacheKey);
if (cached && sameBytes(cached.buffer, buffer)) {
  modules[moduleName] = cached.moduleObject;
  continue;
}
// ... build ...
state.filterModuleCache.set(cacheKey, { buffer, moduleObject });
```

With per-scan state the cache is also naturally bounded by one scan.

### 6.8 What deliberately does not change

- Public API, result shape, and the non-enumerable `diagnostics` property.
- `getTiming()`: still returns the last **completed** scan. Under concurrency that is whichever
  finished last; callers needing a specific scan's timing should not rely on it (no new API is
  added).
- `scan()` still returns a `Promise` and still runs CPU work serially within the thread.
- Rule evaluation order, dependent/global rule semantics, and `ruleMatchStatus` (already per scan).
- Compile-time diagnostics and `getStats()`.

---

## 7. Design decisions

**D1 — Keep the `InterceptScanner` as the single owner of rules; thread per-scan state.**
*Rejected:* program/context types, rule-set versioning. *Why:* with rule mutation rejected while
scanning, only one rule set exists; a program object adds API and code without a benefit.

**D2 — Rule mutation during a scan throws.**
`compile`/`addRules`/`clearRules`/`clear` throw `ScanInProgressError` (`SCAN_IN_PROGRESS`).
*Alternative:* snapshot/version rules. Rejected as extra state and ambiguity.
*Cost:* one counter, a guard, an error class.

**D3 — Automaton scratch is per search.**
*Alternative:* document “search is atomic”. Rejected: it is a latent trap and blocks future
chunking; the local allocation is tiny.

**D4 — Assume custom modules are stateless; add no module synchronization.**
`initialize` keeps no per-scan state on the instance and `createModule` returns a per-scan object.
*Rejected:* module locks, instance cloning, per-scan factories. A lock cannot protect the returned
object during evaluation and would serialize the async work we want to overlap. Modules that violate
the assumption are out of scope.

**D5 — Snapshot config and the module registry at scan entry.**
Setters affect subsequent scans (except `maxMatches`, which is documented as configure-before-scan).

**D6 — No new scanner methods or options; one new export.**
No `scanDetailed`, no program object, no worker pool, no queue/backpressure options. The only API
addition is exporting `ScanInProgressError` for `instanceof` checks.

**D7 — Caches live only for one scan.**
No cross-scan cache and no global growth. This also removes the cross-request leakage risk.

**D8 — Matchers remain shared and synchronous.**
The invariant is documented and tested rather than paying for per-scan regex compilation.

**D9 — Measure throughput, do not promise CPU parallelism.**
Concurrency is introduced for correctness; its speed benefit is limited to async phases. The
benchmark (§9.2) publishes serial-vs-concurrent numbers for CPU-bound, crypto-bound, and
module-I/O-bound workloads and guards against regressions.

---

## 8. Implementation plan

One phase; it touches `src/interceptScanner.mjs`, `src/ahocorasickEngine.mjs`, and
`src/index.js`.

### Phase 1 — Isolation and rule-set immutability (the correctness fix)

**Implemented.** The source changes are in `src/interceptScanner.mjs`, `src/ahocorasickEngine.mjs`,
and `src/index.js`. `vitest/testConcurrentScans.test.mjs` covers concurrent filter-diagnostic
isolation, the rule-mutation guard, and failed-compile atomicity; the other cases in §9.1 remain
optional follow-ups.

1. Add `activeScans`, `ScanInProgressError` (exported from `src/index.js`), and guards in
   `compile`, `clearRules`, `clear`.
2. Add `createScanState()`; delete `resetFilterScanState` / `ensureFilterScanDiagnostics` and the
   three `this.filter*` fields; thread `state` through the filter/match helpers.
3. Snapshot `modules`, `autoParsePE`, `autoParseELF`, `maxFileSize` at scan entry.
4. Make `AhoCorasick.search()` allocate its own scratch; delete `lastOffsets` /
   `resetGroupState`.
5. Verify bytes in `filterModuleCache`.
6. Make `compile()` atomic: parse rules into a copy, validate the candidate registries, then assign
   and reset the automaton. A failed compile leaves the previous rule set untouched.

*Exit:* T1–T9 pass; the existing suite is green; a `grep` shows no `this.filterScan*`,
`this.filterDecisionCache`, or `this.filterModuleCache` writes in the scan path.

### Estimated change size

Roughly 100–150 changed lines in `interceptScanner.mjs` and ~10 in `ahocorasickEngine.mjs`, almost
all mechanical parameter threading. One new test file; no build changes.

---

## 9. Tests and benchmarks

### 9.1 Correctness tests

Use gate objects (deferred promises) to force deterministic interleavings; avoid sleeps where
possible.

| # | Test | Asserts |
|---|---|---|
| T1 | `Promise.all` of two buffers with distinct filter rejections | each result’s diagnostics contain only its own rejection counts |
| T2 | Gate-controlled overlap in `buildStringMatches` | string matches/offsets equal the sequential run |
| T3 | `compile` / `addRules` / `clearRules` / `clear` during a gated scan | throws `ScanInProgressError` (`instanceof`, `code === 'SCAN_IN_PROGRESS'`); in-flight scan unchanged; rules unchanged; compile works after drain |
| T4 | `setModules` / `setMaxFileSize` mid-scan | in-flight scan unaffected; next scan sees the change |
| T5 | Concurrent scans with regex and hex strings | identical matches; matcher invariant holds |
| T6 | `scanFilterRules()` concurrent with `scan()` | no diagnostics/cache bleed |
| T7 | 100 randomized overlapping scans vs sequential baseline | deep-equal results; caches do not outlive the scan |
| T8 | Concurrent run of the **same** buffer set, results compared per scan | every result is identical to its serial counterpart (determinism under interleaving) |
| T9 | Failed `compile()` (invalid rule/filter) | previous rules and diagnostics remain intact; scanner still scans |

### 9.2 Throughput and memory benchmark

Goal: quantify the wall-clock change versus serial scanning — which is the only correct execution
mode today — and prevent regressions. This is a **benchmark**, not a timing assertion in the unit
suite: timings are environment-dependent, so CI records them and gates only on generous bounds.

**Harness**

- Implemented in [tests/concurrencyBenchmark.mjs](../../tests/concurrencyBenchmark.mjs)
  (run: `npm run benchmark:concurrency`).
- Warm up 2 runs, then take the **median of 5** timed runs per concurrency level; report mean,
  median, standard deviation, and CV.
- Concurrency levels `K = 1, 2, 4, 8` (and one unbounded `Promise.all` run). `K = 1` is the
  serial baseline and must use the same scanner and compiled rules.
- Time with `performance.now()` around the whole batch, including all `await`s.
- Reuse pre-generated buffers (generate outside the timed region), run each `K` in a fresh process
  (or with `--expose-gc` and `global.gc()` between levels) to avoid cross-level GC bias.
- Disable timing instrumentation (`timing.enabled: false`) so the scanner's own tracker does not
  perturb results.
- Record peak memory: `process.memoryUsage()` `heapUsed`/`rss` sampled before and after each level;
  report the delta and the per-in-flight-scan working set.

**Workloads**

| ID | Workload | Why | Expected result |
|---|---|---|---|
| W1 | 800–2,000 string/hex/regex rules, 8 × 1 MB buffers, no async modules | Pure CPU | `T(K)` ≈ `T(1)`; no CPU speedup |
| W2 | `hash.sha256(0, filesize)` rule, 8 × 4 MB buffers | Overlappable WebCrypto | Modest gain in practice (measured 1.15×); record, do not gate on improvement |
| W3 | Async custom module (assumed stateless) with `await delay(20)` in `initialize` | Overlappable user I/O | Large win; K=8 approaches one 20 ms delay |
| W4 | W1 or W3 at K = 1, 2, 4, 8, unbounded | Memory scaling | Peak memory grows ~linearly with K |

**Gates (generous, environment-tolerant)**

| Metric | Gate |
|---|---|
| W1 speedup at K=4 | `T(4) ≤ 1.15 × T(1)` (guard against regression; no minimum speedup required) |
| W3 speedup at K=8 | `T(8) ≤ 0.35 × T(1)` (≥2.9×; a 20 ms async delay dominates N small scans) |
| W2 speedup at K=8 | Recorded, not hard-gated: flag only if `T(8) > 1.20 × T(1)` (regression) |
| Result equality | Every concurrent result deep-equals its serial counterpart (ties W1–W3 to T8) |
| Memory | Typical workloads: peak delta ≤ ~15× the buffer per in-flight scan, with no monotonic growth across batches. Record a repetitive-input variant separately; candidate arrays are bounded by `maxMatches × 5` and returned matches by `maxMatches`. |

**Post-implementation reference results** (Node 26, macOS; batch of 8; median of 5 runs):

| Workload | K=1 | K=8 | Speedup | Gate |
|---|---|---|---|---|
| W1 CPU, 800 strings, 1 MB | 30.1 ms | 26.9 ms | 1.12× | passes ≤1.15× |
| W3 async custom module | 172.6 ms | 22.2 ms | 7.77× | passes ≤0.35× |
| W2 SHA-256, 4 MB | 87.1 ms | 76.6 ms | 1.14× | recorded |

The published numbers answer the throughput question directly: for CPU-bound rules concurrency
buys **correctness, not speed**; for module-I/O-bound rules it buys real wall-clock time; for
WebCrypto it is a modest gain. If W1 regresses, the cause is almost always GC or an accidental
extra allocation — the AC scratch and per-scan caches are the first places to check.

---

## 10. Trade-offs and risks

| Item | Trade-off / risk | Mitigation |
|---|---|---|
| `maxMatches` mid-scan | Shared by compiled matchers; changing it during scans is not isolated | Document “configure before scanning”; not needed for concurrency correctness otherwise. |
| AC scratch per search | One typed-array allocation per scan | Negligible (`groupCount × 8` bytes); freed immediately |
| Throwing on rule mutation | Behaviour change for callers that mutated rules mid-scan | Those callers were relying on corruption; CHANGELOG + README note |
| `getTiming()` under concurrency | Returns whichever scan finished last | Existing semantics; no new API |
| No worker parallelism | Concurrency still runs CPU work on one thread | Out of scope; separate future proposal |
| CPU-bound throughput | Concurrency does not reduce CPU time; expect parity | Measured by W1; gate at ≤1.15× serial |
| Peak memory with K scans | Live usage is workload-dependent: ~1× the buffer for literal scans, ~2.9× for regex, and bounded by `maxMatches` for repetitive input after the AC cap | Caller-controlled K; W4 measures typical and repetitive inputs; document the working-set size |
| Tail latency | A long synchronous search blocks all in-flight scans | Inherent to one thread; document; real parallelism needs workers (out of scope) |

---

## 11. Backward compatibility

- `scan()`, `scanFilterRules()`, `addRules()`, `compile()`, `clearRules()`, `clear()`,
  `setModules()`, `setMaxFileSize()`, `getTiming()`, `getStats()` keep their signatures.
- Result array shape and the non-enumerable `diagnostics` property are unchanged.
- New: `ScanInProgressError` (`code: 'SCAN_IN_PROGRESS'`) is exported from the package root and
  thrown only when rules are mutated during an in-flight scan.
- Removed internals: `filterScanDiagnostics`, `filterDecisionCache`, `filterModuleCache` were
  instance fields without a documented contract; they become per-scan and are no longer readable
  from the scanner.
- The public `maxMatches` getter/setter, `includeCaptures`, and rule evaluation semantics are
  unchanged.
- Custom modules are assumed stateless (`initialize` keeps no per-scan state on the instance).
  Modules that store per-scan state on `this` are out of scope for concurrent scans.
  `SekantYaraModule` in the Sekant extension already follows this pattern.


---

## 12. Decisions confirmed

1. **Config during a scan:** `setModules` / `setMaxFileSize` snapshot at scan entry; `maxMatches`
   stays a configure-before-scan setting (it cannot be snapshotted by compiled matchers).
2. **Failed compile:** included in this work — parse into a copy, validate, then publish.
3. **Third-party stateful modules:** documented hard requirement only; no runtime detection or
   compatibility mode.
4. **Hung scans / cancellation:** caller responsibility; no abort or timeout API.
5. **Internal filter caches:** removed; no read-only debug accessors.
6. **Concurrency limit:** none; callers control K.
7. **Error surface:** `ScanInProgressError` is exported from the package root.

## 13. Review notes and residual concerns

Items found while reviewing this design against the implementation. None block the plan; each is
either handled above or called out for a follow-up.

| # | Concern | Status / action |
|---|---|---|
| R1 | `compile()` is not atomic on failure: `parseYaraRuleGroup` pushes into `this.compiledRules` before `validateFilterRegistry()` can throw, so a failed compile can leave partial state. | **Included** in Phase 1 step 6: parse into a copy, validate, then publish; covered by T9. |
| R2 | A scan that never settles keeps `activeScans > 0`, so all rule mutations throw forever. There is no cancellation API. | **Accepted:** caller responsibility; cancellation is out of scope. |
| R3 | `maxMatches` is the one config value that cannot be snapshotted (matchers capture the limits object). | **Accepted:** documented as configure-before-scan (§6.4); the setter does not throw. |
| R4 | `filterModuleCache` byte verification is O(match length) per hit and stores `data.subarray` views, retaining the parent buffer. | Acceptable: per-scan lifetime and bounded by candidate count. Never promote this cache across scans. |
| R5 | AC scratch is `Float64Array(groupCount)` per search (8 bytes/pattern). Very large rule sets multiply this by K. | Fine for typical sets; `Int32Array` halves it if profiling shows pressure. Offsets fit in 32 bits for any realistic buffer. |
| R6 | `getTiming()` remains last-completed-wins under concurrency. | Documented (§6.8, §10). No new API. |
| R7 | Rule-mutation guard covers rules only; `setModules`, `setMaxFileSize`, and `maxMatches` are caller responsibilities. | Intentional scope (G5/D5). Modules/file size snapshot; `maxMatches` documented (R3). |
| R8 | `CommonInterceptScanner.updateRules()` calls `scanner.clear()` + `compile()`. Under the rule-mutation guard, a reload that races an in-flight scan throws; `scanData()` swallows `loadRules()` errors and continues with the previously compiled rules, retrying on a later call. | **Accepted:** no stale half-updated rule set. The extension can serialize/retry reloads later if immediate application is needed. |
| R9 | AC candidate and match accumulation was data-dependent: `AhoCorasick.search()` emitted one candidate per occurrence and simple AC matches were not capped. Measured live usage was ~65–70× the buffer for 1–4 MB repetitive input; 16 MB OOMed at a 4 GB heap. | **Fixed:** AC candidates are capped at `maxMatches × 5` per string and result accumulation at `maxMatches`; see [Performance Optimization](./PERFORMANCE_OPTIMIZATION.md). |

---

## Appendix A — Reproduction scripts

### A.1 Diagnostics bleed

```js
import { InterceptScanner } from './src/interceptScanner.mjs';

const s = new InterceptScanner();
s.compile(`
  filter rule reject_aaa { strings: $a = "aaa" condition: $a }
  filter rule reject_bbb { strings: $b = "bbb" condition: $b }
  rule R {
    strings:
      $x = "aaa" reject(reject_aaa)
      $y = "bbb" reject(reject_bbb)
    condition: any of them
  }`);

const enc = new TextEncoder();
const A = enc.encode('aaa ' + 'z'.repeat(100));
const B = enc.encode('bbb ' + 'z'.repeat(100));
const [ra, rb] = await Promise.all([s.scan(A), s.scan(B)]);
console.log(ra.diagnostics.map(d => `${d.code}:${d.filter}`)); // reject_bbb (wrong)
console.log(rb.diagnostics.map(d => `${d.code}:${d.filter}`)); // reject_bbb
```

---

**Last Updated:** 2026-11-30
