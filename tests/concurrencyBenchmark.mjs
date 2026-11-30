/**
 * Serial vs concurrent scan throughput benchmark.
 *
 * This is a benchmark, not a timing assertion in the unit suite. It warms up, takes the
 * median of several runs per concurrency level, and applies generous gates so environment
 * noise does not make normal runs fail.
 *
 * Usage: node tests/concurrencyBenchmark.mjs
 */

import { performance } from 'node:perf_hooks';
import { InterceptScanner } from '../src/index.js';
import { BaseCustomModule } from '../src/interceptCustomModules.mjs';

const BATCH = 8;
const LEVELS = [1, 2, 4, 8];
const WARMUP_RUNS = 2;
const TIMED_RUNS = 5;

function makeData(size, seed = 1) {
  const data = new Uint8Array(size);
  let state = seed >>> 0;
  for (let i = 0; i < size; i++) {
    state = (state * 1664525 + 1013904223) >>> 0;
    data[i] = state & 0xff;
  }
  return data;
}

function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  const median = sorted[Math.floor(sorted.length / 2)];
  const variance = values.reduce((sum, value) => sum + (value - mean) ** 2, 0) / values.length;
  const stddev = Math.sqrt(variance);
  return { mean, median, stddev, cv: mean === 0 ? 0 : stddev / mean };
}

async function runBatch(scanner, buffers, concurrency) {
  const start = performance.now();
  if (concurrency === 1) {
    for (const buffer of buffers) await scanner.scan(buffer);
  } else {
    for (let i = 0; i < buffers.length; i += concurrency) {
      await Promise.all(buffers.slice(i, i + concurrency).map((buffer) => scanner.scan(buffer)));
    }
  }
  return performance.now() - start;
}

async function benchmark(name, scanner, buffers) {
  for (let i = 0; i < WARMUP_RUNS; i++) {
    await runBatch(scanner, buffers, BATCH);
  }

  const rows = [];
  for (const concurrency of LEVELS) {
    const samples = [];
    for (let i = 0; i < TIMED_RUNS; i++) {
      samples.push(await runBatch(scanner, buffers, concurrency));
    }
    rows.push({ concurrency, ...stats(samples) });
  }

  const baseline = rows.find((row) => row.concurrency === 1).median;
  console.log(`\n${name}`);
  console.log('  K   median      mean      stddev     CV      speedup');
  for (const row of rows) {
    console.log(
      `  ${String(row.concurrency).padEnd(3)} ${row.median.toFixed(1).padStart(8)}ms ` +
      `${row.mean.toFixed(1).padStart(8)}ms ${row.stddev.toFixed(1).padStart(8)}ms ` +
      `${(row.cv * 100).toFixed(1).padStart(5)}% ${(baseline / row.median).toFixed(2).padStart(8)}x`
    );
  }
  return rows;
}

function gate(results, workload, concurrency, limit) {
  const baseline = results.find((row) => row.concurrency === 1).median;
  const selected = results.find((row) => row.concurrency === concurrency).median;
  const ratio = selected / baseline;
  const passed = ratio <= limit;
  console.log(
    `  gate ${workload} K=${concurrency}: ${ratio.toFixed(2)}x ` +
    `(limit ${limit.toFixed(2)}x) ${passed ? 'PASS' : 'FAIL'}`
  );
  return passed;
}

const failures = [];

// W1: CPU-bound matching. Concurrency should not reduce CPU time.
{
  const strings = Array.from({ length: 800 }, (_, i) => `  $s${i} = "pattern_${i}_zzz"`).join('\n');
  const scanner = new InterceptScanner();
  scanner.compile(`rule CpuBound {\n  strings:\n${strings}\n  condition:\n    any of them\n}`);
  const buffers = Array.from({ length: BATCH }, (_, i) => makeData(1024 * 1024, i + 1));
  const results = await benchmark('W1 CPU-bound (800 strings, 1 MB x 8)', scanner, buffers);
  if (!gate(results, 'W1', 4, 1.15)) failures.push('W1');
}

// W3: Async, stateless custom module. The 20 ms initialize should overlap across scans.
{
  class SlowModule extends BaseCustomModule {
    constructor() {
      super('slow');
    }

    async initialize(data) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return { size: data.length };
    }

    createModule(interimResults) {
      return { size: interimResults.size };
    }
  }

  const scanner = new InterceptScanner({ modules: { slow: new SlowModule() } });
  scanner.compile(`
    rule AsyncModule {
      strings:
        $a = "abc"
      condition:
        $a and slow.size == filesize
    }
  `);
  const buffers = Array.from({ length: BATCH }, () =>
    new TextEncoder().encode('abc' + 'x'.repeat(997))
  );
  const results = await benchmark('W3 async module (20 ms x 8)', scanner, buffers);
  if (!gate(results, 'W3', 8, 0.35)) failures.push('W3');
}

// W2: WebCrypto SHA-256. Modest overlap; record the result without requiring a speedup.
{
  const scanner = new InterceptScanner();
  scanner.compile(`
    rule Hashes {
      condition:
        hash.sha256(0, 4194304) != "deadbeef"
    }
  `);
  const buffers = Array.from({ length: BATCH }, (_, i) => makeData(4 * 1024 * 1024, i + 1));
  const results = await benchmark('W2 SHA-256 (4 MB x 8)', scanner, buffers);
  gate(results, 'W2 (recorded)', 8, 1.2);
}

if (failures.length > 0) {
  console.error(`\nBenchmark gates failed: ${failures.join(', ')}`);
  process.exitCode = 1;
} else {
  console.log('\nAll benchmark gates passed.');
}
