/**
 * Concurrent scan tests
 *
 * Verifies that overlapping scans keep their filter diagnostics separate, that rule
 * mutation is rejected while a scan is in flight, and that a failed compile leaves the
 * previously published rule set intact.
 */

import { describe, test, expect } from 'vitest';
import { InterceptScanner, ScanInProgressError } from '../src/index.js';
import { BaseCustomModule } from '../src/interceptCustomModules.mjs';

function deferred() {
  let resolve;
  const promise = new Promise((res) => { resolve = res; });
  return { promise, resolve };
}

const RULE_WITH_FILTER = `
  filter rule gate_filter {
    condition:
      gate.ok
  }
  rule HasShort {
    strings:
      $a = "abc" reject(gate_filter)
    condition:
      $a
  }
`;

function rejectionCount(results, filterName) {
  const entry = results.diagnostics.find(
    (diagnostic) => diagnostic.code === 'filter-rejection-count' && diagnostic.filter === filterName,
  );
  return entry ? Number(entry.message.match(/rejected (\d+)/)[1]) : undefined;
}

describe('concurrent scans', () => {
  test('rule changes are rejected while a scan is in flight', async () => {
    const scanner = new InterceptScanner();
    scanner.compile('rule R { strings: $a = "abc" condition: $a }');

    const pending = scanner.scan('abc');

    let error;
    try {
      scanner.compile('rule X { condition: true }');
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(ScanInProgressError);
    expect(error.code).toBe('SCAN_IN_PROGRESS');
    expect(error.activeScans).toBe(1);
    expect(() => scanner.addRules('rule X { condition: true }')).toThrow(ScanInProgressError);
    expect(() => scanner.clearRules()).toThrow(ScanInProgressError);
    expect(() => scanner.clear()).toThrow(ScanInProgressError);

    await expect(pending).resolves.toHaveLength(1);
    expect(() => scanner.compile('rule X { condition: true }')).not.toThrow();
  });

  test('overlapping scans keep their filter rejection counts separate', async () => {
    const gates = { A: deferred(), B: deferred() };
    const started = { A: deferred(), B: deferred() };

    class GateModule extends BaseCustomModule {
      constructor() {
        super('gate');
      }

      async initialize(_data, metadata) {
        started[metadata.id].resolve();
        await gates[metadata.id].promise;
        return {};
      }

      createModule() {
        return { ok: true };
      }
    }

    const scanner = new InterceptScanner({ modules: { gate: new GateModule() } });
    scanner.compile(RULE_WITH_FILTER);

    const scanA = scanner.scan('abc', { id: 'A' });
    const scanB = scanner.scan('abc abc', { id: 'B' });

    await Promise.all([started.A.promise, started.B.promise]);
    gates.B.resolve();
    const resultB = await scanB;
    gates.A.resolve();
    const resultA = await scanA;

    expect(rejectionCount(resultA, 'gate_filter')).toBe(1);
    expect(rejectionCount(resultB, 'gate_filter')).toBe(2);
  });

  test('a failed compile leaves the previous rule set in place', async () => {
    const scanner = new InterceptScanner();
    scanner.compile('rule Good { strings: $a = "abc" condition: $a }');

    expect(() => scanner.compile(`
      filter rule extra { condition: true }
      rule Broken { strings: $b = "x" }
    `)).toThrow('missing condition');

    expect(scanner.compiledFilterRules.some((rule) => rule.name === 'extra')).toBe(false);
    const results = await scanner.scan('abc');
    expect(results.map((rule) => rule.rule)).toEqual(['Good']);
  });
});
