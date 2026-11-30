/**
 * Match-cap tests for AC-backed strings.
 *
 * AC candidates are capped at maxMatches × 5 so verification can discard false prefix hits,
 * while the returned result is capped at maxMatches.
 */

import { describe, test, expect } from 'vitest';
import { InterceptScanner } from '../src/index.js';

async function scanString(rule, data, options = {}) {
  const scanner = new InterceptScanner(options);
  scanner.compile(rule);
  const results = await scanner.scan(data);
  return results[0]?.strings?.$a;
}

const LITERAL_RULE = 'rule R { strings: $a = "A" condition: $a }';

describe('AC match caps', () => {
  test('literal AC matches are capped at maxMatches', async () => {
    const info = await scanString(LITERAL_RULE, new Uint8Array(10_000).fill(0x41));

    expect(info.count).toBe(100);
    expect(info.matches).toHaveLength(100);
    expect(info.offsets).toHaveLength(100);
    expect(info.offsets[0]).toBe(0);
    expect(info.offsets.at(-1)).toBe(99);
  });

  test('maxMatches controls the cap and zero disables matches', async () => {
    const data = new Uint8Array(10_000).fill(0x41);

    const capped = await scanString(LITERAL_RULE, data, { maxMatches: 250 });
    expect(capped.count).toBe(250);
    expect(capped.matches).toHaveLength(250);

    const disabled = await scanString(LITERAL_RULE, data, { maxMatches: 0 });
    expect(disabled).toBeUndefined();
  });

  test('the 5x candidate budget lets verification skip false prefix hits', async () => {
    const scanner = new InterceptScanner({ maxMatches: 1 });
    scanner.compile('rule R { strings: $r = /ab[0-9]/ condition: $r }');

    // Four prefix hits fail verification; the fifth is a real match within the 5x budget.
    const results = await scanner.scan('abX'.repeat(4) + 'ab1');

    expect(results).toHaveLength(1);
    expect(results[0].strings.$r.count).toBe(1);
    expect(results[0].strings.$r.offsets).toEqual([12]);
  });
});
