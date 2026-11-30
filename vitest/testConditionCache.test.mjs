/**
 * Condition AST cache tests.
 *
 * The AST is cached on the compiled rule, so repeated scans must still evaluate against
 * each scan's own string facts, and recompilation must not reuse a stale rule AST.
 */

import { describe, test, expect } from 'vitest';
import { InterceptScanner } from '../src/index.js';

describe('condition AST cache', () => {
  test('cached ASTs evaluate each scan against its own facts', async () => {
    const scanner = new InterceptScanner();
    scanner.compile('rule R { strings: $a = "A" condition: #a == 2 }');

    expect(await scanner.scan('AA')).toHaveLength(1);
    expect(await scanner.scan('AAA')).toHaveLength(0);
    expect(await scanner.scan('AA')).toHaveLength(1);
  });

  test('compiling after a scan adds rules without stale AST state', async () => {
    const scanner = new InterceptScanner();
    scanner.compile('rule A { strings: $a = "alpha" condition: $a }');
    expect(await scanner.scan('alpha beta')).toHaveLength(1);

    scanner.compile('rule B { strings: $b = "beta" condition: $b }');
    const results = await scanner.scan('alpha beta');

    expect(results.map((result) => result.rule).sort()).toEqual(['A', 'B']);
  });
});
