/**
 * Used-module laziness tests for normal rules.
 *
 * PE/ELF parsing and custom-module initialization should only happen when the compiled rules
 * actually reference the module.
 */

import { readFileSync } from 'node:fs';
import { describe, test, expect } from 'vitest';
import { InterceptScanner } from '../src/index.js';
import { BaseCustomModule } from '../src/interceptCustomModules.mjs';

const PE_SAMPLE = readFileSync(new URL('../test_files/test_pe32.exe', import.meta.url));
const ELF_SAMPLE = readFileSync(new URL('../test_files/test_elf64.bin', import.meta.url));

function timerModules(scanner) {
  return scanner.getTiming().scan.modules;
}

describe('used-module laziness', () => {
  test('an unused custom module is not loaded or initialized', async () => {
    class CountingModule extends BaseCustomModule {
      constructor() {
        super('counting');
        this.initializedLengths = [];
      }

      async initialize(data) {
        this.initializedLengths.push(data.length);
        return {};
      }

      createModule() {
        return { ok: true };
      }
    }

    const moduleInstance = new CountingModule();
    const scanner = new InterceptScanner({ modules: { counting: moduleInstance } });
    scanner.compile('rule R { strings: $a = "abc" condition: $a }');

    await scanner.scan('abc');

    expect(moduleInstance.isLoaded()).toBe(false);
    expect(moduleInstance.initializedLengths).toEqual([]);
  });

  test('a referenced custom module is initialized once', async () => {
    class CountingModule extends BaseCustomModule {
      constructor() {
        super('counting');
        this.initializedLengths = [];
      }

      async initialize(data) {
        this.initializedLengths.push(data.length);
        return {};
      }

      createModule() {
        return { ok: true };
      }
    }

    const moduleInstance = new CountingModule();
    const scanner = new InterceptScanner({ modules: { counting: moduleInstance } });
    scanner.compile('rule R { strings: $a = "abc" condition: $a and counting.ok }');

    await scanner.scan('abc');

    expect(moduleInstance.isLoaded()).toBe(true);
    expect(moduleInstance.initializedLengths).toEqual([3]);
  });

  test('a module registered after compile is initialized when referenced', async () => {
    class LaterModule extends BaseCustomModule {
      constructor() {
        super('later');
        this.initializedLengths = [];
      }

      async initialize(data) {
        this.initializedLengths.push(data.length);
        return {};
      }

      createModule() {
        return { ok: true };
      }
    }

    const moduleInstance = new LaterModule();
    const scanner = new InterceptScanner();
    scanner.compile('rule R { condition: later.ok }');
    scanner.setModules({ later: moduleInstance });

    const results = await scanner.scan('abc');

    expect(results).toHaveLength(1);
    expect(moduleInstance.isLoaded()).toBe(true);
    expect(moduleInstance.initializedLengths).toEqual([3]);
  });

  test('entrypoint triggers the matching binary parser', async () => {
    const peScanner = new InterceptScanner({ timing: { enabled: true } });
    peScanner.compile('rule UsesEntrypoint { condition: entrypoint >= 0 }');
    await peScanner.scan(PE_SAMPLE);
    expect(timerModules(peScanner).pe).toBeGreaterThan(0);

    const elfScanner = new InterceptScanner({ timing: { enabled: true } });
    elfScanner.compile('rule UsesEntrypoint { condition: entrypoint >= 0 }');
    await elfScanner.scan(ELF_SAMPLE);
    expect(timerModules(elfScanner).elf).toBeGreaterThan(0);
  });

  test('PE/ELF parsing is skipped unless a rule references the module', async () => {
    const peScanner = new InterceptScanner({ timing: { enabled: true } });
    peScanner.compile('rule NoPE { strings: $a = "not-present" condition: $a }');
    await peScanner.scan(PE_SAMPLE);
    expect(timerModules(peScanner).pe).toBe(0);

    peScanner.compile('rule UsesPE { condition: pe.entry_point >= 0 }');
    await peScanner.scan(PE_SAMPLE);
    expect(timerModules(peScanner).pe).toBeGreaterThan(0);

    const elfScanner = new InterceptScanner({ timing: { enabled: true } });
    elfScanner.compile('rule NoELF { strings: $a = "not-present" condition: $a }');
    await elfScanner.scan(ELF_SAMPLE);
    expect(timerModules(elfScanner).elf).toBe(0);

    elfScanner.compile('rule UsesELF { condition: elf.entry_point >= 0 }');
    await elfScanner.scan(ELF_SAMPLE);
    expect(timerModules(elfScanner).elf).toBeGreaterThan(0);
  });
});
