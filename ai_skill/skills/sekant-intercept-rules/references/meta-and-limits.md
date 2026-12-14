# Meta contract, selector semantics and limits

## Universal meta keys

| Key | Required | Value | Meaning |
|---|---|---|---|
| `sk_rule_type` | only in a mixed set | surface discriminator | `"upload_policy"` is confirmed for upload rules. Others are environment specific. Omit in a single-surface set; a wrong value can make a rule invisible. |
| `action` | yes | `block`, `warn`, `report` | Remediation. Overrides the tenant default. Precedence on a clash: block, then warn, then report. |
| `message` | yes | string, 200 max | User-facing text. Falls back to `description`, then to the extension default. |
| `description` | optional | string | Fallback message plus triage metadata. |
| `author`, `confidence` | optional | string | Authoring metadata forwarded on the event. |

## Upload-only selector keys

| Key | Subject | Notes |
|---|---|---|
| `sk_file_ext` | last dot segment, lower cased, no dot | `"docx"` matches `a.docx`, not `a.docx.bak`, `a.docxx`, or a file without a dot. A leading `*.` or `.` is stripped, so `"*.exe"` equals `"exe"`, and `"*.doc*"` becomes `"doc*"`. |
| `sk_file_name` | full file name | Full match. `"ledger"` matches only `ledger`; use `"*ledger*"` for contains. |
| `sk_file_mime` | `File.type` | Empty when the browser cannot determine it, so an unknown MIME matches nothing, not even `"*"`. |

Rules for patterns:

- Glob by default, `/regex/` when the user asks for alternation or anchoring. A glob has only `*` and `?`, so `"docx|xlsx"` is invalid and `/docx|xlsx/` is correct.
- Both forms are a full match and case insensitive. A regex is wrapped in `^(?:...)$`, so inner anchors are harmless.
- Escape backslashes inside the quoted value: `sk_file_name = "/^secret-.*\\.(txt|csv)$/"`.
- One pattern per key. Never an array.
- A present but empty value is an error and the rule is dropped. It never widens into a catch-all.
- All three absent means every file. All three present are ANDed.
- A selector on a download or clipboard rule is a mistake: those surfaces assess the file through `sekant` facts.

## Actions

`block`, `warn`, `report`. A rule that names one is honoured as written. An absent or unrecognised value falls back to the tenant default. One rule has exactly one action, so "warn here, block there" is two rules with complementary conditions.

## Limits

- Rule names: `[A-Za-z_][A-Za-z0-9_]{0,63}`, unique. No hyphens, no dots, no leading digit.
- At most 50 selected upload rules per tab. Download, clipboard and generic scans are not tab-selected.
- Every file pattern and every helper pattern: 200 characters maximum.
- `message`: 200 characters maximum, single line, no markup.

## Engine limits worth designing around

- At most 100 matches recorded per string.
- A 4096-byte verification window for text strings and prefix-anchored regexes.
- Hex jumps capped at 10000 bytes; unbounded jumps use that cap.
- The full buffer is scanned in memory, so very large files are impractical.
- Regex is JS RegExp: no possessive quantifiers, no atomic groups.
- `and` binds tighter than `or`; bitwise and comparison precedence differs from C YARA, so parenthesise.
- No `include`, no external variables, no anonymous strings, no iteration over integer sets or module arrays.

## Failure modes, and what the user sees

| Situation | Behaviour |
|---|---|
| Broken or malformed condition in one rule | that rule evaluates false, neighbours keep working |
| Stray or missing brace | the whole set compiles to zero rules, silently |
| Duplicate rule names | the whole set is rejected, silently |
| Hyphen in a rule name | parse error, the whole set is rejected |
| Missing `condition` | compile throws; rules parsed before it stay active, so a partial set |
| Empty `sk_file_*` | that rule is dropped |
| Invalid `/regex/` in `sk_file_*` | that rule is dropped |
| Bad pattern in a helper | that rule evaluates false |
| `sk_rule_type` present and not the expected value | the rule is skipped by that surface |
| No policy yet pushed | fail-open until the push lands |

Because the first four are silent, always emit syntactically clean rules and run the linter when possible.
