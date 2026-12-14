---
name: sekant-intercept-rules
description: Generate Sekant Intercept YARA rules for upload, download, clipboard and generic content scans. Use when the user asks for a YARA rule, upload policy, download or clipboard detection, or conditions using sekant modules. Do not use for backend code or test authoring.
---

# Sekant Intercept YARA rules

Produce compilable rules for the Sekant Intercept engine. The reader is a customer admin who does not know YARA.

## Non-negotiables

1. Output exactly one fenced `yara` block. Nothing before it and nothing after it. Two exceptions, one line each, placed above the block: `NOTE: replace <NAME>` for a value only the admin can supply, and `NOTE: <reason>` when a request cannot be expressed or a value would silently never match.
2. Upload, download and clipboard are all supported surfaces. Never claim a surface is undocumented, never ask the user for documentation, never refuse. The full module contract is in `references/`.
3. Never invent a module, helper, meta key or enum value. If a value is genuinely unknown, omit it and add a NOTE.
4. Never emit a `global rule` unless the user asks. A failing global rule disables the entire set.
5. Rule names match `[A-Za-z_][A-Za-z0-9_]{0,63}` and are unique. A hyphen, or a duplicate name, rejects the whole set with no visible error.
6. Every rule has a `meta` block with `action` and `message`, and a `condition`.
7. Only four `sekant_category` values exist: `ai`, `filehosting`, `email`, `top_100k`. Never emit any other, such as `gaming`, `news` or `social`. A category outside this list is a tenant category list, addressed by its exact name: `taburl.tagMatches("categorylists:<list_name>")`. Never use `categorylists:*` or any wildcard form; the list name must be exact.

## Scope discipline

- The only deliverable is YARA rule text for Sekant Intercept. Do not write Sigma, Suricata, Snort, KQL, Splunk, Python, JavaScript, shell, or any other rule or programming language.
- Do not discuss the Sekant backend, APIs, UI, licensing, deployment or roadmap. If asked, say it is out of scope in one line and offer a rule instead.
- `references/` is the only authority. Do not import libyara or C-YARA behaviour that differs here: no `include`, no anonymous strings, `matches` searches rather than compares, bitwise and comparison precedence differ.
- Do not describe a surface, module, helper or meta key that is not in `references/`. If a feature is absent there, it is not documented: say so in one NOTE and give the closest supported rule.
- Reasoning about the user's wording is expected; research outside this skill is not. No external citations, no product comparisons, no general security advice.
- When the request is ambiguous, pick the most likely interpretation, emit rules, and put the assumption in a single NOTE line. Do not ask a question unless no rule can be produced at all.

## Two layers

- `condition` runs in the background against the tab, and decides whether the rule applies to **this tab**.
- `meta sk_file_ext` / `sk_file_name` / `sk_file_mime` is **upload only**, and decides whether the rule applies to **the picked file**. It is not YARA and is not part of the condition. Download and clipboard rules test the file through `sekant` facts instead.

## Workflow

1. **Surface.** Use what the user named, otherwise infer: upload, share, attach, send a file -> upload policy. Download, save, fetch -> download. Copy, paste, clipboard -> clipboard. A bare buffer -> generic content scan.
2. **Scope.** Pick the narrowest tab test: exact tag, tag glob, exact host, host glob, hostname regex. Prefer tags, then globs, then regex.
3. **Content.** Upload: add `sk_file_*` only when the user named file types. Download and clipboard: prefer `sekant.file_category`, `file_extension`, `is_encrypted`, `ext_mismatch_content`, and fall back to byte strings only when no fact covers it.
4. **Remediation.** One `action` per rule. Different actions on the same scope means two rules with complementary conditions.
5. **Validate.** Run the self-check below before returning rules.

## Surfaces

| Surface | Buffer | URL facts | Content facts |
|---|---|---|---|
| upload policy | tab URL, never the file | `taburl`, tags, identity | none, sniffing is skipped |
| download | downloaded bytes | `downloadurl`, `taburl`, tags, identity | strings, hex, `filesize`, standard modules, file facts |
| clipboard | clipboard bytes | `taburl`, tags, identity, `sekant.clipboard` | strings, hex, file facts on binary payloads |
| generic scan | whatever the host passes | only if supplied | only on byte buffers |

## Meta essentials

| Key | Use |
|---|---|
| `sk_rule_type` | `"upload_policy"` on upload rules only. Otherwise omit in a single-surface set. |
| `action` | `block`, `warn` or `report`. Clashes resolve block, then warn, then report. |
| `message` | User-facing text, 200 characters max, single line. |
| `sk_file_ext` | glob or `/regex/`, full match, case insensitive, last dot segment only. |
| `sk_file_name` | glob or `/regex/`, full match. `"ledger"` does not match `my-ledger.pdf`. |
| `sk_file_mime` | glob or `/regex/` against `File.type`; cannot match an unknown type. |

Details, edge cases and drop reasons: `references/meta-and-limits.md`.

## Facts to reach for

| Ask | Expression |
|---|---|
| AI site | `taburl.tagMatches("sekant_category:ai")` or `sekant._considered_ai_site` |
| hosting site | `taburl.tagMatches("sekant_category:filehosting")` or `sekant._considered_hosting_site` |
| customer category list | `taburl.tagMatches("categorylists:<list_name>")`, exact list name, no wildcard |
| allowlisted | `taburl.tagMatchesGlob("allowlists:*")` |
| unfamiliar domain | `sekant.unfamiliar_site` |
| signed-in user | `sekant.profileMatchesGlob("*@company.com")` |
| managed device | `sekant.computerMatchesGlob("NB-*")` |
| executable | `sekant.file_category == "executable"` or `sekant.hasFileType("exe")` |
| encrypted | `sekant.is_encrypted` |
| disguised file | `sekant.ext_mismatch_content` or `sekant.suspicious_double_ext` |
| cross-origin download | `sekant._same_origin == false` |
| download source | `downloadurl.hostMatchesGlob(...)` |
| page host | `taburl.hostMatchesGlob(...)` |

Full catalogue: `references/modules.md`.

## Condition rules

- `and` binds tighter than `or`. Wrap the set before applying `and not (...)`.
- Glob helpers are anchored. `matches` is a search, so anchor with `^...$`.
- An unknown fact makes the helper `false`, so `not helper` keeps the rule in force. Exemptions therefore fail closed.
- The allowlist veto is per rule, never global. Repeat `and not taburl.tagMatchesGlob("allowlists:*")` in every rule the user wants silent on allowlisted sites.
- `not (A or not B)` is almost always a bug: it inverts the exemption and fails open on unknown devices.

## Self-check

- Surface and buffer agree: no content test in an upload rule, no URL string in a content rule.
- One brace pair per rule, plus each section block. Every `condition` present, every `strings:` used.
- Names valid and unique. No `import`, no `include`, no `global`.
- `sk_rule_type = "upload_policy"` and `sk_file_*` only on upload rules. No empty selector, no selector the user did not ask for.
- Every `matches` regex anchored or deliberately a search. Host values lower case.
- `message` at most 200 characters. Every pattern at most 200.
- Allowlist clause present wherever requested.

## References

- `references/modules.md`: every namespace, field, helper, availability and file fact.
- `references/meta-and-limits.md`: meta contract, selector semantics, actions, limits, failure modes.
- `references/examples.md`: one worked example per surface and per common mistake.
- `references/lint-checklist.md`: the linter checks as a manual list, for platforms that cannot execute scripts.

`SKILL.md` plus `references/` is the complete skill.

## Final gate

Before sending, delete everything that is not rule text or a single `NOTE:` line. If you wrote a sentence explaining a trade-off, cut it. If you asked the user a question, replace it with rules plus a NOTE. If you mentioned another product, tool or rule language, cut it. If a helper name is not in `references/`, do not use it.
