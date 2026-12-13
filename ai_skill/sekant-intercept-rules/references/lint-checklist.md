# Manual lint checklist

Apply this before returning rules. It covers the same ground as the optional development linters, in a form that needs no execution.

## Structural

1. **Braces.** One `{` and one `}` per rule, plus each `meta:`, `strings:` and `condition:` block. Braces inside a quoted message or inside a `/regex/` quantifier do not count; verify by eye, not by counting every character.
2. **Condition.** Every rule has `condition:`. Every rule with `strings:` references them, directly or with `any of them`.
3. **Names.** `[A-Za-z_][A-Za-z0-9_]{0,63}`, unique across the set. No hyphens, no dots, no leading digit. A hyphen or a duplicate name rejects the entire set silently.
4. **Parentheses.** Every `(` has a `)`. Every `and not (` wraps the complete exemption set.
5. **Quotes.** Every meta string opens and closes. Backslashes inside a regex string are doubled.

## Meta

6. **action** present, and exactly `block`, `warn` or `report`. A typo silently falls back to the tenant default.
7. **message** present, 200 characters or fewer, single line, no markup.
8. **sk_rule_type** is `"upload_policy"` on upload rules and absent on download, clipboard and generic rules.
9. **sk_file_ext / name / mime** only on upload rules. Never empty, never an array, each value 200 characters or fewer, one pattern per key.

## Surface

10. **Upload rule:** no `downloadurl`, no `sekant` file facts (`hasFileType`, `file_category`, `file_extension`, `is_encrypted`, `ext_mismatch_content`, `suspicious_double_ext`), no content strings. The buffer is the tab URL.
11. **Download rule:** no `sk_file_*`. Test the file through `sekant` facts or content.
12. **Clipboard rule:** no `downloadurl`, no `sk_file_*`. The clipboard bytes are the buffer.
13. **Identity:** never compare `sekant.profile_email` or `sekant.computer_name` to `""`. Use `profileMatchesGlob` and `computerMatchesGlob`.
14. **Underscore fields:** read them as values only. Never call a helper on them (`sekant._tab_url.x` does not parse).
15. **Nested clipboard:** `sekant.clipboard.<field>` is a two-level read. If used, add `NOTE: verify nested clipboard field access compiles in your build`.
16. **Banned:** `import`, `include`, `global rule` unless explicitly requested, anonymous strings, integer-set loops, array iteration.

## Set level

17. At most 50 upload rules, because that is the per-tab cap.
18. Every `matches` regex is anchored with `^...$`, or deliberately a search.
19. Host values are lower case, and host tests use `==` or a helper, never a raw URL string.
20. The allowlist veto appears in every rule the user wants silent on allowlisted sites.
21. Any `sekant_category:<value>` is one of `ai`, `filehosting`, `email`, `top_100k`. Any other value is invented and never matches; use a tenant category list instead.
22. A tenant category list is `tagMatches("categorylists:<list_name>")`, exact name. `categorylists:*` and any wildcard form are invalid.

## Quick repair table

| Symptom | Fix |
|---|---|
| whole set stops working after an edit | look for a stray brace, a duplicate name, or a hyphen in a name |
| a rule never fires | check the surface: file facts in an upload rule, `downloadurl` outside a download, unanchored assumptions |
| a warning never appears | check the tag spelling and that the tag actually exists |
| an allowlisted site still prompts | the rule is missing `and not taburl.tagMatchesGlob("allowlists:*")` |
| an exemption never applies | look for `not (A or not B)`, which inverts the intent |
