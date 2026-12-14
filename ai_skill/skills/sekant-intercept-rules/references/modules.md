# Intercept custom module reference

Three custom namespaces are registered for rule conditions: `sekant`, `taburl`, `downloadurl`. Standard modules (`pe`, `elf`, `math`, `hash`, `string`, `time`) are auto-loaded, so no `import` is needed.

A missing or invalid URL leaves URL fields empty and makes every URL helper return `false`. Absent values default to `""`, `false`, `0` or `[]`.

## `taburl` and `downloadurl`

`taburl` reads metadata `tab_url` and receives tags from `url_tags`. `downloadurl` reads `secondary_url` and has no tag source.

Values on both: `href`, `scheme`, `hostname`, `port`, `path`, `query`, `fragment`, `origin`, `tags`.

| Helper | Subject | Wildcards | Anchored | Case |
|---|---|---|---|---|
| `hostMatchesGlob(p)` | hostname | `*` crosses dots | yes | insensitive |
| `pathMatchesGlob(p)` | pathname | `*` stops at `/`, `**` crosses segments | yes | sensitive |
| `schemeMatchesGlob(p)` | scheme | `*` | yes | insensitive |
| `hrefMatchesGlob(p)` | whole URL | `*` crosses everything | yes | insensitive |
| `tagMatches(t)` | tag list | none, exact | yes | insensitive |
| `tagMatchesGlob(p)` | tag list | `*`, `?` | yes | insensitive |

Notes:

- `hostname` is canonical: lower cased, punycoded, credentials stripped, one trailing dot removed, default port dropped. Write host values in lower case.
- `hostMatchesGlob("example.com")` is the apex only. Add `*.example.com` for subdomains; the apex is never covered by the glob.
- `scheme` has no colon. `sekant._tab_url_protocol` does include it.
- `port` is empty for the default port, so `taburl.port == ""` tests it.
- `path` is percent-encoded: `%2F` is not `/`. `query` keeps `?`, `fragment` keeps `#`.
- `downloadurl` has no tags, so its tag helpers are always false. Use `taburl` for tags.
- In upload and clipboard scans there is no download URL, so every `downloadurl` helper is false.
- `matches` is a search: `taburl.hostname matches /openai\.com/` also matches `openai.com.evil.com`.

## `sekant` functions

| Function | Meaning |
|---|---|
| `hasFileType(p)` | True when a detected file type matches. Accepts one string or an array of strings; `*` is a wildcard. Returns false when no types were detected, including upload policy mode. |
| `hasUrlTag(t)` | True when the Sekant URL-tag list contains `t`. `taburl.tagMatches` is equivalent and clearer for tab tags. |
| `profileMatchesGlob(p)` | Matches the anchored glob against `profile_email` values. |
| `computerMatchesGlob(p)` | Matches the anchored glob against `computer_name` values. |

Identity is a list, and a single metadata string becomes a one-item list. An unknown or empty list does not match, so `not helper` stays true and the rule remains in force.

## `sekant` values

| Group | Fields | Notes |
|---|---|---|
| Identity | `profile_email`, `computer_name` | arrays. Never compare them to `""`. |
| File metadata | `filename`, `mime`, `file_size` | browser supplied. `file_size` falls back to `filesize`. |
| Tab | `_tab_url`, `_tab_id`, `_tab_url_protocol` | protocol includes `:` |
| Download | `_download_url`, `_download_url_protocol`, `_same_origin` | `_same_origin` compares tab and download origins |
| Reputation | `_reputation`, `_organization`, `_is_new_domain` | `_reputation` labels come from the deployment. Never invent values. |
| URL analysis | `_url_context`, `_url_tags`, `_is_on_blocklist`, `_overall_verdict`, `unfamiliar_site` | `unfamiliar_site` is a boolean |
| Network | `_ip`, `_referrer`, `_referred_by_search` | |
| Classification | `_considered_ai_site`, `_considered_hosting_site`, `_considered_oauth_consent_site`, `_considered_oauth_device_code_site` | engine flags, not the same as tenant tags |
| Service worker | `_tab_url_service_worker_controlled`, `_download_url_service_worker_controlled` | booleans |
| Clipboard | `clipboard` | provenance object, clipboard scans only |

The underscore-prefixed fields are usable in conditions. They are internal context, not alert fields, and they are plain values: never call a helper on them.

Booleans can be written directly (`sekant.unfamiliar_site`) or explicitly (`sekant.unfamiliar_site == true`). Use the explicit form when combining with `or`.

## File facts, file scans only

Available on downloads, and on clipboard payloads that carry bytes. Not available in upload policy mode, and not reliable on plain text clipboard content.

| Field | Meaning |
|---|---|
| `detected_types` | extensions from payload magic bytes, falling back to the filename extension |
| `file_extension` | lower cased final extension from the filename |
| `file_category` | `pdf`, `office`, `archive`, `executable`, `image`, `disk_image`, `database`, `package`, `script`, `other` |
| `is_encrypted` | a recognised PGP/GPG or encrypted PDF, ZIP or RAR signature is present |
| `ext_mismatch_content` | the filename extension conflicts with the detected content |
| `suspicious_double_ext` | document plus executable double extension, such as `invoice.pdf.exe` |

Three different questions: `hasFileType("pdf")` asks whether a type was detected, `file_category == "executable"` asks for a class, `file_extension == "exe"` asks what the name claims. Pick the one that matches the user's wording.

## Clipboard provenance

`sekant.clipboard` normally carries `contentLength`, `contentHash`, `originalTextLength`, `lastModified`, `sourceType` (`programmatic_copy` or `user_copy`), `tabId`, `tabUrl`, `srcUrl`, `srcUrlCategory` and `tabUrlCategory` (`familiar`, `unfamiliar`, `unknown`).

When provenance is unavailable or does not match the pasted text, only the two category fields may be present, both `unknown`. Treat every nested field as optional.

Nested access is a two-level read (`sekant.clipboard.sourceType`). The parser is documented for one-level reads, so nested access is not guaranteed. If a rule needs it, emit it and add `NOTE: verify nested clipboard field access compiles in your build`. If it does not compile, the whole set is rejected.

## Availability matrix

| Construct | Upload policy | Download | Clipboard |
|---|---|---|---|
| `strings:` and byte matching | avoid, buffer is the tab URL | yes | yes |
| `filesize`, `int*()`, `uint*()` | no | yes | yes |
| `math`, `hash`, `pe`, `elf`, `string`, `time` | no | yes | yes |
| file facts and `hasFileType` | no, skipped | yes | binary payloads only |
| `sekant.filename`, `mime`, `file_size` | not meaningful, the file is not chosen yet | yes | where supplied |
| `taburl`, tags, identity, context flags | yes | yes | yes |
| `downloadurl` | no | yes | no |
| `sekant.clipboard` | no | no | yes |
| `sk_file_ext` / `name` / `mime` | yes | no | no |
| `action`, `message` | yes | yes | yes |

A generic content scan behaves like a download scan without `downloadurl`: it has whatever metadata the caller supplies.

## Tag vocabulary

| Tag | Source |
|---|---|
| `sekant_category:ai`, `sekant_category:filehosting`, `sekant_category:email`, `sekant_category:top_100k` | built-in Sekant categories |
| `categorylists:<name>` | customer uploaded category lists |
| `allowlists:<name>` | allowlist entries |
| `blocklists:<name>` | blocklist entries |
| `sekant:<name>` | other Sekant tags |

`tagMatches` is exact, not a prefix: `sekant_category:ai_tools` does not satisfy `tagMatches("sekant_category:ai")`. `sekant:*` is not `sekant_category:*`; the colon and underscore matter.

Customer category lists are addressed by their exact name, `tagMatches("categorylists:<list_name>")`. Wildcards do not apply to this tag: `categorylists:*`, `categorylists:restricted*` and any `tagMatchesGlob` form are wrong. If the admin has not supplied the list name, use a placeholder and add a NOTE.

Only the four values in the table exist. `sekant_category:gaming`, `sekant_category:news`, `sekant_category:social` and any similar value are invented and never match anything. A category outside those four is a tenant list, so it must be written as `categorylists:<name>`. The built-in set is closed; it is not a namespace where new values can be guessed.

## Standard modules

- `math`: `entropy(offset, size)`, `mean`, `deviation`, `min`, `max`, `mode`, `count`, `percentage`, `in_range`.
- `hash`: `md5`, `sha1`, `sha256`, `crc32` over `(offset, size)` or a string.
- `string`: `length(s)`, `to_int(s[, base])`.
- `time`: `now()` in milliseconds.
- `pe`, `elf`: header and section access, for example `pe.number_of_sections`, `pe.imports(...)`.

These only make sense when the buffer is bytes.
