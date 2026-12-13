# Sekant Intercept Rules

A portable agent skill that writes YARA rules for the Sekant Intercept engine inside the Sekant browser extension. It covers upload policy, download, clipboard and generic content scans. The skill encodes the Intercept module surface, upload file selectors, the meta contract, the tag vocabulary and the engine limits, so the rules it returns load without silent failures.

The reader is a customer admin who does not know YARA. Every answer is one fenced `yara` block, with `block`, `warn` or `report` remediation and a user-facing message.

Built by [Sekant Security](https://sekantsecurity.com).

## What it covers

| Surface | What the rule scans |
|---|---|
| Upload policy | The tab URL, with the file chosen later by `meta sk_file_*` |
| Download | The downloaded bytes, `downloadurl`, `taburl`, tags and identity |
| Clipboard | The clipboard bytes, page context and `sekant.clipboard` |
| Generic content scan | Whatever buffer the host supplies |

## What it does not do

- No Sigma, Suricata, Snort, KQL or other rule languages.
- No backend, API, UI or deployment discussion.
- No invented modules, helpers, meta keys or category tags.

## Install

- **Claude**: install from the Claude directory once listed, or add this repository as a marketplace and install `sekant-intercept-rules`.
- **ChatGPT and Codex**: install from the universal plugin directory once listed.
- **ChatGPT and Gemini web**: download [downloads/sekant-intercept-rules-skill.zip](downloads/sekant-intercept-rules-skill.zip), unzip it, and upload the `sekant-intercept-rules` folder as a skill.
- **Antigravity**: install from the Antigravity Marketplace once listed, or run `agy plugin install <repository-url>`.
- **Gemini CLI**: run `gemini extensions install <repository-url>` for the legacy extension gallery.

### Claude Code from a repository

```
/plugin install sekant-intercept-rules --marketplace your-org/sekant-intercept-rules
```

Replace `your-org/sekant-intercept-rules` with the repository that holds the marketplace.

## Package layout

```
plugin.json                            OpenAI portable manifest
.claude-plugin/plugin.json             Claude plugin manifest
.claude-plugin/marketplace.json        Self-hosted Claude marketplace
.antigravity-plugin/plugin.json        Antigravity plugin manifest
gemini-extension.json                  Legacy Gemini CLI extension manifest
downloads/sekant-intercept-rules-skill.zip  Skill folder for the ChatGPT and Gemini web uploads
skills/sekant-intercept-rules/         The skill and its references
assets/                                Plugin logo and icon
```

## Validation

The bundle passes `claude plugin validate`, `agy plugin validate`, `gemini extensions validate` and the OpenAI Agent Plugins schema. Run every check with one command:

```powershell
.\scripts\validate-all.ps1
```

## License

Apache-2.0. See [LICENSE](LICENSE).
