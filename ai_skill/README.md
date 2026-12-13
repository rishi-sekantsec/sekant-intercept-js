# Sekant Intercept Rules

A portable agent skill that authors rules for the Intercept.js engine embedded in Sekant Web Security (Browser Extension). 

Intercept.js rule structure is based on YARA; most YARA rules will work as-is. Intercept.js has expanded capabilities to enable context-aware detection rules & to cover Data Loss Prevention use-cases. 

The skill includes context of the customs modules and extended capabilities, to enable high fidelity rule generation in seconds with your favorite AI (ChatGPT, Claude, Gemini).

The user is not expected to know YARA. Every answer is one fenced `yara` block, with `block`, `warn` or `report` remediation and a user-facing message.

Built by [Sekant Security](https://sekantsecurity.com).

## What it covers

| Surface | What the rule scans |
|---|---|
| Upload policy | The tab URL, with the file chosen later by `meta sk_file_*` |
| Download | The downloaded bytes, `downloadurl`, `taburl`, tags and identity |
| Clipboard | The clipboard bytes, page context and `sekant.clipboard` |
| Generic content scan | Whatever buffer the host supplies |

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
downloads/sekant-intercept-rules-skill.zip          Skill folder for the ChatGPT and Gemini web uploads
sekant-intercept-rules/                             The skill and its references
assets/                                             Plugin logo and icon
plugin.json                                         OpenAI portable manifest
.claude-plugin/plugin.json                          Claude plugin manifest
.claude-plugin/marketplace.json                     Self-hosted Claude marketplace
.antigravity-plugin/plugin.json                     Antigravity plugin manifest
gemini-extension.json                               Legacy Gemini CLI extension manifest
```

## License

Apache-2.0. See [LICENSE](LICENSE).
