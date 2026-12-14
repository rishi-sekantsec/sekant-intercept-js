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

Repository: `https://github.com/rishi-sekantsec/sekant-intercept-js`
Plugin folder: `ai_skill`
Zip downloads: `https://github.com/rishi-sekantsec/sekant-intercept-js/tree/main/ai_skill/downloads`

### 1. Claude Code CLI

```powershell
claude plugin marketplace add rishi-sekantsec/sekant-intercept-js
claude plugin install sekant-intercept-rules@sekant-tools
claude plugin details sekant-intercept-rules
```

`details` should show `Skills (1) sekant-intercept-rules`. Invoke it in a session with `/sekant-intercept-rules:sekant-intercept-rules` or just ask a matching question.

### 2. Codex CLI

```powershell
codex plugin marketplace add rishi-sekantsec/sekant-intercept-js
codex plugin add sekant-intercept-rules@sekant-tools
codex plugin list --marketplace sekant-tools
```

Start a new Codex session, run `/skills` to confirm `sekant-intercept-rules` is listed, and invoke it with `$sekant-intercept-rules`.

### 3. Antigravity CLI

```powershell
agy plugin install https://github.com/rishi-sekantsec/sekant-intercept-js/tree/main/ai_skill
agy plugin list
```

Run `/skills reload` in a session, then invoke the skill with `/sekant-intercept-rules`.

### 4. claude.ai website: GitHub marketplace

1. Open https://claude.ai and go to **Customize**, then **Plugins**.
2. Select **Add**, then **Add marketplace**.
3. Enter `https://github.com/rishi-sekantsec/sekant-intercept-js` and confirm.
4. Open **Sekant Intercept Rules** and select **Add**.
5. Use it in chat, Cowork, the desktop app or Claude Code.

### 5. claude.ai website: ZIP upload

1. Open `https://github.com/rishi-sekantsec/sekant-intercept-js/tree/main/ai_skill/downloads` and download `sekant-intercept-rules-skill.zip`.
2. In claude.ai open **Customize**, then **Plugins**.
3. Select **Add**, then **Upload plugin**, and choose the zip file.
4. Open the added plugin; its skill is now available in chat.

### 6. chatgpt.com website: ZIP upload

1. Download `sekant-intercept-rules-skill.zip` from the downloads folder above.
2. Open https://chatgpt.com and go to **Plugins**.
3. Select **Create plugin**, then **Upload**, and choose the zip file.
4. Complete the plugin details it asks for and install it.
5. Start a new chat and invoke the skill, or ask a matching question.

### 7. gemini.google.com website: ZIP upload

1. Download `sekant-intercept-rules-skill.zip` from the downloads folder above.
2. Extract it. The folder you select must contain `SKILL.md` at its first level.
3. Open https://gemini.google.com and go to **Customize**, then **Skills**.
4. Select **Create**, then **Upload**, and choose the extracted folder.
5. Name it `Sekant Intercept Rules` and select **Create**.

## Package layout

```
downloads/sekant-intercept-rules-skill.zip          Archive for claude.ai, chatgpt.com and gemini.google.com uploads
skills/sekant-intercept-rules/                      The skill and its references
assets/                                             Sekant Security logo and icon
plugin.json                                         OpenAI portable manifest
.claude-plugin/plugin.json                          Claude plugin manifest
.claude-plugin/marketplace.json                     Claude marketplace manifest
.antigravity-plugin/plugin.json                     Antigravity plugin manifest
gemini-extension.json                               Legacy Gemini CLI extension manifest
```

## License

Apache-2.0. See [LICENSE](LICENSE).
