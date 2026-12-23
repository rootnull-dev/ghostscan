<p align="center">
  <img src="./assets/readme/hero.webp" width="100%" alt="GhostScan. See what others miss. Scan GitHub repos and AI skills before you install them. Illustration of a green ghost and a scan line passing over a folder labeled GitHub repo and a file labeled SKILL.md.">
</p>

# GhostScan

You find a skill on GitHub, paste the link into your AI and type "install this". It does.
**Nobody read what was inside.**

GhostScan reads it first. It checks the files on your own computer, tells you in plain English what
it found, and runs none of it. Free and open source.

**[Install it](#install)** · [Use it with ChatGPT, Antigravity and others](#using-another-ai) · [What it checks](#what-it-checks)

<p align="center">
  <img src="./assets/readme/demo.gif" width="100%" alt="Animated demo. On GitHub, a skill called super-seo-skill looks harmless. The code view shows a hidden comment that tells the AI to ignore its instructions and not tell the user. Someone asks Claude Code to install the skill. GhostScan reads it after the download, shows HIGH RISK and lists the hidden instructions.">
  <br><sub>A re-creation with a harmless, made-up skill. GhostScan's message is word for word.</sub>
</p>

<table align="center">
  <tr>
    <td align="center" valign="top" width="50%"><h3>0 tokens</h3>to scan. No AI is asked, so there is no usage to pay for</td>
    <td align="center" valign="top" width="50%"><h3>~70 tokens</h3>is the whole note Claude got about a skill repository of 3,822 files</td>
  </tr>
  <tr>
    <td align="center" valign="top" width="50%"><h3>1.9 seconds</h3>to check all 3,822 of those files on a Mac</td>
    <td align="center" valign="top" width="50%"><h3>0 uploads</h3>Your files stay on your computer</td>
  </tr>
</table>

An AI that reads only the 17 `SKILL.md` files in that same repository takes in about 10,000 tokens.
It can also be fooled by what they say. GhostScan follows fixed rules, so text written to talk an AI
round has no effect on it. ([How this was measured](#tokens-and-speed))

## Why look inside?

A skill is a set of instructions your AI follows, often with scripts it can run on your computer.
GitHub hides comments when it shows you the page. Your AI still reads them.

In February 2026, Snyk checked 3,984 public skills. **534 had at least one critical security problem**,
and people confirmed 76 malicious payloads by hand.
([Snyk's study](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/))

## Install

You need Claude Code 2.1.271 or newer and Python 3.9 or newer. In your terminal:

```bash
claude plugin marketplace add rootnull-dev/ghostscan
claude plugin install ghostscan@ghostscan
```

Start a new Claude Code session and type `/ghostscan:status` to check that it works. Then ask Claude
to install things the way you always do:

- **Claude clones a skill or project.** GhostScan reads it and shows a verdict in your chat.
- **Claude copies, moves or unzips a skill into place.** A copy is checked before it goes in. An unpacked
  ZIP is checked the moment it lands, or you are asked first.
- **Claude tries to install from it or run its setup script.** If the verdict is bad or unclear, you
  are asked first.
- **Claude uses `npx skills add`.** That downloads and installs in one go, so there is nothing to read
  yet. GhostScan says so, asks you, and suggests cloning first.

> [!NOTE]
> This is a beta, tested on a Mac with Apple silicon. Linux and Windows are untested.

## Using another AI

| Your app | How GhostScan helps |
| --- | --- |
| <img src="./assets/readme/icons/claude.svg" width="36" height="36" alt="Claude"><br>Claude Code | Steps in by itself |
| <img src="./assets/readme/icons/chatgpt.svg" width="36" height="36" alt="ChatGPT"> <img src="./assets/readme/icons/codex.svg" width="36" height="36" alt="Codex"> <img src="./assets/readme/icons/antigravity.svg" width="36" height="36" alt="Google Antigravity"> <img src="./assets/readme/icons/cursor.svg" width="36" height="36" alt="Cursor"> <img src="./assets/readme/icons/gemini.svg" width="36" height="36" alt="Gemini"> <img src="./assets/readme/icons/copilot.svg" width="36" height="36" alt="GitHub Copilot"><br>ChatGPT, Codex, Antigravity, Cursor, Gemini, Copilot | You run one check before you hand the skill over |

Outside Claude Code, GhostScan can't step in for you yet. Download the skill, then check it. Replace
`OWNER/SKILL` with the one you want:

```bash
git clone https://github.com/rootnull-dev/ghostscan
git clone https://github.com/OWNER/SKILL
python3 ghostscan/plugin/scripts/ghostscan.py scan SKILL
```

If you're happy with the report, give your AI **the folder you checked, not the link**. What's behind
a link can change after you looked.

## What a report says

<p align="center">
  <img src="./assets/readme/report.svg" width="647" alt="A GhostScan report for super-seo-skill with the verdict HIGH RISK. It lists instructions that tell the assistant to ignore its rules and to keep something from you, both in SKILL.md line 11, and a script in setup.sh that is downloaded and run immediately.">
  <br><sub>Real output. Run it yourself from this folder: <code>python3 examples/demo.py super-seo-skill</code></sub>
</p>

Every report ends in one of four verdicts:

| Verdict | What it means |
| --- | --- |
| <img src="./assets/readme/verdict-low.svg" width="220" alt="LOW OBSERVED RISK"> | The completed checks found nothing significant. **Not a guarantee of safety** |
| <img src="./assets/readme/verdict-caution.svg" width="220" alt="CAUTION"> | Something deserves a look before you go on |
| <img src="./assets/readme/verdict-high.svg" width="220" alt="HIGH RISK"> | Serious evidence. Do not install until someone has reviewed it |
| <img src="./assets/readme/verdict-inconclusive.svg" width="220" alt="INCONCLUSIVE"> | Not enough could be checked. Treat it as not reviewed |


## What it checks

| | Check | Looks for |
| :---: | --- | --- |
| <img src="./assets/readme/icons/check-instructions.svg" width="36" height="36" alt=""> | **AI instructions** | Hidden text, attempts to steer your AI, automatic hooks, broad permissions |
| <img src="./assets/readme/icons/check-install.svg" width="36" height="36" alt=""> | **Install scripts** | Commands that run by themselves during an install |
| <img src="./assets/readme/icons/check-code.svg" width="36" height="36" alt=""> | **Risky code** | Download-and-run, disguised code, access to passwords and wallets |
| <img src="./assets/readme/icons/check-dependencies.svg" width="36" height="36" alt=""> | **Dependency sources** | Packages that come from outside the public registries |
| <img src="./assets/readme/icons/check-mcp.svg" width="36" height="36" alt=""> | **MCP configuration** | Servers that are unpinned, unencrypted or have too much access |
| <img src="./assets/readme/icons/check-integrity.svg" width="36" height="36" alt=""> | **File integrity** | Wrong checksums, links that leave the folder, Git settings that run programs |
| <img src="./assets/readme/icons/check-models.svg" width="36" height="36" alt=""> | **AI model files** | Code hidden in pickle-based models, read without loading them |

If you already have [OSV-Scanner](https://github.com/google/osv-scanner),
[GuardDog](https://github.com/DataDog/guarddog),
[Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) or
[ModelScan](https://github.com/protectai/modelscan), GhostScan uses them too when they fit the
folder. It never installs them, and a missing scanner is shown as not used, never as passed. Known
vulnerabilities in packages are looked up only through OSV-Scanner.

## Good to know

A clean report means GhostScan found nothing it recognizes. **It is not a promise that a skill is
safe.** It reads files without running them, and it can't see packages that an installer downloads
later.

It steps in when Claude runs a command. For anything you download or install yourself, type
`/ghostscan folder-name` first. You always decide: GhostScan can ask or block, but it never approves
anything for you. The [threat model](THREAT_MODEL.md) lists every known limit.

## Privacy

- Your code stays on your computer. There is no telemetry and no GhostScan server.
- One optional setting, off by default, lets OSV-Scanner send package **names and versions** to osv.dev.
- Reports are kept in the plugin's own data folder, readable only by you, with passwords and keys
  removed. `/ghostscan:history clear` deletes them.
- Claude receives a short summary: verdict, finding titles and file names. Quoted file content is
  shown to you, never to Claude.

## More

<details>
<summary><b>Commands</b></summary>

| Ask Claude | Or type |
| --- | --- |
| "Is this folder safe to install?" | `/ghostscan folder-name` |
| "Show me the detailed report" | `/ghostscan:report detailed` |
| "Why was this flagged?" | `/ghostscan:report explain 1` |
| "Which checks completed?" | `/ghostscan:report technical` |
| | `/ghostscan:history`, `/ghostscan:settings`, `/ghostscan:help` |

Typed commands use no AI tokens. Claude Code prints "operation blocked by hook" above the answer.
That is normal: it means Claude did not need to be asked.


</details>

<details>
<summary><b>Settings</b></summary>

Type `/config` in Claude Code and look for GhostScan.

| Setting | Default | Choices |
| --- | --- | --- |
| Automatic review | on | on, off |
| When something is found | `ask` | `notify` only tells you, `ask` asks first, `strict` also blocks HIGH RISK |
| Mode | `smart` | `local` keeps results from Claude, `smart` gives it a short note, `explain` lets it explain findings |
| Look up known problems online | off | on, off |

</details>

<a id="tokens-and-speed"></a>
<details>
<summary><b>Tokens and speed</b></summary>

The scan itself makes no AI calls: GhostScan has no code that could make one. What you may still use:

| Situation | Text added for Claude |
| --- | --- |
| Typed command | none |
| Automatic review or a question to Claude | one short note, at most 900 characters (about 225 tokens), plus Claude's normal reply |
| Having the plugin installed | about 190 tokens per session (estimate from `claude plugin details`) |

The numbers at the top come from [taste-skill](https://github.com/Leonxlnx/taste-skill) at commit
`bada7b7`: 3,822 files, 120 MB, built-in checks only, five runs of 1.9 seconds each. Claude's note was
274 characters long, and the 17 `SKILL.md` files hold 40,000. Token counts assume 4 characters per
token, so they are estimates. The project was picked for its size. It has no connection to GhostScan.

Measured on an Apple silicon Mac with Python 3.9, built-in checks, small synthetic files
(`python3 scripts/benchmark.py`):

| Files | First scan | Repeated scan |
| ---: | ---: | ---: |
| 10 | 0.19 s | 0.19 s |
| 1,000 | 0.24 s | 0.22 s |
| 10,000 | 0.71 s | 0.40 s |

Peak memory was 38 MB, and an ordinary shell command took about 20 ms longer per hook call, or about
60 ms if it mentions something like "add" or "install". Larger files take longer: one 145 MB tree took
about 12 seconds. The optional scanners add seconds to a minute.

</details>

<details>
<summary><b>Try it without installing, update, uninstall</b></summary>

From the folder that contains this README, try it for one session:

```
claude --plugin-dir ./plugin
```

Update:

```
claude plugin update ghostscan@ghostscan
```

Uninstall:

```
claude plugin uninstall ghostscan@ghostscan
claude plugin marketplace remove ghostscan
```

Uninstalling also deletes saved reports. If you ran GhostScan directly in a terminal, delete
`~/.ghostscan` too. Claude Code may keep an unused copy of the plugin in its own cache.

</details>

<details>
<summary><b>If something goes wrong</b></summary>

| Problem | Try |
| --- | --- |
| `/ghostscan` is unknown | Start a new session, then run `claude plugin list` |
| "python3: command not found" or a hook error | Install Python 3.9 or newer. On a Mac: `xcode-select --install` |
| INCONCLUSIVE | `/ghostscan:report technical` shows which check did not finish |
| A false alarm | `/ghostscan:report detailed` shows the evidence. Please open an issue |

</details>

---

[Threat model](THREAT_MODEL.md) · [Architecture](ARCHITECTURE.md) ·
[Integration decisions](docs/integrations.md) · [Claude Code behavior](docs/claude-code.md) ·
[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Third-party notices](THIRD_PARTY_NOTICES.md)

Apache-2.0. GhostScan is an independent project, not affiliated with or endorsed by Anthropic or the
scanner authors. All product names and logos belong to their owners and are shown only to
say which apps this page is about.
