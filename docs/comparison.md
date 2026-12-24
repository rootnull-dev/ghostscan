# GhostScan and other scanners

Checked 2026-12-24 against each project's own documentation. These are good tools made for different jobs, and this
page says so when another one fits better. Nothing here was measured against each other.

| You want | Look at |
| --- | --- |
| Someone who does not read code, installing skills through Claude Code | GhostScan |
| Deep skill analysis in a security team or a build pipeline | [SkillSpector](https://github.com/NVIDIA/SkillSpector) or [Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) |
| Known vulnerabilities in dependencies | [OSV-Scanner](https://github.com/google/osv-scanner). GhostScan can use it |
| Malware patterns in npm and PyPI packages | [GuardDog](https://github.com/DataDog/guarddog). GhostScan can use it |
| Hidden code in model files | [ModelScan](https://github.com/protectai/modelscan). GhostScan can use it |

## GhostScan and SkillSpector

SkillSpector is NVIDIA's scanner for AI agent skills ([its README](https://github.com/NVIDIA/SkillSpector), Apache-2.0).
It lists more patterns for skills than GhostScan has, 71 in 17 categories, and can add an AI review.

| Capability | SkillSpector | GhostScan 0.3.0 | Class |
| --- | --- | --- | --- |
| Static rules for skills | 71 patterns, 17 categories, YARA | Seven checks on instructions, code, installs, packages, MCP, integrity and models | Partially implemented |
| Folder, file, archive | Yes | Yes | Already implemented (archives since 0.3.0) |
| Git address | Downloads it itself | Claude or you clone it, then it is read | Already implemented, in another way |
| Collections | Yes | Yes, since 0.3.0 | Already implemented |
| JSON, Markdown, SARIF | Yes | Yes, since 0.3.0 | Already implemented |
| Suppressing known findings | Baseline file | Accepted findings, which stay visible and never change the verdict | Already implemented, in another way |
| Known vulnerabilities | Live lookups at osv.dev | Through OSV-Scanner, only if you switch it on | Partially implemented |
| AI review of findings | Optional | None. It costs tokens, sends content away and can be talked round | Intentionally excluded |
| Score from 0 to 100 | Yes | Four verdicts and separate coverage | Incompatible with our vision |
| Runs as an MCP server | Yes | No. It would add a running service | Intentionally excluded |
| Reviews before Claude Code installs | Not described in the part of its README we read | Yes | GhostScan only |
| Comparison with the previous review | Not described there | Yes | GhostScan only |
| Runtime needs | Python 3.12 or newer and packages | Python 3.9, nothing else | |

"Not described there" means only that. The page was longer than we could load in full.

### Should GhostScan use SkillSpector as an optional engine?

Yes in principle, not in 0.3.0.

| Question | Answer |
| --- | --- |
| Compatibility | JSON and SARIF output fit an adapter. It needs Python 3.12 or 3.13, so it must run as a separate program |
| License | Apache-2.0, the same as GhostScan |
| Installation | From Git with pip or uv, or Docker. GhostScan would never install it |
| Privacy | `--no-llm` turns the AI stage off. Its osv.dev lookups send package names, so an adapter must be able to stop them, or stay off until you allow lookups |
| Maintenance | One more output format to follow, and its score would have to be left out |

Missing before it can ship: a run against the real program on harmless fixtures, as for the other four, and a confirmed
way to keep it offline. Until then GhostScan does not mention it in reports, because it would only ever say "not installed".
