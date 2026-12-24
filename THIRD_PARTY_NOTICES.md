# Third-party notices

The GhostScan plugin contains no third-party code. It can start the scanners below **if you installed them
yourself**, and it reads their results. They are separate programs under their own licenses.
None of these projects or companies endorses GhostScan.

| Project | Copyright | License |
| --- | --- | --- |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Google LLC and the OSV-Scanner authors | Apache-2.0 |
| [GuardDog](https://github.com/DataDog/guarddog) | 2022-present Datadog, Inc. | Apache-2.0 |
| [Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) | 2026 Cisco Systems, Inc. and its affiliates | Apache-2.0 |
| [ModelScan](https://github.com/protectai/modelscan) | 2023 Protect AI | Apache-2.0 |

GuardDog's notice: "Datadog guarddog. Copyright [2022-Present] Datadog, Inc. This product includes
software developed at Datadog (https://www.datadoghq.com/)."

With online lookups on, OSV-Scanner queries [osv.dev](https://osv.dev), which includes records from
the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) project (Apache-2.0).

`tests/fixtures/adapters/` holds short output samples produced by these tools on synthetic files.

Development of this repository used role definitions from [ruflo](https://github.com/ruvnet/ruflo)
(MIT). No ruflo code is included.

[SkillSpector](https://github.com/NVIDIA/SkillSpector) (NVIDIA, Apache-2.0) was read as a reference for 0.3.0. No code,
rules or text from it are included, and GhostScan does not start it.

## Icons on the README page

`assets/icons/` and the verdict labels are original GhostScan artwork, drawn by `scripts/icons.py`.

The icons in `assets/readme/icons/` are not part of the plugin. App logos belong to their owners.

| Icons | Source | License |
| --- | --- | --- |
| Claude, ChatGPT, Codex, Antigravity, Cursor, GitHub Copilot | [gilbarbara/logos](https://github.com/gilbarbara/logos) | CC0-1.0 |
| GitHub mark in the demo | [Simple Icons](https://github.com/simple-icons/simple-icons) | CC0-1.0 |
| Gemini | [Devicon](https://github.com/devicons/devicon) | MIT, text in [LICENSES.txt](assets/readme/icons/LICENSES.txt) |
| `check-*` | [Lucide](https://github.com/lucide-icons/lucide) | ISC, text in [LICENSES.txt](assets/readme/icons/LICENSES.txt) |
