# Integration decisions

Verified 2026-12-23. Full facts, flags and sources: [research/scanners.md](research/scanners.md).

| Project | License | Size | Local? | Decision |
| --- | --- | --- | --- | --- |
| OSV-Scanner 2.8.1 | Apache-2.0 | 60 MB | Needs a local database or online lookups | **Integrated.** Off until lookups are allowed or its offline database exists |
| GuardDog 3.2.0 | Apache-2.0 | small, plus Python packages | Yes, when its list refresh is held back | **Integrated** |
| Skill Scanner 2.3.4 | Apache-2.0 | 5 MB, plus Python packages | Yes, with AI and cloud checks off | **Integrated.** Slow on big collections |
| ModelScan 0.8.8 | Apache-2.0 | small, plus numpy | Yes | **Integrated**, for model files only |
| SkillSpector | Apache-2.0 | Python 3.12 or 3.13 plus packages, not measured | Yes with `--no-llm`, except live lookups at osv.dev | Later, as an option. See [comparison](comparison.md) |
| ClamAV | GPL-2.0 | 150 MB, plus signatures and 3-4 GB of memory | Yes | Later. Heavy for this audience |
| Scorecard | Apache-2.0 | 27 MB | No, asks GitHub | Later. Measures project hygiene, not malice |
| Syft | Apache-2.0 | 29 MB | Yes | Later. An inventory, not an assessment |
| Cosign | Apache-2.0 | 100 MB | Partly | Later. You must already know who should have signed |
| MCP Scanner | Apache-2.0 | small | Its config modes **start the servers** | Left out: breaks the "never run it" rule |
| malicious-packages | Apache-2.0 | 400 MB of data | Data only | Not copied. OSV-Scanner already covers it |

Every integrated adapter was run against the real tool on harmless fixtures. ClamAV, Syft, Scorecard, Cosign
and SkillSpector were assessed from documentation only.
