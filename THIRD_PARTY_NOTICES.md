# Third-party notices

GhostScan contains no third-party code. It can start the scanners below **if you installed them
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
