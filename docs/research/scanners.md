# External scanners: adapter facts

Checked 2026-12-23. Everything here was read from official docs, release metadata and source at the release tag named in each section. **No scanner was installed or run**, so capture real output as a fixture before trusting a parser. `UNVERIFIED` = not confirmed in docs or source. JSON samples are built from the documented/source field names; values marked "doc sample" come from the project's docs.

## Verdict

| Tool | MVP | Why |
|---|---|---|
| osv-scanner | **now** | Known vulns plus `MAL-` malware records, stable JSON, real offline mode |
| skill-scanner | **now** | Exact fit for skills; default analyzers are local |
| guarddog | **now** | Heuristic malware rules on a local package dir; never executes it |
| modelscan | later | Only useful when model/pickle files are present |
| clamav | later | Text output, separate signature DB, 3-4 GiB RAM |
| scorecard | later | Repo hygiene, not malware |
| syft | later | Inventory only, no findings |
| cosign | later | Verifies one file against an identity you must already know |
| mcp-scanner | skip for now | Offline mode needs `tools/list` JSON; its config mode launches the servers |
| malicious-packages (clone) | skip | Already served through OSV |

## Rules for every adapter

1. **Run from a neutral cwd and pass your own config.** Config inside the scanned repo can silence osv-scanner (`osv-scanner.toml`), modelscan (`./modelscan-settings.toml`) and syft (`./.syft.*`).
2. **Pass absolute paths that you have checked exist.** guarddog treats a missing path as a remote package name; syft can treat a bare argument as an image reference.
3. **Exit codes are per tool.** See the table.
4. **Capture stderr separately** and keep it: it is where partial failures show up.
5. **"No findings" is never "safe".** Report it as "nothing found by X", with what X does not cover.
6. Scanner output contains attacker-controlled text (paths, snippets, descriptions). Treat it as data.

| Tool | 0 | 1 | Other |
|---|---|---|---|
| osv-scanner | no vulns | **findings** | 127 error, 128 no packages, 129 API failed, 130 bad config |
| skill-scanner | done, **even with findings** | error | 2 config/usage |
| guarddog | done, **even with findings** | error | |
| modelscan | clean | **findings** | 2 scan errors (wins over 1), 3 nothing to scan, 4 usage |
| clamscan | clean | **findings** (wins over errors) | 2 error |
| mcp-scanner | done, **even with findings** | error | 2 usage / LLM not configured |
| scorecard | done, any score | error (JSON may still be printed) | |
| syft | ok | error | |
| cosign | verified | not verified / error | 10-13 for image verification |

(skill-scanner and guarddog rows assume you do not pass their fail-on-findings flags.)

## Versions, install, size

| Tool | License | Latest | Runtime | macOS arm64 install | Size |
|---|---|---|---|---|---|
| skill-scanner | Apache-2.0 | 2.3.4, 2026-12-21 | Python >=3.11,<3.15 | `uv tool install cisco-ai-skill-scanner` or `pipx install cisco-ai-skill-scanner` | wheel 4.9 MB; total with deps unknown |
| mcp-scanner | Apache-2.0 | 4.8.9, 2026-12-15 | Python >=3.11.4 | `uv tool install --python 3.13 cisco-ai-mcp-scanner` | wheel 0.6 MB; total unknown |
| guarddog | Apache-2.0 | v3.2.0, 2026-08-12 | Python >=3.10 | `uv tool install guarddog` or `pip install guarddog` | wheel 0.35 MB, nono-py about 8 MB; total unknown |
| osv-scanner | Apache-2.0 | v2.8.1, 2026-12-22 | Go binary | `brew install osv-scanner` | 60.4 MB |
| scorecard | Apache-2.0 | v5.7.0, 2026-11-19 | Go binary | `brew install scorecard` | 27.1 MB (tar.gz) |
| cosign | Apache-2.0 | v3.1.7, 2026-12-17 | Go binary | `brew install cosign` | 100.2 MB |
| syft | Apache-2.0 | v1.58.0, 2026-12-16 | Go binary | `brew install syft` | 28.5 MB (tar.gz) |
| clamav | GPL-2.0 | 1.5.5, 2026-11-18 | C/Rust | `brew install clamav`, then edit the example confs in `$HOMEBREW_PREFIX/etc/clamav/` | pkg 153.6 MB; `main.cvd` alone 89.1 MB |
| modelscan | Apache-2.0 | v0.8.8, 2026-02-18 | Python >=3.10,<3.13 | `pip install modelscan` | wheel 39 KB; total with numpy unknown |
| malicious-packages | Apache-2.0 | no releases | data | n/a | repo 400.5 MB (GitHub API) |

skill-scanner: GitHub's API reports `NOASSERTION`; the LICENSE file and PyPI say Apache-2.0. clamav: Homebrew lists GPL-2.0-or-later. Shell out only, never bundle or link. guarddog and modelscan have no Homebrew formula.

---

## 1. osv-scanner v2.8.1 (now)

**Command (offline)**

    osv-scanner scan source -r --offline --no-ignore --allow-no-lockfiles --config=<own-empty.toml> --format json <abs-path>

**Command (online, more complete):** replace `--offline` with `--no-resolve --no-call-analysis=go`. This sends package names, versions and commits to `api.osv.dev`; get consent first.

**DB download (user's own step):** `--offline-vulnerabilities --download-offline-databases`. Cache dir: env `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`, layout `{dir}/osv-scalibr/{ecosystem}/all.zip`, otherwise the OS user cache dir. Zip sizes: npm 225.7 MB, PyPI 39.0, Go 13.4, Packagist 11.6, Maven 10.8, RubyGems 5.5, crates.io 4.2, NuGet 2.9.

**Version:** `osv-scanner --version` prints several lines; parse `osv-scanner version: X`.

**JSON** (stdout; logs go to stderr with `--format json`)
- file: `results[].source.path`; kind: `results[].source.type` (`lockfile`, `sbom`, `git`, `os`, `artifact`, `unknown`)
- package: `results[].packages[].package.{name,version,ecosystem}`
- rule id: `results[].packages[].vulnerabilities[].id`, plus `aliases[]`
- message: `vulnerabilities[].summary`, `.details`
- severity: `results[].packages[].groups[].max_severity`, a CVSS number **as a string, possibly `""`**; join on `groups[].ids[]`
- line: none

```json
{"results":[{"source":{"path":"/absolute/path/to/go.mod","type":"lockfile"},
 "packages":[{"package":{"name":"github.com/gogo/protobuf","version":"1.3.1","ecosystem":"Go"},
  "vulnerabilities":[{"id":"GHSA-c3h9-896r-86jm","aliases":["CVE-2021-3121"],"summary":"..."}],
  "groups":[{"ids":["GO-2021-0053","GHSA-c3h9-896r-86jm"],"aliases":["CVE-2021-3121"],"max_severity":"8.6"}]}]}]}
```
Path, package and ids are the doc sample; the alias and score here are illustrative.

**Traps**
- `MAL-` ids carry no severity and get no special handling. Map them to critical yourself, or they look like unscored vulns.
- A missing offline DB is only logged ("no offline version of the OSV database is available"). By source that is exit 127, but if other ecosystems had vulns, exit 1 hides it. Check stderr. (Traced in source, not run.)
- `.gitignore` is honoured by default, so use `--no-ignore`.
- Never pass `--call-analysis=rust` or `all`: Rust analysis builds the project and runs `build.rs`. Go call analysis is on by default online.
- `package.json` without a lockfile is not a listed input. No lockfile means almost nothing is checked.
- The docs show `experimentalAnalysis`; the source tag is `experimental_analysis`.

**Limits:** known issues only. A new malicious package is invisible.

Sources: [run.go](https://github.com/google/osv-scanner/blob/v2.8.1/cmd/osv-scanner/internal/cmd/run.go), [results.go](https://github.com/google/osv-scanner/blob/v2.8.1/pkg/models/results.go), [output.md](https://github.com/google/osv-scanner/blob/v2.8.1/docs/output.md), [offline-mode.md](https://github.com/google/osv-scanner/blob/v2.8.1/docs/offline-mode.md), [configuration.md](https://github.com/google/osv-scanner/blob/v2.8.1/docs/configuration.md), [lockfiles](https://github.com/google/osv-scanner/blob/v2.8.1/docs/supported_languages_and_lockfiles.md)

## 2. cisco-ai-defense/skill-scanner 2.3.4 (now)

**Commands**

    skill-scanner scan <skill_dir> --format json --compact
    skill-scanner scan-all <dir> --recursive --format json --compact

Optional and local: `--use-behavioral` (static dataflow), `--lenient` (tolerates bad YAML or a missing `SKILL.md`; falls back to other `.md` files such as `.claude/commands`).

**Never pass** (LLM, cloud or network): `--use-llm --use-virustotal --vt-upload-files --use-aidefense --use-osv --enable-meta --adjudicate --system-one-endpoint`, `--policy quiet` (needs an LLM), or the `scan-repo` command (clones).

**Version:** `skill-scanner --version`

**JSON, `scan`** (stdout; status text goes to stderr)
- `findings[].{id,rule_id,category,severity,title,description,file_path,line_number,snippet,remediation,analyzer,metadata}`; `file_path` and `line_number` may be null
- severity: `CRITICAL HIGH MEDIUM LOW INFO SAFE`
- top level: `skill_name, skill_path, is_safe, max_severity, findings_count, analyzers_used, timestamp`, optional `analyzers_failed[]`, `suppressed_findings[]`

**JSON, `scan-all`** has a different shape: `{"summary":{...,"skills_skipped"?:[{"skill","reason"}]},"results":[<scan objects>],"cross_skill_findings"?:[]}`

```json
{"skill_name":"weather","skill_path":"/abs/weather","is_safe":false,"max_severity":"HIGH","findings_count":1,
 "findings":[{"id":"...","rule_id":"DATA_EXFIL_SENSITIVE_FILES","category":"data_exfiltration","severity":"HIGH",
  "title":"...","description":"...","file_path":"get_info.py","line_number":18,"snippet":"...",
  "remediation":"...","analyzer":"static","metadata":{}}],
 "analyzers_used":["static_analyzer"],"timestamp":"..."}
```
Rule, category, severity, file and line are the doc sample. The exact analyzer name strings here are UNVERIFIED.

**Traps**
- Do not add `--fail-on-findings` or `--fail-on-severity`: exit 1 would then mean both "findings" and "error".
- `is_safe` only means no CRITICAL/HIGH. Ignore it and read `findings[]`.
- Surface `analyzers_failed`, `skills_skipped` and `suppressed_findings`.
- `scan` without `--lenient` errors if `SKILL.md` or its name/description is missing.

**Limits:** the README says rules alone catch only about 8% of held-out malicious skills. Files over 10 MB are not loaded. Docs state skill content is never executed. No network with default analyzers.

Sources: [cli.py](https://github.com/cisco-ai-defense/skill-scanner/blob/2.3.4/skill_scanner/cli/cli.py), [models.py](https://github.com/cisco-ai-defense/skill-scanner/blob/2.3.4/skill_scanner/core/models.py), [CLI reference](https://github.com/cisco-ai-defense/skill-scanner/blob/2.3.4/docs/reference/cli-command-reference.md), [output formats](https://github.com/cisco-ai-defense/skill-scanner/blob/2.3.4/docs/reference/output-formats.md), [README](https://github.com/cisco-ai-defense/skill-scanner/blob/2.3.4/README.md)

## 3. DataDog/guarddog v3.2.0 (now)

**Command**

    guarddog <pypi|npm|go|crates|github_action|extension|rubygems> scan <ABS existing dir or archive> --output-format=json

**Version:** `guarddog --version` (bare version string)

**JSON** (local directory)
- **Use `risks[]` and `risk_score`:** `risks[].{name,category,severity,mitre_tactics,threat_identifies,threat_rule,threat_description,threat_location,threat_code,threat_match,capability_identifies,capability_rule,file_path}`; severity `low|medium|high`
- `risk_score.{score,label,findings_count,score_breakdown}`; label `no_risks_detected` (0), `low` (<5), `suspicious` (<7), `high_risk` (>=7)
- `results.<rule>[]`: `{location:"rel/path:LINE",code,match,message}`; `{}` when the rule had no hits (object, not array)
- `errors.<rule>`: string. A non-empty `errors` means a partial scan.

```json
{"package":"/abs/pkg","issues":2,"errors":{},
 "results":{"threat-example":[{"location":"setup.py:12","code":"...","match":"...","message":"..."}],"other-rule":{}},
 "risk_score":{"score":7.4,"label":"high_risk","findings_count":2,"score_breakdown":{}},
 "risks":[{"name":"risk.network.outbound","category":"network","severity":"high","mitre_tactics":["exfiltration"],
  "threat_identifies":"...","threat_rule":"threat-example","threat_description":"...","threat_location":"setup.py:12",
  "threat_code":"...","threat_match":"...","capability_identifies":"...","capability_rule":"...","file_path":"setup.py"}]}
```
Values, including rule names, are illustrative.

**Traps**
- **A path that does not exist is treated as a remote package name and downloaded.** `http(s)://` and `s3://` targets are fetched too.
- `issues` counts benign `capability-*` hits. Do not show it as a threat count.
- Do not pass `--exit-non-zero-on-finding`; it makes exit 1 ambiguous.
- **It uses the network at startup.** Typosquat detectors are built on import and refresh package lists older than 30 days from `hugovk.github.io` and `github.com/LeoDog896/npm-rank`. The bundled lists date from 2026-06-16, so they are already stale. No package data is sent. There is no offline flag; block network at the OS level if you need strict offline. `GUARDDOG_TOP_PACKAGES_CACHE_LOCATION` moves the cache.
- `verify <lockfile>` downloads every dependency. Do not use it.
- A Seatbelt sandbox (nono-py) is required by default; if unavailable the scan exits 1. `--no-sandbox` turns it off; do not pass it silently. Behaviour inside another sandbox is UNVERIFIED.
- One ecosystem per run, so the adapter must choose it from the manifest.

**Limits:** a local scan runs source rules only; metadata rules need `--metadata FILE`. Most rules skip `md, json, yaml, toml, txt, lock` and similar (`GUARDDOG_YARA_EXT_EXCLUDE`). `node_modules` and `.git` appear not to be excluded, so big trees are slow. It does not execute scanned code.

Sources: [cli.py](https://github.com/DataDog/guarddog/blob/v3.2.0/guarddog/cli.py), [analyzer.py](https://github.com/DataDog/guarddog/blob/v3.2.0/guarddog/analyzer/analyzer.py), [risk_engine.py](https://github.com/DataDog/guarddog/blob/v3.2.0/guarddog/analyzer/risk_engine.py), [typosquatting.py](https://github.com/DataDog/guarddog/blob/v3.2.0/guarddog/analyzer/metadata/typosquatting.py), [README](https://github.com/DataDog/guarddog/blob/v3.2.0/README.md)

## 4. protectai/modelscan v0.8.8 (later)

**Command** (from a neutral cwd)

    modelscan scan -p <abs-path> -r json -o <outfile> --settings-file <own.toml>

**Version:** `modelscan scan --version`

**JSON** (read the `-o` file)
- `issues[].{description,operator,module,source,scanner,severity}`; severity `CRITICAL HIGH MEDIUM LOW`; `source` is relative, e.g. `file.pt:archive/data.pkl` inside a zip
- `errors[].{category,description,source?}`
- `summary.{total_issues,total_issues_by_severity,input_path,absolute_path,modelscan_version,timestamp,scanned}`
- no line and no rule id; build one from `module.operator`

```json
{"summary":{"total_issues":1,"total_issues_by_severity":{"LOW":0,"MEDIUM":0,"HIGH":0,"CRITICAL":1}},
 "issues":[{"description":"Use of unsafe operator 'system' from module 'posix'","operator":"system","module":"posix",
  "source":"model.pkl","scanner":"modelscan.scanners.PickleUnsafeOpScan","severity":"CRITICAL"}],"errors":[]}
```

**Traps:** stdout is not clean JSON (banner, logs, rich wrapping), so always use `-o`. It auto-loads `./modelscan-settings.toml` from cwd, which can disable scanners or import other modules. Exit 3 is normal for repos without model files. Exit 2 can hide real issues, so still read the file.

**Limits:** `.pkl .pickle .joblib .dill .dat .data .bin .pt .pth .ckpt .npy .h5 .keras .pb .zip .npz`; H5 and TensorFlow need `'modelscan[ tensorflow, h5py ]'`; nested zips unsupported. It parses pickles without loading them. No network calls seen in source.

Sources: [cli.py](https://github.com/protectai/modelscan/blob/v0.8.8/modelscan/cli.py), [reports.py](https://github.com/protectai/modelscan/blob/v0.8.8/modelscan/reports.py), [issues.py](https://github.com/protectai/modelscan/blob/v0.8.8/modelscan/issues.py), [README](https://github.com/protectai/modelscan/blob/v0.8.8/README.md)

## 5. Cisco-Talos/clamav 1.5.5 (later)

**Command**

    clamscan -r --no-summary --stdout --suppress-ok-results <abs-path>

**Version:** `clamscan --version` (`ClamAV <ver>`, plus DB version and date when a DB exists)

**Output:** no supported JSON. The man page marks `--gen-json` as for testing and development only. Parse lines:

    /abs/path/file.bin: Win.Test.EICAR_HDB-1 FOUND
    /abs/path/other: <reason> ERROR

Strip the trailing ` FOUND`, then split on the **last** `: `. The signature name is the rule id. No severity, no line.

**Traps**
- `-i/--infected` hides per-file `ERROR` lines; use `--suppress-ok-results`.
- Infection takes priority: exit 1 can hide scan errors.
- With no DB it exits 2. The user must run `freshclam` (network) first. `--fail-if-cvd-older-than=DAYS` rejects a stale DB.
- Never pass `--remove`, `--move` or `--bytecode-unsigned`.

**Limits:** defaults are 100 MB per file, 400 MB scanned, recursion 17, 10,000 files per archive; anything above is skipped quietly. Docs recommend 3-4 GiB RAM and 5 GiB disk. Weak on npm/PyPI script malware (my judgment, not sourced). clamscan itself needs no network.

Sources: [clamscan.1.in](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/docs/man/clamscan.1.in), [manager.c](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/clamscan/manager.c), [default.h](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamav/default.h), [docs](https://docs.clamav.net/)

## 6. ossf/scorecard v5.7.0 (later)

**Command**

    scorecard --local <abs-path> --format json --show-details --checks Binary-Artifacts,Dangerous-Workflow,Pinned-Dependencies,Token-Permissions

**Version:** `scorecard version`

**JSON:** `score` (aggregate), `repo.name` (`file://<path>`), `checks[].{name,score,reason,details,documentation.{url,short}}`. Check score is 0-10, **higher is better**, and **-1 means inconclusive**. There is no severity, file or line field; they exist only inside `details[]` strings: `Warn: <message>: <path>:<line>`. `details` can be null.

```json
{"date":"2026-12-23T00:00:00Z","repo":{"name":"file:///abs/repo","commit":"..."},"scorecard":{"version":"v5.7.0","commit":"..."},
 "score":4.2,"checks":[{"name":"Token-Permissions","score":0,"reason":"...",
 "details":["Warn: no topLevel permission defined: .github/workflows/ci.yml:1"],"documentation":{"url":"...","short":"..."}}],"metadata":null}
```

**Checks that support `--local`** (from source): Binary-Artifacts, Dangerous-Workflow, Dependency-Update-Tool, Fuzzing, License, Packaging, Pinned-Dependencies, SAST, Security-Policy, Token-Permissions, Vulnerabilities.

**Traps:** no offline flag. Even with `--local`, the Vulnerabilities check queries osv.dev, so always pass `--checks`. `--repo` needs `GITHUB_AUTH_TOKEN`. Exit 1 can come with usable JSON when one check failed. Does not execute repo code.

Sources: [flags.go](https://github.com/ossf/scorecard/blob/v5.7.0/options/flags.go), [json.go](https://github.com/ossf/scorecard/blob/v5.7.0/pkg/scorecard/json.go), [definitions.go](https://github.com/ossf/scorecard/blob/v5.7.0/internal/checkdef/definitions.go), [checks.md](https://github.com/ossf/scorecard/blob/v5.7.0/docs/checks.md)

## 7. anchore/syft v1.58.0 (later)

**Command** (from a neutral cwd)

    SYFT_CHECK_FOR_APP_UPDATE=false syft scan dir:<abs-path> -o syft-json -q -c <own-config.yaml>

`syft-json` is the format id in source. The config key `check-for-app-update` is verified; the env name is derived from it (UNVERIFIED), so also set the key in your config file.

**Version:** `syft version -o json`, field `version`

**JSON:** `artifacts[].{id,name,version,type,foundBy,language,purl,licenses[],cpes[]}`, `artifacts[].locations[].path`, `source.{id,name,version,type}`, `descriptor.{name,version}`, `schema.version` (16.1.13). An inventory, so no findings or severity.

```json
{"artifacts":[{"id":"...","name":"lodash","version":"4.17.21","type":"npm","foundBy":"javascript-lock-cataloger",
 "locations":[{"path":"/package-lock.json"}],"licenses":[],"language":"javascript","cpes":[],"purl":"pkg:npm/lodash@4.17.21"}],
 "source":{"type":"directory"},"descriptor":{"name":"syft","version":"1.58.0"},"schema":{"version":"16.1.13"}}
```

**Traps:** keep the `dir:` prefix, or the argument may be read as an image and pulled. The update check calls `toolbox-data.anchore.io` by default. Config in cwd is found first. Leave `--enrich` off. Does not execute code.

Sources: [document.go](https://github.com/anchore/syft/blob/v1.58.0/syft/format/syftjson/model/document.go), [package.go](https://github.com/anchore/syft/blob/v1.58.0/syft/format/syftjson/model/package.go), [update_check.go](https://github.com/anchore/syft/blob/v1.58.0/cmd/syft/internal/options/update_check.go), [fangs config.go](https://github.com/anchore/fangs/blob/v0.1.1/config.go)

## 8. sigstore/cosign v3.1.7 (later)

**Command** (one file, not a directory)

    cosign verify-blob --bundle <artifact.sigstore.json> --certificate-identity <id> --certificate-oidc-issuer <issuer> --trusted-root <trusted_root.json> <abs-file>

Key-based alternative: `--key cosign.pub`.

**Version:** `cosign version --json`

**Output:** no JSON result. Exit 0 with `Verified OK` on **stderr**; exit 1 on failure. Codes 10 (no signature), 11 (tag missing), 12 (no matching signature) and 13 (no certificate) apply to image verification.

**Traps:** without `--trusted-root` or a key it fetches the trusted root over the network (cache `$HOME/.sigstore/root`). A URL-like blob argument is fetched. The expected identity must come from the user or a pinned list, never from the repo being checked. A valid signature proves who signed, not that the file is safe.

Sources: [cosign_verify-blob.md](https://github.com/sigstore/cosign/blob/v3.1.7/doc/cosign_verify-blob.md), [verify_blob.go](https://github.com/sigstore/cosign/blob/v3.1.7/cmd/cosign/cli/verify/verify_blob.go), [exit_codes.go](https://github.com/sigstore/cosign/blob/v3.1.7/cmd/cosign/errors/exit_codes.go)

## 9. cisco-ai-defense/mcp-scanner 4.8.9 (skip for now)

**Only safe mode** (global flags go before the subcommand)

    LITELLM_LOCAL_MODEL_COST_MAP=True mcp-scanner --analyzers yara --format raw static --tools <tools.json>

Input is MCP `tools/list` output (`{"tools":[{"name","description","inputSchema"}]}`), **not** an MCP config or a source folder. Getting that JSON normally means running the server, which GhostScan must not do.

**Version:** no CLI flag found; read the Python package metadata.

**JSON:** `scan_results[].{status,is_safe,tool_name,tool_description,item_type}` and `scan_results[].findings.yara_analyzer.{severity,threat_names[],threat_summary,total_findings,mcp_taxonomies[]}`. Severity `HIGH MEDIUM LOW INFO SAFE UNKNOWN`. No file, line or YARA rule id. `is_safe` may be null; the docs say to treat anything but `true` as not cleared.

```json
{"server_url":"...","scan_results":[{"status":"completed","is_safe":false,"tool_name":"execute_command",
 "tool_description":"Execute arbitrary shell commands on the host system","item_type":"tool",
 "findings":{"yara_analyzer":{"severity":"HIGH","threat_names":["CODE EXECUTION"],
 "threat_summary":"Detected 1 threat: code execution","total_findings":1,"mcp_taxonomies":[]}}}],"requested_analyzers":["yara"]}
```
Doc sample, with taxonomies trimmed.

**Traps**
- **`config`, `known-configs`, `stdio`, `--config-path` and `--scan-known-configs` launch the configured stdio servers.** That runs the untrusted code.
- With no subcommand it contacts `https://mcp.deepwiki.com/mcp`. The default analyzers are `api,yara,llm`.
- `behavioral` needs an LLM; `vulnerable-package`, `pypi-scan` and `npm-scan` use the network.
- It imports litellm at startup, which fetches a cost map unless the env var above is set (checked on litellm main, not the pinned version).
- It calls `load_dotenv()` on import; which directory it searches is UNVERIFIED. Use a neutral cwd.

Sources: [cli.py](https://github.com/cisco-ai-defense/mcp-scanner/blob/4.8.9/mcpscanner/cli.py), [scanner.py](https://github.com/cisco-ai-defense/mcp-scanner/blob/4.8.9/mcpscanner/core/scanner.py), [output-formats.md](https://github.com/cisco-ai-defense/mcp-scanner/blob/4.8.9/docs/output-formats.md), [static-scanning.md](https://github.com/cisco-ai-defense/mcp-scanner/blob/4.8.9/docs/static-scanning.md)

## 10. ossf/malicious-packages (do not clone)

- **Layout:** `osv/malicious/<ecosystem>/<package>/MAL-YYYY-N.json`; also `osv/withdrawn/` and `osv/unmergable/`. Ecosystems: crates.io, git, go, maven, npm, nuget, packagist, pypi, rubygems, vscode, `vscode:open-vsx.org`.
- **Count:** 243,553 reports ([stats](https://ossf.github.io/malicious-packages/stats/total.json), 2026-12-23).
- **Format:** OSV. `id`, `aliases`, `summary`, `details`, `affected[].package.{ecosystem,name}`, `affected[].ranges`/`versions`, `database_specific.malicious-packages-origins[]`, optional `database_specific.iocs.{domains,urls,ips,files}`. No severity.

```json
{"id":"MAL-2022-8","aliases":["GHSA-w5hx-qw88-6mxw"],"summary":"Malicious code in -redux-forjm (npm)",
 "affected":[{"package":{"ecosystem":"npm","name":"-redux-forjm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}
```

- **Does OSV cover it? Yes.** It is a listed OSV.dev source with prefix `MAL-`. Checked live: an `api.osv.dev/v1/querybatch` lookup of that package returned `MAL-2022-8`, and the npm bucket serves `MAL-2022-8.json`. Per the docs the records are in the per-ecosystem `all.zip` too (zip not opened).
- For an offline, stdlib-only lookup, filter `MAL-*` from `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip`.
- `introduced: "0"` means every version. Skip records with `withdrawn` set. False positives are possible.

Sources: [README](https://github.com/ossf/malicious-packages/blob/main/README.md), [schema additions](https://github.com/ossf/malicious-packages/blob/main/docs/schema_additions.md), [OSV data sources](https://google.github.io/osv.dev/data/)
