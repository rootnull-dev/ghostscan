# How a verdict is reached

GhostScan follows fixed rules. The same files, version and engines give the same verdict, and no AI takes part.

1. **List and fingerprint** every file in the folder, without following links out of it.
2. **Run the checks that apply.** Seven are built in. Optional scanners join in if you installed them.
3. **Merge** findings about the same concern in the same place. The report names every engine that saw it, and the
   technical report keeps each engine's own result. Two engines agreeing is not extra proof of danger, and two engines
   finding nothing is not proof of safety.
4. **Decide** from the most serious finding and how sure it is:

| Verdict | When |
| --- | --- |
| HIGH RISK | A critical or high finding that is not a low-confidence guess |
| CAUTION | A medium finding, or a serious one that GhostScan is not sure about |
| INCONCLUSIVE | A needed check did not finish or files could not be read, and nothing serious was found |
| LOW OBSERVED RISK | The needed checks finished and found nothing significant |

A serious finding is never hidden by an incomplete review. It stays HIGH RISK, and coverage says what is missing.

There is no score out of 100. A number would suggest a precision that reading files cannot give.

## Four separate facts

| Fact | Question |
| --- | --- |
| Verdict | What did the evidence show? |
| Coverage | How much was looked at? |
| Access | What might it reach? |
| Action taken | What did GhostScan do about it? |

## What the statuses mean

| Status | Meaning |
| --- | --- |
| Completed | Ran to the end and reported nothing |
| Findings reported | Ran to the end and reported something |
| Not installed | An optional scanner is not on this computer |
| Not applicable | The folder has nothing for it to check |
| Disabled by user | You left it out of this review |
| Timed out, Failed | It started and did not finish |
| Incomplete | It did not have what it needs, such as its database |

Only the first two count as checked.

## Collections and accepted findings

Each project in a collection gets its own verdict and report. Collections use the built-in checks unless you add
`--all-engines`, and the page lists what was left out. There is no combined verdict.

An accepted finding stays in the report with your reason. It does not change the verdict, and GhostScan still asks
before an install.

## Exports

| Format | For |
| --- | --- |
| Markdown | People |
| JSON | Your own tools. `export_schema_version` and `report.schema_version` change when the format does |
| SARIF 2.1.0 | Code-scanning tools. Critical and high become `error`, medium `warning`, the rest `note`. Accepted findings are `suppressions`, unfinished engines are notifications, and an inconclusive review is not a successful run |

`--json` on the command line still prints the complete local report, with folder paths and quotes.
