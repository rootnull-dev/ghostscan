# How releases are made

A release is prepared by a script and a GitHub workflow, and published by a person. Nothing is published
automatically, and no signing key is stored anywhere.

1. Remove "(unreleased)" from the version in `CHANGELOG.md`. The version itself is in `plugin/ghostscan/__init__.py`
   and `plugin/.claude-plugin/plugin.json`.
2. Run the checks:

   ```
   python3 scripts/release.py check --tag v0.2.0
   python3 scripts/benchmark.py
   claude plugin validate ./plugin --strict
   ```

3. Push a tag: `git tag v0.2.0 && git push origin v0.2.0`. Use `git tag -s` if you have your own signing key.
4. `.github/workflows/release.yml` runs all tests, builds the zip, adds `SHA256SUMS` and a GitHub build attestation, and
   creates a **draft** release.
5. Read the draft, then publish it by hand.

## What protects a release

| Question | Answer |
| --- | --- |
| Is it the code in the repository? | The zip is reproducible. `python3 scripts/release.py build dist` on the same commit gives the same checksum. |
| Was it built by this repository's workflow? | `gh attestation verify ghostscan-0.2.0.zip --repo rootnull-dev/ghostscan` |
| Was it damaged on the way? | `shasum -a 256 -c SHA256SUMS` |
| Are there dependencies? | None at runtime or in the tests. GitHub's own actions are pinned to exact commits. |

An attestation shows where a file was built. It says nothing about whether the code is good.

The plugin is normally installed from the repository, not from the zip. Claude Code then follows the `main` branch, so
what is on `main` is what people get.

The release workflow has not been used yet. Its first run will be the first real test of it.
