# Threat model

## Who GhostScan is for
Someone who finds a repository online and asks Claude to install it, and who cannot judge the
code themselves.

## What it protects against
| Threat | Defense |
| --- | --- |
| Code that runs during installation | Lifecycle scripts, `setup.py`, build hooks and the files they call are inspected before Claude installs from a folder |
| Downloaded code that runs unseen | `curl ... \| sh` and installs from a direct address lead to a question first. A command that downloads and installs or runs in one go is sent back to be split, so the review can happen in between |
| Skills put in place by hand | Copying, moving, linking or unpacking something into a folder that an assistant loads from (`skills`, `commands`, `agents`, `hooks` and similar) triggers a review of what goes in |
| Instructions aimed at the AI | Hidden text, injection phrasing, committed hooks and permission changes in agent files |
| Risky MCP servers | Unpinned, unencrypted, over-privileged or download-and-run server entries |
| Unsafe model files | Pickle streams are read as opcodes and never loaded |
| Changed downloads | Files are compared with a checksum file that ships beside them |

## What it does not protect against
- **Behavior at run time.** Nothing is executed, so code that hides its purpose well can pass.
- **Packages fetched during an install.** `npm install left-pad` downloads after the check.
  GhostScan says so instead of guessing.
- **Commands outside Claude.** Your own terminal, `!` commands, `/plugin install`, and scripts
  that a reviewed command starts are not seen.
- **Skill files written some other way.** If Claude writes the file itself with its editing tools, or a
  program copies it (`python -c "shutil.copy..."`), there is no review. The same goes for anything you
  put in a skills folder yourself.
- **A determined evasion of the command parser.** Shell can be written in ways no parser
  recognizes. GhostGuard is a safety net, not a sandbox. When it sees an install but cannot tell
  which folder or package, it asks.
- **Running a project without installing it.** After a clone, the review is shown on its own. A later
  `npm test` or `python main.py` in that folder does not trigger another one.
- **Script names it has no reason to notice.** Scripts called install, setup, bootstrap or configure
  are reviewed before they run, and so is any script the same command downloaded. A script with
  another name, downloaded by an earlier command, is not.
- **System packages and containers.** `apt install x`, and anything inside `docker build`, are not
  commented on. Package files such as `./x.deb` are.
- **Some places that can start programs**, such as `.vscode` tasks that run when a folder is opened,
  devcontainers and `.cargo/config.toml`. Code that spreads one action over several files can also
  go unnoticed.
- **Dependency folders made on your computer.** `node_modules` and virtual environments are skipped when
  the Git index does not list them. Without a Git record the verdict is INCONCLUSIVE. An archive that
  fakes a Git index can mislead this, and leads only to a low finding.
- **Packed files inside a project.** They are listed as not opened, and an automatic review asks instead. An archive is
  opened only when you name it yourself, and archives inside it stay closed.
- **Changes between the review and the install.** A program that is already running could swap files
  in that moment.
- **Known vulnerabilities in packages.** GhostScan has no list of its own. That needs OSV-Scanner, with
  online lookups turned on or its offline database present.
- **Access the files do not show.** The permission review is an inference from code, settings and findings. It can
  miss access that is hidden or built at run time, so "unknown" is never a pass, and "expected" only means that the
  project says so openly. It never changes a verdict.
- **Changes it did not record.** A comparison needs an earlier review of the same folder or repository. File lists are
  kept for the last three reviews of a folder, and only up to 20,000 files.
- **Ordinary software bugs.** This is not a code audit.
- **Checksums beside a file.** An attacker who can replace the file can replace the checksum. A
  match shows an intact download, not a trustworthy author.

## Attacks on GhostScan itself
Every inspected byte is hostile.

| Attack | Answer |
| --- | --- |
| Get inspected code to run | Files are only read. No import, unpickle, build or shell. `git` is never run in the folder, because repository config can start programs. External scanners run from an empty folder, and never from an executable inside the artifact |
| Shadow a Python module | Python runs with `-I`, so the current folder is not on the import path |
| Steer Claude through a report | The model gets fixed sentences plus paths cut to a narrow character set. Quoted evidence goes to the user only |
| Rewrite the terminal | Control, bidi, zero-width and tag characters are printed as `<U+XXXX>` |
| Turn GhostScan off from a repository | Settings come only from Claude Code's plugin options. Config files that would silence an external scanner are overridden |
| Get waved through by an old result | The cache key is a SHA-256 over all reviewed content plus engine, rule and policy versions. An approval covers one session, the same findings and the same content of the files they are in |
| Hide a file | Links inside the folder are read as the file they point to. Dependency folders that the repository itself delivers are read like any other. Folders that cannot be read, or scripts that are too large to read in full, prevent a clean verdict |
| Exhaust it | Limits on file count, bytes, matches and time. Reaching one is reported and prevents a clean verdict. Automatic reviews and typed commands run in a separate process that is stopped after a fixed time, and that counts as "not reviewed" |
| Leak secrets through a report | Evidence is redacted and cut before it is stored or shown. Reports are readable only by you |
| Look like an improvement in an update | A finding counts as resolved only if the same check ran again and read that file. A folder with another repository address is never compared, even with the same name |
| Pass off a demo as a real result | Demos use their own temporary storage, every result is labeled DEMO, and nothing reaches the history |
| Escape from an archive, or fill the disk | Entries are written by GhostScan itself into a new private folder. Absolute paths, `..`, drive letters, links, devices and duplicate names are refused. Size and count are measured while unpacking (500 MB, 20,000 entries), whatever the archive claims. Anything refused or cut off prevents a clean verdict |
| Accept its own findings | Decisions are read only from GhostScan's data folder. Each is tied to one finding in one project and to the content of the file, and only a typed command can add one. The verdict and the questions before an install ignore them |
| Reach a reader through an exported file | Markdown is escaped, JSON and SARIF are data. Quoted content, folder paths and tool messages are left out. Existing files are never replaced |
| Break the hook | Errors turn into a visible "not reviewed" and a question, never a silent pass |

If Python itself is missing or the hook times out, Claude Code continues and shows a hook error.
`/ghostscan:doctor` tests whether GhostScan is working, and says when Claude Code last really ran it.

## Trust boundary
The plugin runs with your user permissions, like every Claude Code plugin. It writes only to its
own data folder. It never returns "allow", so it cannot weaken a permission prompt.
