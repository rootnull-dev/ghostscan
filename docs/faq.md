# Questions and answers

**Does LOW OBSERVED RISK mean it is safe?** No. It means the checks that ran found nothing significant. Nothing was
run, so what the software does later is unknown.

**Does GhostScan run the software it reviews?** Never. It reads files as text and bytes.

**Does it use AI, or cost tokens?** Scanning uses none. Commands you type use none. When GhostScan reviews by itself,
Claude gets one short note. That note counts as input for Claude, like anything else in the chat.

**Why is something harmless marked CAUTION?** The rules see that something is unusual, not why. `/ghostscan:report
explain 1` gives the reason. If you are satisfied, `/ghostscan:decisions accept 1 your reason` marks it.

**I accepted a finding. Why am I still asked before installing?** Accepting is a note to yourself. It does not switch a
warning off, so a mistake cannot open the door.

**Why INCONCLUSIVE?** A check did not finish or files could not be read. `/ghostscan:report coverage` says which.

**Should I install the optional scanners?** Only if you want more. GhostScan works without them and says what is missing.

**Can I use it without Claude Code?** Yes, in a terminal, but it will not step in by itself. See
[compatibility](compatibility.md).

**Is anything uploaded?** No, unless you switch on online lookups. See [privacy](../PRIVACY.md).

**The file from `/ghostscan:export` has no quotes from the code. Why?** So that you can share it without sharing the
project's content or your folder names. The full report stays on your computer.

**How do I remove everything?** `/ghostscan:history clear`, `/ghostscan:decisions clear`, then uninstall the plugin.
