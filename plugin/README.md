# GhostScan

Reviews software on your computer before Claude installs it. When Claude clones a repository,
GhostScan reads the files and tells you what it noticed. When Claude is about to install from a
folder with a problem, or copy a skill with one into place, you are asked first. Nothing in the folder is run,
nothing is uploaded, and the scan makes no AI calls.

```
claude plugin marketplace add rootnull-dev/ghostscan
claude plugin install ghostscan@ghostscan
```

Needs Python 3.9 or newer. Type `/ghostscan:doctor` to test that it works, `/ghostscan:demo` for
made-up examples, `/ghostscan` followed by a folder to review one, `/ghostscan:diff` to see what changed since the
last review, `/ghostscan:collection` for a folder of skills, and `/ghostscan:help` for everything else.

It runs one Python script as a hook around shell commands, and writes only to its own data folder. It can
ask or block, never approve. A low-risk result is not a guarantee of safety.
