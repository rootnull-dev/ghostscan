"""Command line used by the skills, the typed commands and anyone in a terminal."""
from __future__ import annotations

import argparse
import copy
import os
import sys
from typing import List, Mapping, Optional

from . import __version__, model as m
from .cache import KEEP_REPORTS, Store, data_dir
from .engine import Options
from .sanitize import clean, label
from .service import MODES, Settings, engines, review, review_archive

HELP = """GhostScan %s - See what others miss.

It reviews software on this computer before you install it. It only reads files:
nothing in the folder is run, and nothing is sent anywhere.

  /ghostscan [folder]             review a folder, file or archive (default: the current folder)
  /ghostscan:collection [folder]  review every project in a folder, one by one
  /ghostscan:installed [name]     list the skills you have, or review some ("all" for all)
  /ghostscan:report               the last review again
  /ghostscan:report detailed      every finding, with evidence
  /ghostscan:report technical     engines, versions, coverage
  /ghostscan:report permissions   what the software could reach
  /ghostscan:report coverage      what was checked and what was not
  /ghostscan:report explain 1     one finding in plain English
  /ghostscan:diff [folder]        what changed since the review before
  /ghostscan:decisions            findings you accepted ("accept 1 reason", "restore code", "clear")
  /ghostscan:export [format]      save the last review as markdown, json or sarif
  /ghostscan:history              past reviews ("history clear" deletes them)
  /ghostscan:status               version, scanners found, and settings that matter
  /ghostscan:doctor               test that GhostScan really works
  /ghostscan:demo [low|caution|high|inconclusive]   made-up examples of each verdict
  /ghostscan:settings             current settings and where to change them

You can also just ask: "Is this repo safe to install?" or "Why was this flagged?"

Automatic reviews: when Claude clones a repository, or is about to install from a
folder or copy a skill into place, GhostScan reviews it first. It cannot see commands
you run yourself in another terminal, or packages that are downloaded during an install.

Verdicts
  LOW OBSERVED RISK   the completed checks found nothing significant. Not a guarantee.
  CAUTION             something needs a look before you go on.
  HIGH RISK           serious evidence. Do not install until it is reviewed.
  INCONCLUSIVE        not enough could be checked. Treat it as not reviewed.""" % __version__


class _Quit(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):          # argparse would exit; hooks need text back
        raise _Quit("%s\nTry: /ghostscan:help" % message)

    def exit(self, status=0, message=None):
        raise _Quit(message or "")


def _parser() -> _Parser:
    common = _Parser(add_help=False)
    common.add_argument("--data-dir", default="", help=argparse.SUPPRESS)
    common.add_argument("--mode", default="", help="local, smart or explain")
    common.add_argument("--for-claude", action="store_true", help=argparse.SUPPRESS)
    common.add_argument("--json", action="store_true", help="print the assessment as JSON")
    level = common.add_mutually_exclusive_group()
    level.add_argument("--detailed", dest="level", action="store_const", const="detailed")
    level.add_argument("--technical", dest="level", action="store_const", const="technical")

    parser = _Parser(prog="ghostscan", description="Local, read-only software review.")
    parser.add_argument("--version", action="store_true")
    commands = parser.add_subparsers(dest="command")
    scan = commands.add_parser("scan", parents=[common], help="review a folder or file")
    scan.add_argument("path", nargs="*", default=["."])
    scan.add_argument("--fresh", action="store_true", help="ignore the cached result")
    scan.add_argument("--online", action="store_true",
                      help="allow package names and versions to be sent to advisory databases")
    scan.add_argument("--builtin-only", action="store_true", help="skip third-party scanners")
    report = commands.add_parser("report", parents=[common], help="show a past review")
    report.add_argument("words", nargs="*", help="detailed | technical | permissions | coverage | diff | json | "
                                                 "explain <finding>")
    commands.add_parser("diff", parents=[common], help="what changed since the review before"
                        ).add_argument("path", nargs="*")
    commands.add_parser("demo", parents=[common], help="made-up examples of each verdict"
                        ).add_argument("words", nargs="*", help="low | caution | high | inconclusive | all")
    commands.add_parser("doctor", parents=[common], help="test that GhostScan really works"
                        ).add_argument("words", nargs="*")
    history = commands.add_parser("history", parents=[common], help="list or clear past reviews")
    history.add_argument("words", nargs="*", help="clear")
    many = commands.add_parser("collection", parents=[common], help="review every project in a folder")
    many.add_argument("path", nargs="*", default=["."])
    mine = commands.add_parser("installed", parents=[common], help="list or review the skills you have")
    mine.add_argument("words", nargs="*", help="names, or all")
    for each in (many, mine):
        each.add_argument("--fresh", action="store_true", help="ignore cached results")
        each.add_argument("--all-engines", action="store_true", help="also run installed third-party scanners (slower)")
    commands.add_parser("decisions", parents=[common], help="findings you accepted").add_argument(
        "words", nargs="*", help="accept <number> <reason> | restore <code> | expired | clear")
    commands.add_parser("export", parents=[common], help="save the last review as a file").add_argument(
        "words", nargs="*", help="markdown | json | sarif, then a file name if you like")
    for name in ("status", "settings", "help", "banner"):
        commands.add_parser(name, parents=[common]).add_argument("words", nargs="*")
    return parser


def _style(stream=None):
    from .report.style import Style
    return Style.detect(stream, os.environ) if stream is not None else Style(False, True, 72)


def _render(a: m.Assessment, level: str, args, style, store: Store) -> str:
    from .report import render, trust
    original = a
    if args.for_claude:
        if level == "summary" and not args.json:
            return render.model_context(a)
        a = _stripped(a)
    if args.json or level == "json":
        return render.to_json(a)
    if level in ("permissions", "coverage"):
        text = getattr(trust, level)(a, style)
    elif level in ("diff", "technical"):
        from .compare import between
        diff, why = between(store, original, older_only=True)
        if diff and args.for_claude:
            diff = _stripped_diff(diff)
        if level == "technical":
            text = render.technical(a, style, diff, why)
        else:
            text = trust.comparison(diff, style) if diff else "No comparison is available. %s\nReview the folder " \
                "again after it changed, then ask for the comparison." % why
    else:
        from .decisions import matching
        text = getattr(render, level)(a, style, accepted=matching(store, original))
    if args.for_claude:
        if len(text) > 4000:
            text = text[:4000].rsplit("\n", 1)[0] + "\n(Shortened. The user can see all of it with " \
                   "/ghostscan:report %s)" % level
    return text


def _scan(args, store: Store, settings: Settings, cwd: str, style, stream, level: str = "") -> str:
    target = os.path.normpath(os.path.join(cwd, os.path.expanduser(" ".join(args.path) or ".")))
    if not os.path.exists(target):
        if "://" in " ".join(args.path):
            return "GhostScan reviews files on this computer. Clone the repository first, then " \
                   "scan the folder. Cloning only copies files; it does not run them."
        return "There is no file or folder at %s." % clean(target)
    options = Options(settings.mode, settings.online or getattr(args, "online", False),
                      not getattr(args, "builtin_only", False))
    fresh = getattr(args, "fresh", False)
    from .archive import SUPPORTED, ArchiveError
    if os.path.isfile(target) and SUPPORTED.search(target):
        try:
            return _render(review_archive(target, store, options, use_cache=not fresh), level or args.level or "summary",
                           args, style, store)
        except ArchiveError as error:
            return "GhostScan / INCONCLUSIVE\nThis archive was not reviewed: %s. Treat it as unreviewed." % error
        except OSError:
            return "GhostScan / INCONCLUSIVE\nThis archive could not be read. Treat it as unreviewed."
    if stream is None:
        a = review(target, store, options, use_cache=not fresh)
    else:
        from .report.progress import Progress
        with Progress(sys.stderr) as progress:
            a = review(target, store, options, progress, use_cache=not fresh)
    return _render(a, level or args.level or "summary", args, style, store)


def _report(args, store: Store, style) -> str:
    words = list(args.words)
    level = args.level or "summary"
    if words and words[0] in ("detailed", "technical", "json", "summary", "permissions", "coverage", "diff"):
        level = words.pop(0)
    elif words and words[0] in ("detail", "details", "full"):
        level = words.pop(0) and "detailed"
    if words and words[0] == "explain":
        a = store.find()
        if a is None:
            return _NONE
        from .report.render import explain
        shown = _stripped(a) if args.for_claude else a
        return explain(shown, " ".join(words[1:]), style)
    a = store.find(" ".join(words))
    if a is None:
        return _NONE if not words else "No saved review matches %s." % clean(" ".join(words))
    return _render(a, level, args, style, store)


def _stripped_diff(diff):
    """The same for a comparison: names of files and packages come from the reviewed folder."""
    from .compare import Change
    diff = copy.copy(diff)
    diff.old, diff.new = _stripped(diff.old), _stripped(diff.new)
    for name in ("added", "removed", "modified", "packages_added", "packages_removed"):
        found = getattr(diff, name)
        setattr(diff, name, found and [label(item) for item in found])
    for name in ("appeared", "resolved", "unchanged", "not_rechecked", "by_rules", "dropped_by_rules"):
        setattr(diff, name, [Change(c.title, c.severity, label(c.where), c.places) for c in getattr(diff, name)])
    return diff


def _stripped(a: m.Assessment) -> m.Assessment:
    """For the model: evidence and tool messages quote untrusted files, so they are left out."""
    a = copy.deepcopy(a)
    a.artifact.name = label(a.artifact.name)
    a.artifact.path = label(a.artifact.path)
    a.artifact.source = label(a.artifact.source)
    a.artifact.place = label(a.artifact.place)
    for c in a.capabilities:
        c.path = label(c.path)
    for e in a.engines:
        e.errors = ["not shown here"] if e.errors else []
    for f in a.findings + [f for e in a.engines for f in e.findings]:
        f.snippet, f.path = "", label(f.path)
        f.locations = [label(place) for place in f.locations]
    return a


_LOCAL = "The user chose local mode, so GhostScan results are not shared with Claude. Nothing is " \
         "known here about the result. The user can see it by typing /ghostscan:%s"


_NONE = "There are no saved reviews yet. Start one with /ghostscan followed by a folder."


def _history(args, store: Store) -> str:
    if args.words[:1] == ["clear"]:
        return "Deleted %d saved reviews and the cache." % store.clear()
    rows = store.history()
    if not rows:
        return _NONE
    lines = ["Past reviews, newest first (stored only on this computer)", ""]
    for a in rows:
        lines.append("  %s  %-18s  %s  %s" % (a.started_at[:16].replace("T", " "), a.verdict,
                                              a.id[:6], label(a.artifact.name, 40)))
    return "\n".join(lines + ["", "Open one:  /ghostscan:report <code>     "
                                  "Delete all:  /ghostscan:history clear"])


COLLECTION_BUDGET = 110.0        # seconds; a typed command is stopped after 140


def _several(found, args, store: Store, settings: Settings, style) -> str:
    from .collection import run
    from .report.trust import collection
    run(found, store, Options(settings.mode, settings.online, args.all_engines, COLLECTION_BUDGET), not args.fresh)
    if not args.for_claude:
        return collection(found, style)
    done = found.reviewed
    lines = ["GhostScan reviewed %d of %d projects in %s." % (len(done), len(found.items), label(found.name, 50))]
    lines += ["%s: %d" % (v, sum(1 for i in done if i.review.verdict == v)) for v in m.VERDICTS]
    lines += ["- %s: %s (report %s)" % (label(i.name, 60), i.review.verdict, i.review.id[:6])
              for i in done if i.review.verdict != m.LOW_RISK][:8]
    lines.append("Not included: %d unsupported items, %d loose files%s." % (
        len(found.unsupported), found.loose, ", and more than one review covers" if found.cut else ""))
    return "\n".join(lines + ["Runtime behavior was not evaluated. This is not a guarantee of safety."])


def _collection(args, store: Store, settings: Settings, cwd: str, style) -> str:
    from .collection import discover
    target = os.path.normpath(os.path.join(cwd, os.path.expanduser(" ".join(args.path) or ".")))
    if not os.path.isdir(target):
        return "There is no folder at %s." % clean(target)
    return _several(discover(target), args, store, settings, style)


def _installed(args, store: Store, settings: Settings, cwd: str, style) -> str:
    from .collection import Collection, installed
    have = installed(cwd)
    if not have:
        return "No installed skills were found in the usual folders. Review any other folder with /ghostscan:collection."
    wanted = [w.lower() for w in args.words]
    if not wanted:
        lines = ["GhostScan / INSTALLED SKILLS", "", "%d found. None were reviewed just now." % len(have), ""]
        lines += ["  " + label(i.name, 100) for i in have[:60]]
        lines += ["  and %d more" % (len(have) - 60)] if len(have) > 60 else []
        return "\n".join(lines + ["", "Review some:  /ghostscan:installed name another-name",
                                  "Review all:   /ghostscan:installed all"])
    chosen = have if wanted == ["all"] else [i for i in have if i.name.rsplit("/", 1)[-1].lower() in wanted]
    if not chosen:
        return "No installed skill has that name. Type /ghostscan:installed to see them."
    found = Collection("installed skills", chosen[:100], cut=len(chosen) > 100)
    names = {i.name.rsplit("/", 1)[-1].lower() for i in chosen}
    found.unsupported = [] if wanted == ["all"] else [(clean(w, 60), "no installed skill has this name")
                                                      for w in wanted if w not in names]
    return _several(found, args, store, settings, style)


def _decisions(args, store: Store) -> str:
    from . import decisions
    words = list(args.words)
    what = words.pop(0).lower() if words else ""
    if args.for_claude and what in ("accept", "restore", "clear"):
        return "Only the user can do this, by typing /ghostscan:decisions %s." % what
    if what == "accept":
        a = store.find()
        if a is None:
            return _NONE
        if not words or not words[0].isdigit() or not 1 <= int(words[0]) <= len(a.findings):
            return "Say which finding of the last review (%s), such as: /ghostscan:decisions accept 1 I read the script" % (
                "it has %d" % len(a.findings) if a.findings else "it has none")
        reason = clean(" ".join(words[1:]), 200)
        if not reason:
            return "Add a short reason, so you remember later why you accepted it."
        d = decisions.accept(store, a, int(words[0]), reason)
        return ("Saved. Finding %s of %s is marked as accepted by you until %s, or until its files change.\n"
                "The verdict stays the same, and GhostScan still asks before an install.\n"
                "Undo: /ghostscan:decisions restore %s" % (words[0], clean(a.artifact.name, 80), d.until, d.code))
    if what == "restore":
        found = decisions.restore(store, words[0] if words else "")
        return "Restored: %s. It counts as open again." % found.title if found else "No saved decision has that code."
    if what == "clear":
        return "Deleted %d saved decisions." % decisions.clear(store)
    if what not in ("", "expired"):
        return "Use: /ghostscan:decisions, or with accept <number> <reason>, restore <code>, expired, or clear."
    items = [d for d in reversed(decisions.load(store)) if what != "expired" or d.expired()]
    if not items:
        return "There are no %sdecisions." % ("expired " if what else "saved ")
    lines = ["GhostScan / YOUR DECISIONS", ""]
    for d in items[:50]:
        lines += ["  %s  %s: %s" % (d.code, d.severity.upper(), d.title),
                  "          %s, %s" % (label(d.project, 60), label(d.where, 90) or "no single file"),
                  "          %s %s. Reason: %s" % ("EXPIRED on" if d.expired() else "Accepted until", d.until,
                                                   "not shown here" if args.for_claude else d.reason)]
    lines += ["  and %d more" % (len(items) - 50)] if len(items) > 50 else []
    return "\n".join(lines + ["", "Undo one:  /ghostscan:decisions restore <code>     Undo all:  /ghostscan:decisions clear"])


def _export(args, store: Store, cwd: str) -> str:
    from . import decisions, export
    words = list(args.words)
    kind = {"md": "markdown"}.get(words[0].lower(), words[0].lower()) if words else "markdown"
    if kind not in export.FORMATS:
        return "Choose a format: markdown, json or sarif."
    a = store.find()
    if a is None:
        return _NONE
    name = " ".join(words[1:])
    if name and args.for_claude:
        return "Only the user can choose the file name, by typing /ghostscan:export %s %s." % (kind, "<file>")
    try:
        path = export.write(export.render(a, kind, decisions.matching(store, a)), a, kind, cwd, name)
    except FileExistsError:
        return "That file already exists, and GhostScan does not replace files. Give another name after the format."
    except OSError:
        return "The file could not be written there. Try another folder or name."
    return "Saved %s\nFolder paths, quoted file content and tool messages were left out. File names inside the project are " \
           "included, so look through it before you share it. Nothing was uploaded." % (
               label(os.path.basename(path)) if args.for_claude else clean(path, 300))


def _status(store: Store, settings: Settings) -> str:
    lines = ["GhostScan %s on Python %s" % (__version__, sys.version.split()[0]), ""]
    active = engines()
    lines.append("  Built-in checks   %d ready, nothing to install" %
                 sum(1 for e in active if not e.external))
    for e in active:
        if e.external:
            path = e.locate()
            lines.append("  %-17s %s" % (e.name, "found" if path else "not installed (optional)"))
    writable = store.writable()
    lines += ["", "  Saved reviews     %s" % ("%d" % len(store.history(KEEP_REPORTS)) if writable
                                              else "off: the data folder is not writable"),
              "  Data folder       %s" % clean(store.root),
              "  Automatic review  %s" % ("on" if settings.auto_review else "off"),
              "  Model calls made  0 (GhostScan has no code that can call one)",
              "", "Test that it really works:  /ghostscan:doctor"]
    return "\n".join(lines)


def _settings(settings: Settings) -> str:
    rows = [
        ("auto_review", "on" if settings.auto_review else "off",
         "review when Claude clones or installs"),
        ("response", settings.response,
         "notify: only tell you.  ask: ask before going on.  strict: also block HIGH RISK"),
        ("mode", settings.mode,
         "local: results go to you only.  smart: Claude gets a short summary.  "
         "explain: Claude may also explain findings when you ask"),
        ("online_advisories", "on" if settings.online else "off",
         "send package names and versions to osv.dev to look up known problems"),
    ]
    from textwrap import fill
    lines = ["GhostScan settings", ""]
    for name, value, text in rows:
        lines += ["  %-18s %s" % (name, value),
                  fill(text, 72, initial_indent="      ", subsequent_indent="      ")]
    return "\n".join(lines + ["", "Change them with /config in Claude Code (look for GhostScan)."])


def run_text(argv: List[str], cwd: str, env: Mapping[str, str], stream=None) -> str:
    try:
        args = _parser().parse_args(argv)
    except _Quit as quit_:
        return str(quit_) or HELP
    if args.version:
        return __version__
    if not args.command or args.command == "help":
        return HELP
    settings = Settings(env)
    if args.mode in MODES:
        settings.mode = args.mode
    store = Store(data_dir(args.data_dir))
    style = _style(stream)
    if args.for_claude and settings.mode == "local" and args.command in (
            "scan", "report", "history", "diff", "collection", "installed", "decisions", "export"):
        return _LOCAL % " ".join([args.command] + (["<folder>"] if args.command in ("scan", "diff") else []))
    if args.command == "scan":
        return _scan(args, store, settings, cwd, style, stream)
    if args.command == "diff":
        if args.path:
            return _scan(args, store, settings, cwd, style, stream, "diff")
        args.words = ["diff"]
        return _report(args, store, style)
    if args.command == "demo":
        from .demo import show
        return show(args.words, style)
    if args.command == "doctor":
        from .doctor import report as health
        return health(store, settings, env, style)
    if args.command == "report":
        return _report(args, store, style)
    if args.command == "collection":
        return _collection(args, store, settings, cwd, style)
    if args.command == "installed":
        return _installed(args, store, settings, cwd, style)
    if args.command == "decisions":
        return _decisions(args, store)
    if args.command == "export":
        return _export(args, store, cwd)
    if args.command == "history":
        return _history(args, store)
    if args.command == "status":
        return _status(store, settings)
    if args.command == "banner":
        from .report.banner import banner
        return banner(style)
    return _settings(settings)


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    quiet = "--json" in argv or "--for-claude" in argv or not sys.stdout.isatty()
    try:
        if not quiet and argv[:1] == ["scan"]:
            from .report.banner import banner
            print(banner(_style(sys.stdout)) + "\n")
        text = run_text(argv, os.getcwd(), os.environ, sys.stdout)
    except KeyboardInterrupt:
        sys.stderr.write("Stopped. Nothing was changed.\n")
        return 130
    print(text)
    # So that a script or a CI job notices.
    return 1 if argv[:1] == ["doctor"] and "Status: NEEDS ATTENTION" in text else 0
