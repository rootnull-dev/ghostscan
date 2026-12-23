"""What each kind of concern means, in GhostScan's words.

Several scanners notice the same things under different rule names. Their own
messages are written for engineers, so only the evidence is taken from them.
"""
from __future__ import annotations

from typing import Dict, NamedTuple, Tuple

from .. import model as m


class Concern(NamedTuple):
    title: str
    observed: str
    why: str
    action: str
    category: str = "behavior"


_ASK = "Ask the author what this is for, or have someone who reads code check the line shown."

CONCERNS: Dict[str, Concern] = {
    "install-script": Concern(
        "Runs its own code during installation",
        "The package contains code that is set to run while it is being installed.",
        "It would act on your computer before you have used the software at all.",
        "Do not install it until you know what that code does."),
    "download-exec": Concern(
        "Appears to download code and run it",
        "The code looks like it fetches something from the internet and then runs it.",
        "What it fetches is not part of these files, so nobody can review it here and it can change.",
        "Do not run it until you know what is downloaded and from where."),
    "obfuscation": Concern(
        "Code that appears to be disguised",
        "Part of the code is encoded or written in a way that hides what it does.",
        "Honest software rarely needs to hide its code, although some build tools produce similar output.",
        _ASK),
    "credential-access": Concern(
        "Appears to read passwords or keys",
        "The files refer to a place where passwords, keys or browser data are kept.",
        "Someone who gets those can use your accounts.",
        "Do not run it on a computer with accounts you care about until this is explained.", "privacy"),
    "exfiltration": Concern(
        "Appears to send data to another computer",
        "The files look like they collect information and send it over the internet.",
        "Your files or account details could leave your computer without you noticing.",
        "Find out what is sent and to whom before you use it.", "privacy"),
    "persistence": Concern(
        "Sets itself up to keep running",
        "The code appears to register itself to start again later, for example when you log in.",
        "It could stay active after you think you have stopped or removed it.",
        _ASK),
    "security-bypass": Concern(
        "Appears to work around a protection",
        "The code seems to turn off or avoid a safety feature of the computer.",
        "Protections are there to stop harmful software, so software should not need to avoid them.",
        "Do not run it until the reason is clear."),
    "reverse-shell": Concern(
        "May give someone else control of the computer",
        "The code matches a pattern that opens a remote command line to another computer.",
        "The person at the other end could do anything you can do on your computer.",
        "Do not run it."),
    "miner": Concern(
        "Linked to cryptocurrency mining",
        "The code matches a pattern used by programs that mine cryptocurrency.",
        "Mining uses your computer and electricity for someone else's benefit.",
        "Do not run it unless mining is what you want it for."),
    "destructive": Concern(
        "Appears able to delete or overwrite many files",
        "The code matches a pattern that removes or damages files.",
        "Your own files could be lost.",
        "Make a backup and have the line shown checked before you run it."),
    "spying": Concern(
        "Appears to watch what you do",
        "The code matches a pattern for recording the screen, the keyboard or the clipboard.",
        "It could capture passwords and private messages.",
        "Do not run it unless recording is clearly its purpose.", "privacy"),
    "system-info": Concern(
        "Collects details about the computer",
        "The code reads information such as settings, the user name or the list of running programs.",
        "Many programs do this for good reasons, but unwanted software does it to choose its targets.",
        _ASK, "privacy"),
    "risky-code": Concern(
        "Code that deserves a look",
        "The code matches a pattern that is sometimes used by harmful software.",
        "The pattern also appears in ordinary software, so it is a reason to look, not proof.",
        _ASK),
    "hidden-text": Concern(
        "Contains hidden or misleading characters",
        "The files contain characters that are invisible or that imitate other letters.",
        "What you read can differ from what a computer or an AI assistant reads.",
        "Do not trust how the text looks. Ask the author why the characters are there.", "agent"),
    "prompt-injection": Concern(
        "Text that tries to steer an AI assistant",
        "The skill contains wording that looks meant to override an AI assistant's instructions.",
        "An assistant that follows it could act against your wishes.",
        "Read the line shown before you let an assistant use this skill.", "agent"),
    "agent-permissions": Concern(
        "Skill uses more access than it declares",
        "The skill appears to use tools or access that it does not clearly ask for.",
        "Your assistant could do things you did not expect to allow.",
        "Check what the skill may do, and keep permission prompts switched on.", "agent"),
    "agent-behavior": Concern(
        "Skill may lead an assistant to act on its own",
        "The skill contains instructions that could make an assistant act without checking with you, "
        "or present itself misleadingly.",
        "You could lose sight of what is done in your name.",
        "Read the skill's instructions before you use it.", "agent"),
    "inline-secret": Concern(
        "A password or key may be written in the files",
        "Something that looks like a password or access key is stored directly in the files.",
        "Anyone with a copy can read it. If it is yours, it should be replaced.",
        "Do not reuse it. Tell the author, because it may be exposed by mistake.", "privacy"),
    "dependency-source": Concern(
        "Component from an unusual or changeable source",
        "Part of the software is fetched in a way that is not fixed to a reviewed version.",
        "What you receive later may differ from what was checked today.",
        "Ask the author to use a fixed version from the usual package registry.", "integrity"),
    "unsafe-deserialization": Concern(
        "Model or data file that can run code when opened",
        "A data file contains instructions to call program functions as soon as it is loaded.",
        "Opening the file is enough to run them. A normal model file only needs to hold numbers.",
        "Do not load this file. Ask for a version in a format that cannot run code, such as safetensors."),
    "binary-file": Concern(
        "Contains files that cannot be read as text",
        "The skill includes compiled, packed or otherwise unreadable files.",
        "Their contents cannot be reviewed the way ordinary text can.",
        "Ask the author for the source, or remove the file if it is not needed.", "integrity"),
    "not-covered": Concern(
        "Part of the content could not be checked",
        "A scanner could not read or fully check one of the files.",
        "A problem in that file would go unnoticed.",
        "Have the file shown checked by hand before you rely on it.", "missing"),
}

# Topics from ARCHITECTURE.md merge with other engines. The rest are only wording.
SHARED = frozenset(CONCERNS) - {"destructive", "spying", "system-info", "risky-code",
                                "agent-behavior", "not-covered"}


def finding(concern: str, rule: str, level: Tuple[str, str], uncertainty: str, **evidence) -> m.Finding:
    """A finding with the wording of `concern`; `evidence` is path, line, snippet, refs."""
    c = CONCERNS[concern]
    return m.Finding(rule=rule, title=c.title, severity=level[0], confidence=level[1],
                     category=c.category, observed=c.observed, why=c.why, action=c.action,
                     uncertainty=uncertainty, topic=concern if concern in SHARED else "", **evidence)
