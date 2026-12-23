"""Typed commands, the health check, the demo, and whether the stated action is what happened."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from ghostscan import __version__, demo, doctor, model as m
from ghostscan.cache import Store
from ghostscan.cli import main, run_text
from ghostscan.guard import _COMMANDS, answer
from ghostscan.service import Settings
import test_guard
from test_guard import EVIL, FINE, ODD

PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugin")


class Actions(unittest.TestCase):
    """The words after "Action:" against the decision Claude Code really received."""
    setUp, project, raw, hook = test_guard.GuardTest.setUp, test_guard.GuardTest.project, test_guard.GuardTest.raw, test_guard.GuardTest.hook
    decision = staticmethod(test_guard.GuardTest.decision)

    def saved(self):
        return Store(self.home).find().taken

    def test_action_matches_the_decision(self):
        for name, manifest in (("evil", EVIL), ("odd", ODD), ("fine", FINE)):
            self.project(name, manifest)
        for name, response, decision, action in (
                ("evil", "ask", "ask", m.ASKED), ("evil", "strict", "deny", m.BLOCKED),
                ("evil", "notify", "", m.NOTIFIED), ("odd", "ask", "ask", m.ASKED),
                ("odd", "strict", "ask", m.ASKED), ("odd", "notify", "", m.NOTIFIED),
                ("fine", "ask", "", m.REVIEWED), ("fine", "strict", "", m.REVIEWED)):
            out = self.hook("cd %s && npm install" % name, session=name + response, response=response)
            self.assertEqual(self.decision(out), decision, (name, response))
            self.assertIn("\nAction: %s. " % action, out["systemMessage"], (name, response))
            self.assertEqual(self.saved(), action, (name, response))

    def test_blocked_is_said_only_when_the_command_was_denied(self):
        self.project("evil", EVIL)
        for response in ("ask", "notify"):
            text = json.dumps(self.hook("cd evil && npm install", session=response, response=response))
            self.assertNotIn("BLOCKED", text)
            self.assertNotIn("PAUSED", text)

    def test_download_and_install_in_one_step_is_paused(self):
        out = self.hook("git clone https://github.com/a/b && cd b && npm install")
        self.assertEqual(self.decision(out), "deny")
        self.assertIn("Action: %s." % m.PAUSED, out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_one_command_has_one_outcome(self):
        self.project("fine", FINE)
        self.project("evil", EVIL)
        out = self.hook("npm install ./fine ./evil", response="strict")
        self.assertEqual(out["systemMessage"].count("Action: "), 1)
        self.assertEqual({a.taken for a in Store(self.home).history()}, {m.BLOCKED})

    def test_approved_before(self):
        self.project("odd", ODD)
        self.hook("cd odd && npm install", use="u1")
        self.hook("cd odd && npm install", event="PostToolUse", use="u1")
        out = self.hook("cd odd && npm install", use="u2")
        self.assertEqual((self.decision(out), self.saved()), ("", m.NO_ACTION))

    def test_after_a_clone_nothing_was_stopped(self):
        self.project("evil", EVIL)
        out = self.hook("git clone https://github.com/a/evil", event="PostToolUse")
        self.assertIn("Action: REVIEW COMPLETED. Nothing was stopped.", out["systemMessage"])

    def test_an_update_is_mentioned_once_and_only_when_real(self):
        self.project("app", FINE)
        self.assertNotIn("Since your last review", self.hook("cd app && npm install")["systemMessage"])
        self.project("app", EVIL)
        out = self.hook("cd app && npm install")
        self.assertIn("Since your last review: 1 file changed, 1 new finding, the verdict was LOW OBSERVED RISK.",
                      out["systemMessage"])
        self.assertNotIn("Since your last", self.hook("cd app && npm install", session="other")["systemMessage"])

    def test_events_are_recorded_for_the_health_check(self):
        self.project("fine", FINE)
        self.hook("cd fine && npm install")
        self.assertEqual(Store(self.home).state()["PreToolUse"]["version"], __version__)
        self.hook("ls -la", event="PostToolUse")
        self.assertNotIn("PostToolUse", Store(self.home).state())


class Commands(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        self.store = Store(os.path.join(self.home, "data"))

    def run_text(self, *words, env=None):
        return run_text(list(words) + ["--data-dir", self.store.root], self.home, env or {})

    def folder(self, name="risky"):
        path = os.path.join(self.home, name)
        shutil.rmtree(path, True)
        return demo.write(name, self.home)

    # -- demo
    def test_demo_shows_all_four_verdicts_and_leaves_no_trace(self):
        text = self.run_text("demo")
        for verdict in m.VERDICTS:
            self.assertEqual(text.count("] %s: DEMO " % verdict), 1)
        self.assertTrue(text.startswith("DEMO."))
        self.assertNotIn("/ghostscan:report", text)          # that would open the user's own last review
        self.assertEqual(self.store.history(), [])
        self.assertFalse(os.path.isdir(os.path.join(self.store.root, "reports")))

    def test_marks_survive_a_console_without_them(self):
        raw = io.BytesIO()
        with contextlib.redirect_stdout(io.TextIOWrapper(raw, encoding="cp1252")) as out:
            main(["demo", "--data-dir", self.store.root])
            out.flush()
            text = raw.getvalue().decode("cp1252")
        for words in ("[+] LOW OBSERVED RISK", "[!] CAUTION", "[x] HIGH RISK", "[?] INCONCLUSIVE"):
            self.assertIn(words, text)

    def test_one_demo_is_a_full_report(self):
        text = self.run_text("demo", "HIGH")
        self.assertIn("VERDICT: HIGH RISK", text)
        self.assertIn("DEMO super-seo-skill", text)
        self.assertNotIn("Ask: ", text)
        self.assertIn("Choose one of", self.run_text("demo", "\x1b[2Jnope"))
        self.assertNotIn("\x1b", self.run_text("demo", "\x1b[2Jnope"))

    def test_fixtures_are_harmless(self):
        for name, content in demo.FOLDERS.items():
            for text in content.values():
                for address in [w for w in text.replace('"', " ").split() if "://" in w]:
                    self.assertIn("https://example.invalid/", address, name)

    # -- doctor
    def doctor(self, **options):
        env = dict(os.environ, **{"CLAUDE_PLUGIN_OPTION_" + k.upper(): v for k, v in options.items()})
        return doctor.examine(self.store, Settings(env), env)

    def names(self, checks, level):
        return [name for found, name, _detail in checks if found == level]

    def test_configuration_alone_is_never_ready(self):
        checks, state, advice = self.doctor()
        self.assertEqual(self.names(checks, "bad"), [])
        self.assertEqual(state, doctor.PARTLY)
        self.assertIn("Automatic review, in Claude Code", self.names(checks, "warn"))
        self.assertTrue(advice)

    def test_ready_after_claude_code_ran_the_hook(self):
        self.store.record("PreToolUse")
        self.assertEqual(self.doctor()[1], doctor.READY)
        with mock.patch.object(doctor, "__version__", "9.9.9"):
            self.assertNotEqual(self.doctor()[1], doctor.READY)

    def test_a_typed_command_does_not_prove_the_automatic_review(self):
        self.store.record("UserPromptExpansion")
        self.assertEqual(self.doctor()[1], doctor.PARTLY)

    def test_problems_are_found_and_explained(self):
        self.store.record("PreToolUse")
        for patch, name in (
                (mock.patch.object(doctor.shutil, "which", return_value=None), "Automatic review, setup"),
                (mock.patch.object(doctor, "hook_command", return_value=[]), "Automatic review, setup"),
                (mock.patch.object(doctor, "practice", return_value="it did not answer"), "Automatic review, practice run"),
                (mock.patch.dict(demo.EXAMPLES, low=("risky", m.LOW_RISK)), "Self-test")):
            with patch:
                checks, state, advice = self.doctor()
            self.assertEqual((self.names(checks, "bad"), state), ([name], doctor.ATTENTION))
            self.assertTrue(advice)

    def test_unclear_settings_are_named_without_their_value(self):
        checks, state, _advice = self.doctor(response="\x1b[2Jblock-all")
        self.assertEqual(state, doctor.ATTENTION)
        detail = next(d for _l, name, d in checks if name == "Settings")
        self.assertIn("response", detail)
        self.assertNotIn("block-all", detail)

    def test_switched_off_review_is_not_ready(self):
        self.store.record("PreToolUse")
        self.assertEqual(self.doctor(auto_review="false")[1], doctor.PARTLY)

    def test_practice_run_notices_a_silent_hook(self):
        self.assertEqual(doctor.practice(doctor.hook_command(), os.environ), "")
        self.assertIn("did not ask", doctor.practice(["true"], os.environ))
        self.assertIn("could not be started", doctor.practice(["/nowhere/python"], os.environ))

    def test_a_program_from_the_current_folder_is_not_started(self):
        self.store.record("PreToolUse")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.home)
        with mock.patch.object(doctor.shutil, "which", return_value=os.path.join(self.home, "python3")), \
                mock.patch.object(doctor, "practice") as started:
            checks, state, _advice = self.doctor()
        started.assert_not_called()
        self.assertEqual((state, self.names(checks, "warn")), (doctor.PARTLY, ["Automatic review, practice run"]))

    def test_exit_code_tells_a_script(self):
        words = ["doctor", "--data-dir", self.store.root]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(words), 0)
            with mock.patch.object(doctor, "practice", return_value="it did not answer"):
                self.assertEqual(main(words), 1)

    def test_doctor_leaves_history_alone(self):
        text = self.run_text("doctor", env=dict(os.environ))
        self.assertIn("SYSTEM HEALTH", text)
        self.assertEqual(self.store.history(), [])

    # -- diff and the report pages
    def test_diff_command(self):
        folder = self.folder("honest")
        self.assertIn("no saved reviews", self.run_text("diff"))
        self.assertIn("first saved review", self.run_text("diff", folder))
        with open(os.path.join(folder, "new $(b) file.js"), "w") as out:
            out.write("let a = 1\n")
        for words in (("diff", folder), ("diff",), ("report", "diff")):
            text = self.run_text(*words)
            self.assertIn("UPDATE REVIEW", text)
            self.assertIn("1 (new $(b) file.js)", text)
        self.assertNotIn("$(b)", self.run_text("diff", "--for-claude"))

    def test_report_pages(self):
        self.run_text("scan", self.folder(), "--builtin-only")
        self.assertIn("PERMISSION REVIEW", self.run_text("report", "permissions"))
        self.assertIn("ASSESSMENT COVERAGE", self.run_text("report", "coverage"))
        self.assertIn("COMPARED WITH THE PREVIOUS REVIEW", self.run_text("report", "technical"))

    def test_local_mode_keeps_new_pages_from_the_model(self):
        self.run_text("scan", self.folder(), "--builtin-only")
        for words in (("diff",), ("report", "permissions"), ("report", "coverage"), ("report", "diff")):
            text = self.run_text(*words, "--for-claude", "--mode", "local")
            self.assertIn("local mode", text)
            self.assertNotIn("risky", text)

    def test_every_typed_command_has_a_skill_and_answers_without_the_model(self):
        for name in _COMMANDS:
            with open(os.path.join(PLUGIN, "skills", name, "SKILL.md"), encoding="utf-8") as handle:
                self.assertIn("description:", handle.read())
        with mock.patch.dict(os.environ, CLAUDE_PLUGIN_DATA=self.store.root):
            for name in ("diff", "demo", "doctor", "status", "help"):
                out = answer({"command_name": "ghostscan:" + name, "cwd": self.home}, {})
                self.assertEqual(out["decision"], "block")
                self.assertTrue(out["hookSpecificOutput"]["suppressOriginalPrompt"])

    def test_help_names_every_command(self):
        text = self.run_text("help")
        for name in set(_COMMANDS) - {"ghostscan", "scan", "help"}:
            self.assertIn("/ghostscan:" + name, text)


if __name__ == "__main__":
    unittest.main()
