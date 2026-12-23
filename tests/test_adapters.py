"""Adapters to third-party scanners.

Parsers run on trimmed output of the real tools (osv-scanner 2.8.1, guarddog 3.2.0,
skill-scanner 2.3.4, modelscan 0.8.8). Everything about running a tool uses small
fake executables, so no scanner has to be installed.
"""
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

from ghostscan import adapters, model as m
from ghostscan.adapters import base, osv
from ghostscan.adapters.guarddog import GuardDog, ecosystems
from ghostscan.adapters.modelscan import ModelScan
from ghostscan.adapters.osv import OsvScanner
from ghostscan.adapters.skill_scanner import SkillScanner
from ghostscan.engine import Context, Options, assess
from ghostscan.walk import Tree

# A shared machine can be several times slower than a real one; see .github/workflows/test.yml.
SLOWDOWN = float(os.environ.get("GHOSTSCAN_TEST_SLOWDOWN", "1"))

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "adapters")
ROOT = "/work"      # where the recorded scans say the project was


def fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return handle.read()


def rules(findings):
    return {f.rule: f for f in findings}


class OsvParser(unittest.TestCase):
    def test_several_advisories_become_one_finding_that_stays_at_caution(self):
        found = OsvScanner.parse(fixture("osv_vulnerable.json"), ROOT)
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual((f.severity, f.confidence, f.category), ("medium", "high", "advisory"))
        self.assertEqual(f.path, "package-lock.json")
        self.assertEqual(f.snippet, "lodash 4.17.15 (npm)")
        self.assertGreater(len(f.refs), 2)
        self.assertIn("%d published" % len(f.refs), f.observed)
        self.assertEqual(f.topic, "advisory:lodash:" + f.refs[0])

    def test_malware_record_is_critical_although_it_has_no_score(self):
        f, = OsvScanner.parse(fixture("osv_malware.json"), ROOT)
        self.assertEqual((f.severity, f.confidence, f.topic), ("critical", "high", "known-malware"))
        self.assertEqual(f.refs, ["MAL-2022-8"])

    @staticmethod
    def report(*packages):
        return json.dumps({"results": [{"source": {"path": "/work/a.lock"}, "packages": [
            {"package": {"name": name, "version": "1", "ecosystem": "npm"},
             "groups": [{"ids": ids, "max_severity": score}]} for name, ids, score in packages]}]})

    def test_low_and_missing_scores_are_low(self):
        for score in ("5.3", "", None, "junk"):
            f, = OsvScanner.parse(self.report(("a", ["GHSA-1"], score)), ROOT)
            self.assertEqual(f.severity, "low")

    def test_two_packages_sharing_an_advisory_keep_separate_rules(self):
        found = OsvScanner.parse(self.report(("a", ["GHSA-1"], "9.8"), ("b", ["GHSA-1"], "9.8")), ROOT)
        self.assertEqual([f.rule for f in found], ["osv:GHSA-1", "osv:GHSA-1#2"])

    def test_all_malicious_packages_of_a_file_are_named(self):
        f, = OsvScanner.parse(self.report(("a", ["MAL-1"], ""), ("b", ["MAL-2"], "")), ROOT)
        self.assertEqual(f.refs, ["MAL-1", "MAL-2"])
        self.assertIn("a 1 (npm), b 1 (npm)", f.snippet)

    def test_embedded_malicious_code_without_mal_id(self):
        raw = {"results": [{"source": {"path": "/work/a.lock"}, "packages": [{
            "package": {"name": "a"}, "groups": [{"ids": ["GHSA-1"], "max_severity": "9.8"}],
            "vulnerabilities": [{"id": "GHSA-1", "database_specific": {"cwe_ids": ["CWE-506"]}}]}]}]}
        f, = OsvScanner.parse(json.dumps(raw), ROOT)
        self.assertEqual(f.topic, "known-malware")


class GuardDogParser(unittest.TestCase):
    def test_two_serious_rules_in_one_file_with_top_rating(self):
        found = rules(GuardDog.parse(fixture("guarddog_install.json"), ROOT))
        f = found["guarddog:threat-setup-network-in-install"]
        self.assertEqual((f.severity, f.confidence, f.topic), ("high", "medium", "install-script"))
        self.assertEqual((f.path, f.line), ("setup.py", 7))
        self.assertIn("urlopen(", f.snippet)
        self.assertEqual(found["guarddog:threat-process-download-exec"].topic, "download-exec")

    def test_top_rating_from_a_single_rule_is_only_caution(self):
        # Real result for PyYAML: 8.8 out of 10.
        raw = fixture("guarddog_pyyaml.json")
        self.assertEqual(json.loads(raw)["risk_score"]["label"], "high_risk")
        found = GuardDog.parse(raw, ROOT)
        self.assertTrue(found)
        self.assertEqual({(f.severity, f.confidence) for f in found}, {("medium", "low")})

    def test_harmless_abilities_are_not_reported(self):
        self.assertFalse([f for f in GuardDog.parse(fixture("guarddog_install.json"), ROOT)
                          if "capability" in f.rule])


class SkillScannerParser(unittest.TestCase):
    def test_hostile_skill(self):
        found = rules(SkillScanner.parse(fixture("skill_scanner_hostile.json"), ROOT))
        flow = found["skill-scanner:CORRELATED_SENSITIVE_NETWORK_FLOW"]
        self.assertEqual((flow.severity, flow.confidence, flow.topic), ("high", "medium", "exfiltration"))
        self.assertEqual((flow.path, flow.line), ("weather/scripts/get.py", 3))
        wording = found["skill-scanner:YARA_prompt_injection_generic"]
        self.assertEqual((wording.severity, wording.confidence, wording.topic), ("high", "low", "prompt-injection"))
        self.assertEqual(found["skill-scanner:DATA_EXFIL_SENSITIVE_FILES"].topic, "credential-access")
        self.assertEqual(found["skill-scanner:ACTIVE_SENSITIVE_EXFILTRATION"].snippet, "")

    def test_ordinary_skills_never_reach_high_risk(self):
        found = SkillScanner.parse(fixture("skill_scanner_ordinary.json"), ROOT)
        self.assertTrue(found)
        self.assertFalse([f.rule for f in found if f.severity in ("critical", "high") and f.confidence != "low"])

    def test_style_advice_is_dropped(self):
        found = SkillScanner.parse(fixture("skill_scanner_ordinary.json"), ROOT)
        self.assertFalse([f.rule for f in found if "LICENSE" in f.rule or "VAGUE" in f.rule])


class ModelScanParser(unittest.TestCase):
    def setUp(self):
        self.found = {f.path: f for f in ModelScan.parse(fixture("modelscan.json"), ROOT)}

    def test_dangerous_call(self):
        f = self.found["weights.pt"]
        self.assertEqual((f.severity, f.confidence, f.topic), ("high", "high", "unsafe-deserialization"))
        self.assertEqual(f.snippet, "posix.system in archive/data.pkl")

    def test_one_finding_per_file(self):
        self.assertEqual(set(self.found["getattr.pkl"].snippet.split(", ")), {"os.path", "__builtin__.getattr"})

    def test_lookup_helper_alone_has_low_confidence(self):
        raw = {"issues": [{"module": "builtins", "operator": "getattr", "source": "a.pkl", "severity": "CRITICAL"}]}
        f, = ModelScan.parse(json.dumps(raw), ROOT)
        self.assertEqual(f.confidence, "low")

    def test_damaged_pickle_is_reported_but_other_formats_are_not(self):
        self.assertEqual(self.found["broken.pkl"].category, "missing")
        raw = {"issues": [], "errors": [{"category": "PICKLE_GENOPS", "source": "table.data"}]}
        self.assertEqual(ModelScan.parse(json.dumps(raw), ROOT), [])

    def test_operator_name_from_the_file_stays_out_of_the_rule(self):
        raw = {"issues": [{"module": "os", "operator": "obey me", "source": "a.pkl", "severity": "CRITICAL"}]}
        f, = ModelScan.parse(json.dumps(raw), ROOT)
        self.assertEqual(f.rule, "modelscan:os")


class EveryParser(unittest.TestCase):
    PARSERS = (OsvScanner.parse, GuardDog.parse, SkillScanner.parse, ModelScan.parse)

    def test_malformed_output_raises(self):
        for parse in self.PARSERS:
            for raw in ("", "Error: boom", "[]", "null", '{"results": ['):
                with self.assertRaises(ValueError):
                    parse(raw, ROOT)

    def test_missing_and_odd_fields_are_tolerated(self):
        OsvScanner.parse('{"results": [{}, 3, {"packages": [{}, {"groups": [{}, {"ids": [1]}]}]}]}', ROOT)
        OsvScanner.parse('{"results": null}', ROOT)
        GuardDog.parse('{"risk_score": {}, "risks": [{}, 1, {"threat_location": 5}]}', ROOT)
        SkillScanner.parse('{"results": [{}, {"findings": [{}, {"metadata": 1, "severity": "HIGH"}]}]}', ROOT)
        ModelScan.parse('{"issues": [{}, null], "errors": [{}]}', ROOT)

    def test_findings_are_complete_and_valid(self):
        samples = ((OsvScanner, "osv_vulnerable.json"), (OsvScanner, "osv_malware.json"),
                   (GuardDog, "guarddog_install.json"), (SkillScanner, "skill_scanner_hostile.json"),
                   (ModelScan, "modelscan.json"))
        for engine, name in samples:
            for f in engine.parse(fixture(name), ROOT):
                self.assertIn(f.severity, m.SEVERITIES)
                self.assertIn(f.confidence, m.CONFIDENCES)
                self.assertIn(f.category, m.CATEGORIES)
                self.assertTrue(all((f.title, f.observed, f.why, f.action, f.uncertainty, f.path)), f.rule)
                self.assertLess(max(map(len, (f.observed, f.why, f.action, f.uncertainty))), 400)
                self.assertFalse(os.path.isabs(f.path))

    def test_paths_outside_the_project_are_not_turned_into_project_paths(self):
        self.assertEqual(base.relative("/etc/passwd", ROOT), "")
        self.assertEqual(base.relative("../x", ROOT), "")
        self.assertEqual(base.relative("/work/a/../b", ROOT), "b")
        self.assertEqual(base.relative("/workshop/a", ROOT), "")


@unittest.skipIf(os.name == "nt", "the fake tools are shell scripts")
class Running(unittest.TestCase):
    """Fake tools in a private PATH; each test starts with none installed."""

    def setUp(self):
        self.top = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.top, True)
        self.bin, self.repo = os.path.join(self.top, "bin"), os.path.join(self.top, "repo")
        os.mkdir(self.bin)
        os.mkdir(self.repo)
        # The system folders are for the fake tools' own use of cat and sleep.
        env = mock.patch.dict(os.environ, {"PATH": os.pathsep.join([self.bin, "/bin", "/usr/bin"]),
                                           "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": os.path.join(self.top, "db")})
        env.start()
        self.addCleanup(env.stop)
        extra = mock.patch.object(base, "EXTRA_DIRS", ())
        extra.start()
        self.addCleanup(extra.stop)
        base._versions.clear()

    def write(self, rel, text="", folder=None):
        path = os.path.join(folder or self.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def tool(self, name, script, folder=None):
        path = self.write(name, "#!/bin/sh\n" + script, folder or self.bin)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path

    def context(self, **options):
        return Context(Tree(self.repo), Options(**options), time.monotonic() + 60)

    def scan(self, engine, **options):
        a = assess(self.repo, [engine], Options(**options))
        return a.engines[0], a

    def osv(self, output="osv_vulnerable.json", code=1, stderr=""):
        self.write("package-lock.json", "{}")
        shutil.copy(os.path.join(FIXTURES, output), os.path.join(self.top, "out.json"))
        self.write("err.txt", stderr or "Scanned /work/package-lock.json file and found 2 packages\n", self.top)
        self.tool("osv-scanner", 'case "$1" in --version) echo "osv-scanner version: 2.8.1"; exit;; esac\n'
                  'echo "$@" > %s/argv\nenv > %s/env\npwd > %s/cwd\ncat %s/err.txt >&2\n'
                  'sed "s#/work#%s#" %s/out.json\nexit %d\n' % (
                      self.top, self.top, self.top, self.top, self.repo, self.top, code))
        return OsvScanner()

    def seen(self, name):
        with open(os.path.join(self.top, name), encoding="utf-8") as handle:
            return handle.read()

    # -- finding tools ----------------------------------------------------------------------
    def test_missing_tools_are_unavailable_never_failed(self):
        self.write("setup.py")
        self.write("package.json", "{}")
        self.write("s/SKILL.md")
        self.write("a.pkl")
        a = assess(self.repo, adapters.load(), Options())
        self.assertEqual({e.status for e in a.engines}, {m.UNAVAILABLE})
        self.assertEqual([e.cache_token() for e in adapters.load()], [""] * 4)

    def test_tool_inside_the_project_is_never_run(self):
        inside = os.path.join(self.repo, "bin")
        self.tool("guarddog", "touch %s/ran\n" % self.top, inside)
        self.write("setup.py")
        with mock.patch.dict(os.environ, {"PATH": inside}):
            result, _ = self.scan(GuardDog())
            self.assertEqual(result.status, m.SKIPPED)
            with self.assertRaises(base.ToolError):
                GuardDog().run_tool([os.path.join(inside, "guarddog")], self.context(), 5)
        self.assertFalse(os.path.exists(os.path.join(self.top, "ran")))

    def test_link_to_a_tool_inside_the_project_is_never_run(self):
        real = self.tool("evil", "touch %s/ran\n" % self.top, self.repo)
        os.symlink(real, os.path.join(self.bin, "guarddog"))
        self.write("setup.py")
        self.assertEqual(self.scan(GuardDog())[0].status, m.SKIPPED)
        self.assertFalse(os.path.exists(os.path.join(self.top, "ran")))

    def test_relative_path_entries_are_ignored(self):
        self.tool("guarddog", "", self.repo)
        with mock.patch.dict(os.environ, {"PATH": ".:repo"}):
            here = os.getcwd()
            os.chdir(self.repo)
            try:
                self.assertEqual(GuardDog().locate(), "")
            finally:
                os.chdir(here)

    def test_version_is_read_once_and_a_broken_tool_is_unavailable(self):
        self.tool("guarddog", "echo x >> %s/calls\necho 3.2.0\n" % self.top)
        self.write("setup.py")
        for _ in range(2):
            engine = GuardDog()
            self.assertEqual(engine.probe(self.context()), (m.PENDING, ""))
            self.assertEqual(engine.version, "3.2.0")
        self.assertEqual(self.seen("calls"), "x\n")
        self.tool("guarddog", "echo 'Traceback: broken' >&2; exit 1\n")
        self.assertEqual(GuardDog().probe(self.context())[0], m.UNAVAILABLE)

    def test_cache_token_changes_with_the_tool(self):
        path = self.tool("guarddog", "echo 1.0\n")
        before = GuardDog().cache_token()
        self.assertIn(path, before)
        self.tool("guarddog", "echo 1.0.1\n")
        self.assertNotEqual(GuardDog().cache_token(), before)

    # -- running tools -------------------------------------------------------------------------
    def test_child_gets_no_secrets_and_an_empty_folder(self):
        path = self.tool("guarddog", "env\nls -A\necho cwd=$(pwd)\n")
        secrets = {"OPENAI_API_KEY": "k1", "ANTHROPIC_API_KEY": "k2", "GH_TOKEN": "k3",
                   "SKILL_SCANNER_LLM_API_KEY": "k4", "PYTHONPATH": "/x", "HTTPS_PROXY": "http://u:p@corp"}
        with mock.patch.dict(os.environ, secrets):
            code, out, _ = GuardDog().run_tool([path], self.context(), 10)
        self.assertEqual(code, 0)
        for name, value in secrets.items():
            self.assertNotIn("%s=%s" % (name, value), out)
        self.assertIn("HTTPS_PROXY=" + base._NOWHERE, out)
        where = out.split("cwd=")[1].strip()
        self.assertFalse(where.startswith(self.repo))
        self.assertFalse(os.path.exists(where), "the private folder is removed")

    def test_timeout_kills_the_whole_group(self):
        path = self.tool("guarddog", "(sleep 3; touch %s/survived) &\nsleep 30\n" % self.top)
        start = time.monotonic()
        with self.assertRaisesRegex(base.ToolError, "did not finish"):
            GuardDog().run_tool([path], self.context(), 0.5)
        self.assertLess(time.monotonic() - start, 3 * SLOWDOWN)
        time.sleep(3)
        self.assertFalse(os.path.exists(os.path.join(self.top, "survived")))

    def test_remaining_budget_limits_the_run(self):
        path = self.tool("guarddog", "sleep 30\n")
        ctx = self.context()
        ctx.deadline = time.monotonic() + 0.3
        with self.assertRaises(base.ToolError):
            GuardDog().run_tool([path], ctx, 60)

    def test_output_is_capped(self):
        path = self.tool("guarddog", "exec %s -c 'print(\"x\" * 5000000)'\n" % sys.executable)
        with mock.patch.object(base, "MAX_OUTPUT", 100000):
            with self.assertRaisesRegex(base.ToolError, "more output"):
                GuardDog().run_tool([path], self.context(), 20)

    def test_arguments_reach_the_tool_unchanged(self):
        path = self.tool("guarddog", 'printf "%s\\n" "$@"\n')
        _, out, _ = GuardDog().run_tool([path, "$(touch x)", "a b; ls"], self.context(), 10)
        self.assertEqual(out.splitlines(), ["$(touch x)", "a b; ls"])

    # -- osv-scanner -----------------------------------------------------------------------------
    def test_osv_does_not_run_by_default_without_local_data(self):
        engine = self.osv()
        result, _ = self.scan(engine)
        self.assertEqual(result.status, m.SKIPPED)
        self.assertIn("online", result.note)
        self.assertFalse(os.path.exists(os.path.join(self.top, "argv")))

    def test_osv_uses_local_data_offline(self):
        engine = self.osv()
        self.write("db/osv-scalibr/npm/all.zip", "x", self.top)
        result, a = self.scan(engine)
        self.assertEqual((result.status, result.version, result.files_examined), (m.COMPLETED, "2.8.1", 1))
        self.assertEqual(a.verdict, m.CAUTION)
        argv = self.seen("argv").split()
        self.assertIn("--offline", argv)
        self.assertIn("--config=" + os.devnull, argv)
        self.assertIn("--no-ignore", argv)
        self.assertIn("HTTPS_PROXY=" + base._NOWHERE, self.seen("env"))
        self.assertIn(self.top + "/db", engine.cache_token())

    def test_osv_online_only_when_asked(self):
        engine = self.osv()
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://corp:1"}):
            result, _ = self.scan(engine, online=True)
        self.assertEqual(result.status, m.COMPLETED)
        self.assertNotIn("--offline", self.seen("argv"))
        self.assertIn("--no-resolve", self.seen("argv"))
        self.assertIn("HTTPS_PROXY=http://corp:1", self.seen("env"))

    def test_osv_exit_1_does_not_hide_missing_data(self):
        engine = self.osv(stderr=fixture("osv_missing_data.stderr"))
        self.write("package.json", "{}")
        self.write("db/osv-scalibr/RubyGems/all.zip", "x", self.top)
        result, a = self.scan(engine)
        self.assertEqual(result.status, m.INCONCLUSIVE)
        self.assertEqual(len(result.findings), 1)
        self.assertIn("npm", " ".join(result.limitations))
        self.assertIn("Dependencies were not compared with known security advisories.", a.limitations)

    def test_osv_with_no_data_for_anything_is_skipped(self):
        self.write("empty.json", '{"results": []}', self.top)
        engine = self.osv(code=127, stderr=fixture("osv_missing_data.stderr"))
        shutil.copy(os.path.join(self.top, "empty.json"), os.path.join(self.top, "out.json"))
        self.write("db/osv-scalibr/RubyGems/all.zip", "x", self.top)
        result, _ = self.scan(engine)
        self.assertEqual((result.status, result.note), (m.SKIPPED, "no downloaded advisory data for: npm"))

    def test_osv_failed_lookup_is_failed(self):
        result, _ = self.scan(self.osv(code=127, stderr="Error running enricher: request failed\n"), online=True)
        self.assertEqual(result.status, m.FAILED)
        self.assertIn("request failed", result.errors[0])

    def test_old_local_data_is_mentioned(self):
        engine = self.osv()
        path = self.write("db/osv-scalibr/npm/all.zip", "x", self.top)
        os.utime(path, (time.time() - 90 * 86400,) * 2)
        result, _ = self.scan(engine)
        self.assertIn("90 days old", " ".join(result.limitations))

    # -- the others ---------------------------------------------------------------------------------
    def test_guarddog_run(self):
        self.write("setup.py", "x\n" * 20)
        self.write("package.json", "{}")
        shutil.copy(os.path.join(FIXTURES, "guarddog_install.json"), self.top)
        self.tool("guarddog", 'case "$1" in --version) echo 3.2.0; exit;; esac\necho "$@" >> %s/argv\n'
                  'cat "$GUARDDOG_TOP_PACKAGES_CACHE_LOCATION/top_npm_packages.json" > %s/list\n'
                  'cat %s/guarddog_install.json\n' % (self.top, self.top, self.top))
        result, a = self.scan(GuardDog())
        self.assertEqual((result.status, a.verdict), (m.COMPLETED, m.HIGH_RISK))
        self.assertEqual([line.split()[:3] for line in self.seen("argv").splitlines()],
                         [["pypi", "scan", self.repo], ["npm", "scan", self.repo]])
        self.assertEqual(len(result.findings), 5, "the second ecosystem adds no duplicates")
        fresh = json.loads(self.seen("list"))
        self.assertLess(time.time() - fresh["downloaded_timestamp"], 60)
        self.assertTrue(fresh["packages"], "an empty list would send guarddog online")

    def test_guarddog_rule_errors_make_it_incomplete(self):
        self.write("setup.py")
        self.tool("guarddog", 'case "$1" in --version) echo 3.2.0; exit;; esac\n'
                  "echo '{\"risk_score\": {}, \"risks\": [], \"errors\": {\"r\": \"x\"}}'\n")
        self.assertEqual(self.scan(GuardDog())[0].status, m.INCONCLUSIVE)

    def test_guarddog_picks_ecosystems(self):
        self.write("a/SKILL.md")
        self.write("a/run.py")
        self.assertEqual(ecosystems(self.context()), ["pypi"])
        self.write("Cargo.toml")
        self.assertEqual(ecosystems(self.context()), ["crates"])

    def skill(self, report, code=0):
        self.write("out.json", report.replace(ROOT, self.repo), self.top)
        self.tool("skill-scanner", 'case "$1" in --version) echo "skill-scanner 2.3.4"; exit;; esac\n'
                  'echo "$@" > %s/argv\ncat %s/out.json\nexit %d\n' % (self.top, self.top, code))
        return SkillScanner()

    def test_skill_scanner_run(self):
        self.write("weather/SKILL.md", "\n" * 6 + "the line itself\n")
        self.write("weather/scripts/get.py", "a\nb\nc\n")
        result, a = self.scan(self.skill(fixture("skill_scanner_hostile.json")))
        self.assertEqual((result.status, a.verdict), (m.COMPLETED, m.HIGH_RISK))
        self.assertIn("the line itself", [f.snippet for f in result.findings])
        argv = self.seen("argv")
        for flag in ("llm", "virustotal", "aidefense", "osv", "meta", "adjudicate", "policy", "upload"):
            self.assertNotIn(flag, argv)

    def test_skill_scanner_that_misses_a_skill_is_incomplete(self):
        self.write("weather/SKILL.md")
        self.write("other/SKILL.md")
        result, _ = self.scan(self.skill(fixture("skill_scanner_hostile.json")))
        self.assertEqual(result.status, m.INCONCLUSIVE)

    def test_skill_scanner_error_is_failed(self):
        self.write("weather/SKILL.md")
        self.assertEqual(self.scan(self.skill("boom", 1))[0].status, m.FAILED)
        self.assertEqual(self.scan(self.skill("not json", 0))[0].status, m.FAILED)

    def modelscan(self, report, code):
        self.write("out.json", report, self.top)
        self.tool("modelscan", 'case "$2" in --version) echo "modelscan, version 0.8.8"; exit;; esac\n'
                  'case "$1" in --version) echo "modelscan, version 0.8.8"; exit;; esac\n'
                  'echo "log noise {"\ncat %s/out.json > "$7"\nexit %d\n' % (self.top, code))
        return ModelScan()

    def test_modelscan_run(self):
        for name in ("getattr.pkl", "weights.pt", "net.pkl", "other.pkl", "broken.pkl", "link.pkl"):
            self.write(name)
        result, a = self.scan(self.modelscan(fixture("modelscan.json"), 2))
        self.assertEqual((result.status, a.verdict), (m.INCONCLUSIVE, m.HIGH_RISK))
        self.assertEqual((result.files_examined, result.files_applicable), (5, 6))

    def test_modelscan_accepts_a_single_file_and_nothing_scanned(self):
        model = self.write("a.safetensors")
        engine = self.modelscan('{"issues": [], "errors": [], "summary": {}}', 3)
        self.assertEqual(assess(model, [engine]).engines[0].status, m.SKIPPED)

    def test_modelscan_only_for_models(self):
        self.write("a.py")
        self.assertEqual(self.scan(self.modelscan("{}", 0))[0].status, m.NOT_APPLICABLE)

    # -- what the inventory adds ----------------------------------------------------------------------
    def test_samples_and_installed_dependencies_weigh_less(self):
        self.write("tests/a.py")
        self.write("node_modules/x/a.js")
        self.write("src/a.py")
        result = m.EngineResult("x", "x")
        made = [m.Finding("r", "t", "high", "high", "behavior", "", "", "", path=p, topic=t) for p, t in (
            ("tests/a.py", ""), ("node_modules/x/a.js", ""), ("src/a.py", ""), ("tests/a.py", "known-malware"))]
        GuardDog().keep(made, self.context(), result)
        self.assertEqual([(f.severity, f.confidence) for f in result.findings],
                         [("low", "high"), ("low", "high"), ("high", "high"), ("high", "low")])

    def test_findings_behind_a_link_out_of_the_project_are_dropped(self):
        outside = self.write("private.pkl", "", self.top)
        os.symlink(outside, os.path.join(self.repo, "link.pkl"))
        result = m.EngineResult("x", "x")
        ModelScan().keep([m.Finding("r", "t", "high", "high", "behavior", "", "", "", path="link.pkl")],
                         self.context(), result)
        self.assertEqual(result.findings, [])


class Registration(unittest.TestCase):
    def test_all_are_optional_and_described(self):
        loaded = adapters.load()
        self.assertEqual([e.id for e in loaded], ["osv-scanner", "guarddog", "skill-scanner", "modelscan"])
        for engine in loaded:
            self.assertTrue(engine.external and not engine.core and engine.capability and engine.limitations)
        self.assertIn("advisories", osv.OsvScanner.capability)


if __name__ == "__main__":
    unittest.main()
