"""Targeted gate wiring tests; no repetition of the accepted lifecycle suite."""
from contextlib import redirect_stdout
import io
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("release_validation", ROOT / "scripts/release-validation.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
WORKFLOW_SHA = "f5a5ae93f28673bc9c981ba5702565ba91f115f1fe52d60aca3324a0fbd9fab1"


class ReleaseValidationRunnerTests(unittest.TestCase):
    def test_real_opt_in_skip_is_blocked(self):
        env = dict(os.environ)
        env.pop("FORTIS_ORDINARY_PREPARATION_PWSH", None)
        with tempfile.TemporaryDirectory() as directory:
            with (Path(directory) / "skip.log").open("w") as log:
                result = runner.run_case(runner.CASES[0][0], runner.CASES[0][2], env, log)
        self.assertEqual(result[0], "BLOCKED")

    def test_success_without_required_milestones_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            with (Path(directory) / "missing.log").open("w") as log:
                with patch.object(runner.subprocess, "run",
                                  return_value=subprocess.CompletedProcess([], 0)):
                    status, reason, milestones = runner.run_case(
                        "expanding_forward", runner.CASES[3][2], {}, log)
        self.assertEqual(status, "FAIL")
        self.assertIn("required milestones absent", reason)
        self.assertTrue(all(row["status"] == "NOT RUN" for row in milestones))

    def test_protected_cases_are_required_on_exact_source(self):
        cases={key:name for key,_,name in runner.CASES}
        expected={'handoff_epoch_forward','handoff_epoch_return','protected_gateway_startup',
                  'protected_registration','protected_check_effects','protected_pending',
                  'ordinary_resource_candidate','ordinary_resource_roots','ordinary_portal_phase',
                  'ordinary_preparation_retirement','ordinary_invalid_phase_stop',
                  'ordinary_preparing_append_only','ordinary_delayed_effect','ordinary_drift_prefix','ordinary_accepted_drift','ordinary_effect_expiry','ordinary_phase_renewal','ordinary_v2_unused_recovery','ordinary_v2_pending',
                  'ordinary_stock_delivery','ordinary_v2_phase_stock','ordinary_wait_source_exact'}
        self.assertTrue(expected<=set(cases))
        for key in expected:
            suite=unittest.defaultTestLoader.loadTestsFromName(runner.TEST_PREFIX+cases[key])
            self.assertEqual(suite.countTestCases(),1)
            while isinstance(suite,unittest.TestSuite):suite=next(iter(suite))
            self.assertNotEqual(type(suite).__name__,'_FailedTest')
        self.assertIn('test_owner_release_handoff.py',(ROOT/'scripts/test-source.sh').read_text())
        self.assertNotIn('  test_protected_check_composition.py\n',(ROOT/'scripts/test-source.sh').read_text())
        self.assertIn('PROTECTED_CHECK_STOCK_COPY_PASS',str(runner.MILESTONES['protected_check_effects']))
        self.assertIn('STOCK_PENDING_ORIGINAL_SETTLED_ONCE_PASS',str(runner.MILESTONES['protected_pending']))
        self.assertIn('STOCK_ORDINARY_NORMAL_READBACK_PASS',str(runner.MILESTONES['ordinary_stock_delivery']))
        self.assertIn('V2_PHASE_STOCK_NORMAL_PASS',str(runner.MILESTONES['ordinary_v2_phase_stock']))
        self.assertIn('ACCEPTED_DRIFT_COMPOSITE_HISTORY_PUBLICATION_PASS',str(runner.MILESTONES['ordinary_accepted_drift']))
        self.assertIn('MIXED_CONTEXT_PREDECESSOR_PROOF_PASS',str(runner.MILESTONES['ordinary_accepted_drift']))
        self.assertIn('MIXED_SAME_CHECKPOINT_SETTLEMENT_PROOF_PASS',str(runner.MILESTONES['ordinary_accepted_drift']))
        self.assertIn('STOCK_WAIT_SOURCE_EXACT_RESUME_PASS',str(runner.MILESTONES['ordinary_wait_source_exact']))
        self.assertNotIn('test_ordinary_typed_delivery_original_readback',str(runner.CASES))


    def test_existing_ci_requires_release_validation(self):
        path = ROOT / ".github/workflows/source-ci.yml"
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), WORKFLOW_SHA)
        self.assertIn("run: bash scripts/test-source.sh", path.read_text())
        self.assertIn("set -euo pipefail", (ROOT / "scripts/test-source.sh").read_text())


class EventIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.area = Path(self.temp.name)
        self.repo = self.area / "merge-tree"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        for name in ("scripts/release-validation.py", "scripts/test-source.sh",
                     "scripts/update-source-manifests.py"):
            dst = self.repo / name
            dst.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(ROOT / name, dst)
        (self.repo / "docs").mkdir()
        (self.repo / "docs/SOURCE-MANIFEST.sha256").write_text("")
        (self.repo / "ordinary.txt").write_text("base\n")
        tests = self.repo / "fortis_approvals/tests"
        tests.mkdir(parents=True)
        (tests / "test_probe.py").write_text(
            "from pathlib import Path\nimport unittest\n"
            "class Probe(unittest.TestCase):\n"
            "    def test_exact(self):\n"
            "        self.assertEqual(Path('ordinary.txt').read_text(), 'exact event HEAD\\n')\n"
            "        self.assertFalse(Path('base-only.txt').exists())\n"
            "    def test_skip(self): self.skipTest('required scenario unavailable')\n"
            "    def test_drift(self): Path('ordinary.txt').write_text('drift')\n")
        self.manifest()
        self.commit("initial")
        self.git("checkout", "-qb", "feature")
        (self.repo / "ordinary.txt").write_text("exact event HEAD\n")
        self.manifest()
        self.head = self.commit("feature")
        self.git("checkout", "-q", "main")
        (self.repo / "base-only.txt").write_text("merge tree only\n")
        self.base = self.commit("advance base")
        self.git("merge", "--no-ff", "-m", "temporary merge", self.head)
        self.merge = self.git("rev-parse", "HEAD")
        self.event = {"repository": {"full_name": runner.REPOSITORY},
                      "pull_request": {"draft": True, "body": None,
                                       "base": {"repo": {"full_name": runner.REPOSITORY},
                                                "ref": "main", "sha": self.base},
                                       "head": {"repo": {"full_name": runner.REPOSITORY},
                                                "sha": self.head}}}
        self.env = {**os.environ, "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_REPOSITORY": runner.REPOSITORY, "GITHUB_SHA": self.merge,
                    "GITHUB_REF": "refs/pull/299/merge", "GITHUB_RUN_ID": "99",
                    "GITHUB_RUN_ATTEMPT": "1", "RUNNER_TEMP": str(self.area),
                    "GITHUB_STEP_SUMMARY": str(self.area / "step-summary.md"),
                    "GITHUB_EVENT_PATH": str(self.area / "event.json")}
        Path(self.env["GITHUB_EVENT_PATH"]).write_text(json.dumps(self.event))

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args],
                                       text=True, stderr=subprocess.STDOUT).strip()

    def manifest(self):
        subprocess.run([sys.executable, "-B", str(self.repo / "scripts/update-source-manifests.py")],
                       cwd=self.repo, check=True, capture_output=True)

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def test_event_pins_ignore_body_and_draft_and_reject_wrong_base_repo(self):
        self.assertEqual(runner.event_pins(self.event, self.env, self.repo)[:3],
                         (self.base, self.head, self.merge))
        self.event["pull_request"].update(body="edited invalid impact", draft=False)
        self.assertEqual(runner.event_pins(self.event, self.env, self.repo)[:3],
                         (self.base, self.head, self.merge))
        self.event["pull_request"]["base"]["repo"]["full_name"] = "Other/repo"
        with self.assertRaisesRegex(ValueError, "repository/base"):
            runner.event_pins(self.event, self.env, self.repo)

    def test_push_manual_and_wrong_merge(self):
        env = {**self.env, "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}
        push = {"repository": self.event["repository"], "ref": env["GITHUB_REF"],
                "before": self.base, "after": self.merge}
        self.assertEqual(runner.event_pins(push, env, self.repo)[:2], (self.base, self.merge))
        manual = {"repository": self.event["repository"], "ref": "main"}
        env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        self.assertEqual(runner.event_pins(manual, env, self.repo)[:2], (self.base, self.merge))
        self.event["pull_request"]["head"]["sha"] = self.base
        with self.assertRaisesRegex(ValueError, "merge parents"):
            runner.event_pins(self.event, self.env, self.repo)

    def test_actual_shell_calls_runner_and_propagates_dependency_failure(self):
        # Only the already-accepted offline suite/Node and external public
        # fetch are stubbed. Actual shell, runner, Git source checkout,
        # manifests, report and failure exit execute unmodified.
        bin_dir = self.area / "bin"
        bin_dir.mkdir()
        python = bin_dir / "python"
        python.write_text("#!/bin/sh\n"
                          "case \"$*\" in *scripts/run-offline-suites.py*) "
                          "git rev-parse HEAD > \"$RUNNER_TEMP/offline-head\"; exit 0;; esac\n"
                          f'exec "{sys.executable}" "$@"\n')
        (bin_dir / "node").write_text("#!/bin/sh\nexit 0\n")
        real_git = shutil.which("git")
        (bin_dir / "git").write_text("#!/bin/sh\n"
                                     "case \"$*\" in *https://github.com/AlexPastukhh/fortis-release-impact-action.git*) "
                                     "echo FIXTURE_PUBLIC_FETCH_UNAVAILABLE >&2; exit 73;; esac\n"
                                     f'exec "{real_git}" "$@"\n')
        for path in bin_dir.iterdir():
            path.chmod(0o700)
        env = {**self.env, "PYTHON": str(python), "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]}
        proc = subprocess.run(["bash", "scripts/test-source.sh"], cwd=self.repo, env=env,
                              capture_output=True, text=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report_dir = self.area / "fortis-release-validation-99-1"
        self.assertTrue((report_dir / "report.json").is_file(), proc.stdout + proc.stderr)
        report = json.loads((report_dir / "report.json").read_text())
        self.assertEqual((self.area / "offline-head").read_text().strip(), self.merge)
        self.assertEqual(report["headSha"], self.head)
        self.assertEqual(report["eventSha"], self.merge)
        self.assertEqual(report["checks"][0]["status"], "PASS", proc.stdout)
        self.assertEqual(report["checks"][1]["id"], "dependencies")
        self.assertIn(report["checks"][1]["status"], ("BLOCKED", "FAIL"))
        self.assertNotEqual(report["result"], "PASS")
        self.assertEqual(report["releaseImpact"]["status"], "EXTERNAL_NOT_EVALUATED")
        self.assertFalse((report_dir / "source/base-only.txt").exists())
        self.assertEqual(self.git("rev-parse", "HEAD"), self.merge)
        self.assertIn("FIXTURE_PUBLIC_FETCH_UNAVAILABLE", proc.stdout)
        self.assertIn("Release Validation", (self.area / "step-summary.md").read_text())

    def test_final_verdict_skip_and_post_run_drift(self):
        # Synthetic dependency repository/PS probe only, no production
        # lifecycle rerun. Real event selection, isolated Git, manifest,
        # unittest subprocess and final report are used for all three cases.
        validator = self.area / "synthetic-validator"
        validator.mkdir()
        def vgit(*args):
            return subprocess.check_output(["git", "-C", str(validator), *args],
                                           text=True, stderr=subprocess.STDOUT).strip()
        vgit("init", "-q")
        vgit("config", "user.name", "Fixture")
        vgit("config", "user.email", "fixture@example.invalid")
        req = validator / "tools/release/requirements.txt"
        req.parent.mkdir(parents=True)
        req.write_text("")
        vgit("add", ".")
        vgit("commit", "-qm", "synthetic dependency")
        pin = vgit("rev-parse", "HEAD")
        actual_isolated = runner.isolated_git

        def fixture_fetch(directory, source, pins, log, *, public=False):
            if public:
                self.assertEqual(source, runner.VALIDATOR_URL)
                self.assertEqual(pins, [pin])
                source = validator
            return actual_isolated(directory, source, pins, log, public=public)

        for method, expected, first in (("test_exact", "PASS", None),
                                        ("test_skip", "BLOCKED", "probe"),
                                        ("test_drift", "FAIL", "source_recheck")):
            with self.subTest(method=method):
                output = self.area / method
                with patch.dict(os.environ, self.env, clear=True), \
                     patch.object(sys, "argv", ["release-validation.py", "--output", str(output)]), \
                     patch.object(runner, "ROOT", self.repo), \
                     patch.object(runner, "VALIDATOR_REVISION", pin), \
                     patch.object(runner, "isolated_git", side_effect=fixture_fetch), \
                     patch.object(runner.shutil, "which", return_value="/bin/true"), \
                     patch.object(runner, "CASES", (("probe", "Synthetic gate probe",
                                                      "test_probe.Probe." + method),)), \
                     redirect_stdout(io.StringIO()):
                    rc = runner.main()
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["result"], expected, report)
                self.assertEqual(report["firstUnsuccessfulCheck"], first)
                self.assertEqual(rc, 0 if expected == "PASS" else 1)
                self.assertEqual(report["releaseImpact"]["status"], "EXTERNAL_NOT_EVALUATED")
                self.assertFalse(report["deploymentAuthorized"])
                self.assertEqual(report["headSha"], self.head)


if __name__ == "__main__":
    unittest.main()
