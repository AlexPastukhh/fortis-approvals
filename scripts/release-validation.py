#!/usr/bin/env python3
"""One offline release validation entrypoint; never authorizes deployment."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "AlexPastukhh/fortis-approvals"
VALIDATOR_URL = "https://github.com/AlexPastukhh/fortis-release-impact-action.git"
VALIDATOR_REVISION = "8b82564728c55807c57d1c9e1f0f974ea14fd6d6"
TEST_PREFIX = "fortis_approvals.tests."
CASES = (
    ("ordinary_preparation", "Ordinary material adapter and root-alias denial",
     "test_release_auto_owner.AutoOwnerSourceTests.test_ordinary_preparation_controller_adapter"),
    ("ordinary_registry_lifecycle", "Ordinary Registry copy, reserve, completion and lost ACK",
     "test_registry_source_lineage.SourceLineageTests.test_postmerge_pair_and_subsequent_ordinary_lifecycle"),
    ("ordinary_authority_continuity", "Ordinary retained profile/authority compatibility",
     "test_successor_evidence.RetainedEnrollmentTests.test_expanded_profile_keeps_exact_edge_and_new_enrollment_on_next_release"),
    ("expanding_forward", "Expanding controller activation, Backup, Promote, NORMAL and next ordinary compatibility",
     "test_successor_evidence.ImpactTests.test_expanding_controller_linked_forward"),
    ("expanding_manual_forward", "Three-edge manual v2 Check, State RW/RO lost ACK and paired lifecycle",
     "test_successor_evidence.ImpactTests.test_expanding_controller_linked_manual_forward"),
    ("expanding_return", "Finite expanding sync, Check, staged Return and fresh attempt",
     "test_successor_evidence.ImpactTests.test_expanding_controller_linked_staged_return"),
    ("expanding_startup_replay", "Gateway startup restores retained merge-and-register authority",
     "test_successor_evidence.ImpactTests.test_expanding_gateway_startup_restores_retained_merge_register_policy"),
    ("handoff_epoch_forward", "Reviewed epoch, stock forward and original history",
     "test_successor_evidence.ImpactTests.test_next_reviewed_handoff_epoch_stock_forward"),
    ("handoff_epoch_return", "Reviewed epoch, stock return and original history",
     "test_successor_evidence.ImpactTests.test_next_reviewed_handoff_epoch_stock_return"),
    ("protected_gateway_startup", "Protected mount, exact registered parent, no default grant",
     "test_merge_source_transport.SourceTransportTests.test_protected_gateway_mount_binds_registered_parent_without_grants"),
    ("ordinary_resource_candidate", "Exact registered Desired, separate resource ALLOW and finite effect scope",
     "test_merge_source_transport.SourceTransportTests.test_registered_resource_candidate"),
    ("ordinary_resource_roots", "Finite inactive roots, key pairing and original positive readback",
     "test_merge_source_transport.SourceTransportTests.test_finite_resource_roots_initialize_and_original_readback"),
    ("ordinary_portal_phase", "Independent conditional WebAuthn phase decisions and frozen read-only authority",
     "test_owner_release_handoff.OwnerReleaseTests.test_portal_conditional_phase_asks_are_separate_and_frozen_read_only"),
    ("ordinary_preparation_retirement", "Never-dispatched retirement and exact retained inventory prefix",
     "test_owner_release_handoff.OwnerReleaseTests.test_retired_preparation_preserves_exact_material_and_publication_prefix"),
    ("ordinary_invalid_phase_stop", "Invalid phase admission stops before host action",
     "test_owner_release_handoff.OwnerReleaseTests.test_invalidated_phase_readiness_is_stop_not_a_new_ask"),
    ("protected_registration", "Original registration receipt over private wire",
     "test_merge_source_transport.SourceTransportTests.test_completed_registration_reads_original_over_wire"),
    ("protected_check_effects", "Exact owner authority, paired CHECK and stock copy",
     "test_protected_check_composition.ProtectedCheckComposition.test_exact_three_effects_pending_and_stock_copy"),
    ("protected_pending", "Original Pending settlement without another begin",
     "test_protected_check_composition.ProtectedCheckComposition.test_stock_pending_settlement"),
    ("ordinary_preparing_append_only", "Original PREPARING receipt and exact Core suffix",
     "test_protected_check_composition.ProtectedCheckComposition.test_preparing_append_only_receipt"),
    ("ordinary_delayed_effect", "Durable V2 material with fresh owning effect",
     "test_protected_check_composition.ProtectedCheckComposition.test_delayed_v2_owning_effects"),
    ("ordinary_drift_prefix", "Original fenced action and exact Registry journal prefix after drift",
     "test_protected_check_composition.ProtectedCheckComposition.test_drift_original_fence_and_registry_prefix"),
    ("ordinary_accepted_drift", "Original composite history and authenticated drift retirement publication",
     "test_protected_check_composition.ProtectedCheckComposition.test_accepted_drift_composite_history_and_publication"),
    ("ordinary_effect_expiry", "Expired V2 effect and original readback",
     "test_protected_check_composition.ProtectedCheckComposition.test_v2_effect_expiry_before_begin_and_lost_ack"),
    ("ordinary_phase_renewal", "Only invalid phase renewed before CHECK",
     "test_owner_release_handoff.OwnerReleaseTests.test_v2_renew_only_expired_phase_before_check"),
    ("ordinary_v2_unused_recovery", "Original V2 stock unused recovery",
     "test_protected_check_composition.ProtectedCheckComposition.test_v2_stock_expired_original_recovery"),
    ("ordinary_v2_pending", "Original V2 stock Pending settlement",
     "test_protected_check_composition.ProtectedCheckComposition.test_v2_stock_pending_settlement"),
    ("ordinary_stock_delivery", "Original ordinary stock delivery to NORMAL and exact readback",
     "test_registry_source_lineage.SourceLineageTests.test_ordinary_stock_delivery_original_readback"),
    ("ordinary_v2_phase_stock", "V2 owner phase authority through stock NORMAL and exact readback",
     "test_registry_source_lineage.SourceLineageTests.test_ordinary_v2_phase_stock_normal"),
    ("ordinary_wait_source_exact", "Stock WAIT_SOURCE, independent exact readback and bounded resume",
     "test_protected_check_composition.ProtectedCheckComposition.test_stock_wait_source_exact_resume"),
)
# Milestones are emitted only after the real linked assertions. A green
# unittest exit alone cannot hide a missing linked stage.
MILESTONES = {
    "ordinary_stock_delivery": (("Original ordinary stock NORMAL", "STOCK_ORDINARY_NORMAL_READBACK_PASS"),),
    "ordinary_v2_phase_stock": (("V2 phase authority through NORMAL", "V2_PHASE_STOCK_NORMAL_PASS"),
                                ("Original stock NORMAL", "STOCK_ORDINARY_NORMAL_READBACK_PASS")),
    "ordinary_wait_source_exact": (("Exact stock WAIT_SOURCE resume", "STOCK_WAIT_SOURCE_EXACT_RESUME_PASS"),),
    "ordinary_preparing_append_only": (("Original PREPARING receipt and exact Core suffix", "PREPARING_EXACT_APPEND_ONLY_RECEIPT_PASS"),),
    "ordinary_delayed_effect": (("Durable V2 material with fresh owning effect", "DELAYED_V2_OWNING_EFFECTS_PASS"),),
    "ordinary_drift_prefix": (("Original fenced action and exact Registry prefix", "DRIFT_ORIGINAL_FENCE_REPLAY_PREFIX_PASS"),),
    "ordinary_accepted_drift": (("Original composite history and drift retirement", "ACCEPTED_DRIFT_COMPOSITE_HISTORY_PUBLICATION_PASS"),
                                ("Authenticated retained-context predecessor", "MIXED_CONTEXT_PREDECESSOR_PROOF_PASS"),
                                ("Exact checkpoint original settlement", "MIXED_SAME_CHECKPOINT_SETTLEMENT_PROOF_PASS")),
    "ordinary_effect_expiry": (("Expired V2 effect and original readback", "V2_EFFECT_EXPIRY_ORIGINAL_READBACK_PASS"),),
    "ordinary_phase_renewal": (("Only invalid phase renewed before CHECK", "V2_EXPIRED_PHASE_ONLY_RENEWAL_PASS"),),
    "ordinary_v2_unused_recovery": (("Original V2 stock unused recovery", "V2_STOCK_PROTECTED_UNUSED_ORIGINAL_PASS"),),
    "ordinary_v2_pending": (("Original V2 stock Pending settlement", "STOCK_PENDING_ORIGINAL_SETTLED_ONCE_PASS"),),
    "ordinary_preparation_retirement": (
        ("Retained original retirement prefix", "PREPARATION_NEVER_DISPATCHED_RETIREMENT_PREFIX_PASS"),
    ),
    "protected_gateway_startup": (
        ("Protected registered parent startup", "PROTECTED_GATEWAY_STARTUP_REGISTERED_PARENT_STOP_PASS"),
    ),
    "protected_check_effects": (
        ("Protected stock CHECK and copy", "PROTECTED_CHECK_STOCK_COPY_PASS"),
    ),
    "protected_pending": (
        ("Original settlement exactly once", "STOCK_PENDING_ORIGINAL_SETTLED_ONCE_PASS"),
    ),
    "expanding_startup_replay": (
        ("Production composition restores exact retained policy", "EXPANDING_STARTUP_RETAINED_POLICY_PASS"),
    ),
    "expanding_forward": (
        ("Native sync and drift rejection", "LINKED_NATIVE_SYNC_AND_DRIFT_DENIAL_PASS"),
        ("Check", "LINKED_POST_SYNC_CHECK_PASS"),
        ("Material and Apply stop", "LINKED_MATERIAL_ADAPTERS_AND_APPLY_STOP_PASS"),
        ("Staged epoch and receipt", "LINKED_STAGED_RECEIPT_PASS"),
        ("Activation and active Return denial", "LINKED_FORWARD_ACTIVATION_PASS"),
        ("Backup", "FORTIS_PRIMARY_BACKUP_PASS"),
        ("Promote and controller NORMAL", "LINKED_FORWARD_CONTROLLER_NORMAL_PASS"),
        ("Journal NORMAL and no holds", "LINKED_FORWARD_NORMAL_JOURNAL_PASS"),
        ("Next ordinary compatibility (Read-OrdinarySuccessorCompatibility) and stale source denial", "LINKED_FORWARD_NEXT_ORDINARY_COMPATIBILITY_PASS"),
    ),
    "expanding_return": (
        ("Native sync and drift rejection", "LINKED_NATIVE_SYNC_AND_DRIFT_DENIAL_PASS"),
        ("Check", "LINKED_POST_SYNC_CHECK_PASS"),
        ("Staged receipt", "LINKED_STAGED_RECEIPT_PASS"),
        ("Extra effect denied", "LINKED_EXTRA_EFFECT_DENIED"),
        ("Lost publish ACK", "LINKED_LOST_PUBLISH"),
        ("Lost commit ACK", "LINKED_LOST_COMMIT"),
        ("Return and fresh Check", "LINKED_RETURN_AND_EXACT_EDGE_RETRY_PASS"),
    ),
}
# The required linked jobs must actually enter the exact Registry COPY layer;
# a source-tree-only green run cannot substitute for these milestones.
for _epoch in ("handoff_epoch_forward", "handoff_epoch_return"):
    MILESTONES[_epoch] = (
        ("Registry package-only Preview", "REGISTRY_COPY_ENTRYPOINT_PASS preview_expanding_registry ACTUAL"),
        ("Registry package-only Prepare", "REGISTRY_COPY_ENTRYPOINT_PASS prepare_expanding_registry_material ACTUAL"),
    )
MILESTONES["ordinary_v2_phase_stock"] += (
    ("Registry package-only frozen backup", "REGISTRY_COPY_ENTRYPOINT_PASS frozen_pair_backup ACTUAL"),
    ("Registry package-only material seal", "REGISTRY_COPY_ENTRYPOINT_PASS seal_bootstrap_registry_material ACTUAL"),
    ("Registry package-only Return", "REGISTRY_COPY_ENTRYPOINT_PASS read_ordinary_return ACTUAL"),
    ("Registry package-only launch-pin denial", "REGISTRY_COPY_ENTRYPOINT_PASS read_ordinary_return DENY RELEASE_HANDOFF_LAUNCH_PINS_CHANGED"),
)
MILESTONES["expanding_manual_forward"] = MILESTONES["expanding_forward"] + (
    ("Manual post-sync witness", "LINKED_MANUAL_POST_SYNC_WITNESS_PASS"),
    ("State RW/RO and lost ACK", "LINKED_MANUAL_STATE_RW_RO_LOST_ACK_PASS"),
)


def git(*args, cwd=None):
    return subprocess.check_output(["git", "-C", str(cwd or ROOT), *args], text=True,
                                   timeout=60).strip()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def commit_pin(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value)
            and value != "0" * 40, "missing or invalid commit pin")
    return value


def event_pins(event, env, checkout):
    """Source identity only: no PR body, draft or Impact admission here."""
    repo = env.get("GITHUB_REPOSITORY")
    require(repo == REPOSITORY and event["repository"]["full_name"] == repo,
            "event repository mismatch")
    kind = env.get("GITHUB_EVENT_NAME")
    event_sha = commit_pin(env.get("GITHUB_SHA"))
    require(git("rev-parse", "HEAD", cwd=checkout) == event_sha,
            "initial checkout differs from event SHA")
    require(git("rev-parse", "--is-shallow-repository", cwd=checkout) == "false",
            "full Git history required")
    if kind == "pull_request":
        pr = event["pull_request"]
        require(pr["base"]["repo"]["full_name"] == repo
                and pr["head"]["repo"]["full_name"] == repo
                and pr["base"]["ref"] == "main", "PR source repository/base mismatch")
        head, base = commit_pin(pr["head"]["sha"]), commit_pin(pr["base"]["sha"])
        require(git("show", "-s", "--format=%P", event_sha, cwd=checkout).split()
                == [base, head], "event merge parents differ from PR base/head")
    elif kind == "push":
        require(event["ref"] == env.get("GITHUB_REF") == "refs/heads/main"
                and event["after"] == event_sha, "push ref/after mismatch")
        head, base = event_sha, commit_pin(event["before"])
    elif kind == "workflow_dispatch":
        ref = event["ref"]
        require(env.get("GITHUB_REF") in (ref, "refs/heads/" + ref, "refs/tags/" + ref),
                "manual event ref mismatch")
        head = event_sha
        parents = git("show", "-s", "--format=%P", head, cwd=checkout).split()
        base = parents[0] if parents else head
    else:
        raise ValueError("unsupported CI event")
    for pin in (base, head):
        require(git("cat-file", "-t", pin, cwd=checkout) == "commit",
                "event commit unavailable")
    return base, head, event_sha, kind


def isolated_git(directory, source, pins, log, *, public=False):
    """No inherited credentials/config; CI only fetches the fixed public URL.
    Source checkout is fetched from the already-present local Git objects."""
    directory.mkdir(mode=0o700)
    home = directory.parent / (directory.name + "-git-home")
    home.mkdir(mode=0o700)
    env = {"PATH": os.environ["PATH"], "HOME": str(home),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false",
           "GIT_LFS_SKIP_SMUDGE": "1"}
    def run(*args):
        subprocess.run(["git", "-C", str(directory), "-c", "credential.helper=",
                        "-c", "core.hooksPath=/dev/null", *args], env=env,
                       check=True, timeout=120, stdout=log, stderr=subprocess.STDOUT)
    run("init", "--quiet")
    run("fetch", "--no-tags", *(["--depth=1"] if public else []), "--", str(source), *pins)
    run("checkout", "--quiet", "--detach", pins[0])
    require(git("rev-parse", "HEAD", cwd=directory) == pins[0], "isolated HEAD mismatch")
    require(not git("status", "--porcelain", "--untracked-files=all", cwd=directory),
            "isolated checkout dirty")
    return directory


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_snapshot(base):
    def names(*args):
        raw = subprocess.check_output(["git", "-C", str(ROOT), *args])
        return set(name.decode("utf-8") for name in raw.split(b"\0") if name)
    paths = sorted(names("diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", base) |
                   names("ls-files", "--others", "--exclude-standard", "-z"))
    result = {}
    for name in paths:
        path = ROOT / name
        if path.is_symlink():
            result[name] = "symlink:" + os.readlink(path)
        elif path.is_file():
            result[name] = sha(path)
        elif not path.exists():
            result[name] = None
        else:
            raise ValueError("unsupported changed path: " + name)
    return result


def step(report, directory, key, title, function):
    start = time.monotonic()
    row = {"id": key, "title": title, "status": "NOT RUN", "log": key + ".log"}
    report["checks"].append(row)
    try:
        with (directory / row["log"]).open("w", encoding="utf-8") as log:
            result = function(log)
        status, reason = result[:2]
        row.update(status=status, reason=reason)
        if len(result) == 3:
            row["milestones"] = result[2]
    except Exception as exc:
        status = "FAIL" if isinstance(exc, (subprocess.CalledProcessError, ValueError)) or type(exc).__name__ in ("ValidationError", "SchemaError") else "BLOCKED"
        row.update(status=status, reason=f"{type(exc).__name__}: {exc}")
        with (directory / row["log"]).open("a", encoding="utf-8") as log:
            print(row["reason"], file=log)
    row["seconds"] = round(time.monotonic() - start, 3)
    print(f"{key}: {row['status']} ({row['seconds']}s) — {row['reason'][:300]}", flush=True)
    if row["status"] in ("FAIL", "BLOCKED"):
        # Logs stay local to the job; emit only a bounded diagnostic tail.
        with (directory / row["log"]).open("rb") as log:
            log.seek(max(0, log.seek(0, os.SEEK_END) - 8192))
            print(log.read(8192).decode("utf-8", errors="replace"), flush=True)


def run_case(key, name, env, log):
    # unittest's default process exit considers skipped tests successful.
    # Required cases must execute exactly one test and may never be skipped.
    code = (
        "import sys,unittest; "
        "suite=unittest.defaultTestLoader.loadTestsFromName(sys.argv[1]); "
        "r=unittest.TextTestRunner(verbosity=1).run(suite); "
        "sys.exit(0 if r.testsRun==1 and r.wasSuccessful() and not r.skipped "
        "and not r.expectedFailures else 3 if r.skipped else 1)"
    )
    try:
        proc = subprocess.run([sys.executable, "-B", "-c", code, TEST_PREFIX + name],
                              cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=240)
    except subprocess.TimeoutExpired:
        return "BLOCKED", "isolated fixture exceeded 240 seconds"
    log.flush()
    output = Path(log.name).read_text(encoding="utf-8", errors="replace")
    milestones = [{"title": title, "status": "PASS" if re.search(
        r"(?m)^" + re.escape(marker) + r"(?:$| )", output) else "NOT RUN"}
        for title, marker in MILESTONES.get(key, ())]
    missing = [row["title"] for row in milestones if row["status"] != "PASS"]
    if proc.returncode == 0 and not missing:
        return "PASS", "required isolated fixture executed successfully", milestones
    if proc.returncode == 0:
        return "FAIL", "required milestones absent: " + ", ".join(missing), milestones
    if proc.returncode == 3:
        return "BLOCKED", "required fixture was skipped", milestones
    failures = [line.strip() for line in output.splitlines() if line.startswith(
        ("FAIL: ", "ERROR: ", "AssertionError: ", "fortis_approvals.core.Denied: "))]
    reason = failures[-1] if failures else f"fixture exited {proc.returncode}; see exact log"
    return "FAIL", reason[:300], milestones


def markdown(report):
    lines = ["## Release Validation — " + report["result"],
             "", "Evidence: **isolated source validation**, not artifact or live acceptance.",
             "", f"Base: `{report.get('baseSha', 'UNKNOWN')}`  ",
             f"Checked HEAD: `{report.get('headSha', 'UNKNOWN')}`  ",
             f"Tree: `{report.get('treeSha', 'UNKNOWN')}`  ",
             f"Source mode: {report['sourceMode']}; dirty: {report.get('dirty', 'UNKNOWN')}  ",
             f"Event: {report.get('eventName', 'local')} / `{report.get('eventSha', 'N/A')}`  ",
             f"Release Impact: {report['releaseImpact']['status']} (separate from lifecycle result).",
             f"Duration: {report['durationSeconds']}s; first unsuccessful check: {report['firstUnsuccessfulCheck'] or 'none'}.",
             "Full ordinary controller lifecycle: OPEN.",
             "", "| Check | Result | Seconds | Diagnostic |", "|---|---|---:|---|"]
    for row in report["checks"]:
        reason = row["reason"].replace("|", "/").replace("\n", " ")[:220]
        lines.append(f"| {row['title']} | {row['status']} | {row['seconds']} | {reason}; `{row['log']}` |")
        for milestone in row.get("milestones", []):
            lines.append(f"| ↳ {milestone['title']} | {milestone['status']} | — | same fixture log |")
    lines += ["", "Artifact validation: NOT RUN. Environment preflight: NOT RUN.",
              "Deployment/post-deployment acceptance: NOT RUN. No authorization granted."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validator", type=Path, help="local clean pinned validator; CI prepares its own")
    parser.add_argument("--output", type=Path, required=True, help="new report directory outside the source checkout")
    parser.add_argument("--pwsh", default="pwsh")
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument("--body", type=Path)
    parser.add_argument("--local-dirty", action="store_true", help="local diagnostic evidence only")
    args = parser.parse_args()
    global ROOT
    initial_root = ROOT
    ci = os.getenv("GITHUB_ACTIONS") == "true"
    directory = args.output.resolve()
    if directory == ROOT or ROOT in directory.parents:
        parser.error("report directory must be outside the source checkout")
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    started = time.monotonic()
    report = {"schemaVersion": 1, "evidenceScope": "ISOLATED_SOURCE", "deploymentAuthorized": False,
              "sourceMode": "EXACT_EVENT_HEAD" if ci else "LOCAL_SOURCE",
              "fullOrdinaryControllerLifecycle": "OPEN",
              "startedAt": datetime.now(timezone.utc).isoformat(), "checks": [],
              "artifactValidation": "NOT RUN", "environmentPreflight": "NOT RUN",
              "postDeploymentVerification": "NOT RUN", "actualDeployment": "NOT RUN",
              "releaseImpact": {"status": "EXTERNAL_NOT_EVALUATED" if ci else "NOT RUN"}}
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    snapshot = None
    body = None
    validator = None

    def input_check(log):
        nonlocal body, snapshot
        global ROOT
        if ci:
            require(not any((args.head, args.base, args.body, args.local_dirty,
                             args.validator, args.pwsh != "pwsh")), "CI overrides forbidden")
            event_path = Path(os.environ["GITHUB_EVENT_PATH"])
            require(event_path.stat().st_size <= 5 * 1024 * 1024, "event too large")
            event = json.loads(event_path.read_text(encoding="utf-8"))
            base, head, event_sha, kind = event_pins(event, os.environ, initial_root)
            report.update(eventName=kind, eventSha=event_sha, repository=REPOSITORY,
                          baseSha=base, headSha=head)
            ROOT = isolated_git(directory / "source", initial_root, [head, base], log)
            # The merge-tree entrypoint must not silently run a different
            # lifecycle definition than the event HEAD.
            require((ROOT / "scripts/release-validation.py").read_bytes()
                    == Path(__file__).read_bytes(), "merge-tree runner differs from event HEAD")
        else:
            head = git("rev-parse", "HEAD")
            base = commit_pin(args.base)
            require(commit_pin(args.head) == head, "local HEAD mismatch")
            report.update(baseSha=base, headSha=head)
            body = args.body.read_text(encoding="utf-8") if args.body else None
        require(git("rev-parse", "--is-shallow-repository") == "false", "full Git history required")
        require(git("cat-file", "-t", base) == "commit", "base commit unavailable")
        report["treeSha"] = git("rev-parse", "HEAD^{tree}")
        report["dirty"] = bool(git("status", "--porcelain", "--untracked-files=all"))
        if report["dirty"] and not ci:
            report["sourceMode"] = "LOCAL_DIRTY_DIAGNOSTIC"
        require(not report["dirty"] or (args.local_dirty and not ci), "source checkout dirty")
        ancestor = git("merge-base", base, head)
        report["mergeBaseSha"] = ancestor
        snapshot = source_snapshot(ancestor)
        report["sourceSnapshotSha256"] = hashlib.sha256(
            json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        report["changedPaths"] = len(snapshot)
        if body is not None:
            report["releaseImpact"]["bodySha256"] = hashlib.sha256(body.encode()).hexdigest()
        print(json.dumps(report, indent=2), file=log)
        subprocess.run(["git", "-C", str(ROOT), "diff", "--check", ancestor],
                       check=True, stdout=log, stderr=subprocess.STDOUT)
        check_manifest(log)
        return "PASS", "exact source pins, full history/diff and source manifests verified"

    def check_manifest(log):
        subprocess.run([sys.executable, "-B", str(ROOT / "scripts/update-source-manifests.py"), "--check"],
                       cwd=ROOT, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=60)

    step(report, directory, "source", "Source identity and complete diff", input_check)

    def dependencies(log):
        nonlocal validator
        if ci:
            validator = isolated_git(directory / "validator", VALIDATOR_URL,
                                     [VALIDATOR_REVISION], log, public=True)
        else:
            require(args.validator is not None, "local pinned validator required")
            validator = args.validator.resolve()
        require(validator != ROOT and ROOT not in validator.parents,
                "validator must be outside source root")
        if git("rev-parse", "HEAD", cwd=validator) != VALIDATOR_REVISION or git("status", "--porcelain", cwd=validator):
            return "BLOCKED", "shared validator is not the exact clean reviewed revision"
        # Workflow already installs these pinned requirements. No extra
        # package installation or credential is needed in the runner.
        import importlib.metadata
        for line in (validator / "tools/release/requirements.txt").read_text().splitlines():
            if not line.strip():
                continue
            name, version = line.split("==")
            require(importlib.metadata.version(name) == version, "validator dependency version mismatch: " + name)
        paths = [str(ROOT / "fortis_approvals/tests"), str(ROOT)]
        if not ci and os.getenv("PYTHONPATH"):
            paths.append(os.environ["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(paths)
        pwsh = shutil.which(args.pwsh)
        if not pwsh:
            return "BLOCKED", "PowerShell 7 is required"
        for name in ("FORTIS_EXPANDING_CONTROLLER_PWSH", "FORTIS_ORDINARY_PREPARATION_PWSH"):
            env[name] = pwsh
        env["FORTIS_SUCCESSOR_VALIDATOR_FIXTURE"] = str(validator)
        report["validatorRevision"] = VALIDATOR_REVISION
        subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command",
                        "if($PSVersionTable.PSVersion.Major -lt 7){exit 1};$PSVersionTable.PSVersion.ToString()"],
                       check=True, stdout=log, stderr=subprocess.STDOUT, env=env, cwd=ROOT, timeout=30)
        return "PASS", "exact shared validator and PowerShell 7 available"

    source_ready = report["checks"][0]["status"] == "PASS"
    step(report, directory, "dependencies", "Required fixture dependencies",
         dependencies if source_ready else lambda log: ("NOT RUN", "source pins unavailable"))

    def impact(log):
        spec = importlib.util.spec_from_file_location("release_impact", validator / "tools/release/validate.py")
        shared = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(shared)
        catalog = shared.load_data((ROOT / "release/targets.yaml").read_text(), "yaml")
        schemas = validator / "docs/schemas"
        shared.validate_schema(catalog, shared.catalog_schema_path(catalog, schemas))
        shared.validate_catalog(catalog, ROOT, "fortis-approvals")
        data = shared.load_data(shared.extract_pr_impact(body), "yaml")
        shared.validate_schema(data, schemas / "release-impact-v1.schema.json")
        result = shared.validate_impact(data, catalog, list(snapshot))
        report["releaseImpact"].update(affectedTargets=result["affectedTargets"],
                                       declaredTargets=sorted(x["id"] for x in data["releaseImpact"]["targets"]))
        print(json.dumps(result, indent=2), file=log)
        return "PASS", "local explicit body only; not authoritative GitHub Impact CI"

    ready = all(r["status"] == "PASS" for r in report["checks"])
    if not ci and args.body:
        # Keep local Impact separate from the lifecycle verdict.
        local_impact = {"checks": []}
        step(local_impact, directory, "local_impact", "Local explicit PR body",
             impact if ready else lambda log: ("BLOCKED", "source/dependencies unavailable"))
        report["releaseImpact"].update(local_impact["checks"][0])
    for key, title, name in CASES:
        step(report, directory, key, title,
             (lambda log, key=key, name=name: run_case(key, name, env, log)) if ready
             else lambda log: ("NOT RUN", "source/dependencies unavailable"))
    def recheck(log):
        require(git("rev-parse", "HEAD") == report["headSha"]
                and git("rev-parse", "HEAD^{tree}") == report["treeSha"]
                and source_snapshot(report["mergeBaseSha"]) == snapshot,
                "source drift during validation")
        if ci or not report["dirty"]:
            require(not git("status", "--porcelain", "--untracked-files=all"),
                    "source became dirty")
        check_manifest(log)
        if validator is not None:
            require(git("rev-parse", "HEAD", cwd=validator) == VALIDATOR_REVISION
                    and not git("status", "--porcelain", cwd=validator), "validator drift")
        return "PASS", "source and validator unchanged; manifests rechecked"

    if snapshot is not None:
        step(report, directory, "source_recheck", "Source unchanged during validation", recheck)
    statuses = {r["status"] for r in report["checks"]}
    report["firstUnsuccessfulCheck"] = next((r["id"] for r in report["checks"]
                                               if r["status"] != "PASS"), None)
    report["result"] = "FAIL" if "FAIL" in statuses else (
        "BLOCKED" if statuses - {"PASS"} else "PASS")
    report["finishedAt"] = datetime.now(timezone.utc).isoformat()
    report["durationSeconds"] = round(time.monotonic() - started, 3)
    (directory / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = markdown(report)
    (directory / "summary.md").write_text(summary, encoding="utf-8")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write(summary)
    if ci:
        print("RELEASE_VALIDATION_REPORT " + json.dumps(report, separators=(",", ":")), flush=True)
    return 0 if report["result"] == "PASS" and (
        ci or not args.body or report["releaseImpact"]["status"] == "PASS") else 1


if __name__ == "__main__":
    sys.exit(main())
