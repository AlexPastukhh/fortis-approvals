# Release Validation V1

## Source lifecycle gate, separate from Release Impact

The existing Source CI offline-tests job invokes scripts/test-source.sh.
Its existing Python and Node suites still run on the GitHub checkout
(the temporary merge tree for a PR). In CI, test-source.sh then invokes
scripts/release-validation.py; a nonzero result fails that same job.
The workflow, required jobs, historical pins and policies are unchanged.

The runner binds repository, event SHA and, for PRs, exact base/head and
merge parents. It fetches the already-present local Git objects into a
new isolated checkout of the event HEAD, never uses the merge tree for
lifecycle fixtures, requires full history, checks the cumulative diff
and manifests, and verifies unchanged source/validator after the tests.
If the merge-tree runner bytes differ from the event HEAD runner, it
fails closed. For main pushes it binds before/after; for manual dispatch
it binds the event SHA/ref and uses its first parent (or HEAD for an
initial commit) as the comparison base. It does not alter the initial
checkout.

In CI only, it fetches the fixed public fortis-release-impact-action
revision 8b82564728c55807c57d1c9e1f0f974ea14fd6d6 into a sibling directory
outside the source root, with no inherited Git credential/configuration,
no credential helper or interactive prompt. It checks the exact clean
revision, pinned installed Python dependencies and PS7. No credential
or package installation is needed. Missing dependencies, required skips,
failed assertions or missing milestones cause nonzero exit.

The validator checkout is a lifecycle fixture dependency, not a second
authoritative PR Impact check. Lifecycle admission does not read PR body
or draft status. The existing separate Fortis Release Impact workflow
is the only authoritative current Impact result, including body-only
edits. Release readiness requires both valid results. A lifecycle PASS
never asserts an Impact PASS in CI.

## Scope of required scenarios

Ordinary inactive material preparation/root alias denial, Registry
copy/reserve/complete and lost ACK, and retained authority/profile
continuity are required. The separate finite #298 historical regression
covers source sync/drift, staged state, activation and active Return
denial, Backup/Promote/NORMAL and next ordinary compatibility through
Read-OrdinarySuccessorCompatibility against the resulting state. Its
reverse path covers lost publication/commit ACK, Return and fresh
Check. These reuse actual controller functions and isolated databases;
host Docker, network and provider observations remain fixtures.

Read-OrdinarySuccessorCompatibility is not a full ordinary Check.
The full ordinary controller lifecycle is OPEN, to be exercised on the
next suitable real ordinary baseline, without artificial releases.
Artifact validation, environment preflight and actual deployment are
NOT RUN. No deployment permission is granted.

## Local invocation

Use the owner Python requirements and PowerShell 7. Provide a clean
checkout of the pinned shared validator and full Git history:

```sh
python -B scripts/release-validation.py \
  --validator /path/to/pinned-validator \
  --base <exact-base-sha> --head <exact-head-sha> \
  --output /tmp/release-validation-new
```

Optionally specify --body /path/to/exact-pr-body.md for local explicit
Impact validation; it is recorded separately, never authoritative CI
evidence. --pwsh selects a nonstandard PowerShell executable.
--local-dirty permits diagnostic validation of an unpublished worktree,
not exact-head CI. The output directory must be new and outside the
source checkout. CI uses event pins and denies local overrides.

## Read the result

The runner writes report.json (schemaVersion 1), summary.md and per-check
logs. CI publishes GitHub Step Summary and a machine-readable
RELEASE_VALIDATION_REPORT line, plus bounded failure log tails (8 KiB
per failing/blocked check). No artifact upload or new workflow is needed.
The runner reports source/event/base/HEAD/tree/merge-base pins, source
mode/fingerprint, validator revision, check results/durations/milestones,
first unsuccessful check and total duration. In CI, releaseImpact.status
is EXTERNAL_NOT_EVALUATED; a local explicit body has its own check result.
Exit 0 means lifecycle PASS and, if requested locally, local Impact PASS;
otherwise exit nonzero. The lifecycle result alone never authorizes release.

A future trusted CD contract must independently bind the exact reviewed
source, current separate Impact result, validator and artifacts, and
establish environment, authorization and post-deployment evidence.
Protected contract versioning, artifact trust and deployment orchestration
are separate future work. This is not a deployment orchestrator.
