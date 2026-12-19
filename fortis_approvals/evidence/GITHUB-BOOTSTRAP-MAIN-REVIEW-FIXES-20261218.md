# `github.bootstrap_main` — source review fixes evidence (2026-12-18)

**Status:** local source-only candidate in task worktree
`github-bootstrap-main-design-20261218` on top of local commits `405b5a2a5`,
`ecf4404c6` and `269f0ceca`, with follow-up commits for unlinked/reused-slug
exact DENY and backlog checkpoint. No merge, Gateway release, Windows runtime
change, activation, real GitHub bootstrap, or `qwen-fortis` history rewrite was
performed. Source branch publication/PR uses the standard typed Gateway
workflow for owner review; exact-head CI, owner merge, separate Gateway release
and activation remain open gates. The operation remains default-disabled and
hard-ASK `{DENY, ASK}` with fresh owner WebAuthn.

## Follow-up B1 review fix — unbound exact DENY after pre-observation rename

`workflow/adapters.py` now collects **all** exact policy targets for
`(actor,'github','bootstrap_main')` from the authoritative sources, not only
targets matching currently known aliases. Known aliases still apply directly
(`OPERATION_DENIED` when effective policy is not `ASK`). Any unmatched exact
non-ASK rule fails closed with
`GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED` for explicit owner
review instead of being ignored. In particular, an observed alias binding of
the old slug to another `repositoryId` is **not** treated as reliable binding of
the owner's earlier policy decision: slug reuse means that observation does not
prove which repository ID the exact DENY targeted. No universal repository
inventory or extended policy authority was added. This conservatively means an
ambiguous exact DENY may temporarily block bootstrap of other repositories in
v1 until owner review; this is a documented intentional availability
limitation, not a bypass.
Source-CI compatibility fix: `fortis_approvals/core.py` was restored
byte-identical to `main` (`998752c9…`), so the pinned release-storage source
gate remains satisfied. Optional adapter `submission_guard`/`submit_check`
admission hooks now live in the `IncidentCore.submit` extension in
`fortis_approvals/incidents.py`; ordinary operations delegate unchanged to
pinned `Core.submit`. The bootstrap gate still runs the same-adapter-lock
admission and `submit_check` inside the Core write transaction.

Regressions:
`test_exact_deny_before_first_observation_fails_closed_after_rename` (owner
sets exact DENY on `sandbox` before any staging/repository observation, live
repo is `renamed` with ID 123456789; staging and Core submit both reject with
the explicit owner-review code, zero requests/events, remote calls = 0, and only
`renamed` is recorded as an observed alias) and
`test_reused_slug_binding_to_other_repository_id_still_requires_owner_review`
(exact DENY on `sandbox` exists while alias table records `sandbox -> 999` for
another repository ID; current repo is `renamed` with ID 123456789; neither
staging nor Core ignores the potential DENY, zero requests/events/remote calls,
and `sandbox` is not rebound to 123456789).

## Second independent review fixes (B1/B3/B4)

1. **B1 — exact/legacy DENY bound to verified repository identity**
   - `workflow/adapters.py` persists verified repository names/aliases in the
     existing `github-receipts.sqlite` table `bootstrap_repository_names`
     (including caller/canonical/full names and observed pre-rename names) and
     also scans existing `bootstrap_main` requests/attempts for the same
     immutable `repositoryId`.
   - `_bootstrap_require_admitted` scans all authoritative policy sources
     (`core.policies`, V2 overlay/legacy snapshot, or V1
     `owner_local_denials`) case-insensitively for exact targets matching any
     alias, then requires effective `ASK` for each matching target; owner-created
     exact DENY, case variants, historical slug after rename with unchanged
     repositoryId and V1 legacy exact DENY all return `OPERATION_DENIED` in
     staging (before/under lock) and Core `submit_check`. The follow-up fix
     above closes the remaining pre-observation rename case with explicit
     fail-closed owner review.

2. **B3 — preserve ordinary native Git artifact evidence without new storage**
   - `workflow/adapters.py` `_bootstrap_protected_digests` now covers every Core
     request with `params.artifactSha256` (including ordinary
     `github.push_commits`), fails closed on unknown states/malformed
     references, protects all blocking states, protects `PUSH_STARTED` attempt
     artifacts, and requires exact matching confirmed receipts for `CONFIRMED`
     attempts (partial/restored inconsistency fails closed).
   - `_bootstrap_protected_orphan_digests` conservatively preserves
     metadata-less orphan files whose digest is referenced by any existing
     native Git request/attempt, including terminal/partial/restored state;
     `Store.stage_bootstrap_artifact` accepts separate `protected_orphans`,
     counts them in quota and never deletes them after TTL.
   - Cost of content hashing under `artifact_lock` is bounded: bootstrap rows
     and metadata-less orphans (bounded by 16 artifacts / 128 MiB) are fully
     SHA-256/size checked; task-artifact rows are never deleted by bootstrap
     reclaim and are not bounded by the bootstrap quota, so under lock they get
     cheap metadata/size checks and their full content digest is rechecked on
     actual use (e.g. push/artifact consumption). No new storage subsystem,
     database or volume was added.

3. **B4 — reviewed registry successor migration and explicit upgrade flag**
   - `extensions/owner_policy_r7_v2.py` exposes bootstrap baseline/choice/scope
     additions and integrates them into `RegistryAuthorityPredecessor` for
     historical functional epochs (stripping bootstrap from old variants) while
     keeping new successor scope/baseline additions.
   - `extensions/composite_authority.py`, `composite_successor.py` and
     `r7_unified_candidate.py` wire `bootstrap_predecessor` through
     `reviewed_additive_authority`, `ReviewedEnrollmentAddition.validate`,
     `CompositeUnifiedCore.install_reviewed`,
     `ReviewedRegistrySuccessor._restore_incumbent_history`/`install`.
     Historical enrollment epochs/witness are restored without bootstrap, then
     bootstrap is added in the new epoch together with new enrollment coords;
     works with `latestPin=true`, `frozenHandoff`, schema v1/v2/v3
     `ReviewedHistoryEvidence` and preserves protected witnesses, owner
     decisions/events, grants, history and digest verification.
   - Migration requires explicit
     `allow_bootstrap_main_policy_upgrade=True` (`OWNER_BOOTSTRAP_MAIN_V1`):
     with `False`, persisted old authority fails closed unchanged; combined
     Registry/functional predecessor variants also exclude bootstrap
     baseline/scope.

## First-round NO-GO review findings addressed (`ecf4404c6`)

1. **Repository-ID-bound blocking and exact/legacy DENY**
   - `workflow/adapters.py` resolves live immutable `repositoryId`/canonical
     `full_name`, checks exact and V1 legacy DENY against all verified aliases
     (extended further by B1 above), and blocks active/unresolved Core
     requests/attempts by `params.repositoryId` /
     `bootstrap_attempts.repository_id`.
   - Guard runs in staging (before and under `bootstrap_lock`), Core
     `submit_check` inside admission transaction, and the `PUSH_STARTED`
     writer (excluding only the current requestId). Case/alias/rename targets
     and different artifact digests cannot bypass
     `GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED`.
   - Last live repository ID/visibility/private/default-branch check is
     performed immediately before the durable marker; external checks and
     SQLite/push are not claimed atomic.

2. **Ambiguous durable-marker commit fail-closed**
   - `workflow/adapters.py` `_start_bootstrap_attempt` wraps marker
     transaction/commit errors as `GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED`;
     already-present marker for the request is also fail-closed, never false
     `STALE`.
   - `workflow/git_backend.py` never converts marker-callback or post-marker
     exceptions to `Stale`; it does not push after unreliable marker outcome.
   - Core ends `UNCERTAIN` (`REMOTE_OUTCOME_UNCONFIRMED`), no receipt, no replay;
     unresolved Core request by repositoryId and/or `PUSH_STARTED` row keeps
     blocking after failures/closure.

3. **Protected metadata-less orphan reclaim and metadata/file consistency**
   - `workflow/store.py` validates every metadata/file pair and orphan file
     existence/size/bundle fields before any reclaim mutation; bootstrap rows
     and metadata-less orphans are SHA-256/size verified, task-artifact rows are
     checked cheaply under lock with digest rechecked on use (B3 above);
     inconsistencies fail closed (`WORKFLOW_ARTIFACT_INVALID` /
     `GITHUB_BOOTSTRAP_ARTIFACT_CHANGED`) and preserve existing rows/files.
   - Protected metadata-less orphans are counted in quota/bytes and never
     reclaimed after TTL; unprotected valid orphans are counted before TTL and
     reclaimable after TTL. Crash file-before-SQLite and TTL/quota paths are
     regression-tested.

4. **Owner-reviewed persisted policy-authority transition**
   - `extensions/owner_policy_r7_v2.py` adds source-derived
     `BootstrapMainAuthorityPredecessor`; `extensions/owner_policy_engine_v2.py`
     accepts `reviewed_bootstrap_predecessor` and reconstructs exact previous
     authority for existing/prior epochs.
   - Transition adds only `('github','bootstrap_main')` hard-ASK
     `{DENY,ASK}` baseline/choices/scope/grant, appends one monotone epoch,
     preserves V2 events/rules/revision and legacy DENY/other grants.
     `ownerPolicyAuthorityUpgrade: OWNER_BOOTSTRAP_MAIN_V1` is accepted only
     with `UNIFIED_V2`; disabled rollout leaves authority unchanged; rollback
     against migrated state fails closed.
   - Disabled rollout, prior-epoch preservation, isolated state copy restart
     and controller/helper compatibility are covered by tests; B4 above extends
     the transition to reviewed registry successor composition, latestPin,
     frozenHandoff, historical enrollment epochs and explicit flag failure.

5. **Owner-only read-only unresolved `PUSH_STARTED` runbook and closure**
   - Added `docs/GITHUB-BOOTSTRAP-MAIN-OWNER-READBACK.md` using existing Owner
     Portal/UC-GW-009, read-only details/GitHub READ and state helpers; no
     SQLite editing, journal reset/delete, receipt fabrication or repeat WRITE.
   - `incidents.py` adds additive read-only `bootstrapAttempt` projection in
     existing details; owner closure is tested through the real authenticated
     Owner Portal `/v1/owner/incidents/close/simple` route, and
     `github_pilot_helpers.inspect_state`/`clone_state` preserve
     `github-receipts.sqlite` (including `bootstrap_attempts`), receipts,
     request history and protected/metadata-less orphan artifacts.

## Local isolated test evidence

- `fortis_approvals.tests.test_native_bootstrap_main`: 37 tests OK
  (89.369 s) on the final source changes, including new B1 pre-observation
  rename owner-review test, B1 exact/legacy case/rename owner-policy tests,
  B3 ordinary native push artifact/quota/inconsistency/restored-evidence tests,
  B4 explicit false-flag failure and combined Registry/functional bootstrap
  predecessor migration.
- Related unit/security batch (`test_composite_authority`,
  `test_composite_successor`, `test_owner_policy_engine_v2`,
  `test_owner_policy_r7_optin_phase6c4`,
  `test_dynamic_github_release_source`, `test_github_pilot_package`,
  `test_owner_incident_portal`,
  `test_owner_policy_legacy_fence_phase6c5`,
  `test_owner_policy_local_core_phase6c`): 195 tests OK
  (8.917 s), including new B4 sealed-history/enrollment/latestPin/frozenHandoff
  successor tests.
- Broader core/workflow/runtime/successor/semantic batch
  (`test_core`, `test_native_workflow`, `test_r7_unified_candidate`,
  `test_r7_runtime_endpoints`, `test_github_file_pr`,
  `test_successor_evidence`, `test_registry_source_lineage`,
  `test_semantic_wire`, `test_semantic_enrollment`,
  `test_semantic_access`, `test_maintenance_boundaries`,
  `test_owner_portal`): 228 tests run in 353.776 s; 177 passed, 35 skipped,
  0 failures, and 16 errors initially caused by the offline venv lacking PyYAML
  (`ModuleNotFoundError: No module named 'yaml'` at import of pre-existing
  `registry/protected_transition.py`).
- Reproducible run of those 16 PyYAML-blocked tests **without changing
  infrastructure**, using the existing read-only dependency directory compatible
  with Python 3.11:
  `PYTHONPATH=fortis_approvals/tests:/workspace/repo/Workfiles/powershell-plan-checks-20261117/python-deps TMPDIR=/tmp /workspace/repo/Workfiles/fortis-approvals-offline-venv-20261106/bin/python -m unittest -q <16 dotted test IDs>`
  → **16 tests OK (145.143 s)**. The 16 IDs are the two `test_successor_evidence`
  tests (`EnrollmentEvidenceBoundsTests.test_scoped_exact_evidence_bounds`,
  `HistoricalAuthorityPinsTests.test_owner_observed_provenance_matches_unmodified_production_pins`),
  the 13 `SourceLineageTests` methods listed in the first-run error log
  (`test_bootstrap_backup_readback_rejects_changed_bytes`,
  `test_bootstrap_offline_pair_exact_check_and_lost_ack`,
  `test_continuation_pair_and_subsequent_ordinary_lifecycle`,
  `test_enrollment_edge_on_completed_298_format_clone`,
  `test_exceptional_pair_and_subsequent_ordinary_lifecycle`,
  `test_live_snapshot_shm_churn_preserves_exact_replay_and_frozen_guard`,
  `test_live_snapshot_still_rejects_durable_changes_and_unsafe_sidecars`,
  `test_ordinary_controller_begin_mount_and_wire_readback`,
  `test_postmerge_four_suffix_pair_and_subsequent_ordinary_lifecycle`,
  `test_postmerge_pair_and_subsequent_ordinary_lifecycle`,
  `test_protected_pair_atomic_begin_and_exact_frozen_admission`,
  `test_rebind_pair_and_subsequent_ordinary_lifecycle`,
  `test_two_manual_merges_on_completed_298_format_clone`), and
  `test_semantic_wire.OwnerSemanticStartupTests.test_expanded_owner_entrypoint_exact_scope_group_and_effect_guard`.
- `python -m compileall -q fortis_approvals` and
  `python scripts/update-source-manifests.py --check`: PASS on final source /
  docs / evidence (after manifest refresh).

## Boundaries and remaining limitations

- Source-only: PR/CI on exact HEAD, owner merge, separate owner Gateway release
  by UC-GW-005, live capability/policy marker, live owner WebAuthn bootstrap,
  and live policy-authority migration are all still open and not claimed.
- Windows runtime/controller production files were not rolled out; source
  controller/helper compatibility was verified only offline/isolated.
- No `create_repository` operation or token scope expansion; owner still
  creates the empty private repository and approves exact request via WebAuthn.
- No attempt-journal reset/deletion or automatic repeat WRITE; unresolved
  `PUSH_STARTED` remains blocking even after owner administrative closure.
- External GitHub repository visibility/ID/ref checks are not atomic with
  SQLite/push; post-check races can still produce `STALE` pre-marker or
  `UNCERTAIN`/owner review after marker, as documented.
- B1 persisted aliases cover names observed through verified repository lookup
  or existing bootstrap requests/attempts; GitHub repo info does not expose a
  prior name that was never observed before rename. Such an unmatched exact DENY
  is not silently ignored (even if the old slug is observed for another
  repository ID): it fails closed with
  `GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED` until owner review
  resolves it. Intentional v1 availability limitation: an ambiguous exact DENY
  may temporarily block bootstrap of other repositories until owner review. No
  universal repository inventory was added.
- B3 does not hash non-bootstrap task artifact contents under `artifact_lock`;
  a task-artifact row corrupted in place without metadata/size mismatch is not
  deleted or rewritten by bootstrap staging and its digest is checked when the
  artifact is actually used. A valid metadata-less orphan with no existing
  request/attempt reference remains reclaimable after TTL as an interrupted
  unsubmitted stage.
- Full aggregate `scripts/test-source.sh` was not run; only targeted isolated
  suites above.
- `qwen-fortis` live bootstrap remains blocked/unperformed: repository access
  and owner decision on literal historical `C:\Users\<redacted>` paths remain
  separate owner prerequisites; history was not rewritten.
