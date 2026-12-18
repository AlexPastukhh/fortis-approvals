# `github.bootstrap_main` — source review fixes evidence (2026-12-18)

**Status:** local source-only candidate in task worktree
`github-bootstrap-main-design-20261218` on top of `269f0ceca`. No PR,
publication, merge, Gateway release, Windows runtime change, activation, real
GitHub bootstrap, or `qwen-fortis` history rewrite was performed. The operation
remains default-disabled and hard-ASK `{DENY, ASK}` with fresh owner WebAuthn.

## Review findings addressed

1. **Repository-ID-bound blocking and exact/legacy DENY**
   - `workflow/adapters.py` resolves live immutable `repositoryId`/canonical
     `full_name`, checks exact and V1 legacy DENY against both caller and
     canonical slug, and blocks active/unresolved Core requests/attempts by
     `params.repositoryId` / `bootstrap_attempts.repository_id`.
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
     (existence, bounded size, SHA-256 matching digest, metadata bundle fields)
     before any reclaim mutation; inconsistencies fail closed
     (`WORKFLOW_ARTIFACT_INVALID` / `GITHUB_BOOTSTRAP_ARTIFACT_CHANGED`) and
     preserve existing rows/files.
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
     and controller/helper compatibility are covered by tests.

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

- `fortis_approvals.tests.test_native_bootstrap_main`: 31 tests OK
  (92.077 s) on the final source changes before evidence/manifest refresh.
- Related source/security batch (`test_owner_policy_engine_v2`,
  `test_owner_policy_r7_optin_phase6c4`,
  `test_dynamic_github_release_source`, `test_github_pilot_package`,
  `test_owner_incident_portal`): 143 tests OK (5.907 s).
- Broader core/policy/ingress/visual/incident batch: 312 tests OK
  (9.086 s).
- Combined final workflow/runtime batch (`test_native_bootstrap_main`,
  `test_native_workflow`, `test_r7_unified_candidate`,
  `test_r7_runtime_endpoints`, `test_github_file_pr`): 102 tests,
  101 PASS and one transient `TimeoutError` in the unrelated
  `NativeTLS.test_cleanup_unpublished_unmerged_requires_strong_owner_approval`
  owner TLS call (5.0 s client timeout under combined load). The exact test was
  rerun alone and passed (15.457 s); no source failure was found.
- `python -m compileall -q fortis_approvals` and
  `python scripts/update-source-manifests.py --check`: PASS on final source /
  docs / evidence.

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
- Full aggregate `scripts/test-source.sh` was not run; only targeted isolated
  suites above.
- `qwen-fortis` live bootstrap remains blocked/unperformed: repository access
  and owner decision on literal historical `C:\Users\<redacted>` paths remain
  separate owner prerequisites; history was not rewritten.
