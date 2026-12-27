# GitHub integration

**Current runtime:** GitHub/native worktree operations are live in Primary
`fortis-gateway` on 19204 with token-scoped multi-repo access. The original
2026-11-06 isolated review and initial 2026-11-07 promotion are dated evidence;
later releases changed the runtime image. [Current state](../../../docs/guides/FORTIS-APPROVALS-SECURE-DEVELOPMENT.md)
owns accepted source/image and deployed scope; do not copy old container IDs.

## P5 Registry post-merge envelope (offline candidate, NOT LIVE)

[Contract](../../../docs/RELEASE-REGISTRY-P5-POST-MERGE-GATEWAY-CONTRACT.md) and
`post_merge_registry_envelope.py` define a pure structural candidate, not a
registered Gateway READ, collector, actor grant or canonical Registry proof.
Unknown method remains DENY; owner-reviewed UC-GW-003 is a separate step.
`post_merge_proof_bindings.py` additionally verifies supplied byte/digest
consistency offline; matching hashes remain **untrusted** and never authorize
Registry ingestion or deployment. No new method is registered.
`post_merge_git_lineage.py` additionally checks SHA-1 commit-object hashes,
ordinary two-parent merge links and first-parent ancestry using only
caller-supplied bytes; it **does not** authenticate GitHub refs, signatures
or grant release authority.

## Source map

| Concern | Location |
| --- | --- |
| Typed READ/ACTION schemas and public projections | `contract.py` |
| Fixed-origin REST transport and secure token loader | `gateway/transport.py` |
| REST adapter, ref preconditions and durable provider receipts | `gateway/adapter.py` |
| Opt-in registration, deliberately no implicit grants/policies | `registration.py` |
| Typed Repo-side provider client | `repo_client/client.py` |
| Historical M1–M3 pilot configuration/scenarios | `pilot.py`, `repo_client/pilot_scenario.py`, `repo_client/file_pr_scenario.py`, `repo_client/ci_read_scenario.py` |
| Native profile/policy and workspace adapter | `../../workflow/runtime.py`, `../../workflow/adapters.py` |
| Native bundle validation/publication | `../../workflow/git_backend.py` |
| Native Repo client/worker and closed machine routes | `../../workflow/client.py`, `../../workflow/worker.py`, `../../workflow/ingress.py` |
| P3.3 trusted Release Label Publisher (disabled source candidate) | [Owner technical contract](PUBLISHER-RUNNER.md); `publisher_source.py`, `publisher_validator.py`, `release_label_publisher.py` |

The [native contract](../../../docs/NATIVE-WORKTREE-GATEWAY-2026-11-06.md) is the
single source operation/policy table; deployed scope is in current state. Source implementation is broader than
admitted operations. Native includes `push_commits` and `mark_pr_ready`; ordinary
registered task push is ALLOW. PR creation is ALLOW for the installed actor and repositories admitted by the
active single-repo or dynamic mode, as described in that contract. Never infer access from a client method or the
provider token alone. Reads use closed public projections, not arbitrary provider
responses or raw file contents; `get_file` reports verified hashes/size.

## P4 GitHub Deployments READ — source candidate only

The closed `list_deployments`, `get_deployment`,
`list_deployment_statuses` and `get_deployment_status` methods expose
bounded GitHub projections through the typed machine broker. Source/test
locations: `contract.py`, `gateway/transport.py`, `gateway/adapter.py`,
`repo_client/client.py` and `../../tests/test_github_cd_queue_read.py`.
They are **not** added to legacy native READ ALLOW/grants, are not in the
installed Gateway capabilities, and do **not** imply Deployments token
permission. No Deployment/Status WRITE route exists.
The Repo-side `GitHubClient.list_cd_projection_inventory(repo, target, environment)`
source helper performs bounded exact target/environment pagination and second
READ checks, failing closed on drift, repeated identity or exhausted budgets.
It returns *GitHub projection only*, `paginationComplete` without an atomic
snapshot claim, and `actualState=UNKNOWN` regardless of GitHub status;
protected controller receipts/live readback remain separate and required.

**P4 read activation is separate from source merge.** Native GitHub runtime
keeps all four operations `DENY` for the admitted machine actor by default.
An explicit, *owner-reviewed* `GitHubPilotConfig.cd_read_repositories`
tuple (parsed from `FORTIS_GITHUB_CD_READ_REPOSITORIES` when independently
provisioned) is required; it grants only these four READs for exactly those
repository targets and leaves the generic actor policy `DENY`. The native
capability `githubDeploymentReads` reports actual broker grants **and**
per-repository Core ALLOW together, with `writeEnabled=false` and
`installedStateProof=false`. The Windows owner controller source supports the
new flag only through an explicit owner-checked manual Check/Apply binding;
an already-accepted source PR does **not** activate it in the running controller.
No active scope can result from a source PR, ordinary image rebuild or an
arbitrary AI environment variable. A separate reviewed protected owner
configuration and image activation are mandatory,
with upstream Deployments **read** permission independently checked by owner.
Verify the live capability, allowlisted GET, non-allowlisted/other-actor 403
and no new POST before declaring P4 LIVE accepted. Any incomplete page,
ambiguous GitHub historical status or missing controller receipt remains
`UNKNOWN`; this does not activate P5/P6 or repeat the P3.4 Publisher pilot.

Future activation is
owner-controlled via [UC-GW-003](../../../docs/use-cases/integrations.md#uc-gw-003)
and [UC-GW-005](../../../docs/use-cases/releases.md#uc-gw-005); the normative
identity/evidence requirements remain in the
[Release Planning Contract](https://github.com/AlexPastukhh/fortis-container/blob/main/docs/RELEASE-PLANNING-CONTRACT.md#p4--cd-queue--github-deployments-api-design-candidate-not-live).

## Optional analysis review

The [analysis-review source contract](../../../docs/ANALYSIS-REVIEW-CONTRACT.md) owns the new run/attempt, jobs/logs, check/annotation and artifact/manifest reads plus ASK CI controls. The CI-only router can admit explicitly configured repositories without widening native Git scope. This source profile is not deployed and has no default grants.

## Two Git write mechanisms

`push_files` is the legacy bounded REST interface: create a new commit from at
most 20 UTF-8 files, 64 KiB per file and 200 KiB total, envelope below 500 KiB.
It rejects workflow-file paths. M2 further restricted it to one selected UUID
text file (4096 bytes) and a selected pilot branch. It does not transport local
Git commits, binary files or their original SHA.

## Bootstrap existing main history (source candidate, default-disabled)

`github.bootstrap_main` publishes an existing clean local `main` history into a
new empty private GitHub repo with exact commit/tree/blob SHA preservation. It
does not create a GitHub repository, publish PRs/tags/other branches, force
update any ref, rewrite history, or expand token scopes; the owner creates the
empty private repository through the GitHub UI.

**Activation gate (v1):** `GitHubPilotConfig.bootstrap_main` defaults to
`False`; env key `FORTIS_GITHUB_BOOTSTRAP_MAIN` accepts only `0` or `1`
(default `0`) and requires `native_worktree=true` +
`dynamic_repositories=true`. The source Windows controller supports the
protected record field `bootstrapMain` / `-EnableBootstrapMain` and emits the
exact env only from an owner-checked release; the running runtime was not
changed by this source PR. Disabled gate: no broker grant, policy DENY, no
`githubBootstrapMain` capability marker, staging route rejects
`GITHUB_BOOTSTRAP_MAIN_DISABLED` before reading bundle bytes.

**Policy:** hard-ASK only. `PolicyAdmission` choices for
`('github','bootstrap_main')` are `{DENY, ASK}` (actor and exact coordinates,
including all-methods editor mode); owner editor preview/apply rejects
`desiredPolicy=ALLOW` with
`GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED`, exact/legacy DENY remains fixed
and is bound to the verified repository identity: owner-created exact rules,
case variants and historical slugs after rename with the same immutable
`repositoryId` are matched across persisted aliases and authoritative policy
sources in both staging and Core `submit_check`; an exact non-ASK rule that
matches no known alias fails closed for explicit owner review with
`GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED` (for example, exact DENY
written before the first repository-ID observation and then a rename, or an old
slug reused by another repository ID), rather than being ignored. An observed
alias binding of the old slug to another repository ID does not prove which ID
the owner's earlier decision targeted; this may intentionally block bootstrap
of other repositories in v1 until owner review (documented availability
limitation). `NativeGitHubAdapter.inner_policy` never yields ALLOW. Every execution is in `portal.strong_operations` and
requires fresh Owner Portal WebAuthn. Enabling the gate on an existing
`UnifiedPolicyCore` or reviewed Registry successor composition uses a
source-derived `BootstrapMainAuthorityPredecessor` and the standard monotone
authority-epoch upgrade; the explicit release flag
`ownerPolicyAuthorityUpgrade: OWNER_BOOTSTRAP_MAIN_V1` is required for migration; on an existing `OWNER_ALL_METHODS_V1` + paired Registry successor state use the explicit combined literal `OWNER_ALL_METHODS_BOOTSTRAP_MAIN_V1` (only with `UNIFIED_V2`), which enables all-methods and bootstrap together without changing single modes or the hard-ASK/successor guards
(`allow_bootstrap_main_policy_upgrade=False` fails closed and leaves old
authority unchanged). Reviewed successor migration preserves protected
witnesses/decisions/grants/history and digest verification across `latestPin`,
`frozenHandoff` and historical enrollment epochs; combined Registry/functional
predecessor variants exclude bootstrap baseline/scope. Disabled rollout and
rollback fail closed.

**Staging and limits:** `POST /v1/git/bootstrap-artifact` requires exact
`{repository, expectedMainSha, bundle}` and binds the artifact to actor,
repository slug, immutable GitHub `repositoryId`, exact `expectedMainSha`, exact
bundle SHA-256, full reachable history metadata and paths. Limits: 24 MiB
bundle, 100k objects, 256 MiB total object bytes, 1000 commits, 1000 history
paths, 200k canonical preview metadata. Bundle validation checks a single
`refs/heads/main` head at the expected SHA, self-contained `bundle verify`,
import, commit/fsck, object/commit/path limits and `file_path` projection;
history scanning in Gateway is metadata/path names only, not content
secret-scanning. Existing `Store.artifacts` is reused with
`kind=bootstrap_main`, an `artifact_lock`, a finite quota of 16 artifacts /
128 MiB and 24h lazy reclaim for unprotected orphans/terminal rows only.
Metadata-less orphan files from an interrupted file-before-SQLite write are
counted and reclaimed after TTL only if their digest is not protected; active
or unresolved bootstrap requests/attempts, every ordinary native Git Core
request referencing `params.artifactSha256`, and metadata-less orphans
referenced by existing/terminal/partial/restored requests or attempts are
preserved across TTL and remain counted in quota. Unknown request states and
malformed artifact references fail closed, and `CONFIRMED` bootstrap attempts
without their exact matching receipt fail closed rather than deleting
evidence. Before any reclaim the store validates every metadata/file pair and
bootstrap/orphan SHA-256/size; task-artifact rows are never removed by bootstrap
reclaim and are checked cheaply (metadata/size) under `artifact_lock` with full
content digest rechecked on actual use, avoiding an unbounded task-volume read
under lock without adding a new storage subsystem. Missing/corrupt/mismatch
metadata or files fail closed and preserve evidence rows/files for manual
review instead of deleting or overwriting them. Token scope is unchanged
(existing Contents read/write and Metadata read; no GitHub Administration/
repository creation permission).

**Execution and state:** `GitHubClient.bootstrap_main` / the Repo helper
packages clean local `main` with the Worker, stages once and submits one
single-attempt action (not added to `IntentClient` automatic retry). Action
params are exact `{expectedMainSha, artifactSha256, repositoryId}`; preview
binds immutable repository ID, private/default-branch state, empty branch/tag
refs, full commit list/root/paths/risk paths and bundle digest. Before
`PUSH_STARTED` all verified repo/ref/artifact/bundle validation failures
produce Core `STALE` with no push. Exact/legacy DENY applies to all verified
repository aliases (canonical/current/historical names, case-insensitive) and
owner-created exact rules; active/unresolved blocking is bound to the verified
immutable `repositoryId` in staging, Core admission and the `PUSH_STARTED`
writer, so case/alias/rename targets and different artifact digests cannot
bypass it. Bundle validation and the last live repository
ID/visibility/private/default-branch check are completed immediately before
the durable write (external checks remain non-atomic with SQLite/push). The
adapter writes the `bootstrap_attempts` `PUSH_STARTED` row in the existing
`github-receipts.sqlite`; an unreliable marker commit/ACK outcome is
fail-closed `UNCERTAIN` without push, never a false `STALE`; after that marker
any ambiguity (timeout, transport, non-zero push, `[up to date]`/porcelain flag
`=`, lease conflict, readback mismatch/extra ref or repo ID change) becomes
`UNCERTAIN` with no receipt and no automatic replay. The strict porcelain parser checks exact source SHA,
exact destination `refs/heads/main` and structured new-branch flag `*`
(accepting only `To ...`/`Done` service lines; localized summary is not
proof). Receipt is written only after confirmed creation plus two readbacks
(Git `ls-remote --heads --tags` exactly main at expected SHA and no tags; REST
repo identity/private/default branch + main ref exact SHA) and updates
`bootstrap_attempts` to `CONFIRMED` atomically. `confirm`/`reconcile` require
that exact confirmed receipt.

**Atomicity and repeat-write guard:** only creation of `refs/heads/main` is
protected by precheck + Git receive-pack/create semantics + CAS lease expecting
absence + creation flag + readback. Other branch/tag absence, visibility,
archived/disabled, default branch and repo identity checks are non-atomic and
full protection from concurrent external owner operations is not claimed; a
mismatch yields `STALE`/`UNCERTAIN`. New submit for the same verified
`repositoryId` (including case/alias/rename or another artifact digest) is
rejected `GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED` while an earlier request is
`PENDING`/`APPROVED`/`DISPATCHED`/`UNCERTAIN`/`CLOSED_UNCONFIRMED` or any
`PUSH_STARTED` attempt lacks `CONFIRMED`; there is no v1 attempt-journal reset,
so owner closure of an unresolved attempt does not unblock a blind replay.
Owner-only read-only investigation of unresolved `PUSH_STARTED` is in
[`docs/GITHUB-BOOTSTRAP-MAIN-OWNER-READBACK.md`](../../../docs/GITHUB-BOOTSTRAP-MAIN-OWNER-READBACK.md).
Source tests: `fortis_approvals/tests/test_native_bootstrap_main.py`.

Native `push_commits` transfers the existing worktree commit objects in a Git
bundle, validates ancestry/expected remote SHA and publishes the same commit.
Bounds are recorded in the native contract and enforced in `workflow/common.py`
and the adapters. Every new commit is scanned for sensitive CI paths, including changes
reverted at the tip. Native does not grant legacy `push_files`/`create_branch`;
old pilot APIs remain implemented for their retained profiles.

## Credential and permission boundary

The isolated pilot uses a separate Gateway-only credential at
`/run/github-token/token`, regular non-symlink file, UID 10001, mode 0600,
read-only mounted. The exact run-specific volume is in the owner record.
Never copy the shared Repo helper PAT into this mount or expose a provider
credential to Repo, request arguments, environment or logs.

Accepted task push/PR/CI uses selected-repository Contents read/write, Pull
requests read/write and Actions read (plus Metadata read). Checks/status reads
need their own corresponding provider permission; workflow-file publication
needs workflow write permission. Those capabilities are not proved merely by
the accepted ordinary push/CI path. Missing actor policy/grant remains DENY
even if the token could perform the upstream operation.

The REST adapter pins `https://api.github.com`. Mark-ready uses a fixed typed
GraphQL route; native Git uses the fixed repository HTTPS origin. None accepts
an arbitrary URL, method, refspec, credential or shell body from the client.

## Token-scoped native repository discovery

With the explicit `FORTIS_GITHUB_NATIVE_MULTI_REPO=1` native opt-in,
`list_repositories` reads the authenticated token's `GET /user/repos` inventory
for the configured owner. It returns only repositories that are visible to that
token, owned by the configured account, active, and use `main` as default
branch. A target repository is independently checked through the fixed
`GET /repos/{owner}/{repo}` route before native work; there is no second local
repository allowlist. Token visibility is upstream access, not operation
authorization: Core ALLOW/ASK/DENY policy still applies, and the local worker
requires an existing non-symlink directory under `Repos/` and `Worktrees/` with
the exact HTTPS origin. Enabling this mode does not clone or onboard local
repositories automatically.

## Deployment and retained pilots

Default startup keeps GitHub disabled. M1–M3 used explicit trusted pilot scope;
native uses its separate opt-in with registered `task/*` worktrees. Shared
Core, machine identity and owner WebAuthn/queue are reused.

- M1: `Run-GitHub-Pilot-E2E.ps1`, [branch approval evidence](../../evidence/FORTIS-GITHUB-PILOT-M1-20261106.md).
- M2/M3: `Run-GitHub-FilePR-E2E.ps1`, [file/PR evidence](../../evidence/FORTIS-GITHUB-PILOT-M2-20261106.md), [completed onboarding](../../../docs/INTEGRATION-MODULARIZATION-AND-GITHUB-ONBOARDING-PLAN.md).
- Native: the same FilePR entrypoint with `-ScenarioKind Native`; [bootstrap/return contract](../../../docs/NATIVE-WORKTREE-GATEWAY-2026-11-06.md).

Resume uses original record/request IDs; ambiguous results require reconciliation.
The **historical** M1–M3 Return/rollback scripts affect only their specifically
admitted review context, not already-created GitHub branches/PRs. After Primary
promotion, use the [Primary recovery boundary](../../../docs/PRIMARY-GATEWAY-OPERATIONS.md)
and its protected records, **not** historical pilot Return as automatic fallback.
Preserve retained M3 state and the protected bootstrap worktree until owner-run
references are deliberately replaced.

Owner token replacement uses the existing controller: see the
[credential rotation runbook](../../../docs/CREDENTIAL-ROTATION.md). No provider
secret belongs in Repo/chat; source availability is separate from live rotation.

## Visual review (PNG MVP)

`WorkflowClient.github.publish_visual_review(repository="visual-workspace", run_id=...,
 title=..., description=..., media=[{"path": "/workspace/repo/Workfiles/.../<run_id>/preview.png",
 "name": "Preview"}], qa_summary=..., duration_seconds=..., request_id=..., reason=...)`

is a single typed GitHub action. `media` contains 1–5 PNG files (up to 10 MiB
each), each a regular non-symlink file inside `/workspace/repo/Workfiles`
under a directory named for `run_id`. The client stages bytes using a pinned
machine-authenticated TLS route, then submits `github.publish_visual_review`
for the exact target's runtime policy. **Only `visual-workspace`** is authorized. A fresh
run ID is used for each distinct published result; the Gateway reserves each
repository/run pair and refuses conflicting requests.

Live capabilities on 2026-11-14 advertise `visualReview.publishPolicy=ALLOW`
**only for `visual-workspace`**; the generic `publish_visual_review`
policy remains `DENY`. Check current live capabilities on every task; source
and installed versions can differ. An `ALLOW` policy does not prove GitHub
Issues write permission. A publication is a real GitHub side effect:
do not publish every draft. No automatic retry or duplicate scan is implied.

**Optional local preview, before publishing (no Gateway request):**
`c.github.prepare_visual_review(repository='visual-workspace', run_id=...,
title=..., description=..., media=[{'path': '/workspace/repo/Workfiles/...',
'name': 'Preview'}], qa_summary=..., duration_seconds=...)`
returns `payloadSha256` and a list of PNG sizes and SHA-256 hashes without
uploading or creating an Issue. Generate and preserve **one** `run_id` and
**one** `request_id` before the actual publication. Pass the same business
fields and `expected_payload_sha256=preview['payloadSha256']` to
`publish_visual_review(...)`; if any file or metadata changed, the client
raises `GITHUB_VISUAL_REVIEW_PREVIEW_CHANGED` **before staging bytes**.
This is an optional safety preview, **not** a blocking Issues GET preflight.
The existing publisher still performs the one-shot reservation and actual
typed stage/action. Do not invent another UUID for a lost HTTP response or
an incomplete PNG upload.

The Gateway creates one owner-repository Issue (public when the repository is public), uploads bounded PNG user attachments
to the pinned GitHub upload host, updates the Issue and reads it back. The
final URL is returned by `WorkflowClient.result(request_id)` after EXECUTED.
`GitHubClient.list_issues(repo, state='all', page=1, per_page=30)`,
`get_issue(repo, number)` and `list_issue_comments(repo, number)` provide
read-only, paginated, exact-repository issue/comment views. `list_issues`
filters Pull Requests (the GitHub Issues endpoint includes PRs). In this
source revision `get_issue(repo, number)` also returns `found=False` for a
**PR number**, rather than a misleading `GITHUB_ISSUE_RESPONSE_INVALID`.
This only means "not an ordinary Issue", **not** that the number is unused.
Exact `get_issue` and comments return recognized `github.com/user-attachments`
Markdown **references** and body: these do **not** independently prove
that attachment bytes are still accessible. `find_visual_review_run(repo,
run_id)` scans bounded pages for the Fortis *claim marker*, and requires an
exact Issue readback; a manually inserted marker is not authoritative proof
of a GitHub effect. No match or a 404 never authorizes re-sending an
UNCERTAIN/CLOSED_UNCONFIRMED request.

**Manual duplicate check immediately after successful creation.** The
agent (not the publisher) makes a short typed READ: page through
`c.github.list_issues('visual-workspace',state='all',page=...,per_page=30)`
and filter `items[*].runIdMarker == run_id`. For any candidate compare
`c.github.get_issue('visual-workspace',number)['issue']` title/body and the
leading `<!-- fortis-visual-review:RUN_ID -->` marker. If no run marker
exists, use the exact title and a characteristic body fragment, not title
alone. Include open **and** closed Issues; when more than one matches, give
both issue URLs and identify a canonical one, **do not auto-delete**. A
single ordinary successful CREATE needs **no pre-creation Issue scan**.
Incomplete pagination or unavailable GET means `DUPLICATE_CHECK_PENDING`,
not an instruction to recreate the Issue. Existing
`find_visual_review_run()` finds the first occurrence for incident
readback; it is **not** a duplicate count. The canonical full checking
recipe is in
[UC-CONT-003](https://github.com/AlexPastukhh/fortis-container/blob/main/docs/use-cases/delivery.md#uc-cont-003).

`WorkflowClient.details(request_id)` now attaches durable `visualReview`
evidence from the separate publisher reservation store for a correctly
identified nested Core request. This can show an `issueNumber`/upload count
for an earlier unconfirmed run after the new Gateway has been released.
No issue number or matching marker is not proof of no remote effect.
Future GithubTransportError events carry only a strictly allowlisted,
non-secret HTTP status category, e.g. `GITHUB_HTTP_403` for the REST Issues
write or `GITHUB_VISUAL_UPLOAD_HTTP_404` for an upload failure. Old generic
`RUNTIME_ERROR` events do not retroactively become more precise.

**Upload dependency and credentials:** the pinned `uploads.github.com/user-
attachments/assets` endpoint is not a standard documented GitHub REST route.
The official GitHub CLI media attachment support uses OAuth or classic PAT
credentials. GitHub App installation tokens can return 404 at the media
upload endpoint despite repository write permission. Credential type,
repository Issue-write permission and the exact failed phase must be checked
with owner-owned secure diagnostics; do not print, copy or replace any token
in this Repo client. In addition to valid JSON metadata, a live positive
E2E must verify an actual Issue and browser-visible PNGs before declaring
success. No read method validates the remote media bytes.

**PR4 live baseline, 2026-11-14:** safe `list_issues(state='all')` and
`get_issue(1)` returned `FORTIS_HTTP_500` on both `visual-workspace` and
`fortis-approvals`. Installed capabilities did **not** advertise diagnostic
contract v2, so the actual upstream response (`403`, rate limit, malformed
payload, etc.) remains **unproved**. This is not a reason to change a PAT,
bypass Gateway, or run a test Issue WRITE. After an owner-approved Gateway
release, repeat typed READ and inspect bounded diagnostic evidence first.
When Issue READ is restored, a controlled Issue+PNG E2E can be approved
separately; the attachment must be opened by the owner to verify the bytes.

The running Gateway must be separately released; source-only changes
cannot activate it. Preserve UNCERTAIN, CLAIMED and native worker evidence
under [UC-GW-005](../../../docs/use-cases/releases.md#uc-gw-005), using the
single owner controller and its protected checked-image workflow. The
owner-installed PR #128 Auto mode admits only independently audited
append-only UNCERTAIN additions; this is not permission to change existing
requests or omit receipts. New E2E still needs separate source/release
approval and never blindly replays an old request.


## Append visual revision to an existing Issue — scoped ALLOW; public-repository support pending release

Visual review iterations should normally use **one Issue per logical asset/order**:
create/edit and QA in a Docker task worktree, show v1, gather owner feedback,
create v2/v3 in the *same* source task, attach each reviewed PNG as a new Issue
comment, and create **one source PR only after owner acceptance**. Existing
`publish_visual_review` stays unchanged for the first Issue. An already opened
source PR is not a requirement for review iterations.

The typed operation `github.append_visual_revision` takes the exact
`issueNumber`, the original `baseRunId`, immutable new `runId`, bounded `assetId`,
`revision` (v2 and onward), `sourceSha`, description, QA, duration and 1–5 PNGs.
The Repo client supports pure `prepare_visual_revision(...)` for a content hash
and `append_visual_revision(...,request_id=...,reason=...,
expected_payload_sha256=...)` for one staged action. The original v1 GitHub
Issue must be an **open ordinary Issue created by the same Gateway** in the
exact owner-scoped `visual-workspace` repository (public or private),
with its original run marker and durable local reservation still present;
manual/unrelated Issues, PRs, cross-repository targets and missing proof are
refused. The owner cannot redirect a revision to a different Issue via payload.

The effect appends a **new GitHub comment** with a stable revision marker,
source Git SHA, QA and thumbnail references. The original Issue body and old
comments are not changed; there is not yet a central latest-pointer/index.
A new local durable row reserves `(repository,runId)` and
`(repository,issueNumber,revision)` **before any upstream effect**. Uploaded
attachment links, a verified comment ID and a per-request receipt are retained.
Unconfirmed partial output blocks future revisions. The next revision checks
the previous comment still exists, is bound to the expected marker, and the
previous version has a durable comment ID. This is a comment-delivery proof,
not a byte-level check of the remotely hosted PNG.

**Security/release:** This is a separate Core action (UC-GW-003). The new
source installs **ALLOW only for visual-workspace** and DENY for generic
targets and other actors. This does not enable arbitrary comment or Issue
editing, nor inherit v1 Issue-publication privileges. An ALLOW revision still
requires the exact immutable Core DISPATCHED record, actor/policy/preview binding,
original Fortis-created Issue in the exact owner-scoped repository, durable one-shot revision reservation
and verified sequential history. The legacy ASK/owner-approved admission path
continues to fail closed when used. No user-supplied Issue number alone grants
the right to comment.

**Live boundary:** the Gateway checked on 2026-11-19 advertised
`appendRevisionPolicy=ALLOW` for `visual-workspace`, but still rejected public
repository metadata under the older `private is True` preflight. Support for
public or private `visual-workspace` needs this source change in a separately
owner-managed Gateway image release. Source merge is not image activation. All text/images/Issue numbers
provided by agents remain untrusted. UNCERTAIN/lost comment/upload response:
inspect the same request and durable visualReview evidence; do not blind
replay with a new UUID or advance a version across unresolved partial effects.
Generic replies, video, 3D source delivery, deletion of old versions, and
generating a source PR per draft remain out of scope.

**Acceptance still required:** full Gateway/Core ALLOW+ASK negative tests,
exact-head CI, owner-reviewed image activation, live v2 comment E2E,
owner browser check of actual PNG bytes, and review of revision history.
Source-level unit tests do not prove a live GitHub write.

## Release Labels typed methods — SOURCE CANDIDATE, NOT LIVE

The normative classification belongs to
[Fortis Release Planning Contract](https://github.com/AlexPastukhh/fortis-container/blob/main/docs/RELEASE-PLANNING-CONTRACT.md);
the public `fortis-release-impact-action` owns the only executable
`suggestedLabels` projection. The Gateway only owns **typed transport
authorization, minimal managed namespace, owner ASK, idempotency and GitHub
readback**, not a second release rules engine.

The typed READ methods `list_repository_labels`, `list_pr_labels` and
`get_pr_release_label_context` return bounded, strictly projected data.
The typed write methods `create_release_label`,
`add_pr_release_labels` and `remove_pr_release_label` use exact PR
head/base/body SHA and complete-label digest, same-repo registered task
scope, individually approved Core `ASK`, provider readback and stored
receipts. They never use the bulk label replacement endpoint and never
silently remove `release:review-required`. Their low-level name validation
is a security boundary, not an independent business classification.

The operational route, source→merge→image→live gates and STOP rules are
centralized in [UC-GW-011](../../../docs/use-cases/integrations.md#uc-gw-011).
Do not assume method availability just because this source exists.
`GitHub Projects V2` and an unattended write-capable publisher require
separate typed APIs, grants and owner acceptance. No generic GraphQL
proxy or second deployment controller should be introduced.
