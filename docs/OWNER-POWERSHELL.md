# Owner Portal PowerShell — optional owner-local command execution

**Status (2026-11-10): owner-reported live V1 opt-in and first `Get-Date` execution,
with additional security/recovery acceptance pending.** The installed Gateway
was activated via guarded `Check/Apply/Backup/Promote`, not a manual Docker
configuration; exact image, protected release evidence and remaining acceptance
are recorded in [current state](guides/FORTIS-APPROVALS-SECURE-DEVELOPMENT.md),
[dated owner evidence](../fortis_approvals/evidence/OWNER-SHELL-RELEASE-AND-GET-DATE-20261110.md)
and the [single backlog](BACKLOG-IMPROVEMENTS.md). The optional PowerShell tab
belongs to the existing Owner Portal; Pending/History and machine API remain
separate. **Do not infer full security acceptance from one successful command.**

## Отдельный Owner Portal и действующий machine ASK

Описанный далее `/v1/owner/powershell/*` — **owner-local baseline**, не
машинный API. Windows machine route уже активирован в **ASK-only V1**:
проверенные Get-Date/Reject E2E датированы 2026-11-18, дополнительные
security/restart negatives остаются открытыми. Старый вывод HTTP 404
относился к состоянию **2026-11-17**, до активации, а не к текущему Gateway.
Технический baseline — [Machine ASK V1](POWERSHELL-MACHINE-ASK-CONTRACT-V1.md).

Актуальная цель — [Gateway backlog: внешний метод + Dynamic ASK](BACKLOG-IMPROVEMENTS.md#powershell-plan).
Внешний owner dashboard определяет DENY/ASK/ALLOW по методу; только
Executor дополнительно решает DENY/ASK/ALLOW для **точной команды**. Это
не включено в текущий V1 и не меняет owner-local маршрут. Windows правила,
настройки и security tests описаны только в
[Executor backlog](https://github.com/AlexPastukhh/fortis-powershell-executor/blob/main/docs/BACKLOG-IMPROVEMENTS.md#executor-dynamic-ask).

## Interaction

After WebAuthn sign-in, select **PowerShell**, paste up to 8 KiB of PowerShell
text, then click **Выполнить команду**. This is one noninteractive Windows
PowerShell 5.1 invocation, not a persistent PTY or interactive REPL. Exit code,
bounded stdout/stderr, SHA256 and a request UUID are displayed in the tab.
The **Анализировать** and **Мнение ИИ** controls are disabled placeholders;
**no Analyzer nor second model reviews the script currently**. In particular,
PowerShell execution in this version has **no automatic security verdict**.

## Trust boundaries

The optional `OwnerShellPortal` wrapper intercepts PowerShell routes while the
release-pinned `owner_portal.py` and `runtime.py` remain byte-identical to
storage/WebAuthn baseline. The Owner Portal accepts
`POST /v1/owner/powershell/execute` only from an
existing WebAuthn owner session, with matching Host, exact Origin and CSRF.
Schema is exactly `{command,requestId}`. The browser cannot choose the Windows
host, network endpoint, credentials, PowerShell arguments or process identity.
The machine/AI Gateway ingress does not expose this operation.

The Gateway server calls a **separate** Windows executor over **mutual TLS**
with a dedicated, protected bearer token. The Windows executable belongs to
`docke-windows-mirror/mirror_api/owner_shell.py` and is started only by an
explicit reviewed `Start-OwnerPowerShellExecutor.ps1`. No existing Browser
Mirror launch activates it. Windows will reject requests without the client
certificate and bearer. A request UUID is stored durably before execution;
a repeat does not execute again. Unknown or timed-out results remain blocked
until the operator investigates. There is **no automatic retry**.

**Important:** the command is arbitrary PowerShell under the account running
the Windows executor. There is no sandbox or risk analysis. It can read files,
contact the network and create subprocesses. A dedicated
least-privilege Windows identity with minimal file/network access is the
recommended isolation target, **not** an accomplished V1 prerequisite. Compromise of the
Portal's client key **and** bearer can allow arbitrary commands on Windows.
Browser extensions that have access to this page may see commands and output.
For V1, the owner chose the existing Windows user **without elevation**;
this permits access to that user's ordinary files, applications and network
credentials. The owner **deferred** offline issuer CA backup/isolation and
removal of Windows-staged Gateway client credentials. These protections must
not be marked complete. Windows server key and bearer are readable by the
Executor identity by design; this does not isolate them from a compromised
same-user process. Until hardening, do not run untrusted or unrelated scripts,
and never paste secrets, admin scripts or recovery materials. The remaining
work is tracked only in the [backlog](BACKLOG-IMPROVEMENTS.md).

## Explicit opt-in release configuration

The optional runtime configuration is enabled only through the reviewed
owner-managed release controller, with private mTLS material and a verified
Windows bind/identity. No caller-supplied URL, credential file or manual
`docker -e` is permitted. The trusted release configuration uses
`FORTIS_OWNER_SHELL_CONFIG`. This env var contains JSON with exactly:

```json
{
  "port": 10443,
  "serverCA": "/trusted/path/to/windows-ca.pem",
  "clientCert": "/trusted/path/to/portal-client.pem",
  "clientKey": "/trusted/path/to/portal-client.key",
  "secretFile": "/trusted/path/to/owner-shell-secret"
}
```

These are **example path shapes**, not live files or credentials. All paths
must refer to private files outside Git; the secret must be 32–256 printable
ASCII characters and be accessible only to the Gateway service identity
(no group/world permissions on the client key or secret). The Windows server cert must
verify for `host.docker.internal`. The fixed Gateway destination is
`https://host.docker.internal:<port>` with no proxies/redirects/insecure
verification. The certificate and key must be independently reviewed.

If the variable is absent, the portal tab is visible but execution is
**disabled** and the owner sees `Windows Executor пока не подключён`.
The Analyzer/second-AI buttons remain disabled regardless of configuration.

## Trusted release opt-in (accepted mechanism)

The `Manage-Integrations.ps1` owner controller accepts `-EnableOwnerShell`
**only together with** `-Action Check` or `-Action Apply`, `-Build` and an
explicit approved exact `-SourceSha`. It does **not** accept caller-supplied
arbitrary Windows URL, port or credential paths. The sole trusted configuration
is `port=10443` and the four paths under the existing read-only
`/run/fortis-secrets/owner-shell/` mount (`server-ca.pem`, `client.pem`,
`client.key`, `secret.txt`). The five-key JSON is pinned to the protected
release record's `ownerShell` boolean. Missing or mismatched configuration
is rejected by the full container admission helper; future approved releases
retain an already-enabled `ownerShell` flag unless separate reviewed disable
semantics are implemented.

Before any release stop, the controller checks the private directory and
files under UID 10001 using an isolated read-only/no-network image helper,
including mode/ownership, certificate parsing and bearer format. A staged
container verifies an authenticated read-only `GET /owner-shell/v1/capabilities`
from Windows before owner activation, never running commands. A failed probe
must not silently enable the release. No manual Docker environment editing
is permitted. Real Check/Apply/Backup/Promote must still satisfy UC-GW-005
and exact preserved native `UNCERTAIN` and `CLAIMED` worker scopes.

The current owner deviation on CA/staging hygiene is recorded above and in the
single backlog; it does **not** establish Windows user isolation. The public tab
offers no Analyzer verdict and is not a sandbox.

## Acceptance

For full security acceptance verify denied unauthenticated owner API POST,
incorrect Origin/CSRF, same-UUID replay, mismatched command/UUID, timeout,
connection loss, and durable receipts after a controlled Executor restart.
Owner already completed one successful `Get-Date` execution, while prior
mTLS/Bearer negative preflights and the newer browser result are separate
pieces of evidence. These remaining tests need a safe owner-controlled
procedure; **do not replay the original effect to test an unknown outcome**.
A passing source CI is not host/WebAuthn acceptance. See the dated evidence
and the open PS-V1-10 backlog gates.

Future Analyzer should be reusable across commands and other Owner Portal
requests, but is deliberately out of scope. Sending arbitrary PowerShell to
Analyzer/AI does not automatically constitute permission to execute.

## Release-specific handoff — local source candidate, not installed

The ordinary release handoff is a separate opt-in contract, not execution
through the owner or machine PowerShell command routes. The reviewed
successor composition has an explicit ReleaseHandoffBinding seam; without
it there is no new owner route or default activation. A separate exact
owner CHECK ASK and passive read_handoff ALLOW are required. No existing
grant, credentials or WebAuthn session decision authorizes this operation.

Owner release-handoff begin/finish binds the existing strong WebAuthn
assertion to one exact job, current admission and manifest digest. The
executor durably accepts HELD before the Portal response finishes. Only
clean exhaustion of the reserved response, after reservation close and
fresh admission, can send the separately signed release signal. Early
close/error leaves no signal; a lost release ACK requires original status.
The status/by-release GETs use exact scoped ALLOW and never create ASK.
DISPATCHED means a durable claim, not a controller launch or successful
Check. A verified protected ordinary context plus the two original
Registry get_operation receipts can establish historical paired begin,
including loss of the peer ACK; it does not establish current phase,
CHECK_SEALED or Installed. The existing receipt DTO and journal remain
unchanged.

The source composition now loads the exact owner-private read-only
`/run/fortis-release-handoff` profile and independently validated mutable material inventory only
under the reviewed paired successor. Its separately mounted authority peer
uses `/run/fortis-check-authority` and `/run/fortis-check-peer`, authenticated
fresh requests and exact original CHECK authorization at the owning locks.
The pre-ASK witness is immutable; only the contiguous own authorization
chains are admissible, and the full post-ASK witness is sealed and rechecked
on frozen/copied state. A matching Pending context may be settled only as
the original; no new begin is implied.

The proposed V2 protected handoff profile explicitly separates the
release-specific credential generation from the full source-dependent
owner-policy generation. The latter remains byte-compatible with its
previous formula. Handoff V2 binds the same loaded credential inputs and
the canonical complete extension configuration, but not the packaged
framework/provider source digest. Exact image/source/configurationDigest,
controller, reviewed authority and maintenance/admission proofs remain
independent mandatory bindings. An ordinary change of code with unchanged
credentials, configuration and authority does not require rewriting the
shared private profile. Any change to those bindings fails closed; this
does not authorize an automatic profile migration or credential rotation.
V1 profiles cannot be silently reinterpreted as V2.

Stock paired Check/Apply use the candidate image's RO, network-disabled
credential preflight against the actual source owner DB and reviewed
mounts. The same generation formula and static TLS, peer-key, proof-key
and reviewed principal validation are used at startup. Expanding derives
the principal from the exact reviewed enrollment edge; ordinary uses the
exact sealed prepared reader (not the actor asserted by the private handoff
profile). The socket root is checked RO before start, RW at the owning
Gateway startup; host holder scope is checked independently. The checked
image binds a digest of every immutable handoff file and socket-root
identity, including the peer-key commitment, but not the separately validated
mutable inventory. The post-owner-GO check precedes the ordinary context
fence/BEGIN; the original freeze is bound to the exact context and admission.
Both prepared Apply entrypoints recheck that pin before the stop intent and
stop. The controller lock and existing live authority, receipt, exclusion,
startup/health and recovery checks are not replaced by this preflight.
Evidence/DeliveryEvidence, Return and Apply with the exact AttemptRecord
retain their original readback paths. Explicit typed Resume/Recover reconcile
the original binding (including historic absence of the static pin) and
the original authority and peer effects, without requiring fresh target
readiness or creating another BEGIN. A fresh Apply requires the full current
pin; a historical recovery readback is not a new Apply admission.
Bounded diagnostics do not return credential generations or private bytes.
This is source/readiness validation, not a proof of full live startup.
The first V1-to-V2 private transition needs a separate reviewed owner
operation verifying the old historical generation, actual retained
credential/material continuity, exact new reviewed authority and inactive
holder scope, retaining the original bytes. No change of live incumbent
profile, automatic fallback, new grant or new runtime service is implied.

Protected Windows startup is explicitly selected, not provisioned by this
source. See the Executor API owning contract for the shared existing-only
ledger guard and exact native/logical identity. The explicitly selected
ordinary shell mode shares the host exclusion and live maintenance admission;
fixture-status-only remains a disposable fallback, never silent legacy re-entry. The stock owner-shell preflight verifies
the expected capability mode rather than requiring oneShot=true in both
modes. This does not authorize Apply.

**Stage 1.3 owner decision (2026-12-05):** one necessary controlled real
primary-account bootstrap may precede the full installed ordinary proof;
the full disposable fixture-first gate is NOT EXECUTED and its mandatory
ordering is superseded for that bootstrap only. This is not a guard or
acceptance waiver. Before first Windows cutover require exact reviewed
source and actual CI/Impact, fresh owning authority/NORMAL/holds,
positive drain/exclusion, original ledger pin, capacity/tools/port,
private distinct materials and executable phase-aware recovery.
Preserve existing shell and machine ASK authority. Setup, binding
readback and exact run are separate approvals. Prove real native
startup/mTLS/status/restart and original receipt continuity before
dependent effects; no destructive live negatives. Keep the old
machine ASK pin/mount immutable until a separately reviewed successor
adoption with exact final E commit and checked successor material binding;
no in-place rewrite, wildcard source acceptance, implicit grant or
silent disabling. Existing stock manual paired Check/Apply/Backup/
Promote/Return only to establish the installed route, with original
phase receipts and guards. Full installed ordinary shell continuity,
E2/E3/E3M/E4/E5 and FUNCTIONAL_V1_GO remain open until actual evidence.


The Gateway verifies the original completed Merge & Register parent and
Registry source receipt, registered paired Desired and fresh checkpoint
before admitting CHECK. No-deployment requires no Windows CHECK. The
existing stock PrepareOrdinary can take the registered release UUID and
return canonical checkMaterial for both protected consumers, based on the
actual prepared intent (not caller-composed JSON or a new attempt).
Passive readiness uses the full stock probe; mutable Portal admission uses
fresh pins/history without a nested exclusive reservation. The owning
controller repeats stock preflight and current authority before any effect.

The protected CHECK source candidate is not an installed CD route.
PREPARING pins original plan, inputs and authorization before prepared-root
writes. Existing original PREPARING/PREPARED resumes via the protected
worker and stock ResumeOrdinaryPreparation with fresh owner-scoped
release.prepare_ordinary ALLOW, checked before each role write and
publication. The reviewed authority can add that exact owner coordinate
(default DENY) without changing historical two-operation enrollment.
Separate CHECK ASK/read_handoff ALLOW remain independent; no AI delegation,
provisioning or deployment follows from preparation permission.
The controller requires original registration, paired Desired/checkpoint,
current NORMAL, no conflicting holds, exact controller, images, roots and
key digests. The automatic local candidate discovers the registered paired
Desired via the protected authority peer; separate exact owner ALLOW for
release.prepare_ordinary_resources and release.prepare_ordinary is required.
Finite resource effects are two pinned source builds, eleven named inactive
volumes and one root initialization (local pinned validator and paired keys).
No caller paths or arguments, no direct source mutation, no deletion or activation.
Each resource has a durable RESERVED/DISPATCHED/CONFIRMED prefix with fresh
authority before effects; missing or changed readback stops, never recreates.
PrepareRegisteredOrdinary uses the stock preparation and both publications.
A no-deployment event does not become a release; the earlier registered
deployable paired Desired remains eligible with its original receipt and the
fresh source cursor/checkpoint.
A missing material or changed/unknown input is STOP, not a request for
owner-built JSON or a new attempt.

SettleOrdinaryMaterial (typed MaterialSettlement) can settle the exact
Windows-first PREPARED material using the retained original record and the
stock publisher under both locks, even with the Gateway strict loader
unavailable. It cannot remove a conflicting prefix, change material or
bypass the loader. Pre-Windows-first preparation needs fresh owner ALLOW.

Atomic CHECK seal/history is preserved. For each stock Apply/Backup/Promote
a durable RESERVED phase gate binds the original job, predecessor and
intent. Stock v2 persists AUTHORIZED_BEFORE_EFFECT before the first stock record,
then EFFECT_ADMITTED only after the durable attempt/pending anchor and
fresh authority; DECLINED_BEFORE_EFFECT remains separate. Old v1 evidence
is not upgraded into a stronger unused proof; under the inherited lock, original
RESERVED/declined plus unchanged predecessor proves unused/refused, including
lost ACK. Effect-admitted or missing/changed gates stay UNKNOWN pending
positive original readback; restart never retries an effect. Old records
without the gate are not upgraded into unused proof. Readback-only ordinary
Return validates original live predecessor, stopped successor and exact
RECOVERY_HOLD/checkpoint/pair; same-card RETURNED_RECOVERY_HOLD is not NORMAL,
Installed or release of either original hold. Expanding cancellation is a
distinct existing contract.

Portal-mode local candidate records three separate exact owner ASK decisions
(Apply, Backup, Promote) with existing Core/WebAuthn receipt machinery before
freeze, then the separate CHECK ASK. Conditions bind job/manifest, original
attempt, required predecessor and owner credential-set digest. The owning
controller checks exact fresh predecessor, original frozen authority history
and phase expiry before admission and again before effect. Expiry is the
existing configured Core TTL (default 3600s), not extended by CHECK. No
frozen Core/auth/audit writes, no automatic approval of unforeseen results.
Console prompts remain fixture/exceptional-recovery paths; ordinary Portal
mode does not fall back to them. Actual owner policy, native phase execution,
timings and browser proof are not yet established. Do not mutate or mount for
writing the paired Gateway state, reader profile, keys, release gates, Registry
state, config, validator, socket, evidence or maintenance anchors outside the
protected controller. Conflicting external Docker exec, copy, restart and
volume operations must wait for confirmed quiescence. Stop on unresolved
external effects; unrelated work outside the frozen boundary may continue.
Keep the enrolled catalog byte-identical; changed catalog/profile digest
requires the existing reviewed adoption transition, never a silent change.

Fresh ReadEnrollmentAdmission, PreviewEnrollment and manual expanding Check
use the incumbent's historical UNCERTAIN allowlist only as an upper bound.
The stock receipt must prove a subset, then the exact current set (including
empty) and full unchanged receipt. The replay is bracketed by full exact
receipts. Apply reads the sealed Check's exact scope, not a fresh subset;
existing attempts and Return are not rebound. Admission scratch replay uses
the incumbent evidence volume read-only, with exact authenticated device/inode
and identity checks before/after replay. Its local delivery adapter denies all
source review/fetch/merge publication effects; the live writer is unchanged.
New IDs, drift or unknown
effects stop; the existing CLAIMED/APPROVED guards remain in force.

Actual owner-installed identity/ACL/mounts, mTLS credentials, configured and
effective grants, Windows PS5.1 lifetime and interactive prompts, browser
restart/freeze/relogin and useful installed delivery remain separate gates.
No automatic re-launch from UNKNOWN; no actual Apply/Backup/Promote authorization.
See [UC-GW-005](use-cases/releases.md#uc-gw-005) for the stock release
contract and [UC-GW-006](use-cases/recovery.md#uc-gw-006) for recovery.

Local continuation: PREPARE checks the actual Windows/guest residual capacity
against the existing 10/20 GiB budget, source size and bounded build/copy
estimates before resource effects; finite inventory preflight precedes
resource dispatch. Capacity estimates and actual native measurement remain
distinct. WAIT_SOURCE reports required and observed exact source pins;
stock rechecks clean main, origin, catalog and original Desired lineage.
Use existing UC-MIR-002 owner-local guarded Mirror Preview/confirm and
original Pull receipt/readback for Windows main. No new Pull permission or
automatic Mirror transport is supplied by this candidate.

An exact original resource prefix can advance only through positive readback;
confirmed superseded resources are retained, not deleted. A published
preparation with no host action can be retired only under both exclusions,
with the existing Executor ledger identity, signed bounded never-dispatched
proof and fresh scoped NORMAL invalidation witness. Preserve old material,
roots, Core decisions and audit; remove only the current pointer through
Windows-first exact publication and retain both original records by action ID.
Old approval cannot launch the retired job. This is not a cancellation of
HELD, RELEASED, DISPATCHED or UNKNOWN, nor proof derived from NOT_FOUND.
Changed/expired phase decisions yield STOP, not a new ASK on an old job.
Incomplete preparation invalidation, existing-host-action continuation and
bare intent expiry still require bounded original recovery; no blind renewal
or claim of a fully automatic lifecycle. Native/actual proof remains open.


### Stage 1.3: durable preparation and effect admission (V2 source candidate)

New protected PREPARING plans retain their original input, roots, checkpoint,
authorization seed, and exact Core history prefix. V2 preparation time is
identity, not the clock that admits CHECK. The signed original acceptance is
historical evidence; the owning Executor issues a bounded effect proof only
for the exact durable DISPATCHED mapping. The live authority peer checks the
original and effect proofs and current decisions; expiry never grants another
begin. V1 keeps its existing strict expiry semantics.

Positive HELD permits explicit owner continuation of the same still-valid
decision after the transport window; it is not automatic release. Unknown
dispatch remains original-readback only. Before CHECK, an expired executed
conditional phase may be individually renewed by explicit owner approval;
other valid decisions remain unchanged. No rejected decision is revived.

PREPARING may resume across the bounded verified independent Core suffix
with unchanged original pins, other files/tables and resource identities.
No automatic reuse on unsupported history, drifted checkpoint or roots.
Original Pending and expired unused recovery have linked local stock tests.
Linked local stock evidence covers PROTECTED_UNUSED replacement and invalidated
HELD/RELEASED recovery to a fresh same-checkpoint action. Unpublished stale
PREPARING/PREPARED with an exact confirmed resource prefix may archive both
original records under the existing exclusions, retaining all resources and
settling the original archive after a lost ACK. A changed checkpoint after
acceptance remains STOP/original recovery, not same-checkpoint replacement.
This source candidate is PARTIAL, not release authority.

WAIT_SOURCE identifies the exact required source. Use the existing owner-local
guarded Mirror Preview/confirm/Pull and original result readback. The polling
path rechecks clean main, origin and exact SHA; no machine Pull authority
or new Mirror mutation contract is introduced. Actual joined receipt integration
and native gate remain separate OPEN evidence.


### Linked ordinary continuation evidence (local fixture)

The existing stock Read-TypedDelivery path now has a linked fixture with
actual paired Registry operations, original receipts, retained phase records
and the Executor ledger. A lost phase ACK leaves the original phase pending;
passive readback settles it, and explicit original continuation advances the
next phase. A changed backup record cannot settle Promote; restoring the
original allows NORMAL readback without another host action. The fixture
covers retained V1 and V2 intents. V2 joins virtual WebAuthn decisions, exact
frozen phase authority and owning stock NORMAL/readback; native host effects
remain fixture seams, not installed or Windows Apply/Backup/Promote proof.

The stock WAIT_SOURCE fixture exercises seven non-exact observations before
one exact source observation and one finite resource prefix. Executor polling
consumes the stock fixture results without a CHECK ledger action. Mirror
Preview/confirm/Pull and original result remain owner-local; Fortis observes
the exact source independently, not the causation or browser-session receipt.
The existing Gateway Mirror read scope does not adopt browser receipts.
A mandatory machine-verifiable browser receipt would require a separately
reviewed narrow binding; no machine Pull or new receipt service is added.
Same-checkpoint replacement, invalidated HELD/RELEASED recovery and stale
unpublished archival have linked local evidence. Following a lawful NO_DEPLOYMENT
source advance, the unpublished archive can be followed by fresh stock resource
steps, publication and both loaders (modeled native effects and material preparation).
A revoked/expired original intent can be read against an exact replayed Registry
prefix after drift; this is not a new terminal disposition. A retained historical
PROTECTED_UNUSED proof stays valid as historical evidence, but strict same-checkpoint
replacement still refuses drift. The distinct accepted-action retirement route
requires the original PROTECTED_UNUSED ledger/archive, exact scoped original
readback and authenticated retirement marker. Only a source-only checkpoint
advance accounted for by original completed Core composite registration receipts,
with unchanged release-event count, can use this route. It retains original records
and resources and settles Windows-first publication. The revoked live begin stays
in place until the next exact authorized projection; the old begin/context and
their terminal marker are retained under original attempt identity. Startup
verifies the archived predecessor and the still-revoked begin. Both inventories
require exact latest selection or a positive retirement marker, and the ledger
retains a single predecessor chain even across different release IDs. Original
by-action history remains readable; the retired selection is not active by release. A linked local fixture exercises NO_DEPLOYMENT
drift, subsequent changed Desired/releaseId, two terminal retirements, fresh phase
and CHECK decisions and stock CHECK_SEALED/freeze/clone verification. No current
pointer or new action is authorized by STOP/NOT_FOUND or UNKNOWN alone. This is
local evidence with modeled native resource observations, not independent source
acceptance, native Windows or installed delivery proof. The existing mandatory
A source-validation runner also requires the composite historical audit and
authenticated drift publication milestone; its modeled Executor terminal DTO
is not a substitute for the linked A/E ledger scenario.
RELEASED readiness WAIT or unavailable secondary readback preserves the confirmed
original state; only positively identified invalidation offers original recovery.

For the mixed same-checkpoint replacement recovered before its own context is
written, the retained context can still belong to the previous attempt. The
current original archive must prove unused with null context; the actual ledger
replacement link and authenticated previous terminal archive bind that retained
context to its previous job, attempt and exact same-checkpoint preparation.
Retirement verifies both immutable entries and archives the exact old context
bytes under its own attempt identity, separately from the current revoked begin
and current terminal marker. A missing, foreign or mismatched predecessor
fails closed; neither a missing context nor a STOP alone is authority. The
revoked current begin stays live until fresh exact authorized CHECK. A lost
revoke ACK is recoverable only with positive exact original revoked/unused
readback, not a second live projection. The mixed linked local fixture and
mandatory A-only predecessor proof case are not native/installed acceptance.

The accepted retirement contract remains source-only: original completed
Merge & Register source receipts and unchanged release-event count. Ordinary
owner reports (including historical/external results) can advance the release
journal without source advancement; ordinary begin is excluded for mandatory
protected paired subjects. The reviewed enrollment scope includes owner reports,
but current configured/effective policy and admission are not yet established
(E2). This is a concrete conditional non-source route, not a grant or proof of
an actual event. A report-induced drift remains fail-closed for this retirement
path. Do not prohibit independent lawful reporting or broaden recovery from
generic journal suffixes: any needed report-receipt accounting requires a
separate scoped decision and exact evidence.

The same authenticated retained-context settlement also precedes a fresh
same-checkpoint replacement when the current unused action has a null
context and its direct predecessor owns the retained context. Under the
existing host/controller exclusions, the exact original terminal proof and
revoked begin are verified, the old context copies are preserved under the
original attempt identity, and only then may replacement material be
published. The current action remains selected until the normal replacement
publication; this exact-checkpoint marker cannot authorize retirement
publication. A lost settlement ACK resumes the same original disposition.
The exact checkpoint, hold snapshot, original archives and fresh CHECK
authority are still required. No NO_DEPLOYMENT event is required.

Scope decision: do not expand accepted retirement to non-source journal
drift now. The enrolled report/group-report and optional begin routes remain
in E3/E3M and Functional V1. Current effective E2 permission remains UNKNOWN:
the passive workspace capabilities read was denied. Obtain scoped configured
and effective owner-policy/admission readback without an ASK, discovery or
effect; if a lawful route is confirmed and required, separately review exact
original-receipt accounting. This does not block unrelated lawful work or
condition isolated native source-only tests on unrelated report admission.
