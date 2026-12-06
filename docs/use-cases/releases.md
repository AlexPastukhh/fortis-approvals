# Gateway image/config release

## UC-GW-005

**Когда:** принятый Gateway image/config нужно активировать в работающей
среде, в том числе когда есть ранее одобренные, но ещё не исполненные заявки.

**Цель:** установить только точную версию из принятого GitHub `main` с
защищённым release record, не исполнив повторно, не удалив и не
сфальсифицировав состояние незавершённых заявок.

**Как:** доставить PR/CI/owner merge и проверить точный source SHA по
[UC-CONT-002](https://github.com/AlexPastukhh/fortis-container/blob/main/docs/use-cases/delivery.md#uc-cont-002).
Если Windows — получатель controller source, сначала выполнить guarded Mirror
Pull; исходный GitHub/Docker merge сам по себе не обновляет Windows или Primary.
Для штатного owner-managed выпуска в **Windows PowerShell 5.1** использовать
существующий контроллер: **SelfTest → Check -Auto → отдельно подтверждённый
Apply -Auto → live owner/machine readback → Backup -Auto → Promote -Auto →
host docker inspect**. Полный порядок, вопросы подтверждения и STOP/Return —
только в [Primary runbook](../PRIMARY-GATEWAY-OPERATIONS.md#lightweight-owner-release-path-pr4b).
Перед Apply проверить доступность обязательных upstream для release-probes
из нужного сетевого контура, с действующими TLS/credential и scope.
`Check READY` подтверждает image/config/catalog, но **не** upstream READ.
Проверка не должна создавать новый Core-effect после Check и менять
зафиксированный request scope; недоступный обязательный upstream означает
STOP до остановки исходного Gateway.
ИИ не исполняет owner-команды за владельца.

После успешного Promote и проверки нового Primary сверить, вышло ли
старшее поколение из окна rollback. Сохранить рабочее состояние текущего
и предыдущего Primary, их проверенные backups и действующие recovery holds.
Отдельное обслуживание после доставки проверенного контроллера описано
в [UC-GW-007](primary.md#uc-gw-007).

**Что делает -Auto:** Check строит image и защищённый immutable
binding; Apply использует **тот же** image ID без повторной сборки.
Config/probes берутся из защищённого Complete record, Gateway READ
собирает исходные `UNCERTAIN/CLAIMED` scopes. Совместимый
контроллер проверяет допустимый append-only рост `UNCERTAIN` по
защищённому исходному снимку, audit и остальным данным, а не
автоматически доверяет Repo READ.
При `PENDING/DISPATCHED/APPROVED`, неполных данных, drift SHA/config/state
или отсутствии сохранённого previous image — STOP/owner review. Владелец
независимо подтверждает worker quiescence и отдельно даёт GO на Apply.
Ни inventory, ни исторический `CLAIMED`, ни успешный Check не доказывают
quiescence. `UNCERTAIN` нельзя повторно исполнять, очищать или подменять
доказательством отсутствующего эффекта; см. [UC-GW-009](incidents.md#uc-gw-009).
Ошибочный/неопределённый Apply не повторять: использовать исходный
protected attempt по [UC-GW-006](recovery.md#uc-gw-006).

**Сохранение `UNCERTAIN`:** штатный `Check -Auto → Apply -Auto`
использует [bounded append-only проверку](../UNCERTAIN-GROWTH-RELEASE-2026-11-17.md):
допустимые новые заявки добавляются к исходному защищённому набору;
старые заявки, audit и остальные данные остаются неизменными.
Флаг `-AllowUncertainGrowth` для `-Auto` **не передают** — его применяет
совместимый контроллер. Drift worker/receipts, `APPROVED` или старых
заявок остаётся STOP. Ручной проверенный Check/Apply допускает явный
`-AllowUncertainGrowth`; без него действует строгое сравнение.
Поддержку проверять по установленному source SHA, SelfTest и protected
Check record, а не по наличию кода в Git `main`.

Конкретные выпуски, SHA/image/backup и границы live-проверки принадлежат
[датированным evidence и current state](../guides/FORTIS-APPROVALS-SECURE-DEVELOPMENT.md),
а не этому повторяемому UC.

**Ручные исключения:** когда `-Auto` не допускается по его предусловиям,
оператор использует отдельно проверенный полный контракт из runbook:
точные `-PreserveApprovedRequest`, `-PreserveClaimedJobs`,
`-PreserveUncertainRequests` и quiescence; затем Check `-Build`,
Apply с checkedImageId/checkedImageRecord **без** `-Build`.
Старый вариант Check `-Build` + Apply `-Build` собирает дважды.
Перенос `APPROVED` требует точного набора, отсутствия dispatch/job/receipt
и отдельного owner review. Исключения не отключают state admission,
previous-image retention, Backup/Promote и fail-closed recovery.

**Отдельные owner-opt-in mounts/identities:** если меняется состав
приватных mounts или machine grants, обычный `-Auto` не является
первичным разрешением на их включение. Для Publisher использовать
[защищённый owner mount-контракт](../P3-4-PUBLISHER-GATEWAY-MOUNT-RELEASE.md)
с ручным bound Check/Apply и независимой host-проверкой.
Source merge не создаёт credential/volume и не доказывает их установку;
доступный режим определяет точный установленный контроллер. Даже после
CI/merge controller fix остаётся source-only и не считается live до
отдельной owner-установки на Windows с exact SHA, PowerShell SelfTest
и защищённым Check/Apply; UC-GW-013 требует отдельного owner GO.

**Несколько чатов:** совместимые принятые PR могут входить в один
проверенный merged `main` SHA и один owner release.
Нельзя смешивать Docker images/SQLite/attempt records разных чатов.
Межчатовая автоматизация не заменяет единый owner release window и
live проверку защищённых pointers; развитие координации — в
[едином backlog](../BACKLOG-IMPROVEMENTS.md).

**Готово:** exact source SHA/image digest и protected Complete record;
owner `FORTIS_INTEGRATIONS_ACTIVATED`, отдельные успешные Backup/Promote,
host `running/healthy/unless-stopped`, и фактический Repo readback
включая необходимые live capabilities. Любая `APPROVED` переносится
без изменения state/audit; последующая отмена — отдельно владельцем.
Не считать `Apply` эквивалентом `Promote` или source commit —
обновлением работающего образа.

**Редкое исключение:** если старый immutable image отсутствует, обычный
UC-GW-005 останавливается. Допускается только явно owner-accepted
сценарий [UC-GW-013](recovery.md#uc-gw-013)
с точными rescue image/TAR, локальным offline smoke, protected Check
binding, новой проверкой source state и задокументированным **непроверенным**
restore. Согласие на пропуск изолированного restore не означает
возможность автоматически восстановиться. Нельзя обходить остановку
`RELEASE_PREVIOUS_IMAGE_MISSING` простым `-Image` или правкой records.


### Stage 1.3: ordinary CD (local candidate, not installed)

The registered deployable Desired is the release identity. No-deployment
does not start Windows preparation or CHECK. The separate reviewed
owner-scoped prepare_ordinary coordinate defaults DENY and cannot authorize
CHECK or deployment. Retained original PREPARING/PREPARED recovery checks
current ALLOW and pinned inputs; Windows-first exact pending publication
can settle offline without relaxing the Gateway loader. The finite automatic producer uses a separate owner resource ALLOW, exact
registered source, two builds and eleven inactive roots; unknown readback is
STOP. Ordinary Portal candidate records separate conditional Apply/Backup/
Promote ASK decisions before CHECK; frozen readback must confirm each.
The technical CHECK and three conditional phase ASK decisions use the
existing release extension and owner-only ceremony, not a public machine
operation or generic approval. Production UnifiedPolicyCore retains its
pinned authority baseline; only the plain Core fixture path uses its
existing trusted predicate hook. Partial or conflicting composition stops.
The immutable Core/OwnerPortal persistence-source baseline and historical
storage compatibility gate remain unchanged. Actual native gate and useful
installed delivery remain open. See
[owner handoff](../OWNER-POWERSHELL.md#release-specific-handoff--local-source-candidate-not-installed).

For a no-deployment successor event, retain the earlier paired deployable
Desired and verify its original receipt against fresh source cursor/lineage.
Before resource effects, preflight finite inventory and the existing 10/20
GiB residual capacity policy. WAIT_SOURCE identifies required/observed pins;
use UC-MIR-002 guarded owner-local Mirror Pull/readback, not a shell bypass.
Typed invalidation STOP and never-dispatched retirement are local candidate
routes, not an installed lifecycle or automatic Mirror transport.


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
