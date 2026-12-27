# `github.bootstrap_main` — контракт, модель угроз, приёмка и source-реализация

**Статус:** source v1 и исправления по координационному NO-GO review и
повторному independent review (B1/B3/B4) реализованы в изолированном task
worktree `2026-12-18` после design review и re-review. Параметры config gate,
квоты `16 artifacts / 128 MiB` и TTL `24h` приняты владельцем для v1.
Действующий Gateway, канонический `fortis-approvals/main`, Windows runtime и
`qwen-fortis` не изменялись. Операция default-disabled и не активирована;
merge, Gateway release, активация и реальные GitHub bootstrap-операции не
выполнялись; source candidate публикуется отдельным PR через штатный Gateway
workflow для owner review, после чего остаются отдельные CI, merge, release и
activation gates.

### Что изменено после повторного независимого review (B1/B3/B4)

| Замечание | Внесённое изменение |
| --- | --- |
| B1. Exact/legacy DENY должен следовать repository identity | §3.1/§3.5: verified repository aliases (caller spelling, canonical/full name, persisted pre-rename names и имена из существующих bootstrap requests/attempts с тем же immutable `repositoryId`) сохраняются в `bootstrap_repository_names`; authoritative policy sources (`core.policies`, V2 overlay/legacy snapshot или `owner_local_denials`) сканируются case-insensitive по всем алиасам. Owner-created exact DENY, case variants, rename при том же `repositoryId` и V1 legacy exact DENY применяются и в staging (до/под lock), и в Core `submit_check`; effective policy отличная от ASK → `OPERATION_DENIED`. Exact DENY/non-ASK rule, который не совпал с известными aliases, не игнорируется даже при наличии alias binding старого slug к другому `repositoryId`: наблюдение нового владельца slug не доказывает, к какому ID относилось ранее установленное owner-решение. Staging/Core fail-closed с `GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED` до explicit owner review; неоднозначный exact DENY намеренно может временно блокировать bootstrap других репозиториев (ограничение доступности v1). |
| B3. Не удалять evidence обычных native Git artifacts | §3.3/§3.8/§4: `_bootstrap_protected_digests` собирает `params.artifactSha256` **всех** Core requests (не только bootstrap), проверяет state по конечному списку blocking/safe-terminal и защищает артефакты blocking requests; unknown state/malformed reference fail-closed. `bootstrap_attempts` `PUSH_STARTED` защищает digest, `CONFIRMED` без exact matching receipt (partial/restored evidence) fail-closed. Metadata-less orphan классифицируется консервативно: digest, на который ссылается любой существующий native Git request/attempt, передаётся отдельным `protected_orphans` и сохраняется даже после terminal/partial/restored состояния и TTL, продолжает считаться в quota. Стоимость полной content-hash проверки под `artifact_lock` ограничена: task-artifact rows никогда не удаляются bootstrap-reclaim и не ограничены bootstrap quota, поэтому под lock валидируются их cheap metadata/size invariants, а полный SHA-256 перепроверяется при фактическом использовании; hash-проверка под lock выполняется для ограниченных квотой bootstrap rows и metadata-less orphans; новый storage subsystem/БД/volume не добавляется. |
| B4. Owner-reviewed migration на actual reviewed registry successor composition | §3.10: `BootstrapMainAuthorityPredecessor` встроен в `RegistryAuthorityPredecessor`, `reviewed_additive_authority`, `ReviewedEnrollmentAddition.validate`, `CompositeUnifiedCore.install_reviewed` и `ReviewedRegistrySuccessor.install`/history restoration. Исторические enrollment epochs восстанавливаются без bootstrap, затем bootstrap добавляется в successor epoch; поддержаны `latestPin`/`frozenHandoff` profiles и protected witness/decisions/grants/history/digest verification. `OWNER_BOOTSTRAP_MAIN_V1` migration требует явного `allow_bootstrap_main_policy_upgrade=True`: с `False` старый persisted authority не мигрирует и остаётся неизменным; combined Registry/functional predecessor variants также не содержат bootstrap baseline/scope. |

### Что изменено после координационного NO-GO review

| Замечание | Внесённое изменение |
| --- | --- |
| 1. Блокировка active/unresolved повторов и DENY | §3.1/§3.5/§3.6/§3.7: blocking привязан к verified immutable `repositoryId` (Core `params.repositoryId` + `bootstrap_attempts.repository_id`), поэтому case/alias/rename target и другой artifact digest не обходят `GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED`. Проверка выполняется в staging (до и под lock), Core admission (`submit_check`) и в транзакции записи `PUSH_STARTED`. Exact/legacy DENY применяется к canonical repository slug (не только к исходному написанию target). Последняя live-проверка repo ID/visibility/private/default branch вынесена непосредственно перед durable marker; внешние проверки не объявляются атомарными с SQLite/push. |
| 2. Неоднозначный commit/fail-closed durable marker | §3.6/§3.7: `PUSH_STARTED` writer различает проверенный pre-marker `Denied` и unreliable marker-write/commit outcome; любой non-`Stale` сбой marker/push переводит Core в `UNCERTAIN` (`REMOTE_OUTCOME_UNCONFIRMED`), не `STALE`, без receipt и без повторного WRITE. Если marker row осталась/не осталась, unresolved Core request/repositoryId и/или attempt row продолжают блокировать. `reconcile` без exact receipt не даёт `EXECUTED`. |
| 3. Protected metadata-less orphans и metadata/file inconsistencies | §3.3/§3.8: `Store.stage_bootstrap_artifact` сохраняет metadata-less orphan с digest из protected active/unresolved set (считает в quota и не удаляет после TTL), проверяет content digest/размер, а любые inconsistencies metadata↔file (missing/corrupt/mismatch/metadata mismatch) fail-closed с сохранением rows/files/evidence до ручного разбора. Добавлены quota/TTL/crash-interruption тесты. |
| 4. Persisted policy-authority transition | §3.1/§3.10: source-owned `BootstrapMainAuthorityPredecessor` восстанавливает exact bootstrap-disabled authority (scope field + write grant + baseline/choices) и передаётся в штатный `install_policy_authority`/authority epoch механизм. Transition добавляет только bootstrap координату `{DENY,ASK}`, сохраняет historical epochs/events/decisions/rules/legacy DENY/other grants и revision; `OWNER_BOOTSTRAP_MAIN_V1` (`ownerPolicyAuthorityUpgrade`) явно доступен как owner-reviewed opt-in, disabled rollout/restart/rollback fail-closed проверены на изолированных копиях. |
| 5. Owner-only read-only runbook для unresolved `PUSH_STARTED` | §3.11 + [owner readback runbook](GITHUB-BOOTSTRAP-MAIN-OWNER-READBACK.md): существующие Owner Portal/UC-GW-009/typed read-only details/GitHub READ и сохранение state при release; реальная owner closure проверяется через authenticated Owner Portal route, без SQLite editing, с сохранением `bootstrap_attempts`, receipts и protected artifacts. |

**Назначение:** отдельное инфраструктурное улучшение Fortis для первичного
подключения существующего локального Git-репозитория к GitHub с сохранением
полной истории и точных SHA коммитов. Будущий практический сценарий приёмки —
`qwen-fortis`: приватный `AlexPastukhh/qwen-fortis`, публикация локального
`main` до `314cea3c0614fee604ad5f1233f86c11ff7cd118` и последующая обычная
публикация task branch `be21c7dcb972941d5296476032f87a0a25caa063`.

### Что изменено после независимого ревью

| Замечание | Внесённое изменение |
| --- | --- |
| 1. `git push --force-with-lease=refs/heads/main:` может дать exit 0 `[up to date]` при существующем main с exact SHA | §3.6/§3.7/§5.2: EXECUTED только при подтверждённом создании новой ветки (`--porcelain` creation proof), двух readback и durable receipt; `[up to date]` → UNCERTAIN; regression fixture конкурентного same-SHA создания |
| 2. immutable repository ID | §3.3/§3.5/§3.6/§3.7/§5.2: `repositoryId` в staging binding, preview, повторных проверках и receipt; fixture удаления/пересоздания repo с тем же slug |
| 3. hard-ASK и config gate | §3.1/§3.2/§3.6/§5.1: default-disabled `FORTIS_GITHUB_BOOTSTRAP_MAIN`; ALLOW запрещён во всех policy paths, включая owner policy editor; DENY сохраняется |
| 4. branch/tag refs и границы атомарности | §3.3/§3.6/§4/§5.2: проверка отсутствия branch и tag refs; атомарна только защита создания `main`; остальные проверки неатомарны; никаких заявлений о полной защите от внешних owner-операций |
| 5. конечная квота staging artifacts | §3.8/§4/§5.2: квота в существующем Store, включая orphan/unsubmitted; lazy reclaim без удаления активных ASK/UNCERTAIN; без отдельного storage subsystem |
| 6. точные Core state transitions и повторный WRITE | §3.6/§3.7/§5.2: drift до `PUSH_STARTED` → STALE, после `PUSH_STARTED` любой неопределённый результат → UNCERTAIN; блокировка нового request при незакрытой попытке того же repo |
| 7. history hygiene scan как дополнительное свидетельство | §1/§2/§4/§5.3: скан не является доверенным enforcement Gateway; остаточный риск явно описан; история `qwen-fortis` не переписывается |

### Источник реализации v1 (source only)

- `integrations/github/contract.py`: закрытая операция `github.bootstrap_main`
  и strict params `{expectedMainSha, artifactSha256, repositoryId}`.
- `integrations/github/pilot.py`: `GitHubPilotConfig.bootstrap_main=False`,
  `FORTIS_GITHUB_BOOTSTRAP_MAIN` (`0`/`1`), требование
  `native_worktree + dynamic_repositories`.
- `workflow/runtime.py`: gate disabled не выдаёт grant/policy/marker; enabled
  добавляет hard-ASK операцию в broker/strong operations и capabilities.
- `extensions/owner_policy_engine_v2.py`, `owner_policy_r7_v2.py`: policy
  choices только `{DENY, ASK}`, editor отклоняет ALLOW; DENY сохраняется;
  source-owned `BootstrapMainAuthorityPredecessor`/reviewed upgrade сохраняет
  prior epochs/events/rules/legacy DENY и добавляет только bootstrap authority
  epoch (`OWNER_BOOTSTRAP_MAIN_V1` при `UNIFIED_V2`).
- `workflow/ingress.py`: `/v1/git/bootstrap-artifact` (gate check до чтения
  тела), capability marker, staging quota/reclaim wiring.
- `workflow/store.py`: существующий `Store.artifacts`, orphan-accounting,
  `artifact_lock`, квота 16/128 MiB, lazy reclaim TTL 24h, защита active/
  unresolved artifacts.
- `workflow/git_backend.py`: strict bundle validation (single main head,
  full history paths/bounds, fsck), porcelain parser с exact source SHA/
  destination/`*`, bundle validation полностью до durable `PUSH_STARTED`,
  post-marker failures только UNCERTAIN.
- `workflow/adapters.py` (`NativeGitHubAdapter`, поверх существующего
  `GitHubAdapter` receipt/transport boundary) и `incidents.py`
  (`IncidentCore.submit` optional submission guard/hook; pinned
  `fortis_approvals/core.py` остаётся byte-identical для release-storage
  gate): immutable `repositoryId`, staging/prepare/apply
  binding, repeat-write guard, durable `bootstrap_attempts` в существующей
  `github-receipts.sqlite`, two-channel readback, receipt, Core STALE/UNCERTAIN
  transitions.
- `workflow/worker.py`, `workflow/client.py`,
  `integrations/github/repo_client/client.py`: локальный packaging clean main,
  typed single-attempt helper без `IntentClient` auto-retry.
- `deploy/github_pilot_helpers.py`, `deploy/Manage-Integrations.ps1`:
  source-only protected config/release plumbing (`-EnableBootstrapMain`,
  `bootstrapMain`, env `FORTIS_GITHUB_BOOTSTRAP_MAIN=1`); Windows runtime не
  изменялся.
- Тесты: `tests/test_native_bootstrap_main.py` (unit/security/integration/
  regression на реальных локальных Git-фикстурах), дополнения
  `test_github_pilot_package.py`, `test_dynamic_github_release_source.py`.

## 1. Предварительная проверка истории `qwen-fortis`

Проверена вся достижимая история локального `/workspace/repo/Repos/qwen-fortis`
(read-only): оба ref — `main` и `task/qwen-stdio-production-integration-20261218`.
Найдено `7` достижимых коммитов, `106` blob-объектов, `0` unreachable objects
(`git fsck` exit 0). Значения секретов и совпадений в вывод не печатались.

| Категория проверки | Результат |
| --- | --- |
| GitHub token/PAT (`ghp_`, `github_pat_` и т.п.) | 0 совпадений |
| AWS access key (`AKIA`/`ASIA`) | 0 |
| Private key block (`BEGIN ... PRIVATE KEY`) | 0 |
| Slack token, Bearer/JWT, `https://user:pass@` | 0 |
| Generic secret assignments (`password/secret/api_key/... = "..."`) | 0 |
| Подозрительные имена/расширения (`.env`, `.pem`, `.key`, cookies, credentials, DB, logs, archives, `app.asar`) | 0 |
| Запрещённые каталоги (`upstream/`, `history/`, `releases/`, profiles, `node_modules`) | 0 |
| Commit metadata/messages на credential-паттерны | 0; author identity одна: `Qwen Fortis development <qwen-fortis@local.invalid>` |
| Binary blobs | 3 wheel-файла: `0.1.0`, `0.2.0`, `0.2.1`; внутри только ожидаемые `fortis_qwen_stdio` source + `.dist-info`; посторонних файлов нет |

Дополнительно owner-review требует не-секретное содержимое, уже являющееся
исходниками проекта: в базовой истории есть старые `windows/*.ps1` (deferred
CDP/Auto/Appearance source, затем перенесённые в task branch в
`experimental/cdp/`), `tests/frontend-runtime.cjs` и три версионных wheel в
`stdio/dist/`. Приватного upstream `app.asar`, `upstream/`, `history/`,
`releases/`, профилей/логов/cookies в истории нет.

**Единичная privacy-находка (значения не выводились):** в трёх исторических
путях встречается литеральный Windows profile path вида `C:\Users\<redacted>\...`
— в `README.md` базового коммита `314cea3`, `stdio/tests/test_bridge.py` task
branch и `experimental/cdp/docs/03-maintenance.md` (`cdp` из task branch).
Один различный profile-компонент, не placeholder. Это не credential, но
потенциально нежелательная персональная/локальная деталь. Так как публикация
сохраняет историю, удалить её без отдельного решения о переписывании истории
нельзя. Рекомендация: владелец отдельно решает до практической приёмки —
принять как есть либо выполнить отдельное reviewed history-rewrite действие;
текущая история не изменялась.

**Граница evidence:** локальный history scan — **дополнительное свидетельство
и pre-submission проверка, а не доверенный enforcement Gateway**. Gateway v1 не
сканирует содержимое истории и не гарантирует отсутствие credentials/иных
нежелательных данных; окончательная граница — owner WebAuthn approval точной
истории плюс локальный scan. Остаточный риск явно указан в §4.

## 2. Границы и не-цели v1

Входит:

- публикация существующей локальной истории `main` в **новый пустой приватный**
  GitHub-репозиторий владельца;
- точное сохранение commit/tree/blob объектов и SHA, включая merge-коммиты;
- создание только отсутствующего `refs/heads/main` с exact expected SHA;
- обязательное owner WebAuthn-одобрение exact request/preview;
- durable receipt, fail-closed `UNCERTAIN` без автоматического replay;
- конечная квота bootstrap staging artifacts в существующем artifact store.

Не входит (v1):

- создание GitHub-репозитория из Gateway (`create_repository` отсутствует;
  owner создаёт repo через GitHub UI; GitHub Administration scope не выдаётся);
- публичный bootstrap (v1 требует `private=true`; перевод в public — отдельное
  действие владельца после review);
- публикация любых других веток/тегов, обновление/удаление существующих refs,
  force-push, history rewrite, создание task worktree или PR;
- управление Windows-клонами, Docker/Guard или credentials вне существующего
  owner-controlled token storage Gateway;
- возврат legacy credentials, расширение GitHub token scopes или альтернативный
  direct-push workflow;
- встроенный полнотекстовый secret scanner в Gateway v1 (history hygiene audit —
  дополнительное локальное свидетельство, не доверенный enforcement; Gateway
  не печатает и не сохраняет содержимое файлов в preview/логах; см. §4 и §6);
- отдельный storage subsystem/БД/volume для bootstrap artifacts (используется
  существующий Store).

## 3. Проект контракта

### 3.1 Идентичность, config gate и policy

- Service: `github`; operation: `bootstrap_main`; target: точный repository slug
  `qwen-fortis` (owner задаётся конфигурацией Gateway `owner`, full name
  проверяется как `owner/repo`).
- **Default-disabled explicit config gate (принято для v1):**
  `GitHubPilotConfig` получает `bootstrap_main: bool = False`; env/config key
  `FORTIS_GITHUB_BOOTSTRAP_MAIN` ('0' default, '1' explicit opt-in) входит в
  `CONFIG_KEYS` и `config_from_environment`; требуется `native_worktree=true` и
  `dynamic_repositories=true`; частичная/некорректная конфигурация и unknown
  value → `GITHUB_BOOTSTRAP_MAIN_CONFIG_INVALID`. Значение задаётся только
  существующей owner-controlled конфигурацией/контроллером. Source controller
  support: `-EnableBootstrapMain` в `Manage-Integrations.ps1`, protected record
  field `bootstrapMain`, helper `admit` требует точный
  `FORTIS_GITHUB_BOOTSTRAP_MAIN=1`; активация требует отдельного owner release.
  Ручное изменение env действующего контейнера запрещено.
  Для уже установленного состояния с `ownerPolicyAuthorityUpgrade:
  OWNER_ALL_METHODS_V1` и paired Registry successor используется явный
  combined literal `ownerPolicyAuthorityUpgrade:
  OWNER_ALL_METHODS_BOOTSTRAP_MAIN_V1` (только с `UNIFIED_V2`), одновременно
  включающий all-methods и bootstrap authority opt-in; одиночные значения
  остаются без изменений.
- **Gate disabled (default):** операция не регистрируется в broker grant, не
  объявляется в capabilities, staging route отвечает
  `GITHUB_BOOTSTRAP_MAIN_DISABLED`, policy эффективно DENY; artifact не
  записывается.
- **Gate enabled:** только admitted Repo actor в dynamic repository profile;
  target — owner repo, прошедший live GitHub access/repo checks. Остальные
  actors/targets и publisher actor получают DENY.
- **Hard-ASK:** допустимые policy choices для `bootstrap_main` — только
  `{DENY, ASK}`; `ALLOW` запрещён во всех policy paths:
  - baseline policy после release/config gate = `ASK`;
  - `PolicyAdmission` / owner policy editor `choices` для
    `('github','bootstrap_main')` (actor-level и exact coordinates) не
    содержит `ALLOW`; owner может изменить только на `DENY` (или оставить
    `ASK`); попытка `desiredPolicy=ALLOW` отклоняется
    `GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED` в preview/apply (включая
    all-methods editor mode);
  - exact/legacy DENY сохраняется и привязан к verified repository identity:
    owner-created exact rule для case variant, historical slug после rename
    с тем же `repositoryId` и V1 legacy exact DENY ищутся по всем
    authoritative policy sources и сохранённым aliases; любая effective policy
    кроме ASK (включая exact DENY) → `OPERATION_DENIED` в staging и Core
    `submit_check`. Если exact DENY/non-ASK target не совпадает с известными
    aliases, он считается потенциально применимым к текущему repo (например,
    установлен до первого наблюдения ID, repo переименован или старый slug
    повторно использован другим repository ID): fail-closed
    `GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED` до явного owner
    review. Для v1 alias binding старого slug к другому `repositoryId` не
    считается достоверной привязкой самого owner-решения и не снимает этот
    запрет; поэтому неоднозначный exact DENY намеренно может временно
    блокировать bootstrap других репозиториев до owner review. conditional/
    inner policy
    (`NativeGitHubAdapter.inner_policy`) всегда возвращает ASK для admitted
    actor/op либо DENY и не может превратить ASK/ALLOW в обход hard-ASK —
    эффективная policy остаётся ASK/DENY;
  - `bootstrap_main` входит в `portal.strong_operations`: каждое исполнение
    требует свежего Owner Portal WebAuthn (strong proof); machine/AI не может
    approve/reject/вызвать owner routes.
- Repo client: отдельный `GitHubClient.bootstrap_main(...)` / helper
  пакетирования вызывает `_action_once` (single-attempt typed Gateway path) и
  **не** добавляется в автоматический `IntentClient` retry список. PENDING
  означает ожидание существующей ASK; `UNCERTAIN` никогда не повторяется
  автоматически. Новый requestId — только после readback и отдельного решения.

### 3.2 Capability marker

После отдельного owner-managed release Gateway и только при включённом config
gate в `/v1/workspace/capabilities` добавляется:

```json
"githubBootstrapMain": {
  "version": 1,
  "policy": "ASK",
  "approval": "WebAuthn",
  "configGate": "FORTIS_GITHUB_BOOTSTRAP_MAIN",
  "branch": "main",
  "privateRepositoryRequired": true,
  "remoteRefsRequired": "no-branches-or-tags",
  "atomicProtection": "main-create-only",
  "existingRefOverwrite": "FORBIDDEN",
  "bundleFormat": "git-bundle-v1",
  "automaticRetry": false
}
```

`githubMethodPolicies.bootstrap_main` отражает эффективную policy (`ASK` или
`DENY`, никогда `ALLOW`); `askGitHub` включает операцию только когда policy
ASK. Новый Repo client fail-closed, если marker отсутствует, gate выключен или
marker не совпадает; fallback на старый `push_commits`/прямой Git запрещён.
Старый Gateway операцию не знает и отвечает DENY.

### 3.3 Staging artifact: `POST /v1/git/bootstrap-artifact`

Новый закрытый native route (тот же TLS/machine auth, `upload_limiter`,
`git_slot`, body limit как у `/v1/git/artifact`). При выключенном gate → DENY
`GITHUB_BOOTSTRAP_MAIN_DISABLED` до чтения/storing bundle.

```json
{
  "repository": "qwen-fortis",
  "expectedMainSha": "314cea3c0614fee604ad5f1233f86c11ff7cd118",
  "bundle": "<base64 self-contained Git bundle>"
}
```

Exact fields; unknown/extra fields DENY. Gateway:

1. Аутентифицирует admitted Repo actor; проверяет repository access:
   `GET /repos/{owner}/{repo}` → immutable `id` (positive int < 2^63),
   `full_name`, `private=true`, `archived=false`, `disabled=false`,
   `default_branch="main"`. `repositoryId` включается в artifact metadata и
   staging binding; смена ID (удаление и повторное создание repo с тем же
   slug) делает artifact недействительным.
2. Проверяет отсутствие **branch и tag refs**: Git
   `ls-remote --heads --tags` должен вернуть пустой вывод, и REST
   `GET git/ref/heads/main` → 404. Любой branch или tag ref — DENY
   `GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY` / `GITHUB_BOOTSTRAP_REMOTE_TAG_PRESENT`.
   Никакой remote write не выполняется.
3. Проверяет exact `expectedMainSha` (40 lowercase hex) и bundle (см. §3.4).
4. Проверяет квоту bootstrap staging (§3.8) и при необходимости выполняет
   bounded lazy reclaim только допустимых orphan/terminal artifacts.
5. Записывает bundle bytes в существующий Gateway artifact store (`0600`,
   `O_NOFOLLOW`, `O_EXCL`) и metadata, связанный с actor/repository/
   repositoryId/expectedMainSha/artifact digest.
6. **Сериализация и interruption safety:** staging и Core admission
   `bootstrap_main` используют общий adapter lock, а Core `submit` выполняет
   guard/prepare/PENDING insert под той же SQLite write transaction. Quota,
   reclaim и запись artifact используют `Store.artifact_lock`, общий с
   task-push route. Lazy reclaim не может удалить artifact между проверкой
   отсутствия refs и созданием PENDING. Файл пишется до SQLite metadata:
   прерванная запись остаётся orphan-файлом, учитывается в квоте и
   освобождается только после TTL; совпавший digest может быть принят только
   после проверки SHA-256 и без обхода quota/protected references.
7. **Конечная квота/reclaim (принято для v1):** `16` bootstrap artifacts,
   `128 MiB`, TTL `24h`; учитываются metadata rows `kind=bootstrap_main` и
   orphan-файлы без metadata. Защищены artifacts, связанные с
   `PENDING/APPROVED/DISPATCHED/UNCERTAIN/CLOSED_UNCONFIRMED` и unresolved
   `PUSH_STARTED` (attempt journal), а также task-artifact rows; digest
   проверяется по **всем** Core requests с `params.artifactSha256` (включая
   обычные native Git операции), unknown state/malformed reference fail-closed,
   `CONFIRMED` attempt без exact receipt fail-closed. Protected digest
   применяется и к metadata-less orphan files: digest, на который ссылается
   любой request/attempt (включая terminal/partial/restored состояние),
   передаётся отдельным `protected_orphans`, считается в quota и не удаляется
   после TTL. Перед reclaim проверяются metadata/file consistency и SHA-256 +
   size для bootstrap metadata rows и metadata-less orphan files; для task
   artifact rows (которые bootstrap-reclaim не удаляет и которые не входят в
   bootstrap quota) под `artifact_lock` проверяются только cheap metadata/size
   invariants, а полный SHA-256 перепроверяется при фактическом использовании,
   чтобы не читать/хешировать неограниченный накопленный task-artifact volume
   под lock. Inconsistency или corruption fail-closed с сохранением evidence.
   Reclaim удаляет только unprotected orphan/terminal после TTL; отдельный
   storage subsystem/БД/volume не создаётся.

Ответ (200):

```json
{
  "artifactSha256": "<sha256 точного bundle>",
  "bundleBytes": 12345,
  "repository": "qwen-fortis",
  "repositoryId": 123456789,
  "branch": "main",
  "expectedMainSha": "314cea3...",
  "historyCommitCount": 3,
  "historyRootSha": "3a64c1f...",
  "paths": ["AGENTS.md", "..."],
  "sensitivePaths": [],
  "policy": "ASK",
  "approval": "WebAuthn"
}
```

`artifactSha256` — SHA-256 точных байтов Git bundle; это единственный digest
bundle в контракте и в approval binding. Повторная загрузка того же digest
идемпотентна только при точно совпадающих metadata (включая `repositoryId`,
`expectedMainSha`); конфликт/повтор под другим repo/ID/sha/operation запрещён.
Bootstrap artifact и task-push artifact взаимно не используются (`kind`
discriminator).

### 3.4 Bundle и history invariants

Проверяются в отдельном bare quarantine до сохранения и повторно перед push:

- `git bundle list-heads` — ровно одна строка
  `<expectedMainSha> refs/heads/main`; никаких других heads/tags;
- `git bundle verify` — self-contained, все prerequisite objects внутри;
- `git cat-file -t <expectedMainSha>` = `commit`; `git fsck --strict --full
  --no-reflogs`; все родительские коммиты достижимы и присутствуют;
- запрещены Git replace/grafts/недостающие объекты; проверка выполняется в
  изолированном runner без hooks/filters/helpers/submodule recursion;
- размер bundle ≤ `24 MiB` (existing `MAX_BUNDLE`); objects ≤ `100 000`,
  total object bytes ≤ `256 MiB` (existing limits); полная история коммитов ≤
  `1 000` (`MAX_BOOTSTRAP_COMMITS`); уникальных путей истории ≤ `1 000`
  (`MAX_BOOTSTRAP_PATHS`); canonical preview metadata ≤ `200 000` bytes;
- по **каждому** коммиту и его merge-родителям собираются paths; каждый путь
  проходит существующий `file_path`;
- вычисляются `historyCommits` (все SHA, newest → oldest), `historyRootSha`,
  `paths` (sorted), `sensitivePaths` (`.github/workflows/*`) и
  `historyRiskPaths` (credential-like path/extension names, только имена, без
  содержимого); содержимое файлов/секреты не попадают в metadata/логи;
- при превышении любого лимита или неоднозначности — DENY до owner ASK.

### 3.5 Action request и approval binding

```json
{
  "requestId": "<UUID>",
  "service": "github",
  "operation": "bootstrap_main",
  "target": "qwen-fortis",
  "params": {
    "expectedMainSha": "314cea3c0614fee604ad5f1233f86c11ff7cd118",
    "artifactSha256": "<sha256 точного bundle>",
    "repositoryId": 123456789
  },
  "expectedVersion": 0,
  "reason": "Bootstrap existing local main history into new private GitHub repo"
}
```

Exact params `{expectedMainSha, artifactSha256, repositoryId}`. `repositoryId`
должен совпадать с artifact metadata и текущим `GET /repos/{owner}/{repo}`;
удаление и повторное создание repo с тем же slug даёт новый ID и никогда не
принимается как прежний repo. Owner approval binding использует существующий
Core fingerprint:

```text
fingerprint = sha256(canonical({
  actor, request, policyVersion, preview
}))
```

`preview`, возвращаемый read-only `adapter.prepare` при submit/PENDING,
содержит:

```json
{
  "operation": "bootstrap_main",
  "repository": "qwen-fortis",
  "repositoryId": 123456789,
  "repositoryFullName": "AlexPastukhh/qwen-fortis",
  "repositoryPrivate": true,
  "defaultBranch": "main",
  "branch": "main",
  "expectedMainSha": "314cea3...",
  "remoteHeadSha": null,
  "remoteBranches": [],
  "remoteTags": [],
  "artifactSha256": "<bundle sha256>",
  "bundleBytes": 12345,
  "historyCommitCount": 3,
  "historyRootSha": "3a64c1f...",
  "historyCommits": ["314cea3...", "83fe6b0...", "3a64c1f..."],
  "paths": ["..."],
  "sensitivePaths": [],
  "historyRiskPaths": []
}
```

Owner WebAuthn подтверждает fingerprint, то есть exact repo (включая immutable
ID), `expectedMainSha`, exact bundle digest, полный commit list и
paths/metadata. Изменение repo (удаление/пересоздание с новым ID, visibility,
default branch, archived), появление branch/tag refs/main, исчезновение или
замена artifact, изменение bundle metadata до dispatch делают `prepare()`
другим → Core переводит APPROVED в `STALE` до `DISPATCHED`. Preview не содержит
содержимого файлов и секретов; history hygiene scan не входит в Gateway
enforcement.

### 3.6 Исполнение, состояния Core, CAS и readback

Точное соответствие state transitions действующему Core:

| Этап | Условие drift/ошибки | Состояние Core | Внешний push / receipt |
| --- | --- | --- | --- |
| submit / PENDING | repo/ID/branch/tag/bundle/artifact проверка fail | DENY/ошибка до ASK; PENDING не создаётся | нет / нет |
| owner approved → `Core.execute` pre-dispatch re-prepare | `prepare()` вернул другой snapshot или Denied/Stale | `STALE` до `DISPATCHED` | нет / нет |
| после Core `DISPATCHED`, `adapter.apply` pre-effect revalidate (до `PUSH_STARTED`) | artifact/bundle/repoId/private/refs drift → `Stale` | `STALE` (Core ловит `Stale`) | нет / нет |
| `PUSH_STARTED` durable marker → внешний push начат | timeout, transport loss, exit non-0, `[up to date]`, отсутствие creation proof, lease/receive-pack reject, readback mismatch/ошибка, crash | `UNCERTAIN` (`REMOTE_OUTCOME_UNCONFIRMED`); при обрыве процесса до завершения — `DISPATCHED` | максимум 1 попытка / receipt только при подтверждении |
| confirmed new-branch creation + two readbacks + durable receipt | все проверки точны | `EXECUTED` только через exact receipt | 1 / сохранён |

`Core.execute` для approved ASK:

1. Повторно проверяет fingerprint, hard-ASK policy, expiry, active actor.
2. Вызывает `adapter.prepare(request)`; любое отличие snapshot → `STALE` до
   `DISPATCHED`, remote effect не начинается.
3. Атомарно ставит Core state `DISPATCHED` (durable before effect).
4. `adapter.apply` для `bootstrap_main`:
   - проверяет prior receipt (idempotent same requestId; повторно не исполняет);
   - читает immutable artifact bytes из Gateway store, проверяет SHA-256 и
     binding `repositoryId`/`expectedMainSha`/artifact digest;
   - заново проверяет repo info: immutable `repositoryId`, `full_name`,
     `private=true`, `archived=false`, `disabled=false`, `default_branch=main`;
   - заново проверяет отсутствие branch **и tag** refs (`ls-remote --heads
     --tags` пуст и REST `git/ref/heads/main` = 404);
   - **полностью завершает bundle validation в quarantine до marker:**
     single-head `expectedMainSha refs/heads/main`, `bundle verify`, import,
     commit/fsck, object/commit/path/history/metadata bounds и path
     projection. Любое расхождение/ошибка этих pre-marker проверок (artifact/
     repoId/refs/bundle) классифицируются как `Stale` (не `Uncertain`), чтобы
     Core перевёл состояние в `STALE` до внешнего push;
   - только после успешной bundle validation, fresh ref checks и последней
     live-проверки repo ID/visibility/private/default branch непосредственно
     перед marker (минимальный интервал; внешние GET/ls-remote не атомарны с
     SQLite/push) одной SQLite-транзакцией в существующей
     `github-receipts.sqlite` пишет durable `bootstrap_attempts` row
     `PUSH_STARTED` с `requestId`, repository, repositoryId,
     expectedMainSha, artifactSha256, timestamp (без bytes и секретов), при
     этом writer под тем же lock проверяет blocking Core/attempt по
     repositoryId (кроме текущего requestId). Это граница необратимости:
     после неё никакой исход не может быть `STALE`/`EXECUTED` без
     подтверждённого создания и receipt. Если сам marker-write/commit
     завершился неоднозначно (exception до подтверждённого commit, потерянный
     ACK, неизвестно, записана ли row), Gateway **не** делает push и не
     возвращает `STALE`: Core получает `UNCERTAIN`
     (`REMOTE_OUTCOME_UNCONFIRMED`), receipt не создаётся, а unresolved
     request (по repositoryId) и/или durable row продолжают блокировать
     повторный WRITE; никакого journal reset/delete нет;
   - затем выполняет push **только** `expectedMainSha:refs/heads/main` на
     фиксированный HTTPS origin `https://github.com/<owner>/<repo>.git` с
     `--no-follow-tags`, `--porcelain`, explicit refspec и CAS
     `--force-with-lease=refs/heads/main:` (ожидается отсутствие ref).
     Обычный `--force`, update/delete других refs, tags, URL/refspec из
     запроса запрещены;
   - **не считает exit 0 доказательством создания:** parser `git push
     --porcelain` проверяет ровно одну status-строку с exact source
     `expectedMainSha` (Git печатает SHA, а не `refs/heads/main`), exact
     destination `refs/heads/main` и structured new-branch flag `*`; только
     служебные `To ...`/`Done` строки допустимы, локализованный summary не
     является доказательством. Если remote main с exact `expectedMainSha` уже
     существовал в момент discovery, Git может вернуть exit 0 с `[up to date]`;
     флаг `=`/up-to-date, отсутствие status, `[rejected]`, несколько
     обновлений или любой иной результат после `PUSH_STARTED` → `UNCERTAIN`,
     receipt не сохраняется, ref не перезаписывается;
   - после подтверждённого создания читает remote двумя независимыми
     каналами: Git `ls-remote --heads --tags` и GitHub REST:
     `GET repo` (тот же immutable repositoryId/full_name/private/default
     branch) + `GET git/ref/heads/main` exact SHA. Для receipt
     `ls-remote --heads --tags` должен содержать ровно
     `refs/heads/main = expectedMainSha` и **не содержать tags**; оба канала
     должны дать exact expected SHA. Mismatch/ошибка/неполнота/лишний
     branch/tag/изменение repositoryId → `UNCERTAIN`;
   - только после подтверждённого new-branch creation + двух успешных readback
     одной SQLite-транзакцией сохраняет durable receipt и обновляет attempt
     journal `CONFIRMED`; возвращает result с `requestId`, `operation`,
     `repository`, `repositoryId`, `branch="main"`, `sha=expectedMainSha`,
     `artifactSha256`, `remoteHeadSha=expectedMainSha`,
     `historyCommitCount`, `historyRootSha`.

**Границы атомарности:** атомарная защита относится только к созданию
`refs/heads/main` (precheck + Git receive-pack/create semantics + creation
status + post-readback). Проверки отсутствия других branch/tag refs,
repository visibility/private, repository ID и default branch, выполняемые до
и после push, **неатомарны** по отношению к push. Конкурентные внешние
owner-операции (создание других branch/tag, смена visibility/archived/default
branch, удаление и пересоздание repo) могут произойти в любом окне между
проверками; post-readback может обнаружить расхождение и дать `UNCERTAIN`, но
не может предотвратить уже созданный `main`. Полная защита от конкурентных
внешних owner-операций **не заявляется**; при обнаружении расхождения owner
разбирает состояние read-only.

Коллизия/гонка `refs/heads/main`:

- существующий main или любой branch/tag до submit/в precheck → DENY/STALE,
  owner ASK не создаётся либо approval становится STALE; push не выполняется;
- main создан между одобрением и fresh pre-push check → `STALE`, push не
  выполняется;
- main с exact `expectedMainSha` создан конкурентно после pre-push check, но до
  Git discovery → возможен exit 0 `[up to date]` без создания; creation proof
  отсутствует → receipt не сохраняется, state `UNCERTAIN`, no overwrite, no
  automatic retry;
- main создан конкурентно во время push → receive-pack/CAS отклоняет создание;
  существующий ref не перезаписывается; state `UNCERTAIN`, no receipt;
- concurrent внешняя операция меняет repositoryId/visibility/другой ref/tag во
  время/после push → post-readback mismatch/extra refs → `UNCERTAIN`, receipt
  не сохраняется.

**Исключение повторного WRITE при незакрытой предыдущей попытке:** blocking
привязан к verified immutable GitHub `repositoryId`, а не к строке target.
Перед проверкой Gateway разрешает live `GET /repos/{owner}/{repo}` (immutable
`id`, canonical `full_name`) и сверяет его с `params.repositoryId`; затем
проверяет Core requests по `json_extract(payload,'$.params.repositoryId')` и
adapter `bootstrap_attempts` по `repository_id`. Поэтому case variant,
alias/renamed slug и даже другой `artifactSha256` не обходят блокировку:
новый submit отклоняется `GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED` до создания
новой ASK/артефакта. Та же проверка repositoryId выполняется в staging (до
и под `bootstrap_lock`), в Core admission (`submit_check` внутри write
transaction) и в транзакции записи `PUSH_STARTED` (исключая только сам
текущий requestId). Exact-target или V1 legacy exact DENY применяется и к
verified canonical slug, даже если caller использовал другое написание/alias;
DENY остаётся DENY и не обходится новым credential/requestId. Если exact
DENY/legacy DENY target не совпал с известными aliases, он не игнорируется:
fail-closed `GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED` требует
явного owner review (owner устраняет неоднозначность через штатный policy
review/обновление exact DENY, без ручного SQLite edit). Наличие alias binding
старого slug к другому `repositoryId` не считается достоверной привязкой
owner-решения; в v1 это намеренно может временно блокировать bootstrap других
репозиториев до owner review (ограничение доступности, а не ошибка).
Завершённые/отклонённые `STALE`/`REJECTED`/`EXPIRED` не блокируют новый
request после свежего readback (refs пусты) и новой WebAuthn ASK.
`CLOSED_UNCONFIRMED` не является доказательством неисполнения и не даёт
права на автоматический replay; старый UUID и receipt не переписываются.
Если остаётся unresolved `bootstrap_attempts` (`PUSH_STARTED` без
`CONFIRMED`) или Core request в `PENDING`/`APPROVED`/`DISPATCHED`/`UNCERTAIN`/
`CLOSED_UNCONFIRMED`, новый bootstrap для того же verified repo
**остаётся заблокированным** `GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED` даже после
административного `CLOSED_UNCONFIRMED`; штатного reset/обхода attempt journal
в v1 нет. После `EXECUTED` remote main уже существует — новый bootstrap
отклоняется preflight-ом.

### 3.7 Durable receipt и `UNCERTAIN`

Receipt schema (защищённый Gateway-side SQLite, UID 10001, `0600`):

```json
{
  "requestId": "<UUID>",
  "operation": "bootstrap_main",
  "repository": "qwen-fortis",
  "repositoryId": 123456789,
  "branch": "main",
  "sha": "314cea3c0614fee604ad5f1233f86c11ff7cd118",
  "artifactSha256": "<bundle sha256>",
  "remoteHeadSha": "314cea3c0614fee604ad5f1233f86c11ff7cd118",
  "creationConfirmed": true,
  "historyCommitCount": 3,
  "historyRootSha": "3a64c1f..."
}
```

- `confirm(requestId, result)` требует точного совпадения requestId-bound
  receipt, включая repositoryId/expectedMainSha/artifactSha/creationConfirmed;
  `result(requestId)`/`reconcile(requestId)` может вернуть EXECUTED только из
  сохранённого receipt (lost ACK после записи receipt безопасно
  восстанавливается readback-ом Gateway, без повторного push).
- Durable `bootstrap_attempts` хранит фазу (`PUSH_STARTED`/`CONFIRMED`),
  repositoryId, expectedMainSha, artifactSha, timestamp в существующем
  GitHub receipt SQLite (новая таблица, без нового файла/БД/volume). Она
  является diagnostic evidence, но **не** заменяет receipt и не доказывает
  атрибуцию эффекта.
- Неоднозначный commit/ACK записи durable marker (`_start_bootstrap_attempt`
  или callback до подтверждённого возврата) → fail-closed `UNCERTAIN`, без
  push; даже если row не обнаруживается после сбоя, Core request state
  `UNCERTAIN` с `params.repositoryId` блокирует новый bootstrap по identity.
  Никогда не классифицируется как ложный `STALE`; при наличии row она
  остаётся `PUSH_STARTED` и сохраняется как evidence.
- После `PUSH_STARTED` любой неопределённый/неуспешный/неподтверждённый
  результат (timeout, transport loss, exit non-0, `[up to date]`, отсутствие
  creation proof, lease/receive-pack conflict, readback mismatch/ошибка,
  лишний tag/branch, смена repoId/visibility) → `UNCERTAIN` с
  `REMOTE_OUTCOME_UNCONFIRMED`; если процесс оборвался до завершения — Core
  остаётся `DISPATCHED`. Автоматический повтор, replay claim, повтор push или
  новая ASK не создаются. `reconcile` без точного receipt не становится
  EXECUTED.
- Owner/инспектор может read-only проверить `get_branch('qwen-fortis','main')`,
  remote branches/tags и repositoryId. Если main отсутствует или указывает на
  другой SHA — STOP/разбор; если main точной равен expected SHA, это
  подтверждает goal-state, но не подменяет receipt исходного requestId и не
  доказывает, что ветка создана этим запросом. При существующем main новый
  bootstrap запрещён; при unresolved `PUSH_STARTED` attempt повторный WRITE
  остаётся заблокированным независимо от owner closure (v1 reset отсутствует).
  Новый WRITE иначе возможен только после явного owner review, свежих
  предусловий (refs пусты) и нового requestId.
- Ошибки до `PUSH_STARTED` (artifact/repoId/bundle/branch-tag refs/precheck) →
  `STALE` без push; ошибки/неопределённость после `PUSH_STARTED` → только
  `UNCERTAIN`. Raw Git stderr/секреты не логируются; только bounded
  phase/code diagnostics.

### 3.8 Квота bootstrap staging artifacts (существующий Store)

Отдельный storage subsystem/БД/volume не создаётся. Используется существующий
`Store.artifacts` (SQLite metadata + protected files) с `kind=bootstrap_main` и
bounded metadata `repositoryId`/`expectedMainSha`/`stagedAtUtc`.

- Квота учитывает **все** bootstrap artifacts, включая orphan/unsubmitted
  (staged, но ни разу не использованные в request): максимум `16` artifacts и
  `128 MiB` суммарных bytes (принятые для v1 константы; лимиты
  bundle/objects/commits/paths/preview из §3.4 остаются без изменения).
- Повторная idempotent загрузка того же digest/metadata не увеличивает счётчик;
  конфликт metadata/key — DENY.
- При превышении квоты staging возвращает
  `GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED` до записи нового файла/metadata,
  если bounded lazy reclaim не освободил место.
- **Lazy reclaim** выполняется в существующей Store SQLite-транзакции на пути
  staging/quota check, без нового daemon/volume/БД. Автоматически допустимо
  удалять только артефакты, не связанные ни с одним request в состояниях
  `PENDING`/`APPROVED`/`DISPATCHED`/`UNCERTAIN` и ни с одним unresolved
  `bootstrap_attempts` (`PUSH_STARTED` без terminal receipt) и `CLOSED_UNCONFIRMED` с unresolved
  attempt, и только после TTL (`24h`, принято для v1) для
  orphan/unsubmitted или request в
  `REJECTED`/`EXPIRED`/`STALE`/`EXECUTED`/`CANCELLED_BEFORE_DISPATCH`/`REVOKED`
  (receipt сохраняет digest/result, byte bundle после terminal TTL может быть
  reclaimable). **Metadata-less orphan с digest в protected set** (active
  ASK/unresolved request/attempt) также защищён: он учитывается в quota/bytes
  и **никогда** не удаляется после TTL; protected-множество применяется не
  только к metadata rows, но и к orphan files. Артефакты активных
  ASK/UNCERTAIN/CLOSED_UNCONFIRMED и всех unresolved attempts **никогда** не
  удаляются автоматически; receipt/attempt journal/история запросов
  сохраняются.
- **Metadata/file consistency fail-closed:** перед любым reclaim Store
  проверяет каждый metadata row (bootstrap и task) и каждый metadata-less
  orphan: file существует, размер в пределах `MAX_BUNDLE`, content SHA-256
  совпадает с digest-именем, а для bootstrap row — с `bundleBytes`/
  `artifactSha256` metadata. Отсутствующий/повреждённый file, несовпадающий
  digest/metadata или corrupt metadata JSON → `Denied` (`WORKFLOW_ARTIFACT_INVALID`/
  `GITHUB_BOOTSTRAP_ARTIFACT_CHANGED`) до каких-либо DELETE/unlink; rows,
  files и evidence сохраняются для ручного разбора. Crash между file и
  SQLite metadata оставляет валидный orphan, который считается в quota и
  освобождается только по TTL (или сохраняется навсегда, если protected).
  Проверка ссылок на digest выполняется через существующую Core request DB
  (read-only query) и attempt journal; owner/manual cleanup не обязателен, но
  возможен отдельно. Тесты покрывают count/bytes quota, orphan/unsubmitted,
  protected metadata-less orphan, metadata/file inconsistency, idempotency,
  protection active ASK/UNCERTAIN, crash interruption и lazy reclaim.

### 3.9 Предлагаемые error/diagnostic codes

`GITHUB_BOOTSTRAP_MAIN_DISABLED`, `GITHUB_BOOTSTRAP_MAIN_CONFIG_INVALID`,
`GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY`, `GITHUB_BOOTSTRAP_REMOTE_TAG_PRESENT`,
`GITHUB_BOOTSTRAP_REPO_NOT_PRIVATE`, `GITHUB_BOOTSTRAP_DEFAULT_BRANCH_INVALID`,
`GITHUB_BOOTSTRAP_REPOSITORY_ID_MISMATCH`,
`GITHUB_BOOTSTRAP_ARTIFACT_REQUIRED`,
`GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH`,
`GITHUB_BOOTSTRAP_ARTIFACT_CHANGED`,
`GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED`,
`GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED`,
`GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED`,
`GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED`,
`GITHUB_BOOTSTRAP_BUNDLE_INVALID`, `GITHUB_BOOTSTRAP_BUNDLE_REF_INVALID`,
`GITHUB_BOOTSTRAP_SHA_MISMATCH`, `GITHUB_BOOTSTRAP_HISTORY_LIMIT`,
`GITHUB_BOOTSTRAP_BRANCH_NOT_CREATED_UNCONFIRMED`,
`GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED`,
`GITHUB_BOOTSTRAP_READBACK_UNCONFIRMED`. Diagnostics phases: `config`, `prepare`,
`revalidate`, `precheck`, `push`, `readback`, `receipt`; только фиксированные
строки, без raw exception/stderr/bundle content. Дополнительно
`OPERATION_DENIED` для effective policy DENY (canonical/exact/legacy) и
`WORKFLOW_ARTIFACT_INVALID` для metadata/file inconsistency.

### 3.10 Persisted policy-authority transition (bootstrap-disabled → enabled)

Включение `FORTIS_GITHUB_BOOTSTRAP_MAIN=1` на существующем
`UnifiedPolicyCore` добавляет одну baseline/choice координату
`('github','bootstrap_main')` (`{DENY,ASK}`), поле `github.bootstrap_main=true`
и write-grant в `trusted_scope_binding`. Источник (`owner_policy_r7_v2.py`,
`BootstrapMainAuthorityPredecessor`) реконструирует **exact** предыдущий
authority digest, удаляя только эти source-defined bootstrap элементы; никакой
caller/DB не поставляет historical scope/baseline. `install_policy_authority`
принимает predecessor через `reviewed_bootstrap_predecessor`/
`reviewed_upgrade_from`, проверяет полный replay prior authority/events/rules
и пишет одну monotone epoch row в `owner_local_policy_v2_authority_epochs`.
История `owner_local_policy_v2_events`/rules, V1 legacy DENY, previous epochs,
revision и остальные grants не переписываются/не сбрасываются; active
`PENDING`/`APPROVED`/`DISPATCHED` останавливают переход fail-closed.
`ownerPolicyAuthorityUpgrade: OWNER_BOOTSTRAP_MAIN_V1` — обязательный явный
owner-reviewed opt-in для миграции persisted authority: при
`allow_bootstrap_main_policy_upgrade=False` (или отсутствии этого release
значения) включение bootstrap gate на существующем state падает fail-closed и
не меняет authority/events; source-derived predecessor передаётся только при
явном флаге. Для live-состояния `OWNER_ALL_METHODS_V1` с paired Registry
successor, где startup одновременно требует `allow_all_method_policy_upgrade`,
используется единый явный combined literal `ownerPolicyAuthorityUpgrade:
OWNER_ALL_METHODS_BOOTSTRAP_MAIN_V1` (только с `UNIFIED_V2`): он включает оба
флага одновременно, сохраняет `allow_label_policy_upgrade=False`, all-methods
successor guard и hard-ASK ceiling, а миграция проходит через существующий
`BootstrapMainAuthorityPredecessor(all_methods=True)` и
`RegistryAuthorityPredecessor` с сохранением predecessor digest/epochs/
witness/grants/history. Одиночные `OWNER_LABELS_V1`, `OWNER_ALL_METHODS_V1`,
`OWNER_BOOTSTRAP_MAIN_V1` и default-disabled поведение не изменяются.

Тот же predecessor встроен в reviewed registry successor
composition: `RegistryAuthorityPredecessor` комбинирует снятие bootstrap с
Registry/functional predecessor variants (historical functional epochs не
получают bootstrap baseline/scope), а `ReviewedRegistrySuccessor.install` /
`_restore_incumbent_history`, `CompositeUnifiedCore.install_reviewed`,
`reviewed_additive_authority` и `ReviewedEnrollmentAddition.validate`
восстанавливают historical enrollment epochs/witness без bootstrap и добавляют
bootstrap в successor epoch. Это работает для schema v1/v2/v3
`ReviewedHistoryEvidence`, `latestPin=true` и `frozenHandoff`, сохраняя
protected witnesses, owner decisions/events, grants, historical epochs и
digest verification. Disabled rollout того же source на старом state не
меняет authority/events; rollback disabled после enabled-migration падает
fail-closed (no silent authority reset). Source tests проверяют isolated state
copies, restart/epoch preservation, combined functional/bootstrap migration,
historical enrollment edge + latestPin/frozenHandoff profile, explicit false
flag failure и контроллерную совместимость; реальная live authority migration
остаётся отдельным owner-managed release по UC-GW-005.

### 3.11 Owner-only read-only разбор unresolved `PUSH_STARTED`

Процедура владельца — [GITHUB-BOOTSTRAP-MAIN-OWNER-READBACK.md](GITHUB-BOOTSTRAP-MAIN-OWNER-READBACK.md).
Она использует существующие Owner Portal/UC-GW-009, read-only `details`
(включая безопасную проекцию `bootstrapAttempt`), typed GitHub READ и
state-readback helpers. Разбор и closure не редактируют SQLite, не удаляют
`bootstrap_attempts`, не создают receipt и не разблокируют повторный WRITE.
Проверенная owner closure выполняется реальным authenticated session+CSRF
route `POST /v1/owner/incidents/close/simple` (`CLOSED_UNCONFIRMED`), а не
тестовой правкой state; release/restore сохраняет `bootstrap_attempts`, receipt
table и protected artifacts.

## 4. Модель угроз

| Угроза | Механизм защиты | Остаточный риск / STOP |
| --- | --- | --- |
| AI/другой actor публикует не тот repo или публичный repo | Admitted actor only; default-disabled config gate; dynamic token scope; exact full_name/immutable repositoryId/private/archived/disabled/default_branch checks; hard ASK/WebAuthn | Нет token scope → DENY; owner всё равно создаёт repo UI |
| Удаление/пересоздание repo с тем же slug | `repositoryId` в staging binding, action params, preview fingerprint, всех rechecks, двух readback и receipt; новый ID → STALE до push или UNCERTAIN после push | Внешняя реконфигурация после receipt — owner territory; воспроизведение старого ID невозможно |
| ALLOW-обход hard-ASK / включение операции по умолчанию | `FORTIS_GITHUB_BOOTSTRAP_MAIN` default disabled; при enabled policy choices `{DENY, ASK}`, owner policy editor и PolicyAdmission отвергают ALLOW; legacy/inner/conditional paths не дают ALLOW; DENY сохраняется; `strong_operations` требует WebAuthn | Owner на скомпрометированном устройстве — вне scope; DENY никогда не обходится новым credential |
| Подмена commit/bundle после approval | Core fingerprint над request+preview; preview binds repositoryId/artifactSha256/expectedMainSha/full commit list; artifact immutable & 0600; fresh digest/bundle validation | Любой drift до dispatch → STALE; после PUSH_STARTED → UNCERTAIN |
| Перезапись существующего main/ref или force-push | Preflight требует пустые branch и tag refs; only explicit `refs/heads/main`; CAS lease expecting absent; no plain force/tags/delete; recheck before push; creation proof + post readback | Конкурент между precheck и push → reject/UNCERTAIN, no overwrite |
| `[up to date]` при существующем main с exact expected SHA | Push exit 0 не считается успехом; требуется strict `--porcelain` new-branch creation proof; иначе после PUSH_STARTED → UNCERTAIN, receipt не сохраняется; regression fixture | Конкурент same-SHA создания → UNCERTAIN, no auto retry; owner readback |
| Конкурентное создание main/других refs | Fresh pre-push check; атомарная защита только создания `main`; Git lease/create semantics; post readback branches+tags | Проверки остальных branch/tag, visibility и repo identity неатомарны; внешние owner-операции во время/после push могут изменить состояние; полная защита не заявляется, mismatch → UNCERTAIN/owner review |
| Malicious/extra bundle objects или refs | Self-contained bundle, single list-head `expectedMainSha refs/heads/main`, commit type/fsck, complete ancestry, no replace/grafts, bounds, path validation | Большая/необычная история → fail closed выше лимитов |
| Утечка secrets/нежелательных данных из полной истории | Локальный full-history audit как **дополнительное** свидетельство; preview только digests/path names (никаких contents); logs only fixed codes; artifact protected 0600; owner видит `historyRiskPaths` и решает | Gateway v1 не сканирует содержимое и не является доверенным enforcement; scanner может пропустить; owner WebAuthn approving exact history — последняя граница; secrets требуют отдельного history rewrite решения; история `qwen-fortis` не переписывается |
| Утечка token/credential helper | Gateway-held token only; private temp Git config; no token in Repo/args/logs; fixed HTTPS origin; no legacy helper/connector; token scopes не расширяются | Компрометация Gateway host/volume — вне scope, существующая модель |
| Approval подменён/повторён/owner session без WebAuthn | Hard-ASK + `strong_operations`; WebAuthn binds exact requestId+fingerprint; policy/auth/expiry recheck; no AI owner route; PENDING cannot execute | Owner approving on compromised device — вне scope |
| Дубликат/повтор одного UUID или повторный WRITE при незакрытой попытке | Core requestId uniqueness/payload fingerprint; adapter prior receipt; attempt journal; DISPATCHED before effect; blocking по verified immutable `repositoryId` (case/alias/rename/different digest) при PENDING/APPROVED/DISPATCHED/UNCERTAIN/CLOSED_UNCONFIRMED или unresolved `PUSH_STARTED`; unreliable marker commit → `UNCERTAIN` без push | Crash до receipt → DISPATCHED/UNCERTAIN; no replay; owner read-only runbook/closure; attempt journal не сбрасывается |
| Partial/lost response после push | Durable receipt written only after creation proof + two-channel readback; core reconcile reads receipt only; no receipt → no EXECUTED claim | Нельзя доказать авторство эффекта без receipt; owner read-only readback/разбор |
| Смена repo visibility/default branch/archived/ID после approval | Preview includes immutable repo state; Core re-prepare equality; fresh pre-push repo check; post-push repo check; drift → STALE/UNCERTAIN | Изменение после receipt не отменяет созданный ref; неатомарность внешних owner-операций признаётся |
| Exact DENY неоднозначно связан с repository ID (rename или reuse старого slug другим ID) | Известные aliases применяют DENY напрямую; несопоставленный exact non-ASK target fail-closed `GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED` до owner review; alias binding к другому ID не считается доказательством | Намеренное ограничение доступности v1: неоднозначный exact DENY может временно блокировать bootstrap других репозиториев до owner review |
| Orphan/unsubmitted artifacts / DoS | Квота 16 artifacts / 128 MiB в существующем Store; idempotent same digest; bounded lazy reclaim только unprotected orphan/terminal после TTL; защита active ASK/UNCERTAIN/unresolved attempts, всех requests с artifactSha256 и protected metadata-less orphans (включая ordinary native Git evidence); metadata/file inconsistency fail-closed с сохранением evidence; task artifacts не удаляются и не хешируются полностью под lock | Quota full при только защищённых артефактах → DENY до owner/manual review; metadata-less orphan без ссылок/с валидным digest может быть reclaimable после TTL |
| Sensitive workflow files в истории | Python path projection flags `.github/workflows/*` in `sensitivePaths`; owner ASK sees paths; bundle still exact | Owner должен вручную review workflow history до approve; локальный scan дополнительный |

## 5. Критерии приёмки

**Граница evidence:** source-критерии ниже покрыты локальными unit/security/
integration/regression тестами задачи; PR CI exact-head, owner merge, отдельный
Gateway release и live acceptance ещё не выполнялись. Чекбоксы не отмечают
live/CI/release как пройденные.

### 5.1 Contract/security (offline + CI)

- [ ] Default gate disabled: при отсутствии `FORTIS_GITHUB_BOOTSTRAP_MAIN=1`
  операция DENY, staging route DENY `GITHUB_BOOTSTRAP_MAIN_DISABLED`, artifact не
  создаётся, broker grant отсутствует, capability marker отсутствует; старый
  Gateway также DENY/no marker.
- [ ] Gate enabled only через owner-controlled config (`GitHubPilotConfig` +
  `CONFIG_KEYS` + `config_from_environment` + controller-generated env); partial/
  invalid values fail closed; требует `native_worktree` + `dynamicRepositories`.
- [ ] Gate enabled → hard-ASK: admissible choices только `{DENY, ASK}` для
  actor/exact coordinates; ALLOW отклоняется/невозможен во всех policy paths,
  включая owner policy editor (preview/apply error
  `GITHUB_BOOTSTRAP_OWNER_POLICY_ALLOW_DENIED`), legacy exact DENY сохраняется,
  conditional/inner policy не превращает ASK в ALLOW; machine actor не может
  approve; `portal.strong_operations` содержит операцию; требуется свежий
  WebAuthn.
- [ ] Exact schema: params только `{expectedMainSha, artifactSha256,
  repositoryId}`; `repositoryId` positive int <2^63; target exact repo; лишние
  поля/wildcard/URL/refspec/ref/branch/force параметры DENY.
- [ ] Non-dynamic/single-repo/foreign actor/foreign repo/non-private/archived/
  disabled/default branch ≠ main/access 403 → DENY до PENDING.
- [ ] Preview fingerprint связывает exact repo, immutable `repositoryId`,
  expectedMainSha, artifactSha256, commits, rootSha, paths, remote branch/tag
  absence; изменение любого поля до execute → STALE no push.
- [ ] Staging route: malformed/extra refs/wrong ref/wrong SHA/non-commit tip/
  missing object/corrupt bundle/limits/base64 → DENY; artifact metadata/key
  binding prevents reuse for another repo/repositoryId/SHA/operation.
- [ ] Push URL фиксированный; token отсутствует в Repo/аргументах/логах;
  hooks/filters/credential helpers/submodules отключены; raw stderr не
  возвращается; token scopes не расширяются.

### 5.2 Functional, race, repository identity, quota и recovery tests

- [ ] Fixture с существующей историей (root + несколько commits + merge +
  binary/executable/deletion): успешный bootstrap в пустой private repo;
  remote `main` SHA exact expected; все commits/родители сохранены; затем
  обычные `workspace.fetch`/task/PR работают.
- [ ] Existing `refs/heads/main` или **любой другой branch/tag ref** → DENY/
  STALE, remote не изменён.
- [ ] **Regression fixture same-SHA race:** main с exact expected SHA создан
  конкурентно после pre-push check, так что `git push --porcelain
  --force-with-lease=refs/heads/main:` завершается exit 0 `[up to date]`;
  receipt/EXECUTED отсутствуют, state UNCERTAIN, existing ref не перезаписан,
  второго push/retry нет.
- [ ] Concurrent создание main во время push → receive-pack/CAS reject, remote
  ref не перезаписан, state UNCERTAIN, no automatic retry/replay.
- [ ] **Repository delete/recreate same slug:** новый immutable `repositoryId`
  на этапе action prepare/apply после approval → STALE до push, no write;
  изменение ID во время/после push или в readback → UNCERTAIN, receipt не
  сохраняется, старый artifact/receipt/preview не принимаются для нового ID.
- [ ] Lost response после сохранённого receipt → `result/reconcile` возвращает
  EXECUTED из exact receipt (repositoryId/creationConfirmed) без второго push.
- [ ] Timeout/crash после `PUSH_STARTED` до receipt → durable `PUSH_STARTED`
  evidence, Core remains DISPATCHED/UNCERTAIN; reconcile без receipt не
  становится EXECUTED; ни одного автоматического повторного push (push=1).
- [ ] Drift до `PUSH_STARTED` (artifact/repoId/refs/bundle) → Core STALE, push
  не вызывался; после `PUSH_STARTED` любой неуспех/неопределённость → Core
  UNCERTAIN, никогда STALE/EXECUTED без подтверждения.
- [ ] Повтор того же requestId не исполняет второй push; новый requestId при
  уже существующем main запрещён; новый `bootstrap_main` для того же verified
  `repositoryId` (включая case/alias/rename и другой artifact digest) при
  PENDING/APPROVED/DISPATCHED/UNCERTAIN/CLOSED_UNCONFIRMED или unresolved
  `PUSH_STARTED` → `GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED`; незавершённый/ambiguous
  marker commit → `UNCERTAIN` без push/receipt; после STALE/REJECTED/EXPIRED +
  fresh empty refs — новый request возможен; `CLOSED_UNCONFIRMED` не даёт
  автоматического replay; owner closure тестируется реальным Owner Portal route,
  attempt journal/receipts/protected artifacts сохраняются через release/restore.
- [ ] Ambiguous exact DENY (установлен до первого наблюдения ID, rename,
  либо старый slug повторно использован другим `repositoryId`) не обходится
  наблюдаемым alias binding к другому ID: staging и Core fail-closed
  `GITHUB_BOOTSTRAP_DENY_IDENTITY_OWNER_REVIEW_REQUIRED`, requests/events/push
  отсутствуют; неоднозначный DENY намеренно может временно блокировать
  bootstrap других репозиториев до owner review (v1 availability limitation).
- [ ] **Quota fixture:** orphan/unsubmitted artifacts учитываются в count/bytes
  quota; idempotent same digest не расходует квоту; превышение → DENY
  `GITHUB_BOOTSTRAP_ARTIFACT_QUOTA_EXCEEDED`; lazy reclaim удаляет только
  unprotected orphan/terminal после TTL; artifacts, связанные с
  PENDING/APPROVED/DISPATCHED/UNCERTAIN/CLOSED_UNCONFIRMED, unresolved
  `PUSH_STARTED`, ordinary native Git request с `params.artifactSha256`, и
  protected metadata-less orphans (включая terminal/restored reference)
  не удаляются; unknown state/malformed reference/`CONFIRMED` без receipt
  fail-closed; metadata/file inconsistency fail-closed с сохранением evidence;
  crash file→SQLite и TTL quota пути проверены; task artifact rows не входят в
  bootstrap quota и не удаляются bootstrap-reclaim; отдельный storage
  subsystem/volume/БД не создаётся.
- [ ] Readback mismatch/один канал недоступен/лишний tag/смена repoId → UNCERTAIN,
  no receipt.
- [ ] Negative tests для bundle limits, object/path/history limits, missing
  artifact, digest mismatch, remote drift, stale approval, non-atomic external
  owner operations (создание другого branch/tag/visibility после проверки)
  → отсутствие ложного EXECUTED, explicit UNCERTAIN/STALE.

### 5.3 History hygiene / qwen-fortis acceptance

- [ ] Локальный full-history scan exact публикуемых refs — дополнительное
  свидетельство, не Gateway enforcement; отчёт содержит только
  counts/paths/categories, без значений секретов; новые findings → STOP/owner
  review. Gateway v1 не сканирует содержимое.
- [ ] Текущий скан: 7 commits, 0 high-confidence credential findings, 0
  forbidden paths/extensions, 0 unreachable objects; 3 expected wheels; три
  места с literal `C:\Users\<redacted>` требуют отдельного owner decision до
  публикации (принять или отдельный history rewrite; история не меняется
  автоматически; операция историю не переписывает).
- [ ] Owner создаёт пустой private `AlexPastukhh/qwen-fortis`; фиксирует
  immutable repositoryId; выдаёт Gateway существующий/minimum necessary token
  access без расширения scopes и без legacy credentials; owner проверяет, что
  local primary `/workspace/repo/Repos/qwen-fortis` clean на
  `main=314cea3...` и origin canonical (origin добавляется после проверки repo
  через Gateway).
- [ ] AI packages bundle, uploads artifact, submits ASK; owner approves exact
  preview (repositoryId/expectedMainSha/artifactSha256/history metadata) через
  WebAuthn; Gateway создаёт `refs/heads/main` только при подтверждённом new
  branch creation и two-channel readback; durable receipt включает
  repositoryId/creationConfirmed. Task branch `be21c7d...` публикуется потом
  обычным `push_commits`/PR, не этой операцией.
- [ ] No merge/Windows runtime changes by operation; Windows installation и
  merge остаются отдельными owner actions.

### 5.4 Release/CI gate

- [ ] Source PR по UC-GW-003 с contract, config gate, policy hard-ASK,
  tests, docs/UC, source-manifest pins; exact-head Source CI success; owner UI
  merge.
- [ ] Owner-controlled config/release support для `FORTIS_GITHUB_BOOTSTRAP_MAIN`
  добавлен в source без изменения действующего Windows runtime до отдельного
  release/apply; default '0'; частичная конфигурация fail closed.
- [ ] Отдельный owner Gateway release по UC-GW-005 (Checked image, Apply,
  Backup, Promote, live capabilities/capability marker); source merge сам не
  активирует операцию; owner policy editor live readback подтверждает запрет
  ALLOW и сохранение DENY.
- [ ] Live acceptance только после release; old Gateway remains DENY/no marker.

## 6. Минимальный план реализации

Оценка объёма: одна ограниченная source-задача в `fortis-approvals`; новые
внешние сервисы/credentials/UI не требуются.

**Статус плана:** пункты 1–7 выполнены в source и локальных тестах задачи;
пункт 8 (PR/CI/owner merge, отдельный owner Gateway release и live
acceptance) не выполнялся и остаётся отдельной owner-controlled работой.

1. **Contract, config gate and policy**
   - `fortis_approvals/integrations/github/contract.py`: closed operation
     `("github","bootstrap_main")`; strict validator
     `{expectedMainSha, artifactSha256, repositoryId}` и result/error shape.
   - `fortis_approvals/integrations/github/pilot.py`: `CONFIG_KEYS` +
     `GitHubPilotConfig.bootstrap_main: bool=False` + `config_from_environment`
     `FORTIS_GITHUB_BOOTSTRAP_MAIN` ('0' default/'1' explicit); validation
     требует native_worktree + dynamic_repositories; partial config fail closed.
   - `deploy/Manage-Integrations.ps1` (source-only future): existing public-env
     generation/protected release plumbing для explicit bootstrap gate; не
     менять действующий Windows runtime в рамках design/инициализирующих PR.
   - `workflow/runtime.py`: при gate disabled — DENY/no grant/no marker; при
     enabled — hard ASK (`choices` `{DENY,ASK}`), `portal.strong_operations`,
     capability marker, broker operation; не давать ALLOW через inner_policy.
   - Owner policy engine/editor (`extensions/owner_policy_engine_v2.py` /
     editor): при регистрации `bootstrap_main` choices не содержат ALLOW;
     preview/apply отклоняют ALLOW; legacy DENY сохраняется; tests across
     actor-level, exact target, legacy and conditional paths.
   - `workflow/ingress.py`: `/v1/git/bootstrap-artifact` в `NATIVE_PATHS`,
     body limit/upload limiter/git slot; gate check; capabilities marker and
     method policy.
   - `workflow/intents.py`: не добавлять `bootstrap_main` в auto-retry
     `GITHUB_COMMANDS`; single-attempt action, PENDING/UNCERTAIN manual only.
2. **Repository identity and staging/quota**
   - `integrations/github/gateway/adapter.py`: repo info validation reads
     immutable `id`; preview/staging/action/rechecks/receipt bind repositoryId.
   - `workflow/store.py`: existing artifact store `kind=bootstrap_main` metadata
     (`repositoryId`, `expectedMainSha`, staged time); finite quota 16/128 MiB;
     bounded lazy reclaim in same SQLite transaction using Core request/attempt
     references; preserve active ASK/UNCERTAIN/unresolved attempts; no new
     storage subsystem/DB/volume.
3. **Local packaging/upload**
   - `workflow/worker.py`: `bootstrap_package(repo, expected_main_sha, ident,
     reason)` — `_open` canonical primary/origin, clean `main`, exact HEAD,
     `git bundle create ... refs/heads/main`, immutable local package journal,
     24 MiB limit; no history edits.
   - `workflow/ingress.py`/client staging upload; artifact digest/id binding;
     reject cross-operation reuse.
4. **Backend validation/push**
   - `workflow/git_backend.py`: `validate_bootstrap` (bundle integrity, bounds,
     path projection) + `push_bootstrap` (remote branch **and tag** refs empty;
     fixed URL; explicit refspec main only; CAS lease expecting absent;
     strict `--porcelain` new-branch creation proof; post readback heads/tags;
     bounded diagnostic phases; no token in Repo/logs). Do not treat exit 0 or
     `[up to date]` as creation.
5. **Adapter/Core receipt, state and repeat-write guard**
   - `workflow/adapters.py` / GitHub adapter: `prepare` exact preview with
     repositoryId/remote refs; `apply` pre-effect checks raise Stale before
     `PUSH_STARTED`; durable `bootstrap_attempts` `PUSH_STARTED`; after
     `PUSH_STARTED` map failures/ambiguity to UNCERTAIN; confirmed creation +
     two readbacks + repoId/ref checks; durable `receipts` + `CONFIRMED`.
   - Core admission guard (Core/trusted policy composition): reject new
     `bootstrap_main` for same repo if prior same-coordinate request is
     PENDING/APPROVED/DISPATCHED/UNCERTAIN or unresolved attempt; deterministic
     error; no automatic replay on UNCERTAIN/CLOSED_UNCONFIRMED.
   - Tests exact Core states: pre-effect drift STALE before push; after
     PUSH_STARTED any uncertainty UNCERTAIN; lost receipt recover only with
     exact receipt.
   - `GITHUB_ADAPTER` bounded error diagnostics phases/codes; `details/reconcile`
     read-only receipt behavior; no raw stderr/bundle content.
6. **Repo client and tests**
   - `integrations/github/repo_client/client.py`: typed `bootstrap_main` +
     package/upload helper; require capability marker and config gate; pass
     repositoryId/artifactSha; single attempt; no auto retry; explicit errors if
     local HEAD/origin/config gate missing.
   - New `fortis_approvals/tests/test_native_bootstrap_main.py` with real Git
     fixture (empty private remote, multi-commit/merge/binary history) covering
     §5.1–§5.2 incl. same-SHA `[up to date]` race, repo delete/recreate same
     slug, quota/orphan/active artifact protections, branch+tag refs, non-atomic
     external owner operations, config gate/owner policy editor ALLOW denial and
     DENY preservation, Core state transitions and unresolved repeat-write guard,
     lost ACK/receipt recovery, crash/UNCERTAIN.
   - Extend `test_native_workflow.py`/`FakeAPI` for empty repo/private/id/race/
     readback failure; contract tests for capability marker/default gate;
     static tests for no legacy helper/direct push/token leak; no regression in
     existing `push_commits`/task workflows; source manifests/CI.
7. **Docs/UC**
   - `docs/use-cases/integrations.md` (UC-GW-003 new operation/contract),
     `docs/use-cases/delivery.md` UC-CONT-002/027 pointer for existing-history
     bootstrap, `docs/NATIVE-WORKTREE-GATEWAY-2026-11-06.md` policy table/
     capability/atomicity limits, `integrations/github/README.md` bundle/
     receipt/quota/config gate, `GATEWAY-AGENT-GUIDE.md` call sequence,
     `CREDENTIAL-ROTATION.md` existing minimum token permissions (no scope
     expansion); no new UI unless separate owner review.
8. **Release and future qwen-fortis acceptance**
   - Source PR/CI → owner merge → separate owner Gateway Check/Apply/Backup/
     Promote per UC-GW-005 + live capability/config gate/hard-ASK live readback.
   - Owner creates empty private repo/fixes repositoryId/grants existing minimal
     token; local origin setup; history scan repeat as supplemental evidence;
     AI package/upload/submit ASK; owner WebAuthn approve; exact main
     `314cea3...` push/creation proof/two-channel readback/receipt; then normal
     task push/PR.
   - Windows runtime не меняется этой операцией; merge/Windows update остаются
     отдельными owner actions. История `qwen-fortis` не переписывается.

## 7. Статус согласования и оставшиеся owner actions

**Владельцем принято и реализовано в source:** Gateway-only bootstrap
существующей истории; обязательный WebAuthn при ASK; только пустой private
repository; точное сохранение SHA; отдельный owner release; лимиты v1 (24 MiB
bundle, 100k objects, 256 MiB object bytes, 1000 commits, 1000 paths, 200k
preview). Для v1 также приняты и реализованы:

1. env key/config field `FORTIS_GITHUB_BOOTSTRAP_MAIN` /
   `GitHubPilotConfig.bootstrap_main=False` (default-disabled) и требование
   `dynamicRepositories + native_worktree`; source controller field
   `bootstrapMain` / `-EnableBootstrapMain`.
2. Квота staging artifacts `16` artifacts / `128 MiB` и TTL lazy reclaim
   `24h` без автоудаления active ASK/UNCERTAIN/CLOSED_UNCONFIRMED/unresolved.
3. Hard-ASK через `PolicyAdmission` choices `{DENY, ASK}`, owner policy editor
   и `NativeGitHubAdapter.inner_policy`; ALLOW отклоняется/недостижим, DENY
   сохраняется.

**Ещё требуется отдельно от source:** (a) решение владельца по литеральным
`C:\Users\<redacted>` в истории `qwen-fortis` — принять в публикацию или
отдельно одобрить history rewrite (операция историю не переписывает);
(b) PR/CI/owner merge, отдельный Gateway release по UC-GW-005; (c) owner
создаёт пустой private repo, подтверждает immutable `repositoryId` и доступ
существующего минимального token без расширения scopes; (d) live acceptance
по §5.3. Для действующего `UnifiedPolicyCore`/reviewed Registry successor
owner-policy authority в source подготовлен и проверен штатный
owner-reviewed transition (§3.10, `BootstrapMainAuthorityPredecessor`/
`OWNER_BOOTSTRAP_MAIN_V1`; для existing `OWNER_ALL_METHODS_V1` + paired
Registry successor — combined `OWNER_ALL_METHODS_BOOTSTRAP_MAIN_V1`),
сохраняющий protected witnesses/epochs/events/decisions/rules/legacy DENY/other
grants и требующий явного `allow_bootstrap_main_policy_upgrade=True` для
миграции; отдельный live owner-managed release с этим переходом не выполнялся.
Не считать source-тесты, merge или его отсутствие live acceptance.
