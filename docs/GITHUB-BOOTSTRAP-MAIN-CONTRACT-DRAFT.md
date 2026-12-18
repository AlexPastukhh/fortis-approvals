# `github.bootstrap_main` — проект контракта, модель угроз, приёмка и минимальный план

**Статус:** design draft / proposal only. Действующий Gateway, канонический
`fortis-approvals/main`, Windows runtime и `qwen-fortis` не изменялись.
Операция в исходниках не реализована и не активирована; публикация не
выполнялась.

**Назначение:** отдельное инфраструктурное улучшение Fortis для первичного
подключения существующего локального Git-репозитория к GitHub с сохранением
полной истории и точных SHA коммитов. Будущий практический сценарий приёмки —
`qwen-fortis`: приватный `AlexPastukhh/qwen-fortis`, публикация локального
`main` до `314cea3c0614fee604ad5f1233f86c11ff7cd118` и последующая обычная
публикация task branch `be21c7dcb972941d5296476032f87a0a25caa063`.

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

## 2. Границы и не-цели v1

Входит:

- публикация существующей локальной истории `main` в **новый пустой приватный**
  GitHub-репозиторий владельца;
- точное сохранение commit/tree/blob объектов и SHA, включая merge-коммиты;
- создание только отсутствующего `refs/heads/main` с exact expected SHA;
- обязательное owner WebAuthn-одобрение exact request/preview;
- durable receipt и fail-closed `UNCERTAIN` без автоматического replay.

Не входит (v1):

- создание GitHub-репозитория из Gateway (`create_repository` отсутствует;
  owner создаёт repo через GitHub UI; GitHub Administration scope не выдаётся);
- публичный bootstrap (v1 требует `private=true`; перевод в public — отдельное
  действие владельца после review);
- публикация любых других веток/тегов, обновление/удаление существующих refs,
  force-push, history rewrite, создание task worktree или PR;
- управление Windows-клонами, Docker/Guard или credentials вне существующего
  owner-controlled token storage Gateway;
- встроенный полнотекстовый secret scanner в Gateway v1 (history hygiene audit —
  обязательная локальная pre-submission проверка; Gateway не печатает и не
  сохраняет содержимое файлов в preview/логах; см. §4 и §6).

## 3. Проект контракта

### 3.1 Идентичность и policy

- Service: `github`; operation: `bootstrap_main`; target: точный repository slug
  `qwen-fortis` (owner задаётся конфигурацией Gateway `owner`, full name
  проверяется как `owner/repo`).
- Доступность: native dynamic-repository profile (`dynamicRepositories=true`)
  после отдельного owner-managed Gateway release; старый Gateway операцию не
  знает и отвечает DENY. Операция не является ALLOW ни для одного actor/target;
  единственная допустимая policy — **ASK** для admitted Repo actor и exact
  owner repository.
- **Hard-ASK:** `bootstrap_main` входит в `portal.strong_operations` и не может
  быть переведён в ALLOW owner policy editor/общим method-policy механизмом.
  Каждое исполнение требует свежего Owner Portal WebAuthn (strong proof);
  machine/AI не может approve/reject/вызвать owner routes.
- Repo client: отдельный `GitHubClient.bootstrap_main(...)` / helper
  пакетирования вызывает `_action_once` (single-attempt typed Gateway path) и
  **не** добавляется в автоматический `IntentClient` retry список. PENDING
  означает ожидание существующей ASK; `UNCERTAIN` никогда не повторяется
  автоматически. Новый requestId — только после readback и отдельного решения.

### 3.2 Capability marker

После отдельного release Gateway в `/v1/workspace/capabilities` добавляется:

```json
"githubBootstrapMain": {
  "version": 1,
  "policy": "ASK",
  "approval": "WebAuthn",
  "branch": "main",
  "privateRepositoryRequired": true,
  "remoteBranchHeadsRequired": 0,
  "existingRefOverwrite": "FORBIDDEN",
  "bundleFormat": "git-bundle-v1",
  "automaticRetry": false
}
```

`githubMethodPolicies.bootstrap_main = "ASK"` и `askGitHub` включает
`bootstrap_main`. Новый Repo client fail-closed, если marker отсутствует или
не совпадает; fallback на старый `push_commits`/прямой Git запрещён.

### 3.3 Staging artifact: `POST /v1/git/bootstrap-artifact`

Новый закрытый native route (тот же TLS/machine auth, `upload_limiter`,
`git_slot`, body limit как у `/v1/git/artifact`):

```json
{
  "repository": "qwen-fortis",
  "expectedMainSha": "314cea3c0614fee604ad5f1233f86c11ff7cd118",
  "bundle": "<base64 self-contained Git bundle>"
}
```

Exact fields; unknown/extra fields DENY. Gateway:

1. Аутентифицирует admitted Repo actor; проверяет repository access:
   `GET /repos/{owner}/{repo}` → `full_name`, `private=true`, `archived=false`,
   `disabled=false`, `default_branch="main"`.
2. Проверяет, что remote `refs/heads` пуст (`ls-remote --heads` и REST
   `git/ref/heads/main` → 404); любой существующий head — DENY
   `GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY`. Никакой remote write не выполняется.
3. Проверяет exact `expectedMainSha` (40 lowercase hex) и bundle (см. §3.4).
4. Записывает bundle bytes в защищённый Gateway artifact store (`0600`,
   `O_NOFOLLOW`, `O_EXCL`) и metadata, связанный с actor/repository/sha/digest.

Ответ (200):

```json
{
  "artifactSha256": "<sha256 точного bundle>",
  "bundleBytes": 12345,
  "repository": "qwen-fortis",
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
идемпотентна только при точно совпадающих metadata; конфликт/повтор под другим
repo/sha/operation запрещён. Bootstrap artifact и task-push artifact взаимно
не используются (`kind` discriminator).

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
  `1 000` (`MAX_BOOTSTRAP_COMMITS` — предлагаемый начальный предел v1);
- по **каждому** коммиту и его merge-родителям собираются paths; каждый путь
  проходит существующий `file_path`; уникальных путей ≤ `1 000`
  (`MAX_BOOTSTRAP_PATHS`); canonical preview metadata ≤ `200 000` bytes;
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
    "artifactSha256": "<sha256 точного bundle>"
  },
  "expectedVersion": 0,
  "reason": "Bootstrap existing local main history into new private GitHub repo"
}
```

Exact params `{expectedMainSha, artifactSha256}`. Owner approval binding
использует существующий Core fingerprint:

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
  "repositoryFullName": "AlexPastukhh/qwen-fortis",
  "repositoryPrivate": true,
  "defaultBranch": "main",
  "branch": "main",
  "expectedMainSha": "314cea3...",
  "remoteHeadSha": null,
  "remoteHeads": [],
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

Owner WebAuthn подтверждает fingerprint, то есть exact repo, `expectedMainSha`,
exact bundle digest, полный commit list и paths/metadata. Изменение repo
(visibility/default branch/archived), появление remote heads/main, исчезновение
или замена artifact, изменение bundle metadata до dispatch делают
`prepare()` другим → Core переводит APPROVED в `STALE` до `DISPATCHED`.
Preview не содержит содержимого файлов и секретов.

### 3.6 Исполнение, CAS и readback

`Core.execute` для approved ASK:

1. Повторно проверяет fingerprint, policy, expiry, active actor, hard-ASK.
2. Вызывает `adapter.prepare(request)`; любое отличие snapshot → `STALE`,
   remote effect не начинается.
3. Атомарно ставит Core state `DISPATCHED` (durable before effect).
4. `adapter.apply` для `bootstrap_main`:
   - проверяет prior receipt (idempotent same requestId; повторно не исполняет);
   - читает immutable artifact bytes из Gateway store, проверяет SHA-256;
   - заново проверяет repo info/private/default branch и пустоту
     `refs/heads` (fresh pre-push check);
   - пишет durable attempt journal (`bootstrap_attempts`: `PUSH_STARTED`,
     repo/sha/artifact digest, без bytes/секретов);
   - выполняет bundle validation в quarantine и push **только**
     `expectedMainSha:refs/heads/main` на фиксированный HTTPS origin
     `https://github.com/<owner>/<repo>.git` с `--no-follow-tags`,
     `--porcelain`, explicit refspec и CAS
     `--force-with-lease=refs/heads/main:` (ожидается отсутствие ref).
     Обычный `--force`, update/delete других refs, tags, URL/refspec из
     запроса запрещены;
   - после push читает remote refs двумя независимыми каналами: Git
     `ls-remote --heads` и GitHub REST `GET git/ref/heads/main`; оба должны
     дать exact `expectedMainSha`, а `ls-remote --heads` — ровно `{main:
     expectedMainSha}`. Mismatch/ошибка/неполнота → `UNCERTAIN`;
   - только после обеих успешных readback-проверок одной SQLite-транзакцией
     сохраняет durable receipt в защищённом receipt store и обновляет attempt
     journal `CONFIRMED`; возвращает result с `requestId`, `operation`,
     `repository`, `branch="main"`, `sha=expectedMainSha`, `artifactSha256`,
     `remoteHeadSha=expectedMainSha`, `historyCommitCount`, `historyRootSha`.

Коллизия `refs/heads/main`:
- существующий main/head до submit или до approval → DENY/STALE, owner ASK не
  создаётся либо approval становится STALE; push не выполняется;
- main создан между одобрением и fresh pre-push check → `STALE`, push не
  выполняется;
- main создан конкурентно во время push → CAS lease отклоняет push; никакая
  существующая ref не перезаписывается; результат — `UNCERTAIN`, не EXECUTED.

### 3.7 Durable receipt и `UNCERTAIN`

Receipt schema (защищённый Gateway-side SQLite, UID 10001, `0600`):

```json
{
  "requestId": "<UUID>",
  "operation": "bootstrap_main",
  "repository": "qwen-fortis",
  "branch": "main",
  "sha": "314cea3c0614fee604ad5f1233f86c11ff7cd118",
  "artifactSha256": "<bundle sha256>",
  "remoteHeadSha": "314cea3c0614fee604ad5f1233f86c11ff7cd118",
  "historyCommitCount": 3,
  "historyRootSha": "3a64c1f..."
}
```

- `confirm(requestId, result)` требует точного совпадения requestId-bound
  receipt; `result(requestId)`/`reconcile(requestId)` может вернуть EXECUTED
  только из сохранённого receipt (lost ACK после записи receipt безопасно
  восстанавливается readback-ом Gateway, без повторного push).
- Durable `bootstrap_attempts` хранит фазу (`PUSH_STARTED`/`CONFIRMED`) и
  digests. Она является diagnostic evidence, но **не** заменяет receipt и не
  доказывает атрибуцию эффекта.
- Если процесс/соединение потеряно после `DISPATCHED`/push и receipt не
  сохранён: Core state остаётся `DISPATCHED` или становится `UNCERTAIN` с
  `REMOTE_OUTCOME_UNCONFIRMED`; `reconcile` без точного receipt остаётся
  неопределённым/не EXECUTED. Автоматический повтор, replay claim, повтор push
  или новая ASK не создаются. Owner/инспектор может read-only проверить
  `get_branch('qwen-fortis','main')` и remote heads; если main отсутствует или
  указывает на другой SHA — STOP/разбор; если main точно равен expected SHA,
  это подтверждает goal-state, но не подменяет receipt исходного requestId.
  Новый WRITE допускается только после явного owner review и свежих
  предусловий (main всё ещё отсутствует) с новым requestId; при существующем
  main новый bootstrap запрещён.
- Ошибки на этапе до push (artifact/repo/bundle/precheck) — DENY/STALE без
  `PUSH_STARTED`; ошибки после начала push, timeout, lease conflict, transport
  loss, неполный readback или несогласованные два readback — `UNCERTAIN`.
  Raw Git stderr/секреты не логируются; только bounded phase/code diagnostics.

### 3.8 Предлагаемые error/diagnostic codes

`GITHUB_BOOTSTRAP_REMOTE_NOT_EMPTY`, `GITHUB_BOOTSTRAP_REPO_NOT_PRIVATE`,
`GITHUB_BOOTSTRAP_DEFAULT_BRANCH_INVALID`, `GITHUB_BOOTSTRAP_ARTIFACT_REQUIRED`,
`GITHUB_BOOTSTRAP_ARTIFACT_BINDING_MISMATCH`, `GITHUB_BOOTSTRAP_ARTIFACT_CHANGED`,
`GITHUB_BOOTSTRAP_BUNDLE_INVALID`, `GITHUB_BOOTSTRAP_BUNDLE_REF_INVALID`,
`GITHUB_BOOTSTRAP_SHA_MISMATCH`, `GITHUB_BOOTSTRAP_HISTORY_LIMIT`,
`GITHUB_BOOTSTRAP_PUSH_STARTED_UNCONFIRMED`,
`GITHUB_BOOTSTRAP_READBACK_UNCONFIRMED`. Diagnostics phases: `prepare`,
`revalidate`, `precheck`, `push`, `readback`, `receipt`; только фиксированные
строки, без raw exception/stderr/bundle content.

## 4. Модель угроз

| Угроза | Механизм защиты | Остаточный риск / STOP |
| --- | --- | --- |
| AI/другой actor публикует не тот repo или публичный repo | Admitted actor only; dynamic token scope; exact full_name/private/archived/disabled/default_branch check; hard ASK/WebAuthn; preview includes repo identity | Нет token scope → DENY; owner всё равно создаёт repo UI |
| Подмена commit/bundle после approval | Core fingerprint над request+preview; preview binds artifactSha256/expectedMainSha/full commit list; artifact immutable & 0600; fresh artifact digest check; fresh bundle validation | Любой drift → STALE до dispatch |
| Перезапись существующего main/ref или force-push | Preflight требует пустые heads; only explicit `refs/heads/main`; `--force-with-lease=refs/heads/main:` (absent); no force/tags/delete; recheck before push; post readback exact | Конкурент между precheck и push → CAS reject, UNCERTAIN, no overwrite |
| Конкурентное создание main другим writer | Fresh pre-push check + CAS lease + post readback both channels | Race во время push → UNCERTAIN; no automatic retry; manual readback |
| Malicious/extra bundle objects или refs | Self-contained bundle, single list-head `expectedMainSha refs/heads/main`, commit type/fsck, complete ancestry, no replace/grafts, bounds, path validation | Большая/необычная история → fail closed выше лимитов |
| Утечка secrets из полной истории | Обязательный локальный full-history audit до submit; preview только digests/path names (никаких contents); logs only fixed codes; artifact protected 0600; owner видит `historyRiskPaths` и решает | Gateway v1 не сканирует содержимое; owner WebAuthn approving exact history — последняя граница; найденные secrets требуют отдельного history rewrite решения |
| Утечка token/credential helper | Gateway-held token only; private temp Git config; no token in Repo/args/logs; fixed HTTPS origin; no legacy helper/connector | Компрометация Gateway host/volume — вне scope, существующая модель |
| Approval подменён/повторён/owner session без WebAuthn | Hard ASK + `strong_operations`; WebAuthn binds exact requestId+fingerprint; policy/auth/expiry recheck; no AI owner route; PENDING cannot execute | Owner approving on compromised device — вне scope |
| Дубликат/повтор одного UUID | Core requestId uniqueness/payload fingerprint; adapter prior receipt; attempt journal; DISPATCHED before effect; no auto retry | Process crash после push до receipt → UNKNOWN/DISPATCHED; no replay |
| Partial/lost response после push | Durable receipt written only after two-channel readback; core reconcile reads receipt only; no receipt → no EXECUTED claim | Нельзя доказать авторство эффекта без receipt; owner read-only readback/разбор |
| Смена repo visibility/default branch/archived после approval | Preview includes repo state; Core re-prepare equality; fresh pre-push repo check; drift → STALE | Изменение после push не отменяет уже созданный ref; owner отдельно управляет repo settings |
| Неограниченный artifact/DoS | Body limit 24 MiB bundle, upload limiter, git slot, object/commit/path bounds, quarantine timeouts/limits | Превышение → DENY; no partial push |
| Sensitive workflow files в истории | Python path projection flags `.github/workflows/*` in `sensitivePaths`; owner ASK sees paths; bundle still exact | Owner должен вручную review workflow history до approve |

## 5. Критерии приёмки

### 5.1 Contract/security (offline + CI)

- [ ] `bootstrap_main` отсутствует в старом Gateway capabilities; новый Gateway
  после отдельного release отдаёт marker v1 и `githubMethodPolicies.bootstrap_main=ASK`.
- [ ] Policy всегда ASK/hard-ASK: попытка owner policy перевести в ALLOW
  отклоняется/невозможна; machine actor не может approve; `portal.strong_operations`
  содержит операцию; требуется свежий WebAuthn.
- [ ] Exact schema: params только `{expectedMainSha, artifactSha256}`; target
  exact repo; лишние поля/wildcard/URL/refspec/ref/branch/force параметры DENY.
- [ ] Non-dynamic/single-repo/foreign actor/foreign repo/non-private/archived/
  disabled/default branch ≠ main/access 403 → DENY до PENDING.
- [ ] Preview fingerprint связывает exact repo, expectedMainSha, artifactSha256,
  commits, rootSha, paths; изменение любого поля до execute → STALE no push.
- [ ] Staging route: malformed/extra refs/wrong ref/wrong SHA/non-commit tip/
  missing object/corrupt bundle/limits/base64 → DENY; artifact metadata/key
  binding prevents reuse for another repo/SHA/operation.
- [ ] Push URL фиксированный; token отсутствует в Repo/аргументах/логах;
  hooks/filters/credential helpers/submodules отключены; raw stderr не
  возвращается.

### 5.2 Functional and race/recovery tests

- [ ] Fixture с существующей историей (root + несколько commits + merge +
  binary/executable/deletion): успешный bootstrap в пустой private repo;
  remote `main` SHA exact expected; все commits/родители сохранены; затем
  обычные `workspace.fetch`/task/PR работают.
- [ ] Existing `refs/heads/main` или любой другой head → DENY/STALE, remote
  не изменён.
- [ ] Main создан между authorization/approval и revalidation → STALE, нет push.
- [ ] Конкурентное создание main во время push → CAS reject, remote ref не
  перезаписан, state UNCERTAIN, no automatic retry/replay.
- [ ] Lost response после сохранённого receipt → `result/reconcile` возвращает
  EXECUTED из exact receipt без второго push.
- [ ] Timeout/crash после push до receipt → durable `PUSH_STARTED` evidence,
  Core remains DISPATCHED/UNCERTAIN; reconcile без receipt не становится
  EXECUTED; ни одного автоматического повторного push (счётчик push=1).
- [ ] Повтор того же requestId не исполняет второй push; новый requestId при
  уже существующем main запрещён; readback mismatch/один канал недоступен →
  UNCERTAIN, no receipt.
- [ ] Negative tests для bundle limits, object/path/history limits, missing
  artifact, digest mismatch, remote drift, concurrent ref race, stale approval.

### 5.3 History hygiene / qwen-fortis acceptance

- [ ] Перед практическим bootstrap `qwen-fortis` повторяется full-history scan
  exact публикуемых refs; отчёт содержит только counts/paths/categories, без
  значений секретов; новые findings → STOP/owner review.
- [ ] Текущий скан: 7 commits, 0 high-confidence credential findings, 0
  forbidden paths/extensions, 0 unreachable objects; 3 expected wheels; три
  места с literal `C:\Users\<redacted>` требуют отдельного owner decision до
  публикации (принять или отдельный history rewrite; история не меняется
  автоматически).
- [ ] Owner создаёт пустой private `AlexPastukhh/qwen-fortis`, выдаёт Gateway
  token minimum permissions; owner проверяет, что local primary
  `/workspace/repo/Repos/qwen-fortis` clean на `main=314cea3...` и origin
  canonical (origin добавляется после проверки repo через Gateway).
- [ ] AI packages bundle, uploads artifact, submits ASK; owner approves exact
  preview через WebAuthn; Gateway pushes exact `314cea3...` only; two-channel
  readback; durable receipt; owner/CI readback. Task branch `be21c7d...`
  публикуется потом обычным `push_commits`/PR, не этой операцией.
- [ ] No merge/Windows runtime changes by operation; Windows installation и
  merge остаются отдельными owner actions.

### 5.4 Release/CI gate

- [ ] Source PR по UC-GW-003 с contract, policy, tests, docs/UC,
  source-manifest pins; exact-head Source CI success; owner UI merge.
- [ ] Отдельный owner Gateway release по UC-GW-005 (Checked image, Apply,
  Backup, Promote, live capabilities/capability marker); source merge сам не
  активирует операцию.
- [ ] Live acceptance только после release; old Gateway remains DENY/no marker.

## 6. Минимальный план реализации

Оценка объёма: одна ограниченная source-задача в `fortis-approvals`; новые
внешние сервисы/credentials/UI не требуются.

1. **Contract and policy**
   - `fortis_approvals/integrations/github/contract.py`: добавить
     `("github","bootstrap_main")` в closed action catalog; strict validator
     `{expectedMainSha, artifactSha256}` и result/error shape.
   - `workflow/runtime.py`: добавить операцию в native dynamic writes/policy
     **hard ASK**, `portal.strong_operations`; запретить policy ALLOW
     relaxation для неё; capabilities marker.
   - `workflow/ingress.py`: добавить `POST /v1/git/bootstrap-artifact` в
     `NATIVE_PATHS`, `_body` limit, upload limiter/git slot; capabilities
     marker and method policy.
   - `workflow/intents.py`: не добавлять `bootstrap_main` в auto-retry
     `GITHUB_COMMANDS`; клиентский action — single-attempt; PENDING/UNCERTAIN
     обрабатываются только owner/manual readback.
2. **Local packaging/upload**
   - `workflow/worker.py`: `bootstrap_package(repo, expected_main_sha, ident,
     reason)` — `_open` canonical primary/origin, clean `main`, exact HEAD,
     `git bundle create ... refs/heads/main`, immutable local package journal,
     24 MiB limit; no history edits.
   - `workflow/store.py`: artifact `kind/bootstrap_main` metadata validation;
     reject cross-operation reuse; protected artifact file storage.
3. **Backend validation/push**
   - `workflow/git_backend.py`: `validate_bootstrap` + `push_bootstrap`
     (quarantine `bundle list-heads`/verify/import/fsck/object/commit/path
     bounds; remote heads empty; fixed URL; explicit refspec main only; CAS
     lease expecting absent; two-channel readback; bounded diagnostic phases;
     no token in Repo/logs).
4. **Adapter/Core receipt and UNCERTAIN**
   - `workflow/adapters.py` / `integrations/github/gateway/adapter.py`:
     `prepare` exact preview/fingerprint fields; `apply` artifact digest check,
     fresh precheck, durable `bootstrap_attempts` `PUSH_STARTED`, push/readback,
     durable `receipts` + `CONFIRMED`; prior receipt idempotency; no retry on
     `UNCERTAIN`.
   - `GITHUB_ADAPTER` bounded error diagnostics phases/codes; details/reconcile
     read-only receipt behavior; test no raw stderr/bundle content.
5. **Repo client**
   - `integrations/github/repo_client/client.py`: typed
     `bootstrap_main(repository, expected_main_sha, artifact_sha256,
     request_id, reason)` and `WorkflowClient`/helper packaging+upload flow;
     `result/resume` after PENDING; refuse absent capability marker; no
     automatic retry; explicit error if local HEAD/origin not exact.
6. **Tests/evidence**
   - New `fortis_approvals/tests/test_native_bootstrap_main.py` with real Git
     fixture (empty private remote, multi-commit/merge/binary history) covering
     all §5.1–§5.2 cases; extend `test_native_workflow.py`/`FakeAPI` for empty
     repo/create_before_push/race/lost ACK/readback failure; contract tests for
     policy hard Ask/WebAuthn/capabilities; static source checks for no legacy
     helper/direct push/token leak; no changes to existing native task push
     semantics; source manifests/CI.
7. **Docs/UC**
   - `docs/use-cases/integrations.md` (UC-GW-003 new operation / link),
     `docs/use-cases/delivery.md` UC-CONT-002/027 pointer describing bootstrap
     as existing-history exception, `docs/NATIVE-WORKTREE-GATEWAY-2026-11-06.md`
     policy table/capability, `integrations/github/README.md` bundle/receipt
     contract, `GATEWAY-AGENT-GUIDE.md` call sequence; `CREDENTIAL-ROTATION.md`
     token minimum permissions; no new UI unless separate owner review.
8. **Release and future qwen-fortis acceptance**
   - Source PR/CI → owner merge → separate Gateway Check/Apply/Backup/Promote
     per UC-GW-005 + live capability check.
   - Owner creates private repo/grants minimal token; local origin setup;
     history scan repeat; AI package/upload/submit ASK; owner WebAuthn approve;
     exact main `314cea3...` push/readback/receipt; then normal task push/PR.
   - Windows runtime не меняется этой операцией; merge/Windows update остаются
     отдельными owner actions.

## 7. Вопросы владельцу для отдельного согласования

1. Подтвердить имя/семантику `github.bootstrap_main` и жёсткий hard-ASK
   (WebAuthn обязателен, ALLOW не допускается даже owner policy).
2. Подтвердить `private=true` и пустой set `refs/heads` как обязательное
   предусловие v1 (публичный bootstrap — отдельное будущее расширение).
3. Подтвердить начальные лимиты: 24 MiB bundle, 100k objects, 256 MiB object
   bytes, 1000 commits, 1000 unique history paths, 200k preview metadata;
   при необходимости изменить до реализации.
4. Выбрать путь для литерального `C:\Users\<redacted>` в истории
   `qwen-fortis`: принять в публикацию или отдельно одобрить history rewrite
   (операция сама историю не переписывает).
5. Подтвердить, что v1 активируется только отдельным owner Gateway release
   (без нового UI и без изменения `qwen-fortis` истории); при необходимости
   добавить explicit config gate `FORTIS_GITHUB_BOOTSTRAP_MAIN=1` — отдельное
   решение.
