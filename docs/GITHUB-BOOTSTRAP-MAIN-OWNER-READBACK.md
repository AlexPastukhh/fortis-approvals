# `github.bootstrap_main` — owner-only read-only разбор unresolved `PUSH_STARTED`

**Статус:** source-only runbook для будущего owner-reviewed release. Операция
default-disabled, не активирована; документ не даёт права на реальный bootstrap,
повторный WRITE, ручную правку state или обход Owner Portal.

## Когда применять

Использовать, если `github.bootstrap_main` request остался в Core state
`DISPATCHED` или `UNCERTAIN` (либо закрыт владельцем как
`CLOSED_UNCONFIRMED`), а durable attempt journal содержит
`bootstrap_attempts.phase = PUSH_STARTED` без подтверждённого receipt. Это
означает, что Gateway пересёк границу необратимости и мог начать внешний Git
push; отсутствие receipt не доказывает ни выполнения, ни невыполнения.

**Границы:** разбор выполняет только владелец (owner-only). Он **read-only**:
не выполнять `reconcile`, `execute`, `claim`, `resume`, новый submit/push,
owner approval/cancel/closure вне существующей owner-only процедуры и не
менять SQLite вручную. Никакой journal reset/delete или автоматический replay
в v1 не предусмотрен.

## 1. Зафиксировать исходную заявку и marker evidence

1. Войти в Owner Portal `http://localhost:19203` обычным passkey/WebAuthn и
   открыть «Требуют разбора». Прочитать карточку заявки и записать exact
   `requestId`, actor, Core state, failure, decision/owner, preview и audit.
2. Для read-only сверки можно использовать существующий typed client/global
   readback (без owner routes и без `reconcile`):
   `list_requests(unresolved_only=True)` / `details(requestId)` /
   `incidents.inspect(requestId)`. `details` безопасно показывает
   `bootstrapAttempt` (phase, repositoryId, expectedMainSha, artifactSha256,
   startedAt, confirmedAt) при наличии durable marker row, а также Core audit
   events `PENDING -> APPROVED -> DISPATCHED -> UNCERTAIN/CLOSED_UNCONFIRMED`.
3. Проверить, что preview/request binding содержит ожидаемые
   `repositoryId`, `repositoryFullName`, `expectedMainSha`, `artifactSha256`,
   `historyRootSha`/`historyCommitCount`; не публиковать сырые payload,
   credentials или внутренние пути в отчётах.
4. Если `bootstrapAttempt` отсутствует, а Core state `UNCERTAIN`/`DISPATCHED`
   после нашего fail-closed пути, это всё равно не доказательство
   неисполнения: unreliable marker-write outcome также остаётся
   `UNCERTAIN`/blocking. Не создавать фиктивный marker/receipt.

## 2. Независимая read-only проверка GitHub и repo identity

Использовать только существующие typed Gateway READ операции/клиент
(`default_client().github`), а при необходимости — owner-only GitHub UI
(read-only). Не использовать прямой `git push`, GitHub connector, PAT или
иной обход Gateway.

1. `get_repository(<repository>)`: проверить `full_name`, `private=true`,
   `default_branch='main'`, `archived=false`, `disabled=false`.
2. `get_branch(<repository>, 'main')`: получить `found` и точный `sha`.
   Полный `list_branches` (все страницы) показывает остальные branches.
   Tags и числовой repository ID, если их нужно сверить, владелец читает
   только в GitHub UI/read-only; встроенная typed-проекция `get_repository` их
   не публикует.
3. Сопоставить результат с preview `repositoryId` и `expectedMainSha`:

| Наблюдение | Вывод и граница |
| --- | --- |
| `main` отсутствует, других branches/tags нет | Целевое состояние не достигнуто; исходный UUID всё ещё не доказан. Это не разрешение на повторный WRITE. |
| `main` ровно на `expectedMainSha` | Goal-state достигнут, но авторство исходного UUID не доказано; receipt не создаётся, новый bootstrap запрещён существующим `main`. |
| `main` на другом SHA или найдены лишние branches/tags | Расхождение/возможная конкурентная операция; STOP, owner read-only разбор. |
| Repo удалён/пересоздан (изменился identity/visibility/default branch) или readback неполон/недоступен | `repositoryId`/состояние не подтверждены; STOP, не считать невыполнением и не повторять старый WRITE. |

Любая недоступность, неполная страница, pagination limit или ошибка чтения
означают **недостаточно доказательств**, а не «не исполнено».

## 3. Решение владельца и owner closure

Если исходный эффект не доказан и заявка находится в Core `UNCERTAIN`,
владелец может нажать в Owner Portal **«Закрыть заявку»** — это существующая
owner-only authenticated session + CSRF операция
`POST /v1/owner/incidents/close/simple`:

- записывается `CLOSED_UNCONFIRMED` с owner audit, сохраняется исходный
  payload/result/failure и вся история;
- `bootstrap_attempts` с `PUSH_STARTED`, receipt table, protected artifact и
  unresolved request identity **не изменяются и не удаляются**;
- closure **не** означает `EXECUTED` или `NOT_EXECUTED`, не отменяет внешний
  эффект, не создаёт receipt и **не разблокирует** новый bootstrap для того же
  verified `repositoryId`;
- blocking сохраняется для того же `repositoryId` независимо от case/alias/
  rename target и другого artifact digest. Штатного reset/обхода journal в v1
  нет; новая попытка для того же repo остаётся отклонённой
  `GITHUB_BOOTSTRAP_ATTEMPT_UNRESOLVED`;
- `DISPATCHED` без receipt не получает ложный closure-статус; owner не правит
  SQLite вручную и не запускает повторный WRITE.

## 4. Сохранение evidence при release/restore

До отдельного owner-managed Check/Apply/Backup/Promote по
[UC-GW-005](use-cases/releases.md#uc-gw-005) использовать существующие
state-readback helpers (`github_pilot_helpers.inspect_state` / `clone_state` и
контроллерный State-Helper), а не ручное редактирование файлов. Они обязаны
байт-в-байт сохранять `github-receipts.sqlite` (включая таблицу
`bootstrap_attempts`), receipts/audit Core и protected artifact files.
Защищённые metadata-less orphan artifacts (включая evidence обычных native Git
операций, на которое ссылаются Core request/attempt) также сохраняются и
никогда не удаляются автоматически. Для `UNCERTAIN` — обычный exact
preservation scope;
`CLOSED_UNCONFIRMED` сохраняет owner audit и не переписывает исходный failure.
При backup/restore/quiescence сохраняются требования
[UC-GW-009](use-cases/incidents.md#uc-gw-009); release admission не должен
объявлять `PUSH_STARTED` завершённым.

## 5. Итог разбора

Зафиксировать owner/read-only отчёт: exact `requestId`, actor, Core state,
preview `repositoryId`/`expectedMainSha`/`artifactSha256`, marker phase
(`PUSH_STARTED`), отсутствие receipt, наблюдённые GitHub `main`/branches/
identity, ограничения readback и явный вывод: «исполнение подтверждено»,
«неисполнение подтверждено» или «результат исходного исполнения неизвестен».
В любом из случаев не выполнять автоматический replay, повторный push,
удаление записей или обход owner WebAuthn.
