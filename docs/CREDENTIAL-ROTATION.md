# Добавление и замена токенов Gateway

**После переключения Primary (2026-11-07):** основной контейнер —
`fortis-gateway` на 19204, Legacy `fortis-approvals-gateway` остановлен и
сохранён. Этот runbook создан до переключения и **owner-run credential rotation
после него отдельно не подтверждён**. Перед исполнением проверить текущий
controller, защищённые records, точные IDs/volumes/список планируемых restart
(`FORTIS_CREDENTIAL_TARGET`) и точный owner restart scope. Не
перезапускать Legacy вручную и не считать прежнюю схему двух running runtime
актуальной. [Текущее состояние](guides/FORTIS-APPROVALS-SECURE-DEVELOPMENT.md) ·
[cutover evidence](../fortis_approvals/evidence/FORTIS-PRIMARY-CUTOVER-LIVE-20261107.md).

Вход для контейнера — UC-CONT-011. Этот документ владеет маршрутом выбора
controller; provider README владеет upstream permissions, current state — внедрением.
Токен вводит владелец на Windows, не AI и не чат.

## Выбор хранилища

| Подключение | Постоянный entrypoint |
| --- | --- |
| Действующий GitHub/native Primary | `Credential -Service github -Rotate` |
| Sonar: Primary и сохранённый Legacy (общий исторический token volume) | `Credential -Service sonarcloud -Rotate` — сначала проверить текущий restart plan |
| Named credentials новых providers | `Credential -CredentialName <alias>`; замена с `-Rotate` по [extension contract](INTEGRATION-EXTENSIONS.md#токены-и-windows-entrypoint) |

`-Service` и `-CredentialName` не смешиваются. Запись alias `github` в новый vault
не обновит старое подключение. Legacy Repo helper — другое хранилище;
этот путь его не читает, не меняет и не мигрирует.

## GitHub / Sonar: одна команда

Один раз получить принятый source в чистый Windows `fortis-approvals/main`
обычным [Git/Windows workflow](https://github.com/AlexPastukhh/docke-windows-mirror/blob/main/docs/WORKFLOW.md). Если
неработающий credential делает штатный Mirror/native sync недоступным, владелец
может отдельно разрешить собственный independently authenticated Windows
fast-forward к точному принятому merge SHA. Это не расширяет machine grants и
не разрешает альтернативный machine credential.
Далее из `%USERPROFILE%\Repos\fortis-approvals` запустить нужную команду:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\fortis_approvals\deploy\Manage-Integrations.ps1 -Action Credential -Service github -Rotate
```

Для Sonar та же команда с `-Service sonarcloud`. Значение вводится в защищённый
prompt. Нет значения токена в argv/env, Git, record или выводе; confidential stdin
передаёт его только временному owner helper с доступом к credential volume.

Новый image, build, mounts, контейнеры и конфигурация Gateway не создаются.
Действующий Primary читает токены при старте. Controller строит план только
из допущенных затронутых контейнеров и показывает его **до ввода токена**:

- GitHub: Primary, без запуска остановленного Legacy.
- Sonar: Primary; Legacy использует исторический общий token volume, но после
  2026-11-07 остановлен. Его возврат/ротация требуют отдельной проверки record
  и повторного допуска; не считать второй restart обязательным.

Работающий Primary будет временно остановлен на замену токена. План и exact
admission важнее старого названия роли `review` в controller output; image и
конфигурация при успешной ротации не пересоздаются.

Controller выбирает действующий Primary по защищённым deployment/promotion
records, проверяет его admission, остановленный Legacy baseline, RO token mounts
и всех consumers volume.
Неизвестный активный consumer или writer блокирует действие. Retained containers
не запускаются и не удаляются; общий credential volume при этом получает новый токен.

Ротация — recovery operation владельца; доступность старого Gateway/provider API,
health, история approvals и состояние очереди не являются предпосылками.
Допущенный текущий Primary может быть unhealthy или уже остановлен (для Sonar
с работающим Legacy смешанное состояние consumers не поддерживается). Только для
ротации используется exact Docker admission без live Registry peer; локальная
защищённая запись активной maintenance-фазы остаётся обязательной границей.
Другие release admission checks не изменяются.

Controller останавливает только точные consumers (`docker stop --time 30`),
повторно проверяет весь mount inventory, writers, точные ID/конфигурацию и
`exited` каждого target до записи. Если остановка не доказана — STOP без замены.
Владелец принимает прерывание текущих запросов при restart; внешние эффекты могут
остаться неопределёнными. Controller не читает и не переписывает approvals,
не повторяет операции и не выдаёт подтверждение их результатов. Никакой очистки
истории или ручного закрытия ASK/инцидентов для ротации не требуется.

Формат нового значения проверяется до записи. После замены и запуска того же
Gateway выполняется фиксированный authentication GET: GitHub `/user`,
Sonar EU `/api/authentication/validate`, затем штатный readback. До этого момента
проверки нового токена нет; ошибочный токен может уже быть записан, старое
значение не восстанавливается. Sonar ограничен принятым EU profile.

Файл заменяется атомарно с проверкой прежнего поколения metadata, UID/GID 10001
и mode 0600. Прежнее значение не читается и не копируется в backup. После запуска
выполняются только чтения **Repo → Gateway → provider**: GitHub branches/PR/Actions
либо Sonar quality gate у работающих допущенных consumers (после retirement
обычно только Primary). PASS: `FORTIS_PROVIDER_CREDENTIAL_ROTATED`.
Это подтверждает проверенные чтения; права внешних мутаций не доказываются readback.
Новый токен должен иметь нужные права по [GitHub](../fortis_approvals/integrations/github/README.md#credential-and-permission-boundary)
или [Sonar](../fortis_approvals/integrations/sonarcloud/README.md#credential-and-trust-boundary).
Для source-кандидата `github.bootstrap_main` не требуется новая credential
или расширение scopes: используется существующий Gateway-only GitHub token с
Contents read/write (и Metadata read); GitHub Administration/repository
creation scope не выдаётся — пустой private repo создаёт владелец в GitHub UI.
Bootstrap не возвращает legacy credential helper и не переносит токен в Repo.

## Ошибка и повтор

Защищённый record хранится в `%LOCALAPPDATA%\Fortis\GatewayReleases\credential-<id>\record.json`.
При ошибке controller восстанавливает ранее работающие контейнеры по exact ID,
не требует health для повторной recovery попытки и не запускает изначально
остановленный Primary до успешной замены. Controller
**не возвращает старое значение токена**. Ошибка после попытки записи может означать,
что значение уже заменено; PASS не выдаётся, старый token пока не отзывать.
Проверить record/код ошибки и повторить ту же команду с корректным токеном.

После прерывания процесса повтор той же команды сначала восстанавливает
зафиксированные контейнеры при неизменных ID/image/config, затем начинает новую
попытку с защищённым вводом. Изменившийся контейнер не запускается автоматически.
Records не удаляются. Не запускать параллельно другой controller или ручную
замену credentials. Старый токен отзывать у provider после успешного readback;
controller сам его не отзывает.

## Граница проверки

Исходники и локальные проверки — в
[offline evidence](../fortis_approvals/evidence/PROVIDER-CREDENTIAL-ROTATION-OFFLINE-20261106.md).
Фактическое внедрение и owner-run результаты ведутся в
[current state](guides/FORTIS-APPROVALS-SECURE-DEVELOPMENT.md) и evidence.
Наличие source в main не означает замену токена.

Authentication API references: [GitHub](https://docs.github.com/en/rest/users/users#get-the-authenticated-user),
[Sonar Web API](https://docs.sonarsource.com/sonarqube-cloud/appendices/web-api)
и встроенная [V1 specification](https://sonarcloud.io/web_api/api/authentication/validate).
