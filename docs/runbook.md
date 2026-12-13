# Ранбук эксплуатации OpenCTI

Практическая инструкция для лабораторного экземпляра OpenCTI на `redos-server.monitoring.test`. Документ описывает текущий PoC: rootless Podman, OpenCTI 7.261204.1, интеграции с TrafficLens, FeedPipe и BlockBoard.

## 1. Назначение и границы системы

OpenCTI — центральная точка хранения и анализа IOC, объектов MITRE ATT&CK, группировок и связанных знаний.

С 13.12.2026 поисковым backend является **общий хостовый OpenSearch 2.19.5** (совместно с Graylog), а не выделенный контейнер — см. `docs/shared-opensearch.md` (архитектура, откат, эксплуатационные заметки).

Основной поток реагирования:

```text
OpenCTI → TrafficLens → FeedPipe → BlockBoard → Keenetic
```

Обратный аналитический импорт:

```text
BlockBoard SQLite (read-only) → sync_blockboard_opencti.py → OpenCTI
```

Важно:

- импорт из BlockBoard не создаёт и не снимает блокировки;
- это односторонняя синхронизация, а не непрерывная двусторонняя интеграция; с 2026-12-11 выполняется автоматически по расписанию: systemd user timer `blockboard-opencti-sync.timer` (`OnCalendar=*:07,37`, `Persistent=true`), unit `blockboard-opencti-sync.service` (unit-файлы — `deploy/blockboard-opencti-sync.*`, журнал — `journalctl --user -u blockboard-opencti-sync.service`);
- новые и реактивируемые индикаторы BlockBoard получают нейтральный score 50; обычный update score не меняет;
- FeedPipe отбирает для блокировки только публичные IP/домены со score не ниже 80;
- повышение score может привести к реальной блокировке после прохождения IOC через конвейер — перед изменением проверить адрес и источник.

## 2. Доступ

- Веб-интерфейс: `https://opencti.apps.monitoring.test`.
- Плитка Atrium: группа **Security**.
- Хост: `redos-server.monitoring.test`, пользователь `redos`.
- Рабочий каталог: `/home/redos/opencti`.
- GraphQL для интеграций: `POST https://opencti.apps.monitoring.test/graphql` с заголовком `Authorization: Bearer <token>`. Локальный диагностический endpoint: `http://127.0.0.1:8888/graphql`.

### 2.1. Разделение учётных записей

| Назначение | Service account / группа | Возможности роли | Файл на сервере |
|---|---|---|---|
| Администрирование, worker и коннекторы | Существующая учётная запись администратора | Не изменялись | `ADMIN_CREDENTIALS.txt` |
| Чтение IOC в TrafficLens | `TrafficLens service` / `TrafficLens API` | `APIACCESS_USETOKEN`, `KNOWLEDGE` | `TRAFFICLENS_CREDENTIALS.txt`, ключ `TL_OPENCTI_TOKEN` |
| Синхронизация BlockBoard → OpenCTI | `BlockBoard importer service` / `BlockBoard importer API` | `APIACCESS_USETOKEN`, `KNOWLEDGE`, `KNOWLEDGE_KNUPDATE` | `SYNC_CREDENTIALS.txt`, ключ `OPENCTI_TOKEN` |

Все файлы учётных данных имеют права `600`. Service-токены выпущены 07.12.2026 со сроком `DAYS_365` и действуют до 07.12.2027. Группы имеют доступ ко всем текущим marking definitions и `auto_new_marking=true`, поэтому сервисы видят тот же набор из 1076 индикаторов, что и администратор на момент проверки.

TrafficLens не имеет `KNOWLEDGE_KNUPDATE`; импортёр не имеет `KNOWLEDGE_KNUPDATE_KNDELETE` и `SETTINGS_SETACCESSES`. Права администратора этим сервисам не назначать. Роли Administrator, Connector и Default не изменялись.

Не копировать токены и пароли в Git, скриншоты, отчёты или сообщения. После загрузки учётных данных в shell не выполнять `env`, `set` или вывод содержимого файла. Для импортёра явно удалять `OPENCTI_ADMIN_TOKEN` из окружения, чтобы вместо service-токена не был случайно выбран admin-token.

### 2.2. HTTPS и доверие к внутреннему CA

Обе интеграции используют `https://opencti.apps.monitoring.test`. Caddy завершает TLS; внутренний HTTP `127.0.0.1:8888` остаётся для диагностики платформы и коннекторов. Отключать проверку TLS у клиентов не требуется.

Для TrafficLens:

- в `~/.config/containers/systemd/trafficlens.container` задан `AddHost=opencti.apps.monitoring.test:169.254.1.2` — фактический адрес `host.containers.internal` в текущей rootless-сети Podman;
- root CA Caddy скопирован в `~/trafficlens/data/config/opencti-ca.pem` с правами `644` и контекстом `container_file_t`;
- в `~/trafficlens/data/config/trafficlens.yaml` задан `iocs.opencti.verify_tls: /data/config/opencti-ca.pem`;
- `TL_OPENCTI_URL=https://opencti.apps.monitoring.test` находится в `~/.config/trafficlens.env` с правами `600`.

В `~/opencti/SYNC_CREDENTIALS.txt` импортёра дополнительно задан `OPENCTI_URL=https://opencti.apps.monitoring.test`. Импортёр выполняется на хосте и использует системное хранилище доверенных CA; перезапуск сервиса ему не нужен.

Повторная настройка и ротация CA выполняются скриптом `~/opencti/configure-trafficlens-opencti.sh`. Он сохраняет env, unit, YAML и прежний CA в `~/opencti/backups/trafficlens-https-*`, затем перезапускает только TrafficLens. При замене root CA Caddy нужно повторить скрипт; обычное продление leaf-сертификата тем же CA не требует изменений.

## 3. Ежедневная проверка

### 3.1. В веб-интерфейсе

1. Открыть общую панель и убедиться, что интерфейс загружается без ошибок.
2. Открыть реестр индикаторов и проверить, что данные доступны.
3. На странице коннекторов и обработки данных проверить worker, OpenCTI Datasets и MITRE ATT&CK.
4. Обратить внимание на растущую очередь, traceback, повторяющиеся перезапуски и длительное отсутствие новых объектов.

Количество объектов само по себе не должно непрерывно расти: после завершения импорта стабильное значение является нормой.

### 3.2. На хосте

```bash
cd ~/opencti
podman ps --format 'table {{.Names}}\t{{.Status}}'
curl -sS -o /dev/null -w 'OpenCTI HTTPS UI: %{http_code}\n' https://opencti.apps.monitoring.test/login
systemctl --user is-active trafficlens
podman inspect trafficlens --format '{{.State.Health.Status}}'
podman exec opencti_opensearch_1 sh -c \
  'curl -fsS --cacert /usr/share/opensearch/config/security/root-ca.pem \
   -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
   https://localhost:9200/_cluster/health?pretty'
```

Ожидаемый результат:

- HTTPS UI возвращает HTTP `200`;
- TrafficLens имеет состояния `active` и `healthy`;
- контейнеры платформы, worker и коннекторов запущены;
- OpenSearch отвечает, кластер со временем находится в `yellow` или `green` (single-node без реплик может штатно оставаться `yellow`).

При проблемах собрать журналы, не перезапуская всё подряд:

```bash
podman logs --since 30m opencti_opencti_1
podman logs --since 30m opencti_worker_1
podman logs --since 30m opencti_connector-opencti_1
podman logs --since 30m opencti_connector-mitre_1
```

## 4. Работа с индикаторами

### 4.1. Найти и проверить IOC

1. Открыть реестр **Indicators**.
2. Найти объект по IP, домену, имени или STIX-паттерну.
3. Проверить:
   - `pattern` и `pattern_type`;
   - источник и причину в описании;
   - `x_opencti_score`;
   - `valid_from` и `valid_until`;
   - признак отзыва (`revoked`), если объект больше не актуален.

Для индикатора, импортированного из BlockBoard, описание содержит номер записи, источник, причину, статус и сообщение исполнителя. Имя имеет вид `BlockBoard IP <адрес>` или `BlockBoard DOMAIN <домен>`.

### 4.2. Оценить актуальность

- Истёкший `valid_until` — исторический IOC, а не подтверждение текущей блокировки.
- Наличие индикатора в OpenCTI не означает, что адрес заблокирован на Keenetic.
- Score 50 у импортированных записей BlockBoard не является восстановленной оценкой исходного фида: BlockBoard её не хранит.
- Для проверки фактической блокировки использовать BlockBoard, а не делать вывод только по карточке OpenCTI.

### 4.3. Перед ручным изменением score

1. Подтвердить источник и актуальность IOC.
2. Исключить частный, зарезервированный или принадлежащий легитимному сервису адрес.
3. Учесть фильтры FeedPipe: непубличные IP и служебные домены отбрасываются.
4. После изменения проследить прохождение через TrafficLens и BlockBoard.

Не повышать score массово только для «наполнения» BlockBoard.

## 5. Синхронизация IOC из BlockBoard

Все команды выполняются на `redos-server`. Скрипт открывает `/home/redos/blockboard/data/blockboard.db` в режиме read-only и не обращается к Keenetic. Расписание не настроено: запуск выполняется только вручную.

### 5.1. Подготовить доступ

Используется отдельный service-token импортёра. `unset` обязателен, если в текущей shell ранее загружался `ADMIN_CREDENTIALS.txt`: скрипт иначе выберет admin-token первым.

```bash
unset OPENCTI_ADMIN_TOKEN
set -a
. ~/opencti/SYNC_CREDENTIALS.txt
set +a
```

Учётная запись имеет только `APIACCESS_USETOKEN`, `KNOWLEDGE` и `KNOWLEDGE_KNUPDATE`. Она может создавать и изменять индикаторы, но не удалять их и не управлять доступами.

### 5.2. Обязательная полная сверка без изменений

```bash
python3 ~/opencti/sync_blockboard_opencti.py \
  --audit --report /tmp/blockboard-audit.json
```

`--audit` не меняет OpenCTI и state-файл. Обычный запуск без `--apply` также является dry-run.

Проверить вывод `PLAN` и `SAMPLE`:

- `unique_iocs` — активные уникальные IOC после нормализации;
- `managed_opencti` — индикаторы под управлением этого импортёра;
- `external_existing` — совпавшие паттерны чужих источников, которые не изменяются;
- `create_candidates` — новые индикаторы;
- `update_candidates` — изменения имени, описания или TTL;
- `reactivation_candidates` — возврат отозванных IOC;
- `revoke_candidates` — явно неактивные или истёкшие записи;
- `unchanged` — управляемые IOC без необходимых изменений;
- `conflicts` — дубли паттернов, пропущенные для защиты данных;
- `missing_from_blockboard` — управляемые объекты, полностью исчезнувшие из БД; они не отзываются автоматически;
- `selected` — число действий в текущей партии.

Просмотреть JSON-отчёт можно так:

```bash
python3 -m json.tool /tmp/blockboard-audit.json | less
```

### 5.3. Пилотная партия

Для первого запуска или после изменения скрипта:

```bash
python3 ~/opencti/sync_blockboard_opencti.py \
  --apply --limit 1 --report /tmp/blockboard-pilot.json
```

`--limit` ограничивает общее число действий всех типов, а не только созданий. Открыть изменённый индикатор в OpenCTI и сверить источник, pattern, score, `revoked` и даты. Для уже проверенной синхронизации допустима партия `--limit 100`.

### 5.4. Полное применение

```bash
python3 ~/opencti/sync_blockboard_opencti.py \
  --apply --report /tmp/blockboard-apply.json
```

Успешное завершение: `DONE` показывает числа `created`, `updated`, `reactivated`, `revoked` и `"failed": null`.

После успешного apply скрипт записывает `~/opencti/blockboard-sync-state.json`: время применения и `last_seen` каждого активного IOC. Поле `last_successful_sync` появляется только при обработке всего плана без конфликтов; после пилотной партии сохраняется `complete=false`. Это отдельное состояние, а не поле OpenCTI; благодаря ему неизменённые карточки не перезаписываются каждый запуск.

Повторный audit неизменённого набора должен показать `candidates: 0`. Повторный apply не создаёт дубликаты и не меняет score у обычных активных индикаторов.

### 5.5. Правила отзыва и реактивации

- Revoke выполняется только для индикаторов со служебной меткой импортёра и только при явно неактивной или истёкшей записи BlockBoard.
- Чужой индикатор с тем же STIX-паттерном не принимается под управление и не отзывается.
- Полное исчезновение записи из БД приводит только к попаданию в `missing_from_blockboard`, но не к revoke. Это защита от массового отзыва при замене или повреждении БД.
- Reactivate отправляет `revoked=false` вместе с нейтральным score 50 и повторно проверяет TTL.
- История не удаляется ни при revoke, ни при других операциях.

### 5.6. Параллельные запуски

Неблокирующий lock находится в `~/opencti/blockboard-sync.lock`. Если другой процесс уже выполняет синхронизацию, новый запуск завершится с кодом 2 и `failed.action=lock` до обращения к API. Не удалять lock-файл как способ обхода: сначала проверить реальный процесс. Файл может оставаться после завершения — блокировка снимается автоматически при закрытии процессом дескриптора.

### 5.7. Если синхронизация остановилась с ошибкой

Скрипт останавливается на первой ошибке и сохраняет отчёт. Таймаут mutation не доказывает, что изменение не применено.

1. Не повторять вслепую полный apply.
2. Посмотреть `failed` в JSON-отчёте и сообщение `FAILED`.
3. Выполнить audit: уже изменённые объекты попадут в `unchanged` или в другой актуальный тип действия.
4. Проверить доступность API и журналы платформы.
5. Возобновить применение только после устранения причины.

### 5.8. Особенность сроков действия

OpenCTI 7 может заменить `valid_until` через decay-правило при создании и реактивации. Скрипт сверяет возвращённые даты и при расхождении исправляет их через `indicatorFieldPatch`. Для бессрочной блокировки рассчитанная дата очищается пустым списком значений.

Если OpenCTI не сохранил ожидаемый TTL или `revoked`, операция завершается ошибкой. Нельзя считать изменение подтверждённым только потому, что mutation вернула ответ без явного исключения.

## 6. Обновление IOC в TrafficLens

После изменения индикаторов OpenCTI выполнить:

```bash
podman exec trafficlens python3 -m trafficlens update-iocs --source opencti
```

Проверить отсутствие ошибок источника. Для точечной проверки использовать известный тестовый или недавно изменённый IOC и базу TrafficLens; не ориентироваться только на код выхода команды.

### 6.1. Ротация токена TrafficLens

1. Под admin-token создать для `TrafficLens service` новый токен через `userAdminTokenAdd` с `duration: DAYS_365`; plaintext-токен возвращается только один раз.
2. Сохранить прежний `~/opencti/TRAFFICLENS_CREDENTIALS.txt` отдельно с правами `600`, затем атомарно записать новое значение `TL_OPENCTI_TOKEN` в credential-файл. Не выводить значение в терминал.
3. Выполнить `bash ~/opencti/configure-trafficlens-opencti.sh`. Скрипт автоматически прочитает service-файл, создаст резервные копии env, unit, YAML и CA в `~/opencti/backups/trafficlens-https-*`, перезапустит только TrafficLens и выполнит обновление IOC.
4. Убедиться в `TRAFFICLENS_OPENCTI_HTTPS_OK`, `feed_ok` и `errs: 0`.
5. Только после успешной проверки отозвать прежний токен через `userAdminTokenRevoke`.

Если проверка не прошла, восстановить прежний credential-файл и повторить скрипт. Для отката конфигурации скопировать обратно файлы `trafficlens.env`, `trafficlens.container`, `trafficlens.yaml` и при наличии `opencti-ca.pem` из последнего каталога `~/opencti/backups/trafficlens-https-*` в их исходные расположения. Затем выполнить `systemctl --user daemon-reload && systemctl --user restart trafficlens` и снова проверить обновление IOC. Не отзывать работающий прежний токен до завершения разбора.

### 6.2. Ротация токена импортёра BlockBoard

1. Создать новый токен для `BlockBoard importer service` через `userAdminTokenAdd` с `DAYS_365`.
2. Сохранить резервную копию `~/opencti/SYNC_CREDENTIALS.txt`, записать новое значение `OPENCTI_TOKEN` и установить права `600`.
3. Загрузить только `SYNC_CREDENTIALS.txt`, предварительно выполнив `unset OPENCTI_ADMIN_TOKEN`, и запустить обязательный `--audit`.
4. После успешного audit отозвать старый токен через `userAdminTokenRevoke`. Перезапуск OpenCTI, TrafficLens или BlockBoard не требуется.

Смена пароля администратора сама по себе не меняет API-токены. Admin-token worker и коннекторов этой процедурой не затрагивается.

### 6.3. Сквозной разбор IOC: TrafficLens → IRIS → OpenCTI

Цель процедуры — связать **одно доказанное наблюдение** существующего IOC с первичными материалами:

```text
TrafficLens sighting → IRIS alert → OpenCTI external references + STIX sighting
```

Используйте `link_investigation_opencti.py`, когда конкретные TrafficLens job и IRIS alert уже относятся к одному IOC. Это ручная операция аналитика, а не массовый импорт, не расписание и не автоматическая атрибуция. Если первичные источники противоречат друг другу, остановитесь до `--apply`.

#### Шаг 1. Подтвердить наблюдение в TrafficLens

На `redos-server` задайте проверяемые значения и выполните read-only запрос:

```bash
IOC='evil-c2.example'
JOB='20261123-101302-f172'
podman exec -i trafficlens python3 - "$IOC" "$JOB" <<'PY'
import datetime as dt
import sqlite3
import sys

connection = sqlite3.connect("file:/data/trafficlens.db?mode=ro", uri=True)
rows = connection.execute(
    "SELECT type, value, job_id, ts FROM sightings "
    "WHERE value = ? AND job_id = ? ORDER BY ts",
    (sys.argv[1], sys.argv[2]),
).fetchall()
for ioc_type, value, job_id, ts in rows:
    observed_at = dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")
    print((ioc_type, value, job_id, observed_at))
PY
```

В текущей схеме `ts` хранится как Unix timestamp в секундах, поэтому пример преобразует его в ISO 8601 UTC для manifest. Для примера ожидается строка `domain`, `evil-c2.example`, `20261123-101302-f172`, `2026-11-23T05:14:13.448066Z`. Для нового расследования подставьте свои IOC и job ID, затем перенесите в manifest **преобразованное значение `observed_at` из результата**, а не время открытия отчёта или текущее время.

Если строк нет, IOC или job ID отличается, либо найдено несколько разных наблюдений — не формируйте manifest наугад. Сначала установите правильную запись через отчёт TrafficLens и БД.

#### Шаг 2. Сверить алерт IRIS

Откройте detail-запись алерта и проверьте:

- `fields.ioc` совпадает со значением из TrafficLens;
- `fields.ioc_type` соответствует типу IOC;
- `fields.tl_report` содержит тот же job ID;
- время события IRIS отличается от `ts` TrafficLens не более чем на 5 минут;
- карточка относится к тому же наблюдению, а не только к тому же IOC в другой момент.

В manifest переносятся числовой alert ID, абсолютная HTTPS-ссылка `/alerts/<alert_id>` и время события с часовым поясом. Для проверенного примера: IRIS `1330`, `2026-11-23T05:14:13.500000Z`.

#### Шаг 3. Проверить существующий индикатор OpenCTI

В карточке indicator подтвердите:

- внутренний UUID из URL карточки — не путать с `Standard STIX ID`;
- нормализованные тип и значение IOC;
- точное соответствие STIX-паттерна: домен использует `domain-name`, IPv4 — `ipv4-addr`, IPv6 — `ipv6-addr`;
- источник, score, `revoked`, `valid_from` и `valid_until` как исходный lifecycle.

Скрипт не создаёт индикатор и не меняет его lifecycle. Не реактивируйте истёкший IOC и не повышайте score только ради регистрации исторического sighting: это наблюдение не доказывает текущую блокировку или компрометацию.

#### Шаг 4. Подготовить manifest

Заполните `~/opencti/investigation-manifest.json` по образцу `deploy/investigation-manifest.example.json` и ограничьте доступ:

```bash
chmod 600 ~/opencti/investigation-manifest.json
```

| Блок | Что перенести |
|---|---|
| `indicator` | UUID, `domain`/`ip`, нормализованное значение и точный STIX-паттерн |
| `trafficlens` | job ID, HTTPS URL `/jobs/<job_id>`, фактический `observed_at=ts` |
| `iris` | alert ID, HTTPS URL `/alerts/<alert_id>`, `event_time` |
| `observed_system` | реальное имя наблюдаемого `System`-узла и описание контекста |

URL не должен содержать учётные данные. Не используйте вымышленную организацию, intrusion set или threat actor вместо наблюдаемого узла.

#### Шаг 5. Выполнить dry-run

```bash
unset OPENCTI_ADMIN_TOKEN
set -a
. ~/opencti/SYNC_CREDENTIALS.txt
set +a

python3 ~/opencti/link_investigation_opencti.py \
  --manifest ~/opencti/investigation-manifest.json \
  --report ~/opencti/investigation-dry-run.json
```

Проверьте `failed: null` и секцию `planned`: какие две external references, связи, System и sighting будут созданы. Для dry-run `verification.checked=false` является нормой, потому что post-apply проверка ещё не выполнялась. Dry-run читает OpenCTI, но не делает mutation.

#### Шаг 6. Применить один проверенный manifest

Если доказательства и план верны:

```bash
python3 ~/opencti/link_investigation_opencti.py \
  --manifest ~/opencti/investigation-manifest.json \
  --apply \
  --report ~/opencti/investigation-apply.json
```

Скрипт останавливается на первой ошибке. Не запускайте параллельно несколько apply с одним manifest.

#### Шаг 7. Проверить JSON-отчёт

```bash
python3 - <<'PY'
import json

with open("/home/redos/opencti/investigation-apply.json", encoding="utf-8") as stream:
    report = json.load(stream)
assert report["failed"] is None, report["failed"]
assert report["verification"]["passed"] is True, report["verification"]
print("SIGHTING_VERIFY_OK", report["sighting"]["id"])
print("Indicator references:", len(report["verification"]["indicator_external_references"]))
print("Sighting references:", len(report["verification"]["sighting_external_references"]))
PY
```

Ожидаются `SIGHTING_VERIFY_OK` и по две ссылки на индикаторе и sighting. `protected_indicator_fields` должен содержать фактические score, `revoked` и даты после операции; сравните их с исходным lifecycle из шага 3. JSON-отчёты сохраняются атомарно с правами `600`.

#### Шаг 8. Проверить результат в интерфейсе

1. В карточке IOC откройте обе external references и убедитесь, что ведут именно на нужные TrafficLens job и IRIS alert.
2. Откройте sighting по `/dashboard/events/sightings/<sighting_id>` из отчёта.
3. Проверьте направление `Indicator → sighted in/at → System`, имя узла, positive qualification (`x_opencti_negative=false`) и `Count`: 1 для первого наблюдения, больше 1 для агрегата.
4. Для первого наблюдения сверьте `First Seen` и `Last Seen` с TrafficLens `ts`. Для агрегата проверьте, что `ts` находится внутри диапазона. Интерфейс показывает локальное время браузера, поэтому учитывайте часовой пояс; OpenCTI хранит значение с миллисекундной точностью.
5. Убедитесь, что обе external references также присутствуют на самом sighting. У агрегата могут быть дополнительные ссылки от других подтверждённых наблюдений.

OpenCTI 7 объединяет наблюдения одной пары `Indicator → System` в один sighting: минимальное и максимальное время образуют диапазон, `Count` увеличивается, ссылки накапливаются. Если mutation объединила наблюдение с уже существующим объектом, отчёт содержит `sighting.merged_into_existing=true` и `sighting.created=false`.

Повторный apply используется как контроль идемпотентности и не должен создать дубликаты или повторно увеличить `Count`:

```bash
python3 ~/opencti/link_investigation_opencti.py \
  --manifest ~/opencti/investigation-manifest.json \
  --apply \
  --report ~/opencti/investigation-repeat.json
python3 -c 'import json; r=json.load(open("/home/redos/opencti/investigation-repeat.json")); assert r["failed"] is None; assert not any(r["planned"].values()), r["planned"]; print("IDEMPOTENT_OK")'
```

#### Если что-то пошло не так

- Ошибка manifest, URL, pattern или времени IRIS требует исправления доказательств до mutation.
- При `failed` откройте `failed.action` и `failed.error` в JSON-отчёте.
- Таймаут mutation не доказывает, что она не выполнилась: сначала прочитайте индикатор, external references и sighting через UI/API.
- После устранения причины допустим повтор: уже подтверждённые объекты будут переиспользованы. Слепого автоматического retry нет.
- Не подгоняйте job ID, alert ID или время под желаемый результат. Несовпадающая цепочка должна остаться без sighting.

Sighting фиксирует только наблюдение IOC в указанном PCAP. Он не назначает группировку, не подтверждает компрометацию и не отправляет команду BlockBoard/Keenetic. Score, `revoked` и TTL инструмент не изменяет.

Проверенные лабораторные наблюдения `evil-c2.example`: TrafficLens `20261123-101302-f172` → IRIS `1330` и TrafficLens `20261116-101302-91ba` → IRIS `1093`. OpenCTI объединил их в sighting `3580101b-ed11-4955-ae55-824d31d24d01` с диапазоном `2026-11-16T05:14:10.674Z` — `2026-11-23T05:14:13.448Z`, `Count = 2` и четырьмя external references. Это демонстрационные PCAP, а не реальная атака. Скриншоты цепочки, полный формат manifest, ID ссылок и 14 автотестов: `docs/investigations.md`.

## 7. Запуск и перезапуск

### 7.1. Штатный запуск стека

```bash
bash /home/redos/opencti/start-opencti.sh
```

Скрипт последовательно запускает зависимости, ждёт OpenSearch, запускает платформу, ждёт HTTP 200 на `/login`, затем запускает worker и коннекторы.

Первичная инициализация может занять 15–60 минут. При высокой загрузке хоста — дольше. Не запускать параллельно тяжёлые обновления ОС и не пересоздавать контейнеры во время инициализации.

### 7.2. Точечный перезапуск коннектора

```bash
podman restart opencti_connector-opencti_1
podman restart opencti_connector-mitre_1
```

После перезапуска проверить журналы: должны быть регистрация коннектора и планирование следующего запуска, без traceback.

### 7.3. Что не делать

- Не использовать `podman-compose up -d --force-recreate opencti` для текущего стека: это может пересоздать весь проект.
- Не удалять named volumes, каталоги данных или `.env`.
- Не выполнять `podman system prune --volumes` как способ «почистить место».
- Не перезапускать worker во время активной обработки большой очереди.
- Не считать `curl 000` ошибкой SELinux или firewalld без доказательств: чаще HTTP-сервер ещё не начал слушать порт.

## 8. MITRE ATT&CK и OpenCTI Datasets

OpenCTI Datasets поставляет маркировки, организации и локации. MITRE-коннектор загружает тактики, техники, группировки, ПО и связи.

Проверка только по состоянию контейнера недостаточна. Нужно убедиться, что:

- коннектор зарегистрирован;
- в журнале есть запуск получения данных или планирование следующего запуска;
- worker обрабатывает очередь;
- число объектов через GraphQL со временем увеличивается.

Во время активного импорта не сбрасывать `last_run` и не запускать коннектор повторно: это может повторно поставить наборы в очередь. Подробная диагностика `last_run` — в `docs/troubleshooting.md`, раздел 12.

## 9. Типовые проблемы

| Симптом | Первое действие |
|---|---|
| UI возвращает `000` | Проверить инициализацию платформы, журналы и готовность OpenSearch; подождать без пересоздания стека |
| `/health` возвращает 404 | Использовать `GET /login`; health endpoint требует корректный access key |
| Коннектор падает с `KeyError: 'name'` при первом запуске | Выполнить точечный restart коннектора и проверить журнал; известный дефект pycti текущей версии |
| OpenSearch `red` после перезапуска | Проверить восстановление шардов и диск; дождаться `yellow`/`green`, не удалять данные |
| RabbitMQ `unhealthy`, но AMQP принимает соединения | Оценить журналы и нагрузку; healthcheck может не укладываться в таймаут |
| Mutation завершилась по таймауту | Сначала найти объект по STIX-паттерну, затем решать о повторе |
| Индикатор есть в OpenCTI, но не блокируется | Проверить score, публичность адреса, TTL, TrafficLens и фильтры FeedPipe |
| MITRE зарегистрирован, но объектов нет | Проверить очередь и worker; только при отсутствии активной работы разбирать `last_run` |
| Белый экран UI, все ресурсы 200, в логах `Expect only one response` | Дубликаты дефолтных сущностей в `opencti_internal_objects` после переноса данных — дедупликация `deploy/migration/fix_dupes.py`, см. `docs/shared-opensearch.md` |
| `Creating lifecycle policy fail` при старте платформы | На хостовом OpenSearch нет плагина ISM — установить `opensearch-index-management` той же версии, см. `docs/shared-opensearch.md` |

Подробности и подтверждённые решения: `docs/troubleshooting.md`.

## 10. Регламент

### Ретенция данных (добавлено 09.12.2026)

Платформа не имеет неограниченного хранения — настроены правила ретенции
(Settings → Retention), выполняются встроенным планировщиком:

- **платформенные по умолчанию**: workbenches, activity (аудит), drafts,
  history, файлы — 30 дней;
- **Abuse.ch IoC retention (30 days)**: индикаторы и наблюдаемые
  (Url, IPv4-Addr, Domain-Name, Hostname, StixFile), созданные коннекторами
  Abuse.ch, удаляются через 30 дней после последнего обновления. Актуальные
  записи переимпортируются ежедневными фидами и «омолаживаются», мёртвые
  вымываются — это соответствует природе этих фидов.

Данные BlockBoard, TrafficLens, MITRE, CISA KEV и OTX под ретенцию не
попадают и хранятся постоянно.

Ориентир по объёмам на 09.12.2026 (redos-server): OpenSearch ~700 МБ,
RabbitMQ ~0,9 ГБ (в основном очередь первичного импорта ThreatFox —
временно), свободно на `/home` 114 ГБ. Тревожный порог: esdata > 50 ГБ
или свободное место < 20 ГБ — тогда сокращать сроки ретенции и/или
ограничивать коннекторы.

**Ежедневно или после заметных изменений:**

- UI, контейнеры, OpenSearch, журналы ошибок;
- состояние коннекторов и очереди;
- контрольная синхронизация TrafficLens при изменении IOC.

**По необходимости:**

- audit и ручная синхронизация новых, изменённых и снятых записей BlockBoard;
- проверка изменённых карточек, `revoked` и сроков действия;
- повторный audit для контроля отсутствия кандидатов, конфликтов и неожиданных `missing_from_blockboard`.

**Перед обновлением версии:**

- зафиксировать текущие версии образов и конфигурацию;
- проверить свободное место и ресурсы;
- сохранить копию `.env` отдельно с ограниченными правами;
- подготовить резервные копии volumes `esdata`, `s3data`, `redisdata`, `amqpdata` и проверить восстановление на отдельной процедуре;
- не менять одновременно версию платформы, схему развёртывания и интеграции.

### 10.1. Резервное копирование

Перед обновлением и при необходимости создать холодную копию:

```bash
bash /home/redos/opencti/backup-opencti.sh
```

Скрипт останавливает OpenCTI и зависимости, архивирует все четыре volumes и конфигурацию, затем запускает стек и проверяет HTTPS UI. Дождаться `BACKUP_OK`; расписание не настроено.

Проверить копию без изменения production:

```bash
bash /home/redos/opencti/verify-opencti-backup.sh \
  /home/redos/opencti/backups/opencti-YYYYMMDD-HHMMSS
```

Проверка включает SHA-256, import во временные volumes, `redis-check-rdb` и запуск изолированного OpenSearch. Дождаться восстановления всех primary shards; сверяется root-count индексов `opencti_*`, а не изменчивая телеметрия `top_queries-*`. Успех — `RESTORE_VERIFY_OK`. После проверки скопировать каталог на внешнее хранилище: локальная копия не защищает от отказа хоста. Подробности, фактический production-результат и деструктивное восстановление — в `docs/backup.md`.

### 10.2. OpenSearch security

При обращении к OpenSearch использовать HTTPS, `security/root-ca.pem` и отдельные учётные данные. Платформа работает от пользователя `opencti`; `admin` предназначен только для обслуживания. Не отключать проверку CA и не передавать admin-пароль платформе.

Регламентная read-only проверка TLS, сертификатов, ролей и UI:

```bash
bash /home/redos/opencti/check-opensearch-security.sh
```

Ожидаемый результат — `SECURITY_CHECK_OK`, код 0. Код 2 означает приближение окончания сертификата (порог `SECURITY_CERT_WARN_DAYS`, по умолчанию 30 дней), код 1 — ошибку проверки. Скрипт не меняет кластер и не печатает секреты.

Перед включением security обязателен isolated-тест восстановленной копии с `SECURITY_FIXTURE_OK`. Миграция требует проверенный backup и завершается `SECURITY_MIGRATION_OK`; при `SECURITY_ROLLBACK_FAILED` немедленно разбирать состояние стека, не повторяя миграцию вслепую. Команды, роли, проверки 401/403 и порядок отката — в `docs/security.md`.

## 11. Контрольные значения первичного импорта 07.12.2026

Это зафиксированный результат первичного импорта, а не постоянные эталоны:

- активных уникальных IOC в BlockBoard: **1076**;
- индикаторов и уникальных STIX-паттернов в OpenCTI: **1076**;
- новых объектов создано: **976**;
- уже существовало из TrafficLens: **100**;
- пропусков, дублей и ошибок метаданных при итоговой сверке: **0**.

Синхронизация 2.0 дополнительно проверена **18 автотестами**: создание, обновление, revoke/reactivate, чужие IOC, дубли, TTL, state, идемпотентность и параллельный запуск.

Серверный audit 07.12.2026 показал **1073** активных уникальных IOC, **974** полностью совпадающих управляемых активных объекта и **99** активных внешних совпадений. Кандидатов на изменения, конфликтов и `missing_from_blockboard` — **0**. Audit не создал state-файл и не изменил OpenCTI.

После разделения токенов 07.12.2026 каждый service account увидел **1076** индикаторов, как и администратор. TrafficLens импортировал **1074** IOC с `errs: 0`; запрет изменения knowledge подтверждён отказом API. Импортёр успешно выполнил audit с минимальным токеном; удаление knowledge и чтение ролей запрещены. Этот audit показал уже **1076** активных уникальных IOC, **100** внешних совпадений и **2** кандидата на реактивацию: данные BlockBoard изменились после предыдущей сверки. Изменения не применялись, state-файл не записывался.

После перевода интеграций на HTTPS 07.12.2026 TrafficLens повторно получил **1074** IOC с `feed_ok` и `errs: 0`, а его контейнер остался `active`/`healthy`. HTTPS-audit импортёра завершился без ошибок: **1076** активных уникальных IOC, **974** unchanged, **100** внешних совпадений и те же **2** кандидата на реактивацию. Изменения не применялись, state-файл не создавался.

При следующих запусках сравнивать отчёты с текущим состоянием BlockBoard, а не требовать совпадения с этими историческими числами.

## 12. Наблюдаемость

Дашборд: https://grafana.apps.monitoring.test/d/opencti-ops-overview

`opencti-metrics.timer` каждые 2 минуты собирает read-only метрики GraphQL, восьми контейнеров, RabbitMQ и OpenSearch. Каждые 15 минут он дополнительно запускает существующий `sync_blockboard_opencti.py --audit`. Apply не выполняется, OpenCTI, BlockBoard, Keenetic и `blockboard-sync-state.json` не изменяются.

Ежедневная проверка:

```bash
systemctl --user list-timers opencti-metrics.timer
systemctl --user status opencti-metrics.service --no-pager
journalctl --user -u opencti-metrics.service --since 30m --no-pager
```

На дашборде проверить:

- `GraphQL`, `Сбор метрик` и `Результат audit` — OK;
- время последнего успешного audit;
- активные/истёкшие/отозванные IOC;
- очереди и контейнеры worker/коннекторов;
- OpenSearch и нераспределённые шарды;
- место на `/`.

Поле «Последний полный apply» показывает только фактический apply. Пока его не было, значение «Ещё не выполнялся» является нормой и не отменяет успешный audit. Два reactivation-кандидата по-прежнему не применяются автоматически.

В Prometheus загружена группа `opencti-readonly-observability` из 8 правил. Проверка: `GET /api/v1/rules`, затем убедиться, что правила имеют `health=ok`; состояние `inactive` означает отсутствие текущего срабатывания. `yellow` single-node OpenSearch штатно не алертится.

Полная установка, список метрик и порядок отката — в `docs/observability.md`.

## 13. Ограничения PoC

- OpenSearch security включён: TLS, собственная PKI и internal users. Security audit отключён для ограничения объёма служебных индексов; ротация PKI и паролей выполняется вручную.
- TrafficLens и импортёр BlockBoard используют HTTPS и service-токены с минимальными правами. HTTP GraphQL остаётся на loopback и во внутренней сети контейнеров OpenCTI для диагностики и коннекторов.
- Синхронизация BlockBoard запускается вручную; она не удаляет историю и не отзывает IOC, полностью исчезнувшие из БД, без ручного разбора.
