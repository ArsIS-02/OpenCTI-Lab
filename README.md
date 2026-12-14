# OpenCTI-Lab

Развёртывание **OpenCTI** в домашней лаборатории ИБ и интеграция с самописными инструментами: TrafficLens, FeedPipe, BlockBoard, Atrium.

OpenCTI используется как платформа киберразведки (CTI): централизованное хранение и управление индикаторами компрометации (IOC), импорт таксономий и базы MITRE ATT&CK, отдача IOC в конвейер блокировки лаборатории.

## Архитектура

```
OpenCTI (redos-server, rootless Podman)
   │  GraphQL /graphql (indicators, STIX pattern)
   ▼
TrafficLens  ── забирает IOC, пишет в trafficlens.db (source='opencti')
   │  confidence = x_opencti_score (по умолчанию 50)
   ▼
FeedPipe (BlockBoard)  ── фильтры: type ip/domain, confidence ≥ 80,
   │                      только публичные IP, без .test/.local и т.п.
   ▼
BlockBoard → Keenetic (RCI CLI)  ── блокировка адресов на роутере
```

- Хост: `redos-server.monitoring.test`, rootless Podman + podman-compose, каталог `/home/redos/opencti`.
- Веб-доступ: `https://opencti.apps.monitoring.test` (Caddy с внутренним CA, маршрут генерируется из `services.yaml` Atrium).
- API для TrafficLens и импортёра BlockBoard: `https://opencti.apps.monitoring.test` (Caddy с внутренним CA). Локальный `http://127.0.0.1:8888` оставлен для диагностики платформы и внутренних коннекторов.

## Стек

Минимальный набор контейнеров (без XTM One, xtm-composer и прочих тяжёлых компонентов):

| Компонент | Образ |
|---|---|
| OpenCTI platform | `opencti/platform:7.261210.0` |
| Worker | `opencti/worker:7.261210.0` |
| Connector OpenCTI | `opencti/connector-opencti:7.261210.0` |
| Connector MITRE | `opencti/connector-mitre:7.261210.0` |
| Connector CISA KEV | `opencti/connector-cisa-known-exploited-vulnerabilities:7.261210.0` |
| Connector AlienVault OTX | `opencti/connector-alienvault:7.261210.0` |
| Connector Abuse.ch URLhaus | `opencti/connector-urlhaus:7.261210.0` |
| Connector Abuse.ch ThreatFox | `opencti/connector-threatfox:7.261210.0` |
| Connector Abuse.ch MalwareBazaar | `opencti/connector-malwarebazaar:7.261210.0` |
| Connector Abuse.ch SSL Blacklist | `opencti/connector-abuse-ssl:7.261210.0` |
| Поисковый backend | хостовый OpenSearch 2.19.5 (общий с Graylog, см. [docs/shared-opensearch.md](docs/shared-opensearch.md)); контейнер `opensearchproject/opensearch:3.8.0` сохранён под профилем `legacy-es` для отката |
| Redis | `redis:8.10.1` |
| RabbitMQ | `rabbitmq:4.3-management` |
| MinIO (silo) | `pgsty/silo:latest` |

## Установка

Требования: Podman + podman-compose, `vm.max_map_count >= 262144`, ~8 ГБ свободной RAM, ~20 ГБ диска.

```bash
mkdir -p ~/opencti && cd ~/opencti
cp deploy/docker-compose.yml deploy/rabbitmq.conf .
cp deploy/.env.template .env
cp -a deploy/security security-templates
# Заполнить в .env все __GENERATE__/__GENERATE_UUID__/__GENERATE_BASE64__:
#   openssl rand -hex 24            — пароли
#   uuidgen                         — токены и ID коннекторов
#   openssl rand -base64 32         — OPENCTI_ENCRYPTION_KEY
chmod 600 .env
OPENCTI_DIR="$HOME/opencti" SECURITY_SOURCE="$HOME/opencti/security-templates" \
  bash deploy/generate-opensearch-security.sh
OPENCTI_DIR="$HOME/opencti" bash deploy/start-opencti.sh
```

Генератор создаёт собственную PKI и bcrypt-хэши в `~/opencti/security`; эти файлы не входят в Git. OpenCTI использует отдельную учётную запись OpenSearch с доступом только к `opencti*` и проверкой CA. Подробности и миграция существующего стека — в `docs/security.md`.

07.12.2026 security проверен на восстановленной копии (`186110 / 186110`, `SECURITY_FIXTURE_OK`) и включён в production: HTTPS UI 200, 8 контейнеров, OpenSearch healthy, 401/200/403, TrafficLens — 1074 IOC без ошибок. Откат также фактически проверен (`SECURITY_ROLLBACK_OK`). Регламентная read-only проверка TLS, ролей и сертификатов: `bash /home/redos/opencti/check-opensearch-security.sh` → `SECURITY_CHECK_OK`.

Скрипт поднимает зависимости, ждёт готовности защищённого OpenSearch, стартует платформу, ждёт `http://127.0.0.1:8888/login` = 200, затем запускает worker и коннекторы. **Первая инициализация занимает 15–60 минут** (схема + словари) — это нормально, см. `docs/troubleshooting.md`.

Учётные данные администратора: переменные `OPENCTI_ADMIN_EMAIL` / `OPENCTI_ADMIN_PASSWORD` / `OPENCTI_ADMIN_TOKEN` из `.env`. В репозитории секретов нет и быть не должно.

## Интеграция с TrafficLens

TrafficLens использует отдельный service account **TrafficLens service** с ролью `APIACCESS_USETOKEN + KNOWLEDGE`: чтение индикаторов разрешено, изменение knowledge и администрирование запрещены. Токен хранится только на сервере в `~/opencti/TRAFFICLENS_CREDENTIALS.txt` с правами `600`.

```bash
bash deploy/configure-trafficlens-opencti.sh
```

Скрипт автоматически загружает `TL_OPENCTI_TOKEN` из service-файла (явно переданная переменная имеет приоритет), создаёт каталог резервных копий `~/opencti/backups/trafficlens-https-*` и настраивает HTTPS:

```
TL_OPENCTI_URL=https://opencti.apps.monitoring.test
TL_OPENCTI_TOKEN=<service token>
```

В Quadlet добавляется `AddHost=opencti.apps.monitoring.test:<адрес host.containers.internal>`, root CA Caddy копируется в `~/trafficlens/data/config/opencti-ca.pem`, а в YAML задаётся `iocs.opencti.verify_tls: /data/config/opencti-ca.pem`. Проверка сертификата остаётся включённой.

Затем скрипт перезапускает только `trafficlens`, ждёт состояния active/healthy и запускает `update-iocs --source opencti`; контейнеры OpenCTI не пересоздаются. Успех подтверждается маркером `TRAFFICLENS_OPENCTI_HTTPS_OK` только при `feed_ok` и `errs: 0`. Источник включается автоматически при наличии URL и токена (`trafficlens/config.py`). Ротация и откат описаны в `docs/runbook.md`.

Проверка сквозная: создать indicator через GraphQL (`indicatorAdd`) учётной записью с правом записи, выполнить `update-iocs`, убедиться, что IOC появился в `trafficlens.db`. Примеры — в `docs/integration.md`.

**Важно:** в BlockBoard попадают только IOC со score ≥ 80 и публичными адресами. Индикаторы OpenCTI с дефолтным score 50 будут видны в TrafficLens, но не заблокируются — это осознанное ограничение безопасности.

## Наполнение данными

В минимальном стеке включены два внешних импорта:

- **OpenCTI Datasets** — маркировки, организации и локации. Проверено 2026-12-06: 10 маркировок, 104 организации и 272 локации.
- **MITRE ATT&CK** — тактики, техники, группы, вредоносное ПО и связанные объекты. Первый запуск выполняется примерно через минуту после регистрации коннектора, обработка набора занимает дополнительное время. При проверке 2026-12-06 через GraphQL уже были доступны 151 группа (`intrusionSets`); полный импорт продолжался в фоне.
- **CISA KEV** (добавлен 2026-12-09) — каталог известно эксплуатируемых уязвимостей CISA: сущности Vulnerability (с флагом `x_opencti_cisa_kev`), Software и вендоры-Identity. API-ключ не требуется, интервал — раз в сутки (`CONNECTOR_DURATION_PERIOD=P1D`). Первый импорт — 1815 записей KEV. Примечание: коннектор CVE (NVD) в лаборатории не используется — `services.nvd.nist.gov` недоступен с redos-server.
- **AlienVault OTX** (добавлен 2026-12-09) — импульсы сообщества OTX: отчёты, индикаторы и виктимология (`targets` → страны/сектора), заполняет виджеты Most Targeted Victims / Targeted Countries / Latest Reports на главной. Нужен бесплатный API-ключ с [otx.alienvault.com](https://otx.alienvault.com) (`ALIENVAULT_API_KEY` в `.env`). Интервал — 30 минут, импорт импульсов с `2026-09-01`, включены `GUESS_MALWARE` и `GUESS_CVE`. ВНИМАНИЕ: `ALIENVAULT_TLP` принимает только `white/green/amber/red` — значения вида `TLP:CLEAR` падают с `ValueError`. Импорт идёт по подпискам аккаунта OTX: для большего объёма подпишись на интересных авторов импульсов в веб-интерфейсе OTX. Проверено 2026-12-11: подписка аккаунта — 9 574 импульса, бэклог импортирован, цикл 30 минут без ошибок; серии логов «0 pulse(s) since …» означают отсутствие новых импульсов на стороне OTX, а не сбой коннектора (состояние `latest_pulse_timestamp` совпадает с самым свежим импульсом в API).
- **Abuse.ch** (добавлены 2026-12-09) — четыре коннектора, один общий бесплатный Auth-Key с [auth.abuse.ch](https://auth.abuse.ch) (`ABUSECH_AUTH_KEY` в `.env`, один ключ на все три сервиса с ключом):
  - **URLhaus** — вредоносные URL (индикаторы Url + наблюдаемые, score по умолчанию 80, `THREATS_FROM_LABELS=true` создаёт малварь из меток). ВНИМАНИЕ: публичный CSV-фид закрыт — конфигурация с `URLHAUS_CSV_URL` падает с `ConfigValidationError`, обязателен `URLHAUS_AUTH_KEY`.
  - **ThreatFox** — IoC малвари и C2 (индикаторы с привязкой к малвари), интервал — раз в сутки.
  - **MalwareBazaar** — свежие образцы малвари (StixFile с хэшами), интервал — 6 часов, `TLP_LEVEL=clear` (принимает только `white/green/amber/red` в нижнем регистре).
  - **SSL Blacklist** — блэклист SSL/IP от abuse.ch, Auth-Key не нужен, но сам фид на 2026-12 практически пуст (545 байт, 0 записей) — оставлен на случай оживления.

Дополнительно подготовлен ограниченный импорт реальных IOC из TrafficLens (`deploy/export_seed_iocs.py` и `deploy/seed_opencti.py`). Отбираются 100 записей: 5 abuse.ch Feodo, 50 C2Intel IP, 20 Threatview C2 domains и 25 Threatview C2 IP. Скрипт пропускает уже существующие STIX-паттерны, поэтому повторный запуск не должен создавать дубликаты.

Проверено 2026-12-06: создано 100 индикаторов, ошибок 0; обратная синхронизация `update-iocs --source opencti` вернула `feed_ok`, 100 записей, 0 ошибок. Повторный запуск импорта: 0 создано, 100 пропущено, 0 ошибок — дубликаты не появились.

```bash
# Выполняется на redos-server; токен не записывается в скрипты.
podman cp deploy/export_seed_iocs.py trafficlens:/tmp/export_seed_iocs.py
podman exec trafficlens python3 /tmp/export_seed_iocs.py > /tmp/opencti-seed-iocs.json
cp deploy/seed_opencti.py /tmp/opencti-seed.py
set -a; . ~/opencti/ADMIN_CREDENTIALS.txt; set +a
python3 /tmp/opencti-seed.py
podman exec trafficlens python3 -m trafficlens update-iocs --source opencti
```

### Синхронизация BlockBoard → OpenCTI 2.0

`deploy/sync_blockboard_opencti.py` переносит активные IP и домены из BlockBoard в OpenCTI и поддерживает их lifecycle. SQLite открывается в режиме read-only; API BlockBoard и Keenetic не вызываются. По умолчанию выполняется dry-run, а `--audit` явно запускает полную сверку без изменений в OpenCTI и state-файле.

Для индикаторов, созданных этим импортёром, поддерживаются четыре действия:

- **create** — новый активный STIX-паттерн;
- **update** — изменение источника, причины, имени, `valid_from` или `valid_until`;
- **reactivate** — возврат отозванного IOC с явным нейтральным score и повторной проверкой TTL;
- **revoke** — перевод в `revoked=true` при наличии явно неактивной или истёкшей записи BlockBoard, без удаления истории.

Чужие индикаторы с тем же паттерном не принимаются под управление и не изменяются. Управляемый индикатор, полностью исчезнувший из базы BlockBoard, попадает в отчёт `missing_from_blockboard`, но автоматически не отзывается — это защита от массового отзыва при замене или повреждении БД. Дубли паттернов являются конфликтом и пропускаются.

Новым и реактивируемым объектам назначается score 50 (параметр `--score`), поскольку исходный confidence фида BlockBoard не хранит. При обычном обновлении score не изменяется и не конфликтует с decay OpenCTI. Время последнего наблюдения каждого активного IOC сохраняется после успешного apply в `~/opencti/blockboard-sync-state.json`, поэтому неизменённые карточки не перезаписываются каждый запуск. Неблокирующий `flock` запрещает параллельные запуски.

```bash
# На redos-server; используется service-token с KNUPDATE, без admin-прав.
# В SYNC_CREDENTIALS.txt также задан OPENCTI_URL=https://opencti.apps.monitoring.test
unset OPENCTI_ADMIN_TOKEN
set -a; . ~/opencti/SYNC_CREDENTIALS.txt; set +a
python3 ~/opencti/sync_blockboard_opencti.py --audit --report /tmp/blockboard-audit.json
python3 ~/opencti/sync_blockboard_opencti.py --apply --limit 1 --report /tmp/blockboard-pilot.json
python3 ~/opencti/sync_blockboard_opencti.py --apply --report /tmp/blockboard-apply.json
```

Это синхронизация по требованию, а не автоматическое расписание и не двусторонняя интеграция. Она не создаёт и не снимает блокировки на Keenetic. `--limit` ограничивает общее число действий всех типов. JSON-отчёт разделяет создания, обновления, реактивации, отзывы, конфликты и ошибки; при первой ошибке применение останавливается без слепого повтора mutation.

**Особенность lifecycle OpenCTI:** создание и реактивация могут изменить `valid_until` через decay-правило. Скрипт повторно сверяет даты и при необходимости вызывает `indicatorFieldPatch`; для бессрочной блокировки рассчитанная дата очищается. Если OpenCTI не сохранил ожидаемый TTL или `revoked`, операция считается ошибкой.

Тесты: `python3 -m unittest discover -s tests -v` — **49 сценариев**: 18 для идемпотентности, чужих IOC, дублей, lifecycle-дат, отзыва/реактивации, state и параллельного запуска; 8 для `check-opensearch-security.sh` через mock `podman`, `curl` и `openssl`; 9 для read-only сборщика метрик, lifecycle-классификации, pagination, audit-режима и textfile; 14 для evidence-ссылок и sightings. Обращения к production в тестах нет.

GitHub Actions (`.github/workflows/tests.yml`) запускает `bash -n deploy/*.sh` и все 49 тестов при каждом push и pull request на GitHub-hosted `ubuntu-latest` с Python 3.12. Self-hosted runner не используется: нагрузки на `redos-server` нет.

Ветка `main` защищена: merge требует актуальной ветки и успешного check `unit-tests`; правило действует и для администраторов. Force-push и удаление `main` запрещены. Изменения публикуются через feature branch и pull request, без обхода проверки.

Серверный audit версии 2.0 (2026-12-07): 1073 активных уникальных IOC, 976 управляемых индикаторов, 974 полностью совпадающих активных объекта, 99 активных внешних совпадений. Кандидаты на создание, обновление, реактивацию и отзыв — **0**; конфликты и `missing_from_blockboard` — **0**. State-файл не создавался, изменений в OpenCTI не выполнялось.

После перевода интеграций на service-токены повторный audit с токеном импортёра успешно прочитал 1076 индикаторов и выявил два новых кандидата на реактивацию из-за изменившихся данных BlockBoard; они не применялись. TrafficLens с read-only токеном получил 1074 IOC с нулём ошибок. Запреты на изменение для TrafficLens, удаление и администрирование для импортёра подтверждены отказами API с использованием несуществующих ID, без изменения реальных объектов.

После перевода обеих интеграций на HTTPS повторный запуск настроечного скрипта подтвердил `feed_ok`, 1074 IOC и `errs: 0`; HTTPS-audit импортёра завершился без ошибок и без создания state-файла. Два кандидата на реактивацию по-прежнему не применялись.

Первичный импорт 2026-12-07: в BlockBoard было 1076 активных уникальных IOC, в OpenCTI — 1076 индикаторов и 1076 уникальных STIX-паттернов. Создано 976 новых объектов, 100 уже существовали из TrafficLens. Итоговая сверка первичного импорта: 0 пропусков, 0 дублей, 0 ошибок источника, score и дат `valid_from`/`valid_until`.

## Связь IOC с расследованиями

`deploy/link_investigation_opencti.py` связывает существующий IOC с первичными доказательствами TrafficLens и IRIS и создаёт evidence-based sighting. По умолчанию работает dry-run; manifest проверяет совпадение indicator/job/alert ID, STIX-паттерна, HTTPS-ссылок и времени. Повторный apply идемпотентен, score, `revoked`, TTL, блокировки и атрибуция не изменяются. Несколько наблюдений одной пары `Indicator → System` OpenCTI объединяет в один sighting с общим диапазоном дат, счётчиком и набором ссылок; скрипт распознаёт такую агрегацию и не увеличивает счётчик повторно.

Проверенные наблюдения `evil-c2.example`: TrafficLens `20261123-101302-f172` → IRIS `1330` и TrafficLens `20261116-101302-91ba` → IRIS `1093`. Они объединены в sighting `3580101b-ed11-4955-ae55-824d31d24d01` с четырьмя внешними ссылками и `attribute_count=2`; повторная проверка не создала дубликатов. Наблюдения относятся к демонстрационным PCAP и не являются атрибуцией атаки.

Manifest, команды, фактические ID, восстановление после ошибки и ограничения: `docs/investigations.md`.

## Интерфейс и реальные данные

Общая панель после импорта MITRE ATT&CK и IOC лаборатории:

![Обзорная панель OpenCTI](docs/screenshots/dashboard.png)

Реестр IOC после импорта BlockBoard:

![Реестр индикаторов OpenCTI](docs/screenshots/indicators.png)

Карточка импортированного IOC с источником, STIX-паттерном, score и фактическим TTL BlockBoard:

![Карточка индикатора BlockBoard](docs/screenshots/indicator-detail.png)

Карточка группировки из MITRE ATT&CK с псевдонимами и атрибутами:

![Группировка APT28](docs/screenshots/intrusion-set-apt28.png)

Каталог MITRE ATT&CK:

![Техники MITRE ATT&CK](docs/screenshots/attack-patterns.png)

Карточка техники с описанием, родительской техникой, тактикой и платформой:

![Карточка техники T1003.008](docs/screenshots/attack-pattern-detail.png)

Состояние коннекторов, worker и очереди обработки:

![Интеграции OpenCTI](docs/screenshots/integrations.png)

## Резервное копирование

`deploy/backup-opencti.sh` создаёт ручную консистентную холодную копию четырёх volumes, конфигурации и credential-файлов. Writer'ы и зависимости останавливаются на короткое время, после архивации стек автоматически запускается и проверяется HTTPS UI. Расписание не создаётся.

```bash
bash /home/redos/opencti/backup-opencti.sh
bash /home/redos/opencti/verify-opencti-backup.sh \
  /home/redos/opencti/backups/opencti-YYYYMMDD-HHMMSS
```

Проверка восстанавливает архивы только во временные volumes, запускает `redis-check-rdb` и изолированный OpenSearch. Она ждёт восстановления всех primary shards и сверяет root-count индексов `opencti_*` отдельно от изменчивой телеметрии `top_queries-*`. Production не изменяется. Каталог содержит секреты и имеет права `700`; его необходимо копировать на внешнее хранилище отдельно. Полная инструкция, фактический результат проверки production и деструктивное восстановление — в `docs/backup.md`.

## Наблюдаемость

Read-only мониторинг собирает IOC, результат последнего apply и регулярного audit BlockBoard, очереди RabbitMQ, состояние восьми контейнеров, OpenSearch и диск хоста. Пользовательский `opencti-metrics.timer` запускается каждые 2 минуты, audit — каждые 15 минут. Изменения OpenCTI, BlockBoard и Keenetic не выполняются.

Метрики передаются в существующий Prometheus через `node_exporter` textfile collector; новых портов и контейнеров нет. В Grafana добавлен дашборд **«OpenCTI: состояние и синхронизация»** с 19 панелями:

https://grafana.apps.monitoring.test/d/opencti-ops-overview

В Prometheus загружена группа из 8 алертов: GraphQL, устаревшие метрики и audit, остановленные контейнеры, очереди и `OpenSearch red`. Последний apply отдельно отображается, но алерт на его давность отключён, пока синхронизация ручная — вместо него контролируется регулярный read-only audit.

Установка, метрики, правила, проверка и откат: `docs/observability.md`.

## Дашборды

Четыре настраиваемых дашборда внутри OpenCTI создаются идемпотентным скриптом `deploy/build_dashboards.py` (GraphQL `workspaceAdd` + `workspaceFieldPatch` с манифестом):

- **«География блокировок»** — карта стран заблокированных IoC; данные готовит `deploy/enrich_ioc_geo.py` (IPv4-индикатор → страна по ASN-таблице TrafficLens → observable + `located-at`);
- **«Лаборатория: IoC и блокировки»** — счётчики IoC (всего / score ≥ 80 / отозванные / sightings), динамика по дням, распределение по score, списки свежих IoC и sightings, heatmap активности; sightings переносит `deploy/sync_trafficlens_sightings.py` (точное совпадение по STIX-паттерну, `where_sighted` = `trafficlens.monitoring.test`);
- **«Обзор угроз (MITRE ATT&CK)»** — счётчики сущностей TI, новые Intrusion Sets и Malware, динамика Attack Patterns;
- **«Платформа: состав базы»** — объёмы сущностей и связей, распределения по типам, последние созданные объекты.

Формат манифеста и повторный запуск: `docs/dashboards.md`.

## Ограничения PoC

- OpenSearch использует self-signed PKI и internal users лаборатории; security audit отключён, ротация сертификатов выполняется вручную.
- GraphQL introspection выключен штатно — mutation проверять по документации OpenCTI.
- MITRE-коннектор импортирует базу ATT&CK в фоне долго — UI и API при этом работают.
- TrafficLens и импортёр BlockBoard используют отдельные service-токены с минимальными правами и ежегодной ротацией; admin-token остаётся только для администрирования, worker и коннекторов.
- TrafficLens и импортёр BlockBoard используют HTTPS через Caddy; HTTP остаётся только на loopback и во внутренней сети контейнеров OpenCTI.
- Следующий шаг укрепления хранения: внешнее хранение проверенных резервных копий.

## Документы

- `docs/runbook.md` — практический ранбук: ежедневные проверки, работа с IOC, импорт BlockBoard, запуск и регламент эксплуатации.
- `docs/integration.md` — детали интеграции и сквозной тест.
- `docs/investigations.md` — evidence-ссылки TrafficLens/IRIS, sightings, manifest и идемпотентность.
- `docs/backup.md` — холодный backup, независимая проверка восстановления и порядок аварийного восстановления.
- `docs/security.md` — собственная PKI, роли OpenSearch, isolated-тест, миграция и откат.
- `docs/observability.md` — read-only метрики, Grafana, алерты, установка и откат мониторинга.
- `docs/troubleshooting.md` — разбор реальных проблем развёртывания (медленный OpenSearch, crash-loop, `--force-recreate`, pkill и др.).
