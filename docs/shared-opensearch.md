# Общий OpenSearch для Graylog и OpenCTI

С 13.12.2026 OpenCTI использует **хостовый OpenSearch 2.19.5** (тот же инстанс, что обслуживает Graylog). Отдельный контейнер `opensearchproject/opensearch:3.8.0` выведен из эксплуатации и сохранён в compose под профилем `legacy-es` для отката.

## Зачем

На `redos-server` (4 ядра, 32 ГБ) работали два JVM-индексатора: OpenSearch Graylog (heap 8 ГБ) и OpenSearch OpenCTI (heap 3 ГБ). 13.12.2026 это привело к перегрузке хоста (load average 50–65) и простою записи логов Graylog (~13 минут, сообщения буферизовались в журнал Graylog и не потерялись). Консолидация освободила ~3 ГБ heap и ~30–35% CPU.

## Совместимость версий (факты на 13.12.2026)

- OpenCTI 7.x поддерживает Elasticsearch ≥ 8.0 / **OpenSearch ≥ 2.9**, движок определяется автоматически при старте ([docs.opencti.io](https://docs.opencti.io/latest/deployment/overview/)).
- Graylog 7.2+ поддерживает OpenSearch **до 3.7.x** включительно ([Compatibility Matrix](https://go2docs.graylog.org/current/downloading_and_installing_graylog/compatibility_matrix.htm)).
- Направление объединения только одно: OpenCTI → на OpenSearch Graylog (2.19.5 ≥ 2.9). Обратное (Graylog → OpenSearch 3.8.0 контейнера) превысило бы поддерживаемый Graylog максимум.

## Текущая архитектура

```text
redos-server.monitoring.test
├── OpenSearch 2.19.5 (хост, systemd, heap 8 ГБ, 0.0.0.0:9200)
│     ├── индексы graylog_*, gl-*           (Graylog 7.3.0-alpha.2)
│     └── индексы opencti_*                 (OpenCTI 7.261204.1)
└── OpenCTI (rootless podman, сеть opencti_default)
      platform / worker / 8 коннекторов ──► http://169.254.1.2:9200
```

`169.254.1.2` — адрес хоста внутри rootless-сети podman (`--map-guest-addr` у pasta). У rootless podman **нет bridge-интерфейса на хосте**: прямой доступ хост → IP контейнера невозможен, а контейнер → хост идёт через этот адрес.

Изменения в `docker-compose.yml`:

- `ELASTICSEARCH__URL=http://169.254.1.2:9200` (без TLS/учётки — хостовый инстанс без security-слоя);
- из `depends_on` платформы убран `opensearch`;
- сервис `opensearch` переведён в `profiles: ["legacy-es"]` — не стартует по умолчанию.

## Как выполнялась миграция (13.12.2026)

1. Бэкап конфигурации Graylog (`/usr/local/bin/graylog-config-backup.sh`, см. [runbook Грейлога](https://github.com/ArsIS-02/Graylog_streams-alerts)).
2. Остановлены writers OpenCTI (platform, worker, коннекторы) для консистентной копии.
3. В хостовой OpenSearch доустановлен плагин **opensearch-index-management 2.19.5.0** — без него OpenCTI не может создать ISM-политики ролловера (`Creating lifecycle policy fail`). Внимание: `artifacts.opensearch.org` отдавал 403, рабочий источник — `https://ci.opensearch.org/ci/dbc/distribution-build-opensearch/<версия>/latest/linux/x64/tar/builds/opensearch/plugins/opensearch-index-management-<версия>.0.zip`. После установки — рестарт OpenSearch (пауза поиска Graylog ~1 мин, журнал буферизует).
4. Платформа запущена на пустом кластере — схема (14 индексов, алиасы, ISM-политики) создана самой OpenCTI.
5. Перенесены только собственные данные: `opencti_internal_objects` (512 док.) и `opencti_internal_relationships` (92 док.) — пользователи, токены, настройки, кастомные дашборды. Скрипты scroll→bulk: `deploy/migration/dump_indices.py`, `deploy/migration/load_dump.py`.
6. Данные коннекторов (~8,2 млн документов: MITRE, OTX, CISA KEV, abuse.ch) **не переносились** — коннекторы перекачивают их самостоятельно в фоне.
7. BlockBoard-индикаторы восстановлены штатным `sync_blockboard_opencti.py --apply` (276 индикаторов); демо-sightings — `link_investigation_opencti.py` с сохранёнными манифестами `investigation-manifest*.json`.
8. Старые контейнеры и поды (`pod_opencti`, `pod_openctisec`, контейнеры вида `opencti_*_1`) удалены. Внимание: `podman compose` (docker-compose v5) создаёт контейнеры с дефисами (`opencti-redis-1`), а старый podman-compose — с подчёркиваниями; при переезде появились дубликаты redis/rabbitmq/minio с одинаковыми сетевыми алиасами — их нужно удалить вручную.
9. Кластер после установки ISM был yellow из-за реплик системных индексов `.opendistro-ism-*`/`.opendistro-job-scheduler-lock` на однонодовом кластере — выставлен `number_of_replicas: 0`.

## Попутно исправлено

- **Белый экран UI после переноса internal-индексов.** Причина: платформа при первом старте на пустом кластере создала дефолтные сущности (Capabilities, Roles, Groups, Settings, admin и т.д.), а последующая загрузка выгрузки добавила их старые копии с теми же natural keys, но другими `_id` — 71 дубликат объектов + 41 связь + дубль `MigrationStatus`. Симптомы: пустой `<div id="root">` при всех ресурсах 200 OK, `[INIT] ... MigrationStatus: Expect only one response` в логах платформы. Лечение: удалить свежие (init-created) дубликаты, оставив восстановленные — `deploy/migration/fix_dupes.py --apply`, затем `podman restart` платформы. Урок: при переносе `internal_objects` на свежеинициализированную схему дедупликация по natural keys обязательна.
- **Аудит-шторм minio**: journal хоста заполнялся PATH-событиями auditd по `/data/.minio.sys/...` от сканера minio при `rate_limit = 0` (без лимита, 615 событий потеряно). Установлен лимит 300 событий/с: `-r 300` в `/etc/audit/rules.d/00-rate-limit.rules` (в этом дистрибутиве РЕД ОС ключ `rate_limit` в `auditd.conf` не поддерживается — auditd падает с exit code 6; лимит задаётся только через auditctl/правила).
- Платформа логирует `Engine attachment processor configuration fail` — в хостовой сборке нет плагина `ingest-attachment` (нужен только для полнотекстового поиска по содержимому файлов). Некритично; при необходимости ставится так же, как ISM.

## Откат

```bash
cd /home/redos/opencti
cp docker-compose.yml.bak-20261213 docker-compose.yml   # или git checkout
podman compose --profile legacy-es up -d opensearch      # поднять старый OpenSearch 3.8.0
podman compose up -d                                     # пересоздать платформу на старом URL
```

Данные старого кластера сохранены в volume `esdata` (8,2 млн документов на 07:00 UTC 13.12.2026). Выгрузки internal-индексов: `/tmp/dump_opencti_internal_*.ndjson` (удалить после стабилизации).

## Эксплуатационные заметки

- Хостовый OpenSearch слушает `0.0.0.0:9200` без аутентификации — и Graylog, и OpenCTI ходят без учётных данных. В лаборатории приемлемо; при выносе за пределы хоста — включить security или ограничить `network.host`.
- Обновления OpenSearch теперь общие: версия должна попадать в пересечение матриц совместимости Graylog и OpenCTI.
- ISM-политики OpenCTI (rollover 50 ГБ / 365 дней / 75 млн документов) создаются платформой автоматически; удаление старых индексов OpenCTI — штатно через платформу или ISM.

## Чек-лист после миграции (опыт 13.12.2026)

После переключения на общий OpenSearch в тот же день всплыли отложенные проблемы; все разобраны в [troubleshooting.md](troubleshooting.md):

1. **Дубли служебных сущностей** — UI «An unknown error occurred», `Expect only one response` (раздел 13). Проверку дублей прогонять после любой повторной инициализации, а не только сразу после переноса.
2. **Отвалившиеся маркировки групп** — `missing markings` у служебных пользователей (раздел 14): маркировки TLP/PAP пересоздаются с новыми id, связи групп надо перепривязать.
3. **Кэш состояния коннекторов** — «Schedule next run» без импорта лечится только `resetStateConnector` через GraphQL, правка индекса бесполезна (раздел 15).
4. **Purge очередей RabbitMQ** — только при остановленном воркере (раздел 16).
5. **Гео-виджеты и KEV** — пустые дашборды до полного цикла коннекторов; BlockBoard-индикаторы обогащаются вручную `enrich_ioc_geo*.py` (раздел 17).
