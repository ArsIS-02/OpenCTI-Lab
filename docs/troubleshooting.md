# Troubleshooting OpenCTI в лаборатории

Реальные проблемы, встреченные при развёртывании (2026-12-06), и их решения.

## 1. OpenSearch очень долго стартует

**Симптомы:** контейнер `starting` 20–45 минут, `curl localhost:9200` не отвечает, JVM получает мало CPU.

**Причина:** нехватка CPU на хосте (load average 40–50 при 4 ядрах), а не ошибка конфигурации. Проверять `uptime`, `vmstat 1 3`, `podman stats`.

**Что делать:** убрать конкурентную нагрузку (не запускать `dnf`-обновления и тяжёлые старты одновременно), остановить crash-loop'ы потребителей (см. ниже) и просто ждать. Признаки прогресса: рост `docs.count` в `_cat/indices/opencti_*`, сообщения «Extending resources for long processing task» в логах платформы (это продление init-lock, не ошибка).

## 2. Crash-loop платформы при неготовном OpenSearch

**Симптомы:** `opencti_opencti_1` рестартует (`fetch failed` / `ECONNREFUSED`), коннекторы рестартируют следом, каждый цикл съедает CPU.

**Решение:** разорвать круг — `podman stop opencti_opencti_1 opencti_worker_1 opencti_connector-opencti_1 opencti_connector-mitre_1`, дождаться готовности OpenSearch, затем запускать последовательно: платформа → UI 200 → worker/коннекторы. Именно так работает `deploy/start-opencti.sh`.

## 3. `podman-compose up -d --force-recreate opencti` пересоздаёт ВСЁ

**Симптом:** просили пересоздать один контейнер, а пересоздались все, включая OpenSearch с его долгим прогревом.

**Решение:** использовать `podman-compose up -d --no-deps opencti` (без `--force-recreate` для всего проекта) либо `podman stop/start` для точечных операций.

## 4. RabbitMQ `unhealthy`, но AMQP работает

Healthcheck `rabbitmq-diagnostics -q ping` не укладывается в таймаут под нагрузкой. Диагностика: если в логах «accepting AMQP connection … authenticated successfully» — транспорт жив, статус можно игнорировать. Если AMQP молчит — перезапустить RabbitMQ, затем платформу.

## 5. Кластер OpenSearch `red` после рестарта

Шарды восстанавливаются (`active_shards_percent` растёт). Проверка: `_cluster/allocation/explain` — `current_state: started` у «красного» индекса означает, что он уже поднялся. Дождаться `yellow`/`green`, ничего не пересоздавать. Проверить `df -h` на всякий случай.

## 6. `000` при проверке UI

`curl` возвращает 000 = нет HTTP-ответа (порт не слушает). Это **не** firewalld и **не** SELinux: loopback не фильтруется, AVC-отказов нет (`ausearch -m avc -ts recent`). HTTP-сервер OpenCTI начинает слушать только после инициализации/загрузки модулей.

## 7. `pkill -f` убивает собственную команду

`pkill -f "opencti-finish.sh"` в удалённой команде совпадает со своей же командной строкой и убивает свой shell. Использовать `pkill -f "[o]pencti-finish.sh"`.

## 8. Ошибки env OpenSearch

- `setting [plugins.security.disabled] already set` — нельзя одновременно `plugins.security.disabled=true` и `DISABLE_SECURITY_PLUGIN=true`. Оставить только `DISABLE_SECURITY_PLUGIN=true`.
- Security demo installer ругается на слабый hex-пароль — при disabled security переменная `OPENSEARCH_INITIAL_ADMIN_PASSWORD` не нужна, убрать.

## 9. Healthcheck UI

`/health?health_access_key=...` без корректного ключа даёт 404. Рабочий признак готовности UI — `GET /login` = 200 (healthcheck в compose использует `wget -qO- http://localhost:8080/login`).

## 10. Таймауты SSH при долгих ожиданиях

Долгие wait-циклы запускать отсоединённо (`nohup ... > log 2>&1 &`), а не держать SSH-сессию. Иначе обрыв клиента убивает сценарий на середине, а воркеры остаются незапущенными.

## 11. Первый запуск коннекторов: `KeyError: 'name'`

**Симптомы:** `connector-opencti` и/или `connector-mitre` падают в `OpenCTIConnectorHelper` при поиске `Connector auto generated token`, хотя служебный пользователь и токен в платформе уже созданы.

**Подтверждённая причина (pycti в образах 7.261204.1):** при первом создании служебного пользователя коннектор помещает в `user["api_tokens"]` ответ `create_token`; в этом ответе нет поля `name`. Следующая ветка той же инициализации обращается к `item["name"]` и вызывает `KeyError`. При повторном запуске пользователь уже существует, токены читаются через GraphQL с полями `id` и `name`, поэтому ошибка исчезает.

**Решение без смены версии и отключения service accounts:**

```bash
podman restart opencti_connector-opencti_1 opencti_connector-mitre_1
# Если restart завершился ошибкой cgroup и контейнер остался Exited:
podman start opencti_connector-opencti_1
```

Проверять не только `Up`, но и журналы: должны быть `Connector registered with ID` и `Schedule next run of connector`, без traceback. Для диагностики в compose добавлено `CONNECTOR_LOG_LEVEL=info`. Отключать `CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT` или переключаться на `rolling` для этого дефекта не требуется.

Первый запуск MITRE планируется примерно через минуту после регистрации. Наличие контейнера `Up` само по себе не доказывает импорт: проверить `attackPatterns(first: 1) { pageInfo { globalCount } }` через GraphQL.

## 12. MITRE зарегистрирован, но не запускается из-за `last_run`

**Симптомы:** раз в минуту появляются только `Starting schedule` и `Schedule next run`, а `attackPatterns` остаётся 0. В `connector.connector_state` при этом записан недавний `last_run`, поэтому коннектор считает интервал ещё не истёкшим.

Сначала проверить состояние:

```graphql
query {
  connector(id: "<CONNECTOR_MITRE_ID>") { id name connector_state }
}
```

**Сначала исключить активный импорт:** проверить `podman logs --since 15m opencti_worker_1` и очередь `push_<CONNECTOR_MITRE_ID>` в RabbitMQ. Если worker создаёт объекты или очередь обрабатывается, `last_run` не сбрасывать: повторный запуск поставит те же наборы в очередь ещё раз. Нулевой `attackPatterns` на раннем этапе нормален — в журнале могут сначала создаваться identity, intrusion-set и external-reference.

Сброс нужен только если активной работы и очереди нет, а данных действительно нет. Тогда остановить коннектор и сбросить состояние через штатный `pingConnector` (значение `state` — строка `null`, как её отправляет pycti):

```graphql
mutation {
  pingConnector(
    id: "<CONNECTOR_MITRE_ID>"
    state: "null"
  ) { id connector_state }
}
```

Затем `podman start opencti_connector-mitre_1`. В журнале должны появиться `Connector will run now`, `Fetching MITRE datasets`, `sending bundle to queue`. После этого worker обрабатывает очередь RabbitMQ; десятки тысяч ожиданий — нормально для полного ATT&CK. Сущности появляются постепенно, поэтому снова проверить `attackPatterns`, не перезапуская worker во время обработки.

## 13. Повторные дубли служебных сущностей: «An unknown error occurred»

**Симптомы:** UI отвечает «An unknown error occurred», в логах платформы `DATABASE_ERROR ... "Expect only one response"` при обращении к Settings/MigrationStatus/EntitySetting.

**Причина:** повторная инициализация (миграции, рестарты на нездоровом кластере) создаёт дубли служебных сущностей в `opencti_internal_objects`. В инциденте 13.12.2026 удалено 82 документа-дубликата: Settings, MigrationStatus, EntitySetting (47), Status, StatusTemplate, RetentionRule, FintelTemplate (10), EmailTemplate, Notifier.

**Что делать:** найти дубли группировкой по `entity_type` + имени и удалить лишние, оставляя документ с наибольшим числом связей (на redos-server: `/tmp/check_dupes.py` — поиск, `/tmp/dedupe2.py --apply` — удаление), затем `podman restart opencti-opencti-1`. Урок: после любого переноса или повторной инициализации схемы проверка дублей обязательна — см. также раздел «Попутно исправлено» в [shared-opensearch.md](shared-opensearch.md).

## 14. «User trying to create the data has missing markings»

**Симптомы:** коннекторы и worker не могут создавать сущности; в логах ошибка про отсутствующие маркировки у служебного пользователя.

**Причина:** при повторной инициализации маркировки TLP/PAP пересоздаются с **новыми** `internal_id`, а связи `accesses-to` групп продолжают указывать на старые id. Группы «теряют» маркировки, и любые их дочерние пользователи (включая служебных) не проходят проверку доступа.

**Что делать:** перепривязать связи групп к актуальным маркировкам по имени (на redos-server: `/tmp/remap_markings.py --apply`; в инциденте 13.12.2026 перепривязано 36 связей у 4 групп), затем `podman restart opencti-opencti-1 opencti-worker-1`.

## 15. Коннектор «жив», но не импортирует: кэш состояния

**Симптомы:** каждую минуту в логах только `Schedule next run`, импорта нет; прямая правка `connector_state` в индексе не помогает.

**Причина:** состояние коннектора кэшируется платформой — правка индекса напрямую не подхватывается. Кроме того, id коннектора, найденный в `internal_objects`, может быть протухшим: актуальные id брать только из GraphQL.

**Что делать:**

```graphql
query { connectors { id name } }
mutation { resetStateConnector(id: "<id из запроса выше>") }
```

Затем при необходимости `podman restart opencti-connector-<имя>-1`. Так 13.12.2026 перезапущены OpenCTI Datasets и CISA KEV.

## 16. Purge очереди RabbitMQ роняет индекс при работающем воркере

**Симптомы:** `rabbitmqctl purge_queue` падает, в логах RabbitMQ crash `rabbit_classic_queue_index_v2` (pending acks от воркера).

**Правильный порядок:**

```bash
podman stop opencti-worker-1
podman exec opencti-rabbitmq-1 rabbitmqctl purge_queue <queue>
podman start opencti-worker-1
```

Небольшой остаток (единицы тысяч сообщений) воркер доедает сам, повторный purge не нужен. Накопление ~90 тыс. сообщений AlienVault OTX 13.12.2026 — следствие недельного отставания коннектора, а не ошибки.

## 17. Пустые гео-виджеты и виджет уязвимостей после миграции

**Причина:** данные коннекторов при миграции не переносились (см. [shared-opensearch.md](shared-opensearch.md)); справочник стран (OpenCTI Datasets) и связи `located-at` появятся только после полного цикла коннекторов.

**Что делать:** для BlockBoard-индикаторов гео-обогащение запускается вручную:

```bash
cd /home/redos/opencti && . ./.env
python3 enrich_ioc_geo.py --apply       # IPv4 → Country (749 связей, 51 страна)
python3 enrich_ioc_geo_city.py --apply  # IPv4 → City (298 связей, 86 городов)
```

Виджет «Most Active Vulnerabilities» зависит от коннектора CISA KEV: если пуст — проверить его импорт и при необходимости сделать `resetStateConnector` (см. раздел 15). Полный импорт KEV (~1800 CVE) занимает десятки минут.

**Рекомендация:** добавить оба `enrich_ioc_geo*.py` в `blockboard-opencti-sync.timer` после `sync_blockboard_opencti.py`, чтобы гео-связи восстанавливались автоматически для новых индикаторов.
