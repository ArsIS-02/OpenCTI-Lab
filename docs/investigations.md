# Связь IOC с доказательствами расследования

`deploy/link_investigation_opencti.py` связывает **один уже существующий индикатор OpenCTI** с конкретным отчётом TrafficLens и алертом IRIS, после чего создаёт evidence-based STIX sighting. Это ручной повторяемый сценарий для аналитика, а не фоновая синхронизация.

## 1. Что создаётся и что не меняется

Для подтверждённого manifest инструмент создаёт только недостающие объекты:

1. Внешнюю ссылку на отчёт TrafficLens.
2. Внешнюю ссылку на карточку алерта IRIS.
3. Связи обеих ссылок с индикатором.
4. При отсутствии — реальный наблюдаемый актив типа `System`.
5. Один STIX sighting от индикатора к этому активу с обеими ссылками как доказательствами.

**Внешняя ссылка** помогает открыть первичные материалы. **Sighting** означает только то, что индикатор наблюдался в указанном источнике в заданное время. Ни то ни другое не является атрибуцией группировки, подтверждением компрометации хоста или командой на блокировку.

Инструмент не создаёт индикаторы и не меняет `x_opencti_score`, `revoked`, `valid_from`, `valid_until`. Он не обращается к BlockBoard или Keenetic, не создаёт расписание и не привязывает IOC к intrusion set, malware или threat actor.

## 2. Обязательная доказательная цепочка

До запуска необходимо независимо сверить первичные источники:

- в TrafficLens SQLite (`sightings`) найти `type`, `value`, `job_id` и фактический `ts` наблюдения;
- в IRIS открыть detail-запись алерта и проверить `fields.ioc`, `fields.ioc_type`, `fields.tl_report` и время события;
- убедиться, что job ID в `tl_report` совпадает с TrafficLens;
- найти существующий индикатор OpenCTI и сверить его ID и STIX-паттерн;
- указать реальный наблюдаемый узел, а не фиктивную организацию или группировку.

Manifest валидируется до любых mutation:

- поддерживаются нормализованные `domain` и IP-адреса; паттерн должен точно соответствовать типу и значению;
- URL TrafficLens должен иметь путь `/jobs/<job_id>` из того же manifest;
- URL IRIS должен иметь путь `/alerts/<alert_id>` из того же manifest;
- допускаются только абсолютные HTTPS-ссылки без учётных данных;
- время IRIS должно отличаться от наблюдения TrafficLens не более чем на 5 минут;
- `observed_system` всегда создаётся как `System`, с описанием контекста наблюдения.

Время sighting берётся из TrafficLens, а не из момента запуска скрипта. Для первого наблюдения `first_seen` и `last_seen` равны ему, `attribute_count=1`, `x_opencti_negative=false`. OpenCTI 7 объединяет последующие наблюдения той же пары `Indicator → System`: `first_seen` становится минимальным, `last_seen` — максимальным, `attribute_count` увеличивается, а external references накапливаются. Скрипт распознаёт уже представленное наблюдение по двум `external_id` и попаданию его времени в этот диапазон, поэтому повторный apply не увеличивает счётчик.

## 3. Подтверждённые примеры

### Первое наблюдение

Для лабораторного наблюдения восстановлена цепочка:

| Элемент | Подтверждённое значение |
|---|---|
| IOC | `evil-c2.example`, тип `domain` |
| OpenCTI indicator | `d4e1e666-82a6-4806-9699-3fec0a4012fe` |
| STIX pattern | `[domain-name:value = 'evil-c2.example']` |
| TrafficLens job | `20261123-101302-f172` |
| Время в TrafficLens | `2026-11-23T05:14:13.448066Z` |
| IRIS alert | `1330` |
| Время события IRIS | `2026-11-23T05:14:13.500000Z` |
| Graylog event | `01M83D8SQ062AF15HB7NYPS03S` |
| Наблюдаемый узел | `redos-server.monitoring.test` |

Отчёт: https://trafficlens.apps.monitoring.test/jobs/20261123-101302-f172#ioc

Алерт: https://iris.apps.monitoring.test/alerts/1330

Домен `.example` зарезервирован для документации и примеров, а PCAP — демонстрационный. Поэтому sighting фиксирует работу лабораторного конвейера обнаружения, но не утверждает наличие реальной атаки.

Фактически созданы:

- TrafficLens external reference: `03820722-c116-4f75-ba4c-b1dde7e4319e`;
- IRIS external reference: `45806105-d119-4dcd-a825-3b282ec14e50`;
- System identity: `01d77978-afdf-4359-8875-21dcc6942b40`;
- sighting: `3580101b-ed11-4955-ae55-824d31d24d01`.

После повторного `--apply` план изменений пуст, дубликаты не созданы, post-apply verification пройдена. У индикатора остались прежние score `50`, `revoked=false`, `valid_from=2026-11-30T15:17:02.352Z` и `valid_until=2026-12-07T15:17:02.352Z`. Это исторические значения на момент проверки, а не рекомендуемый TTL для других IOC.

### Второе наблюдение того же IOC

Независимо подтверждена вторая цепочка для того же индикатора и System-актива:

| Элемент | Подтверждённое значение |
|---|---|
| TrafficLens job | `20261116-101302-91ba` |
| Время в TrafficLens | `2026-11-16T05:14:10.674332Z` |
| IRIS alert | `1093` |
| Время события IRIS | `2026-11-16T05:14:10.727000Z` |
| TrafficLens external reference | `4731df11-6b4d-408d-9d9c-813dfe246b4d` |
| IRIS external reference | `b7a175de-16c4-4df7-8285-6e24d797ee1e` |

Отчёт: https://trafficlens.apps.monitoring.test/jobs/20261116-101302-91ba#ioc

Алерт: https://iris.apps.monitoring.test/alerts/1093

Первый apply завершился ошибкой `post-apply verification failed: sighting evidence differs`: старая проверка ожидала отдельный sighting с `attribute_count=1`. Последующее read-only чтение показало, что mutation фактически выполнена, но OpenCTI объединил наблюдение с уже существующим sighting. Слепой повтор не выполнялся.

Исправленная версия распознала агрегат и подтвердила результат: остался один sighting `3580101b-ed11-4955-ae55-824d31d24d01`, `first_seen=2026-11-16T05:14:10.674Z`, `last_seen=2026-11-23T05:14:13.448Z`, `attribute_count=2`, четыре external references. Повторный apply имеет пустой план, проходит verification и не увеличивает Count. Score `20`, `revoked=true` и даты индикатора остались без изменений.

### Снимки подтверждённой цепочки

Карточка индикатора со STIX-паттерном, источником и текущим lifecycle:

![Карточка IOC и его текущий lifecycle](screenshots/investigation-indicator.png)

На момент съёмки срок `valid_until` уже истёк. Поэтому штатный expiration scheduler OpenCTI установил score `20` и `Revoked: Yes`; это не действие `link_investigation_opencti.py`, который lifecycle индикатора не меняет.

Внешние ссылки ведут непосредственно на подтверждённые отчёт TrafficLens и алерт IRIS:

![Внешние ссылки TrafficLens и IRIS](screenshots/investigation-external-references.png)

Sighting связывает IOC с реальным System-активом. Актуальный снимок показывает диапазон двух наблюдений и `Count = 2`:

![Агрегированный sighting с Count 2](screenshots/investigation-sighting.png)

Отдельный снимок показывает все четыре external references: по отчёту TrafficLens и алерту IRIS для каждого из двух наблюдений:

![Четыре external references агрегированного sighting](screenshots/investigation-sighting-references.png)

## 4. Запуск

Выполняется на `redos-server` с существующим service-токеном импортёра. Права `APIACCESS_USETOKEN`, `KNOWLEDGE`, `KNOWLEDGE_KNUPDATE` достаточны; admin-token не нужен.

```bash
unset OPENCTI_ADMIN_TOKEN
set -a
. ~/opencti/SYNC_CREDENTIALS.txt
set +a

# Только чтение и план, изменений нет.
python3 ~/opencti/link_investigation_opencti.py \
  --manifest ~/opencti/investigation-manifest.json \
  --report ~/opencti/investigation-dry-run.json

# Применение одного проверенного manifest.
python3 ~/opencti/link_investigation_opencti.py \
  --manifest ~/opencti/investigation-manifest.json \
  --apply \
  --report ~/opencti/investigation-apply.json
```

Образец: `deploy/investigation-manifest.example.json`. Для другого расследования нужно сформировать новый manifest по первичным доказательствам, а не просто заменить значение IOC наугад.

Успешный apply заканчивается `"failed": null` и `"verification.passed": true`. В `protected_indicator_fields` возвращаются score, `revoked` и даты индикатора для контроля неизменности.

## 5. Идемпотентность и ошибки

- External reference идентифицируется парой `source_name + external_id`; несовпадение сохранённого URL считается конфликтом.
- Уже существующая глобальная ссылка используется повторно, даже если предыдущий запуск остановился до связи с индикатором.
- System identity ищется по точному имени и типу. Одноимённая организация не переиспользуется.
- Sighting сначала ищется как агрегат, уже содержащий доказательство: должны совпасть `fromId` и `toId`, присутствовать оба `external_id`, время наблюдения должно входить в диапазон `first_seen`—`last_seen`, `attribute_count >= 1`, `x_opencti_negative=false`.
- Для отдельного первого наблюдения сохраняется exact fallback по времени, `attribute_count=1`, `x_opencti_negative` и детерминированному описанию с job/alert ID.
- OpenCTI 7 хранит время sighting с точностью до миллисекунд. Сравнение выполняется с той же точностью, поэтому `.448066Z` в manifest и `.448Z` в OpenCTI не приводят к дубликату.
- Post-apply verification заново читает индикатор и sighting, проверяет обе ссылки текущего наблюдения, актив, диапазон времени, Count и признак negative. При объединении с существующим объектом отчёт содержит `sighting.merged_into_existing=true` и `sighting.created=false`.

После первой ошибки применение останавливается. Таймаут mutation не доказывает, что она не выполнилась: сначала нужно прочитать объект и отчёт. Повторный запуск допустим после устранения причины; он не повторяет уже подтверждённые действия. Слепого автоматического retry нет.

JSON-отчёты записываются атомарно с правами `600`. Секреты в manifest и отчёты не помещаются.

## 6. Проверки

`tests/test_link_investigation_opencti.py` содержит 14 сценариев с mock GraphQL:

- dry-run без mutation;
- создание полной цепочки;
- повтор без дублей;
- восстановление после ошибки связи и после ответа на создание sighting;
- повторное использование существующих ссылок;
- миллисекундная точность OpenCTI;
- объединение двух независимых наблюдений в один sighting с четырьмя ссылками и `attribute_count=2`, затем повтор без mutation и увеличения Count;
- отказ при неверном job URL, времени IRIS, паттерне, типе identity, конфликте sighting и учётных данных в URL.

```bash
python3 -m unittest discover -s tests -v
```

Тесты не обращаются к production. Реальный применённый объём ограничен одним IOC, двумя наблюдениями, одним агрегированным sighting и четырьмя external references; два reactivation-кандидата BlockBoard этим сценарием не изменяются.
