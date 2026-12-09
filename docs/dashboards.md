# Дашборды OpenCTI

Три настраиваемых дашборда (workspaces) создаются скриптом
`deploy/build_dashboards.py` через GraphQL API. Скрипт идемпотентен:
при повторном запуске обновляет манифест существующего дашборда с тем же
именем, не создавая дублей.

```bash
# на redos-server
python3 deploy/build_dashboards.py
```

Требования: файл `~/opencti/ADMIN_CREDENTIALS.txt` с `OPENCTI_ADMIN_TOKEN`
(создаётся при развёртывании), доступ к `http://127.0.0.1:8888/graphql`.

## Состав дашбордов

### Главная страница (`/dashboard`)

Встроенная сводка платформы. Виджеты «Most Targeted Victims / Countries»,
«Most Active Vulnerabilities» и «Latest Reports» наполняются данными
коннектора AlienVault OTX: связи `targets` → Identity/Location и
`targets` → Vulnerability появляются по мере импорта импульсов.

![Главная страница OpenCTI](screenshots/dashboard-main.png)

Виджет «Relationships Created» по дизайну показывает диапазон до конца
прошлого месяца (`lastDayOfThePreviousMonth()`), поэтому связи текущего
месяца в нём не видны — это не ошибка.

### 0. «География блокировок»

Гео-обогащение IoC (`deploy/enrich_ioc_geo.py` + `deploy/enrich_ioc_geo_city.py`):

- карта по городам и топ городов (IPv4-Addr → located-at → City);
- карта по странам и топ стран (IPv4-Addr → located-at → Country);
- счётчики: IPv4-наблюдаемые, связи located-at, стран в базе, города;
- список последних гео-связей.

![География блокировок: счётчики, карта и топ городов](screenshots/dashboard-geo-1.png)

![География блокировок: карта стран и последние гео-связи](screenshots/dashboard-geo-2.png)

Карты и топы используют перспективу relationships с атрибутом
`internal_id` («Entity» в UI) и `isTo: true` — только так distribution
возвращает целевые сущности City/Country с координатами
(`latitude`/`longitude`), без которых карта пустая. С атрибутом
`entity_type` карта точек не рисует.

Страны создаются скриптом `enrich_ioc_geo.py`: каждому IPv4-индикатору
BlockBoard сопоставляется страна по ASN-таблице TrafficLens
(`~/trafficlens/data/asn.tsv.gz`), создаются наблюдаемый `IPv4-Addr` и связь
`located-at` к существующей сущности Country (поиск по ISO alpha-2 в
`x_opencti_aliases`).

Города создаются скриптом `enrich_ioc_geo_city.py` по офлайн-базе
MaxMind GeoLite2-City (`~/GeoLite2-City.mmdb`, требуется
`pip3 install --user maxminddb`): для каждого IPv4-индикатора создаются
сущность City (имя + координаты) и связи `IPv4-Addr -> City -> Country`.
Дедупликация городов — по (имя, ISO страны, координаты с точностью 0.1°).
Часть адресов (~26%) не имеет города в GeoLite (дата-центры, anycast) —
это норма, они остаются только на карте стран.

Оба скрипта по умолчанию работают в режиме `--count-only` без изменений;
создание — только с `--apply`. Скрипты идемпотентны: существующие
наблюдаемые, города и связи пропускаются.

```bash
python3 deploy/enrich_ioc_geo.py                      # только статистика
python3 deploy/enrich_ioc_geo.py --apply --report /tmp/ioc-geo.json
python3 deploy/enrich_ioc_geo_city.py                 # только статистика
python3 deploy/enrich_ioc_geo_city.py --apply --report /tmp/ioc-geo-city.json
```

### 1. «Лаборатория: IoC и блокировки»

Данные синхронизации BlockBoard → OpenCTI:

- счётчики: всего IoC, IoC со score ≥ 80, отозванные, sightings;
- vertical-bar: новые IoC по дням;
- donut: распределение IoC по score;
- списки: свежие IoC (имя, score, создан, действует до), sightings;
- heatmap: активность создания IoC.

![Лаборатория: IoC и блокировки](screenshots/dashboard-ioc.png)

### 2. «Обзор угроз (MITRE ATT&CK)»

Внешний threat intelligence из коннекторов MITRE и OpenCTI Datasets:

- счётчики: Attack Patterns, Malware, Intrusion Sets, Campaigns;
- line: новые сущности TI по дням (три серии);
- списки: новые Intrusion Sets и Malware;
- vertical-bar: Attack Patterns по дням.

![Обзор угроз (MITRE ATT&CK)](screenshots/dashboard-threats.png)

### 3. «Платформа: состав базы»

Объёмы знаний платформы:

- счётчики: всего сущностей, связей, индикаторов, идентичностей;
- donut: сущности по типам;
- horizontal-bar: связи по типам;
- список последних созданных сущностей.

![Платформа: состав базы](screenshots/dashboard-platform.png)

## Технические детали

- Дашборд — это `Workspace` с `type: "dashboard"`; виджеты хранятся в поле
  `manifest` (base64 от JSON `{widgets, config}`).
- Создание: `workspaceAdd`, затем `workspaceFieldPatch` с ключом `manifest`.
- Формат виджета соответствует экспортному формату OpenCTI 6.5+/7.x
  (проверен по интеграционным тестам `workspace-file-export-import-test.ts`
  апстрима): типы `number`, `list`, `donut`, `line`, `vertical-bar`,
  `horizontal-bar`, `heatmap`, `text` и др.; перспективы `entities` /
  `relationships`; фильтры `FilterGroup`.
- Диапазон дат не зашит в виджеты — переключается глобальным селектором
  дашборда в UI.
- Колонки списков связей в дашбордах: только `entity_type`,
  `from_entity_type` / `from_relationship_type`, `to_entity_type` /
  `to_relationship_type`, `created`, `created_at`, `createdBy`,
  `objectMarking`, `start_time`, `stop_time` (см.
  `WidgetListsDefaultColumns.tsx` апстрима). Формат
  `from.representative.main` предназначен для fintel-шаблонов — в дашборде
  такой список падает с «An unknown error occurred».
- Дашборды доступны всем пользователям платформы на чтение
  (`authorized_members: ALL/view`).
