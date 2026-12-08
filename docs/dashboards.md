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

### 0. «География блокировок»

Гео-обогащение IoC (`deploy/enrich_ioc_geo.py`):

- карта стран заблокированных адресов (IPv4-Addr → located-at → Country);
- топ стран по числу заблокированных адресов (горизонтальные бары);
- счётчики: IPv4-наблюдаемые, связи located-at, стран в базе;
- список последних гео-связей.

Карта и топ стран используют перспективу relationships с атрибутом
`internal_id` («Entity» в UI) и `isTo: true` — только так distribution
возвращает целевые сущности Country с координатами (`latitude`/`longitude`),
без которых карта пустая. С атрибутом `entity_type` карта точек не рисует.

Данные создаются скриптом `enrich_ioc_geo.py`: каждому IPv4-индикатору
BlockBoard сопоставляется страна по ASN-таблице TrafficLens
(`~/trafficlens/data/asn.tsv.gz`), создаются наблюдаемый `IPv4-Addr` и связь
`located-at` к существующей сущности Country (поиск по ISO alpha-2 в
`x_opencti_aliases`). По умолчанию — режим `--count-only` без изменений;
создание — только с `--apply`. Скрипт идемпотентен: существующие наблюдаемые
и связи пропускаются.

```bash
python3 deploy/enrich_ioc_geo.py                 # только статистика
python3 deploy/enrich_ioc_geo.py --apply --report /tmp/ioc-geo.json
```

### 1. «Лаборатория: IoC и блокировки»

Данные синхронизации BlockBoard → OpenCTI:

- счётчики: всего IoC, IoC со score ≥ 80, отозванные, sightings;
- vertical-bar: новые IoC по дням;
- donut: распределение IoC по score;
- списки: свежие IoC (имя, score, создан, действует до), sightings;
- heatmap: активность создания IoC.

### 2. «Обзор угроз (MITRE ATT&CK)»

Внешний threat intelligence из коннекторов MITRE и OpenCTI Datasets:

- счётчики: Attack Patterns, Malware, Intrusion Sets, Campaigns;
- line: новые сущности TI по дням (три серии);
- списки: новые Intrusion Sets и Malware;
- vertical-bar: Attack Patterns по дням.

### 3. «Платформа: состав базы»

Объёмы знаний платформы:

- счётчики: всего сущностей, связей, индикаторов, идентичностей;
- donut: сущности по типам;
- horizontal-bar: связи по типам;
- список последних созданных сущностей.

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
- Дашборды доступны всем пользователям платформы на чтение
  (`authorized_members: ALL/view`).
