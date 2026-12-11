# Интеграция OpenCTI с TrafficLens, FeedPipe и BlockBoard

## Поток данных

1. **OpenCTI** хранит индикаторы (STIX). TrafficLens опрашивает `POST {TL_OPENCTI_URL}/graphql` с заголовком `Authorization: Bearer <TL_OPENCTI_TOKEN>`, запрос `indicators(first, after, filters pattern_type=stix)` с полями `name pattern pattern_type x_opencti_score valid_until revoked`.
2. **TrafficLens** парсит STIX-паттерны: `ipv4-addr`, `ipv6-addr`, `domain-name`, `hostname`, `url`, `file:hashes.MD5/SHA-1/SHA-256`, JA3. Уверенность IOC = `x_opencti_score` (если не задан — 50).
3. **FeedPipe** (BlockBoard) читает `~/trafficlens/data/trafficlens.db` и отбирает только `ip`/`domain` с `confidence >= FP_MIN_CONF` (по умолчанию **80**), `last_seen` не старше 30 дней. Непубличные IP (RFC1918, TEST-NET и др.) и домены `.test/.local/...` отбрасываются.
4. **BlockBoard** блокирует отобранное на Keenetic через RCI CLI (без перезагрузок роутера и без входов в веб-конфигуратор).

## HTTPS для интеграций

TrafficLens и импортёр BlockBoard обращаются к `https://opencti.apps.monitoring.test/graphql`. Caddy завершает TLS и проксирует запросы в OpenCTI; сертификат выдан внутренним CA лаборатории. Локальный HTTP `127.0.0.1:8888` остаётся доступен для диагностики и внутренних коннекторов, но эти две интеграции его не используют.

Для rootless TrafficLens в Quadlet задан маршрут `AddHost=opencti.apps.monitoring.test:169.254.1.2`: это адрес `host.containers.internal` в текущей сети Podman. Имя хоста в URL, HTTP Host и TLS SNI сохраняется. Root CA находится в `/data/config/opencti-ca.pem`, а `iocs.opencti.verify_tls` указывает на этот файл. Проверка TLS не отключается.

`deploy/configure-trafficlens-opencti.sh` автоматически определяет адрес `host.containers.internal`, копирует CA, сохраняет SELinux-контекст, обновляет unit/YAML/env и перезапускает только TrafficLens. Перед изменениями создаётся отдельный каталог `~/opencti/backups/trafficlens-https-*`.

## Проверка API

```bash
# Read-only проверка с service-токеном TrafficLens.
set -a; . ~/opencti/TRAFFICLENS_CREDENTIALS.txt; set +a
curl -sS -X POST https://opencti.apps.monitoring.test/graphql \
  -H "Authorization: Bearer $TL_OPENCTI_TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"query { indicators(first: 1) { pageInfo { globalCount } } }"}'
```

GraphQL introspection в OpenCTI выключен (`GraphQL introspection not authorized!`) — это штатно, не ошибка конфигурации.

## Сквозной тест (выполнен 2026-12-06)

Создание тестового IOC (TEST-NET-3, намеренно неблокируемый адрес):

```graphql
mutation {
  indicatorAdd(input: {
    name: "Smoke test 203.0.113.66"
    pattern: "[ipv4-addr:value = '203.0.113.66']"
    pattern_type: "stix"
    x_opencti_score: 90
    valid_until: "2027-12-31T00:00:00.000Z"
  }) { id name }
}
```

Затем:

```bash
podman exec trafficlens python3 -m trafficlens update-iocs --source opencti
```

Фактический результат в `trafficlens.db`:

```
('opencti', 'ip', '203.0.113.66', 90)
```

Уборка после теста: `mutation { indicatorDelete(id: "<id>") }` для каждого созданного индикатора + удаление строки из `trafficlens.db`.

Замечания:

- Mutation на свежей платформе может выполняться до ~60 с (очередь задач после старта) — не повторять запрос вслепую: таймаут клиента не означает, что индикатор не создан. Сначала проверить список `indicators`, иначе получите дубликат.
- FeedPipe пропускает TEST-NET, поэтому на Keenetic такой тест ничего не блокирует.

## Обратный учёт BlockBoard в OpenCTI

Для аналитической картины активные блокировки BlockBoard синхронизируются с индикаторами OpenCTI. Это отдельный ручной процесс, который не меняет конвейер реагирования и не создаёт новых блокировок:

```text
BlockBoard SQLite (mode=ro) → sync_blockboard_opencti.py → OpenCTI indicators
```

Скрипт `deploy/sync_blockboard_opencti.py` нормализует IP/домены, выбирает последнюю запись для каждого STIX-паттерна и строит план из четырёх типов действий: `create`, `update`, `reactivate`, `revoke`. Управляемым считается только индикатор со служебной меткой `Imported from BlockBoard active block #` в описании. Существующие индикаторы TrafficLens и других источников не изменяются.

При обновлении синхронизируются имя, источник, причина, статус, исполнитель и `valid_from`/`valid_until`. Обычный update не меняет score, чтобы не перезапускать decay. Reactivate отправляет `revoked=false` вместе с явным score 50 и затем повторно проверяет даты. Revoke отправляет `revoked=true` только при явно неактивной или истёкшей записи BlockBoard. Индикаторы, полностью отсутствующие в БД, только перечисляются в `missing_from_blockboard` и не отзываются.

Запуск без `--apply` является dry-run; `--audit` явно обозначает полную сверку без изменений. Для первого применения рекомендуется `--apply --limit 1`. Параметр `--limit` ограничивает общее количество изменений всех типов. Таймаут mutation не следует повторять вслепую: сначала нужно выполнить audit и проверить фактическое состояние. Скрипт останавливается на первой ошибке и сохраняет JSON-отчёт.

Неблокирующий `flock` исключает одновременные запуски. После успешного apply файл `~/opencti/blockboard-sync-state.json` сохраняет `last_seen` активных IOC и время последней полной синхронизации. Audit и dry-run state-файл не изменяют.

В OpenCTI 7 `indicatorAdd` и смена `revoked` могут применить decay-правило и заменить переданный `valid_until`. Поэтому после создания, обновления и реактивации скрипт сверяет даты с записью BlockBoard и при необходимости исправляет их через `indicatorFieldPatch`. Для бессрочной записи `valid_until` очищается пустым списком значений. Несохранённый TTL или неожиданный `revoked` приводит к ошибке, а не к ложному успеху.

Серверный audit 2026-12-07 завершился с нулём кандидатов всех типов: 1073 активных уникальных IOC, 974 полностью совпадающих управляемых активных объекта, 99 активных внешних совпадений, 0 конфликтов и 0 `missing_from_blockboard`. State-файл не создавался, OpenCTI не изменялся.

### Автоматическое расписание (с 2026-12-11)

Синхронизация больше не ручная: на redos-server действует systemd user timer
`blockboard-opencti-sync.timer` (`OnCalendar=*:07,37`, `Persistent=true`),
запускающий `sync_blockboard_opencti.py --apply` каждые 30 минут. Unit
`blockboard-opencti-sync.service` читает токен из `~/opencti/.env`
(EnvironmentFile), таймаут — 600 с. Журнал запусков:
`journalctl --user -u blockboard-opencti-sync.service`.

Первый регламентный прогон 2026-12-11 устранил дрейф, накопленный с 07.12:
123 кандидата (5 `create`, 118 `reactivate`), 0 ошибок, 0 конфликтов;
после — 1068 активных IOC BlockBoard отражены в OpenCTI.

Ограничения: это не двусторонняя синхронизация. Снятие блокировки не удаляет объект из OpenCTI, а полностью исчезнувшие из БД записи требуют ручного разбора. Score 50 является нейтральным значением, а не восстановленной оценкой исходного фида.

## Sightings из TrafficLens в OpenCTI

`deploy/sync_trafficlens_sightings.py` переносит наблюдения TrafficLens (где IOC встречался в задачах анализа pcap) в OpenCTI как STIX sightings:

```text
TrafficLens SQLite (snapshot, mode=ro) → sync_trafficlens_sightings.py → OpenCTI sightings
```

- агрегация по значению: число задач, `first_seen`/`last_seen`;
- сопоставление с индикаторами — только точное, по значению STIX-паттерна (не поиском); значения без индикатора пропускаются и попадают в отчёт `unmatched` (индикаторы этот скрипт не создаёт);
- `where_sighted` — системная идентичность `trafficlens.monitoring.test` (создаётся при первом `--apply`);
- повторный запуск пропускает пары индикатор/система с уже записанным `last_seen`, дублей нет.

По умолчанию dry-run; изменения — только с `--apply`:

```bash
python3 deploy/sync_trafficlens_sightings.py --report /tmp/tl-sightings-dry.json
python3 deploy/sync_trafficlens_sightings.py --apply --report /tmp/tl-sightings-apply.json
```

Первый запуск (2026-12-08): 4 наблюдаемых TrafficLens значения, 1 точное совпадение
(`evil-c2.example`, 18 задач, 09.11–07.12) → sighting `37f571fd-…` с `attribute_count: 18`.
Демо-значения без индикаторов (203.0.113.66, eicar-sha256, 198.51.100.23/payload.exe)
пропущены по правилу «нет индикатора — нет sighting».

## Разделение service-токенов

С 2026-12-07 постоянные интеграции TrafficLens и импортёра BlockBoard не используют admin-token:

| Потребитель | Возможности | Запрещено |
|---|---|---|
| TrafficLens | `APIACCESS_USETOKEN`, `KNOWLEDGE` | Изменение knowledge, пользователи и роли |
| Импортёр BlockBoard | `APIACCESS_USETOKEN`, `KNOWLEDGE`, `KNOWLEDGE_KNUPDATE` | Удаление knowledge, пользователи и роли |

Токены хранятся на `redos-server` в `~/opencti/TRAFFICLENS_CREDENTIALS.txt` и `~/opencti/SYNC_CREDENTIALS.txt` с правами `600`. Обе service-группы имеют доступ ко всем marking definitions и автоматически получают новые метки. Срок токенов — 365 дней, до 2027-12-07.

Проверка после переключения:

- каждый service-token видел **1076** индикаторов, как и администратор;
- TrafficLens получил отказ на mutation изменения индикатора;
- импортёр получил отказ на удаление индикатора и чтение ролей;
- после перевода на HTTPS `update-iocs --source opencti` завершился с `feed_ok`, **1074** IOC в TrafficLens и **0** ошибок;
- HTTPS-audit импортёра с service-token завершился без ошибок и без создания state-файла; два новых кандидата на реактивацию остались неприменёнными.

Ротация выполняется через `userAdminTokenAdd` с `DAYS_365`, обновление соответствующего credential-файла и проверку интеграции. Только после успеха старый токен отзывается через `userAdminTokenRevoke`. Подробная последовательность и откат — в `docs/runbook.md`.

## Эксплуатация

- Смена **пароля** администратора OpenCTI на service-токены интеграций не влияет.
- Для TrafficLens после ротации выполняется `bash deploy/configure-trafficlens-opencti.sh`; скрипт создаёт резервные копии env, unit, YAML и CA, затем перезапускает только TrafficLens.
- Для импортёра достаточно обновить `SYNC_CREDENTIALS.txt` и выполнить `--audit`; перезапуск сервиса не требуется.
- Admin-token по-прежнему необходим worker и коннекторам OpenCTI; их конфигурация не менялась.
