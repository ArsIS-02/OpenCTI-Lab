# Интеграция OpenCTI с TrafficLens, FeedPipe и BlockBoard

## Поток данных

1. **OpenCTI** хранит индикаторы (STIX). TrafficLens опрашивает `POST {TL_OPENCTI_URL}/graphql` с заголовком `Authorization: Bearer <TL_OPENCTI_TOKEN>`, запрос `indicators(first, after, filters pattern_type=stix)` с полями `name pattern pattern_type x_opencti_score valid_until revoked`.
2. **TrafficLens** парсит STIX-паттерны: `ipv4-addr`, `ipv6-addr`, `domain-name`, `hostname`, `url`, `file:hashes.MD5/SHA-1/SHA-256`, JA3. Уверенность IOC = `x_opencti_score` (если не задан — 50).
3. **FeedPipe** (BlockBoard) читает `~/trafficlens/data/trafficlens.db` и отбирает только `ip`/`domain` с `confidence >= FP_MIN_CONF` (по умолчанию **80**), `last_seen` не старше 30 дней. Непубличные IP (RFC1918, TEST-NET и др.) и домены `.test/.local/...` отбрасываются.
4. **BlockBoard** блокирует отобранное на Keenetic через RCI CLI (без перезагрузок роутера и без входов в веб-конфигуратор).

## Проверка API

```bash
TOKEN=<admin token>
curl -sS -X POST http://127.0.0.1:8888/graphql \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"query { indicators(first: 1) { edges { node { id } } } }"}'
# На новой платформе edges может быть пустым; после импорта там появятся индикаторы.
# Количество: query { indicators(first: 1) { pageInfo { globalCount } } }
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

Ограничения: это не двусторонняя синхронизация и не автоматическое расписание. Снятие блокировки не удаляет объект из OpenCTI, а полностью исчезнувшие из БД записи требуют ручного разбора. Score 50 является нейтральным значением, а не восстановленной оценкой исходного фида.

## Эксплуатация

- Смена **пароля** администратора OpenCTI на интеграцию не влияет.
- Смена **токена** требует обновления `TL_OPENCTI_TOKEN` в `~/.config/trafficlens.env` и `systemctl --user restart trafficlens`.
- Для продуктива рекомендуется завести отдельного сервисного пользователя OpenCTI с правами только на чтение индикаторов вместо admin-токена.
