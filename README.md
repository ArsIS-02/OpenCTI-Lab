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
- Внутренний адрес API для TrafficLens: `http://host.containers.internal:8888` (оба на одном хосте).

## Стек

Минимальный набор контейнеров (без XTM One, xtm-composer и прочих тяжёлых компонентов):

| Компонент | Образ |
|---|---|
| OpenCTI platform | `opencti/platform:7.261204.1` |
| Worker | `opencti/worker:7.261204.1` |
| Connector OpenCTI | `opencti/connector-opencti:7.261204.1` |
| Connector MITRE | `opencti/connector-mitre:7.261204.1` |
| OpenSearch (security disabled, PoC) | `opensearchproject/opensearch:3.8.0` |
| Redis | `redis:8.10.1` |
| RabbitMQ | `rabbitmq:4.3-management` |
| MinIO (silo) | `pgsty/silo:latest` |

## Установка

Требования: Podman + podman-compose, `vm.max_map_count >= 262144`, ~8 ГБ свободной RAM, ~20 ГБ диска.

```bash
mkdir -p ~/opencti && cd ~/opencti
cp deploy/docker-compose.yml deploy/rabbitmq.conf .
cp deploy/.env.template .env
# Заполнить в .env все __GENERATE__/__GENERATE_UUID__/__GENERATE_BASE64__:
#   openssl rand -hex 24            — пароли
#   uuidgen                         — токены и ID коннекторов
#   openssl rand -base64 32         — OPENCTI_ENCRYPTION_KEY
chmod 600 .env
bash deploy/start-opencti.sh
```

Скрипт поднимает зависимости, ждёт готовности OpenSearch, стартует платформу, ждёт `http://127.0.0.1:8888/login` = 200, затем запускает worker и коннекторы. **Первая инициализация занимает 15–60 минут** (схема + словари) — это нормально, см. `docs/troubleshooting.md`.

Учётные данные администратора: переменные `OPENCTI_ADMIN_EMAIL` / `OPENCTI_ADMIN_PASSWORD` / `OPENCTI_ADMIN_TOKEN` из `.env`. В репозитории секретов нет и быть не должно.

## Интеграция с TrafficLens

```bash
TL_OPENCTI_TOKEN=<admin token> bash deploy/configure-trafficlens-opencti.sh
```

Скрипт прописывает в `~/.config/trafficlens.env`:

```
TL_OPENCTI_URL=http://host.containers.internal:8888
TL_OPENCTI_TOKEN=<token>
```

перезапускает `trafficlens` и запускает `update-iocs --source opencti`. Источник включается автоматически при наличии URL и токена (`trafficlens/config.py`).

Проверка сквозная: создать indicator через GraphQL (`indicatorAdd`), выполнить `update-iocs`, убедиться, что IOC появился в `trafficlens.db`. Примеры — в `docs/integration.md`.

**Важно:** в BlockBoard попадают только IOC со score ≥ 80 и публичными адресами. Индикаторы OpenCTI с дефолтным score 50 будут видны в TrafficLens, но не заблокируются — это осознанное ограничение безопасности.

## Наполнение данными

В минимальном стеке включены два внешних импорта:

- **OpenCTI Datasets** — маркировки, организации и локации. Проверено 2026-12-06: 10 маркировок, 104 организации и 272 локации.
- **MITRE ATT&CK** — тактики, техники, группы, вредоносное ПО и связанные объекты. Первый запуск выполняется примерно через минуту после регистрации коннектора, обработка набора занимает дополнительное время. При проверке 2026-12-06 через GraphQL уже были доступны 151 группа (`intrusionSets`); полный импорт продолжался в фоне.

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

## Ограничения PoC

- У OpenSearch отключён security-плагин (только для изолированной лаборатории).
- GraphQL introspection выключен штатно — mutation проверять по документации OpenCTI.
- MITRE-коннектор импортирует базу ATT&CK в фоне долго — UI и API при этом работают.
- Следующие шаги укрепления: HTTPS для внутреннего API, отдельный service-token для TrafficLens вместо admin, включение security OpenSearch.

## Документы

- `docs/integration.md` — детали интеграции и сквозной тест.
- `docs/troubleshooting.md` — разбор реальных проблем развёртывания (медленный OpenSearch, crash-loop, `--force-recreate`, pkill и др.).
