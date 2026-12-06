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
