# Наблюдаемость OpenCTI

Read-only мониторинг OpenCTI, синхронизации BlockBoard, RabbitMQ, OpenSearch и диска `redos-server`. Сборщик не выполняет `apply`, не изменяет индикаторы или BlockBoard, не обращается к Keenetic и не открывает новый сетевой порт.

## Архитектура

```text
opencti-metrics.timer (systemd user, каждые 2 минуты)
  ├── GraphQL indicators через TrafficLens service-token
  ├── podman inspect — 8 контейнеров
  ├── rabbitmqctl list_queues — очереди и consumers
  ├── OpenSearch _cluster/health
  ├── blockboard-sync-state.json — фактический последний apply
  └── sync_blockboard_opencti.py --audit — каждые 15 минут
                    │
                    ▼
/var/lib/node_exporter/textfile/opencti.prom
                    │
                    ▼
node_exporter :9100 → Prometheus → Grafana / Alertmanager
```

Новых контейнеров и постоянных процессов сборщика нет. `opencti-metrics.service` — `oneshot`, поэтому после записи метрик процесс завершается. `PrivateTmp=true` сохранено. `NoNewPrivileges=true` намеренно не используется: на Red OS это ограничение вызывало SELinux `nnp_transition` при каждом запуске rootless Podman (`python3`, `conmon`, `runc`). После его снятия ручной и автоматический запуски завершились успешно, новых AVC не зафиксировано.

## Источники и ограничения доступа

- **GraphQL:** используется существующий `TRAFFICLENS_CREDENTIALS.txt` и read-only service-token. Собираются только IOC. Запрос `connectors` возвращает 403 для этой роли; права не повышались. Состояние worker и коннекторов отображается через контейнеры и потребителей очередей.
- **RabbitMQ:** локальный `rabbitmqctl list_queues --formatter json`, только чтение. Пароль management UI не требуется.
- **OpenSearch:** локальный `http://127.0.0.1:9200/_cluster/health`. С 13.12.2026 это общий с Graylog хостовый OpenSearch; отдельный контейнер OpenCTI больше не используется. В лаборатории security-слой отключён, поэтому сборщику не нужны учётные данные OpenSearch.
- **BlockBoard:** существующий `SYNC_CREDENTIALS.txt`. В окружении удаляется `OPENCTI_ADMIN_TOKEN`; запускается только `--audit`.
- **Диск:** существующие метрики `node_filesystem_*` от `node_exporter`.

Метрики не содержат IOC, токены, пароли или содержимое карточек. Публикуются только числа, имена контейнеров и очередей.

## Файлы

| Файл | Назначение |
|---|---|
| `deploy/collect-opencti-metrics.py` | Сбор и атомарная запись Prometheus textfile |
| `deploy/opencti-metrics.service` | Разовый запуск сборщика |
| `deploy/opencti-metrics.timer` | Период 2 минуты |
| `deploy/node-exporter-opencti-textfile.conf` | Drop-in с textfile directory |
| `deploy/prometheus-opencti-rules.yml` | 8 правил Prometheus |
| `deploy/grafana-opencti-overview.json` | Дашборд из 19 панелей |

## Установка на redos-server

Выполняется из корня репозитория. Предполагается существующий стек `~/opencti` и настроенный `node_exporter` из ранбука лаборатории.

```bash
install -m 0755 deploy/collect-opencti-metrics.py \
  "$HOME/opencti/collect-opencti-metrics.py"
install -m 0644 deploy/opencti-metrics.service deploy/opencti-metrics.timer \
  "$HOME/.config/systemd/user/"
sudo install -d -o redos -g redos -m 0755 /var/lib/node_exporter/textfile
sudo install -o root -g root -m 0644 deploy/node-exporter-opencti-textfile.conf \
  /etc/systemd/system/node_exporter.service.d/20-opencti-textfile.conf

systemctl --user daemon-reload
systemctl --user enable --now opencti-metrics.timer
systemctl --user start opencti-metrics.service

sudo systemctl daemon-reload
sudo systemctl restart node_exporter
```

Drop-in содержит полный `ExecStart` текущей лабораторной конфигурации и добавляет только `--collector.textfile.directory`. Если параметры `node_exporter` изменились, сначала сверить `systemctl cat node_exporter`, а не применять шаблон вслепую.

Проверка:

```bash
systemctl --user list-timers opencti-metrics.timer
systemctl --user status opencti-metrics.service --no-pager
curl -fsS http://127.0.0.1:9100/metrics | less
journalctl --user -u opencti-metrics.service --since 30m --no-pager
```

Ожидаются `node_textfile_scrape_error 0`, `opencti_graphql_up 1`, `opencti_monitoring_collection_success 1`.

## Audit и apply — разные метрики

- `opencti_blockboard_audit_last_success_timestamp_seconds` — последняя успешная полная сверка без изменений.
- `opencti_blockboard_audit_success` — результат последней попытки audit.
- `opencti_blockboard_audit_objects{kind=...}` — кандидаты, конфликты и остальная статистика последнего успешного audit.
- `opencti_blockboard_last_successful_sync_timestamp_seconds` — последний полный apply, записанный синхронизатором в `blockboard-sync-state.json`.
- `opencti_blockboard_sync_state_present 0` означает, что полного apply ещё не было. Это не ошибка audit.

Алерт на устаревший **apply** не включён, пока синхронизация ручная: он был бы постоянным ложным напоминанием. Вместо него контролируются своевременность и успех read-only audit. Audit не создаёт `blockboard-sync-state.json`.

## Правила Prometheus

Файл `deploy/prometheus-opencti-rules.yml` содержит группу `opencti-readonly-observability`:

| Алерт | Условие |
|---|---|
| `OpenCTIGraphQLDown` | GraphQL недоступен 5 минут |
| `OpenCTIMonitoringStale` | Полностью успешного сбора нет более 10 минут |
| `OpenCTIContainerDown` | Контейнер не в running 5 минут |
| `OpenCTIRabbitMQBacklog` | Более 100 сообщений в очереди 20 минут |
| `OpenCTIRabbitMQConsumerMissing` | Непустая очередь имеет consumers=0 в течение 10 минут |
| `OpenCTIOpenSearchRed` | Статус red 5 минут |
| `OpenCTIAuditFailed` | Последний audit неуспешен 20 минут |
| `OpenCTIAuditStale` | Успешного audit нет более часа |

`yellow` для single-node OpenSearch штатно не вызывает алерт. Рост очереди во время большого импорта сам по себе не является основанием перезапускать worker.

В лаборатории правила находятся в `/opt/monitoring/monitoring/prometheus_data/rules/opencti.yml`, а `rule_files` в `prometheus.yml` указывает на `/prometheus/rules/*.yml`. Перед применением:

```bash
podman exec prometheus promtool check config /etc/prometheus/prometheus.yml
podman exec prometheus promtool check rules /prometheus/rules/opencti.yml
```

Если `prometheus.yml` примонтирован как отдельный файл, замена host-файла через `install` может оставить контейнер на старом inode. В этом случае hot reload продолжит видеть старую конфигурацию; требуется аккуратный перезапуск **только Prometheus** и последующая проверка `/api/v1/rules` и всех targets.

## Дашборд Grafana

UID: `opencti-ops-overview`.

URL: https://grafana.apps.monitoring.test/d/opencti-ops-overview

Дашборд показывает:

- активные, истёкшие, отозванные и общее число IOC;
- GraphQL up и длительность чтения;
- последний audit, его результат, кандидатов и конфликты;
- последний фактический полный apply;
- очереди RabbitMQ и consumers;
- состояние семи основных контейнеров;
- статус и шарды OpenSearch;
- занятое место на `/` отдельно по `redos-server`;
- успешность и свежесть самого сборщика.

История начинает накапливаться после установки. Прошлые значения новых метрик за период до установки отсутствуют — это ожидаемо.

## Восстановление после миграции — 16.12.2026

После переезда на `podman compose` и общий OpenSearch сборщик продолжал использовать прежнюю схему, из-за чего все четыре основных источника завершались с ошибкой. Исправлено:

- имена контейнеров обновлены с `opencti_*_1` на текущие `opencti-*-1`; выведенный из эксплуатации контейнер `opencti_opensearch_1` удалён из списка проверок;
- RabbitMQ опрашивается в `opencti-rabbitmq-1`, а состояние OpenSearch — через хостовый `http://127.0.0.1:9200/_cluster/health`;
- изменение `globalCount` во время постраничного чтения больше не считается недоступностью GraphQL: коннекторы могут пополнять IOC прямо во время сбора. Дашборд получает фактическое число прочитанных объектов, поэтому `opencti_indicators_total` остаётся равным сумме значений по lifecycle-состояниям.

Результат проверки:

- все **52 unit-теста** репозитория прошли, включая 12 тестов сборщика;
- production-запуск завершился с `core_success=1 failed=none`;
- `opencti_graphql_up 1`, `opencti_monitoring_collection_success 1`, источники контейнеров, RabbitMQ и OpenSearch также вернули 1;
- на момент проверки прочитан **26 651 IOC**: 26 617 активных, 0 истёкших, 34 отозванных;
- все **19 панелей** дашборда OpenCTI отображаются без `No data`, включая временные графики очередей RabbitMQ и шардов OpenSearch.

Предыдущая версия на сервере сохранена как `/home/redos/opencti/collect-opencti-metrics.py.bak-20261216-0205`.

## Проверка 07.12.2026

- 35 unit-тестов прошли; новый сборщик покрыт 9 сценариями.
- Ручной production-запуск: `core_success=1`, все четыре основных источника доступны.
- IOC: **1076 всего, 1074 активных, 0 истёкших, 2 отозванных**.
- Audit: успех, 2 reactivation-кандидата, 0 конфликтов; OpenCTI и BlockBoard не изменялись, `blockboard-sync-state.json` не создавался.
- `node_textfile_scrape_error 0`; метрики видны в Prometheus.
- Все **20 запросов** 19 панелей Grafana вернули HTTP 200 и данные.
- Все **8 правил** загружены, `health=ok`, `state=inactive`; активных алертов OpenCTI нет.
- После перезапуска Prometheus все **36 targets** вернулись в `up`.

## Откат

```bash
systemctl --user disable --now opencti-metrics.timer
rm -f "$HOME/.config/systemd/user/opencti-metrics."{service,timer}
systemctl --user daemon-reload
sudo rm -f /etc/systemd/system/node_exporter.service.d/20-opencti-textfile.conf
sudo systemctl daemon-reload
sudo systemctl restart node_exporter
```

Затем удалить `/var/lib/node_exporter/textfile/opencti.prom`, правила OpenCTI и дашборд Grafana. Перед удалением правил восстановить прежний `prometheus.yml` из резервной копии. Файлы OpenCTI, credential-файлы, volumes и `blockboard-sync-state.json` этой установкой не изменяются и для отката мониторинга не требуют восстановления.
