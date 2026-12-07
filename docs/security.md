# OpenSearch security

## Модель

До миграции Security plugin был выключен, а обращения к `http://opensearch:9200` внутри container network выполнялись без аутентификации. Миграция включает:

- TLS для REST и transport-соединений OpenSearch;
- HTTP Basic поверх TLS, анонимный доступ выключен;
- собственную root CA, отдельные node и admin certificates вместо demo PKI;
- проверку сертификата OpenSearch платформой OpenCTI;
- учётную запись `admin` только для администрирования;
- учётную запись `opencti` с доступом к индексам `opencti*`, управлением index templates и ingest pipelines, но без права читать security-конфигурацию или администрировать кластер. Управление pipelines необходимо платформе для attachment processor.

OpenSearch по-прежнему не публикует порт 9200 на хост. HTTPS между платформой и OpenSearch не заменяет HTTPS OpenCTI через Caddy — это два разных соединения и две разные PKI.

Security audit OpenSearch в небольшом PoC отключён, чтобы не создавать дополнительный высокообъёмный поток индексов. Аутентификация и авторизация при этом работают.

## Файлы

Шаблоны находятся в `deploy/security/` и не содержат секретов. На сервере они копируются в `/home/redos/opencti/security-templates`.

`generate-opensearch-security.sh` создаёт `/home/redos/opencti/security`:

- `opensearch.yml` — TLS, DN node/admin certificates и security settings;
- `pki/` — root CA, node/admin certificates и private keys;
- `config/internal_users.yml` — bcrypt-хэши двух учётных записей;
- `config/` — authentication, roles и role mappings.

Каталоги создаются через `umask 077`, затем получают режим `750`, private keys и security-конфигурация — `640`, публичные certificates — `644`. Через `podman unshare chown 0:1000` владельцем остаётся `redos`, а группа соответствует GID 1000 внутри rootless-контейнера: OpenSearch читает bind mounts через группу, посторонние пользователи хоста доступа не имеют, backup сохраняет доступ владельца. Эти файлы не отправляются в Git и не выводятся в журналы. PKI сохраняется между повторными запусками генератора; частично существующий набор ключей автоматически не перезаписывается.

На хосте с SELinux в режиме `Enforcing` все security bind mounts имеют общую метку `:z`. Она разрешает контейнерам читать только смонтированный каталог `security`, не меняя SELinux-политику и не делая рекурсивный relabel `/home/redos`. Общая `z`, а не частная `Z`, необходима потому, что root CA читают и OpenSearch, и платформа OpenCTI. Отключать SELinux или ослаблять режим `/home/redos` не требуется.

В `.env` используются две независимые переменные:

```dotenv
OPENSEARCH_ADMIN_PASSWORD=...
OPENSEARCH_OPENCTI_PASSWORD=...
```

Пароль OpenCTI создаётся миграционным скриптом, если переменной ещё нет. Существующий admin-пароль сохраняется. Bcrypt-хэши генерируются штатным `hash.sh` из образа OpenSearch.

## Проверка на копии

Сначала требуется проверенный холодный backup. Isolated-тест восстанавливает его в отдельные `openctisec_*` volumes, использует project name `openctisec` и автоматически выбранный свободный loopback-порт. Production-контейнеры и volumes не используются.

```bash
bash /home/redos/opencti/security-next/test-opensearch-security.sh \
  /home/redos/opencti/backups/opencti-YYYYMMDD-HHMMSS \
  /home/redos/opencti/security-next EXPECTED_OPENCTI_COUNT
```

`EXPECTED_OPENCTI_COUNT` — независимо подтверждённый root-count `opencti_*` для старого backup. Новые manifest содержат его в `opensearch_opencti_documents_before`.

Тест проверяет:

- запуск защищённого OpenSearch на восстановленных данных;
- загрузку конфигурации через `securityadmin.sh` и admin certificate;
- 401 без учётных данных и с неверным паролем;
- 200 для `admin` и `opencti` на разрешённых запросах;
- 403 для `opencti` на security internal users API;
- точное совпадение root-count `opencti_*` до запуска платформы;
- запуск OpenCTI с HTTPS, CA и ограниченной ролью, UI 200 и отсутствие security permission errors.

После теста все `openctisec_*` containers и volumes удаляются. Успех обозначается `SECURITY_FIXTURE_OK`.

## Включение в production

Разместить новые файлы в `/home/redos/opencti/security-next`, затем выполнить:

```bash
bash /home/redos/opencti/security-next/enable-opensearch-security.sh \
  /home/redos/opencti/backups/opencti-YYYYMMDD-HHMMSS
```

Скрипт:

1. повторно проверяет `SHA256SUMS` указанного backup;
2. сохраняет текущие compose, `.env`, start и backup scripts в `backups/security-migration-*` с правами `700`;
3. добавляет отдельный пароль OpenCTI, генерирует PKI и security-конфигурацию;
4. останавливает writer'ы и пересоздаёт только контейнеры OpenSearch и платформы;
5. загружает security-конфигурацию и проверяет 401/200/403;
6. запускает платформу, worker и коннекторы, требует HTTPS UI 200.

Named volumes не удаляются и не импортируются поверх данных. Успех — `SECURITY_MIGRATION_OK`. При ошибке после начала остановки скрипт восстанавливает прежнюю конфигурацию и пытается запустить стек; маркеры `SECURITY_ROLLBACK_OK` и `SECURITY_ROLLBACK_FAILED` нельзя игнорировать.

Добавленный `.opendistro_security` index остаётся в данных при конфигурационном откате, но отключённый Security plugin его не использует. Для повторной миграции тот же backup остаётся точкой восстановления исходного состояния.

## Проверки после миграции

```bash
# Выполняется внутри контейнера; пароль берётся из его env и не печатается.
podman exec opencti_opensearch_1 sh -c \
  'curl -fsS --cacert /usr/share/opensearch/config/security/root-ca.pem \
   -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
   https://localhost:9200/_cluster/health?pretty'

curl -fsS -o /dev/null -w '%{http_code}\n' \
  https://opencti.apps.monitoring.test/login
podman exec trafficlens python3 -m trafficlens update-iocs --source opencti
```

Audit импортёра BlockBoard выполнять только с `--audit`, без `--apply`. Дополнительно убедиться, что все контейнеры запущены, OpenSearch healthy, в журнале платформы нет `security_exception` и `no permissions for`, а временные `openctisec_*` ресурсы отсутствуют.

### Регламентная read-only проверка

```bash
bash /home/redos/opencti/check-opensearch-security.sh
```

Скрипт ничего не изменяет в кластере и не выводит секреты. Он проверяет состояние контейнера, REST/transport TLS, цепочку root CA → node/admin certificates, сроки действия сертификатов, коды 401/200/403, фактически загруженную роль `opencti_platform`, настройки HTTPS/CA платформы и UI 200.

Успех — `SECURITY_CHECK_OK`, код выхода 0. Приближение окончания сертификата даёт `SECURITY_CHECK_WARNING` и код 2; порог по умолчанию — 30 дней, его можно изменить через `SECURITY_CERT_WARN_DAYS`. Ошибка проверки обозначается `SECURITY_CHECK_FAILED`, код 1.

07.12.2026 на production получены `SECURITY_CERT_OK` для всех трёх certificates, `SECURITY_HTTP_OK`, `SECURITY_ROLE_OK`, `SECURITY_OPENCTI_TLS_OK`, `SECURITY_UI_OK` и итоговый `SECURITY_CHECK_OK`. Предупреждающая ветвь проверена отдельно с искусственным порогом 4000 дней: получен ожидаемый код 2 без изменений в стеке.

`tests/test_check_opensearch_security.py` добавляет 8 unit-сценариев с mock `podman`, `curl` и `openssl`: успех, warning и expired certificate, неожиданный HTTP code, неполная роль, неверная TLS/CA-конфигурация, unhealthy OpenSearch и ошибка UI. Тесты не обращаются к production и отдельно проверяют отсутствие тестовых паролей в stdout/stderr. Общий набор — 26 тестов.

## Фактическая проверка и включение 07.12.2026

Миграция выполнена на `redos-server` из backup `/home/redos/opencti/backups/opencti-20261207-160436`.

На изолированной копии подтверждены:

- 401 без credentials и с неверным паролем; 200 для `admin` и `opencti`; 403 для `opencti` на security internal users API;
- точное совпадение root-count: `186110 / 186110`;
- OpenCTI UI 200 на свободном loopback-порту, отсутствие `security_exception` и `no permissions for`;
- `SECURITY_FIXTURE_OK`, затем удалены все временные containers и volumes.

Production включён по фазам: получен `SECURITY_MIGRATION_OPENSEARCH_OK`, затем `START_OK`. Итоговые проверки: HTTPS UI 200, 8 контейнеров, OpenSearch `healthy`, те же коды 401/200/403, ошибок прав в журнале нет. TrafficLens получил **1074 IOC**, `errs: 0`. Read-only audit BlockBoard успешно завершён без `--apply`: 1076 активных уникальных IOC, 976 управляемых индикаторов, 2 reactivation-кандидата и 0 конфликтов; кандидаты не применялись.

Откат также проверен фактически: первые попытки остановились при групповом удалении зависимых контейнеров, оба раза получен `SECURITY_ROLLBACK_OK`, после чего UI вернул 200 и все 8 контейнеров работали. Миграционный скрипт исправлен: коннекторы/worker, платформа и OpenSearch удаляются последовательно. Во время проверок исправлены SELinux `:z`, RFC2253 DN (`O, OU, CN`), право `cluster_manage_pipelines` и выбор свободного тестового порта. SELinux не отключался, named volumes не удалялись.

## Backup, восстановление и ротация

Обновлённый `backup-opencti.sh` дополнительно сохраняет `security/` и `security-templates/`; SHA-256 рассчитывается рекурсивно. Эти каталоги содержат private keys и bcrypt-хэши, поэтому backup по-прежнему является секретным.

`verify-opencti-backup.sh` проверяет данные в изолированном OpenSearch с выключенным Security plugin и не монтирует production PKI. Это проверка целостности сохранённых volumes, а не тест восстановленной аутентификации. Для проверки security используется отдельный isolated-тест выше.

Сертификаты и пароли нельзя ротировать удалением `security/` на работающем стеке. Ротация требует отдельной процедуры: сохранить backup, согласованно заменить PKI или bcrypt-хэши, загрузить конфигурацию через `securityadmin.sh`, перезапустить зависимые контейнеры и проверить откат. Автоматическая ротация в текущей версии не реализована.

## Ограничения

- Один узел OpenSearch; состояние `yellow` из-за unassigned replica допустимо, все primary shards должны быть активны.
- Используются internal users и self-signed PKI лаборатории, без интеграции с LDAP/AD.
- `opencti_platform` ограничена индексами `opencti*`; `admin` сохраняет `all_access` для обслуживания и не используется платформой.
- Срок действия node/admin certificates — 825 дней, root CA — 3650 дней; дату окончания нужно контролировать при регламентном обслуживании.
