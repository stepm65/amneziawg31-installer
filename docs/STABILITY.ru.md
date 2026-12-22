# Что не меняется в 1.x

[English](STABILITY.md) · **Русский** · ← [README](../README.ru.md)

Версия 1.0 означает, что консоль стабильна. Номера выпусков следуют [семантическому версионированию](https://semver.org/lang/ru/): `1.x.Y` исправляет ошибки, `1.X.0` добавляет возможности, а всё перечисленное ниже работает так же до версии 2.0. Остальное (страницы панели и их адреса, JSON между панелью и контроллером, расположение файлов внутри `/opt/awg31-panel`) — внутреннее устройство и может меняться в любом выпуске.

## Сохраняется во всех выпусках 1.x

- **Команды консоли:** каждая команда `sudo awg31 …` из README со своими аргументами. Могут появиться новые; эти не удаляются и не меняют смысла.
- **Установщик:** `install.sh` с тегом версии или `dev-latest`, `--upgrade`, `--doctor`, `--uninstall [--purge]`, `--allow-downgrade`, `--answers ФАЙЛ` и `--dry-run`; переменные `AWG31_*` [установки без вопросов](INSTALL.ru.md#установка-без-вопросов) и файл ответов `/root/awg31-answers.env` (файл ответов, сохранённый 1.0, так же устанавливается любым следующим 1.x).
- **Данные:** конфигурации серверов в `/etc/amnezia/amneziawg/`, базы клиентов, владельцы и настройки обновляются на месте любым обновлением 1.x, а VPN во время обновления продолжает работать.
- **Резервные копии:** архив (`awg31-backup-v1`, обычный или зашифрованный OpenPGP), сделанный любым выпуском 1.x, а также выпусками 0.x, восстанавливается любым следующим выпуском 1.x, в том числе загруженный с другого сервера.
- **Клиенты:** уже выданные файлы `.conf`, QR-коды и ссылки `vpn://` продолжают работать; адреса подписок для роутеров (`/sub/…`) действуют, пока вы их не отзовёте.
- **Мониторинг:** имена и метки метрик Prometheus (`awg31_server_up`, `awg31_server_clients`, `awg31_server_clients_online`, `awg31_server_listen_port`, `awg31_server_receive_bytes_total`, `awg31_server_transmit_bytes_total`, `awg31_client_enabled`, `awg31_client_receive_bytes_total`, `awg31_client_transmit_bytes_total`, `awg31_client_used_bytes`, `awg31_client_limit_bytes`, `awg31_client_last_handshake_timestamp_seconds`, `awg31_backups`, `awg31_backup_last_timestamp_seconds`, `awg31_backup_verify_ok`, `awg31_backup_verify_timestamp_seconds`, `awg31_panel_sessions`, `awg31_client_link_up`, `awg31_client_link_rtt_seconds`, `awg31_client_link_jitter_seconds`, `awg31_client_link_loss_ratio`, `awg31_client_link_checked_timestamp_seconds`, `awg31_monitor_last_cycle_timestamp_seconds`, `awg31_monitor_waiting_targets`, `awg31_monitor_open_incidents`, `awg31_info`). Могут появиться новые метрики.
- **Telegram-бот:** его команды и экран владельцев; бот, подключённый в 1.0, продолжает работать после любого обновления 1.x.

## Обновление до 1.0

Обновление до 1.0 поддерживается с любого выпуска 0.x, в котором есть `sudo awg31 update`: проверено на рабочем сервере с 0.19.7 и проверяется при каждом изменении с 0.32.0 и с предыдущего выпуска. На сервере с более старым выпуском один раз запустите установщик с `--upgrade` (см. [Обновление и откат](UPDATE.ru.md)). Откат, как и раньше, возвращает версию, стоявшую до обновления.

## Поддерживаемые системы

Ubuntu 24.04 и 26.04 LTS, Rocky Linux 9 и 10 (проверяются при каждом изменении), на x86_64 и aarch64; см. [Совместимость](../README.ru.md#совместимость). Система перестаёт поддерживаться только в новой основной версии или когда заканчивается её срок поддержки.
