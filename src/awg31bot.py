#!/usr/bin/env python3
"""Telegram bot for AmneziaWG 3.1 Console.

Runs as the unprivileged user `awgbot` with long polling: no inbound port, no
webhook. Every action goes through the same root controller as the web panel
(`sudo awg31mgr <command>`), but through a narrower allowlist: the bot can
manage clients, start and stop servers and create backups. It cannot delete a
server, restore a backup, change server settings or the panel password, and it
never receives a backup archive.

Only the numeric Telegram user IDs listed in the configuration are served, and
only in a private chat. Everybody else gets no answer at all.
"""
import base64
import contextlib
import html
import io
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path


CONFIG = Path(os.environ.get('AWG31_BOT_CONFIG', '/etc/awg31-bot/telegram.json'))
STATE = Path(os.environ.get('AWG31_BOT_STATE', '/var/lib/awg31-bot/state.json'))
NAME_RE = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}')
IFACE_RE = re.compile(r'awg(?:0|[1-9][0-9]?)')
TOKEN_RE = re.compile(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}')
PAGE = 8
PENDING_SECONDS = 300
READ_KINDS = {'m', 'h', 's', 'cl', 'c', 'st', 'bk'}     # buttons a viewer may press: screens only
BROADCAST = Path(os.environ.get('AWG31_BOT_BROADCAST', '/var/lib/awg31-bot/broadcast.json'))   # queued by the panel
QUALITY_NOW = BROADCAST.with_name('quality-now.json')        # "send the quality report now", queued by the panel
LOGS_NOW = BROADCAST.with_name('logs-now.json')              # a log to send as a file, or a test message
BROADCAST_MAX = 1000             # characters of one message to owners
REQUEST_PENDING_MAX = 20         # access requests waiting for an administrator at once
REQUEST_COOLDOWN = 7 * 86400     # after a refusal, no new request for a week
STRANGER_INTERVAL = 30           # seconds between answers to one stranger
QUOTA_WARNING = 0.8
RENEW_INTERVAL = 86400
OWNERS_TTL = 60          # how long the list of client owners is trusted
OWNER_INTERVAL = 3       # seconds between answers to one client owner
INVITE_RE = re.compile(r'^[A-Za-z0-9_-]{20,64}$')
INVITE_TRIES = 5         # attempts per person in INVITE_WINDOW seconds; codes are 144-bit random anyway
INVITE_WINDOW = 600
INVITE_DAYS = (1, 7, 30)
EXPIRY_WARNING = timedelta(hours=72)
# Event switches as the panel shows them: each event belongs to one card (group).
EVENTS = {
    'server_state': 'server', 'module': 'server', 'kernel': 'server', 'panel': 'server',
    'client_auto': 'clients', 'client_expiring': 'clients', 'client_quota': 'clients',
    'login': 'security', 'login_failed': 'security', 'password': 'security', 'owner_export': 'security',
    'totp_recovery': 'security', 'invite': 'clients', 'owner_limit': 'clients', 'shared': 'clients', 'update': 'server', 'rotation': 'server', 'blocking': 'server', 'dns': 'server', 'cert': 'server', 'node': 'server',
    'backup_created': 'backups', 'backup_failed': 'backups', 'upload_failed': 'backups', 'verify_failed': 'backups',
    'cpu': 'system', 'memory': 'system', 'disk': 'system',
    'allow_missing': 'ports', 'udp_diff': 'ports', 'fw_undo': 'ports',
    'mon_down': 'monitor', 'mon_back': 'monitor', 'mon_poor': 'monitor', 'mon_ip': 'monitor',
}
THRESHOLDS = {'cpu': 90, 'memory': 90, 'disk': 90}     # percent; the panel lets each be changed
LOAD_MINUTES = 3         # CPU must stay above its threshold this many checks in a row
CRON_ALIASES = {'@hourly': '0 * * * *', '@daily': '0 9 * * *', '@weekly': '0 9 * * 1', '@monthly': '0 9 1 * *',
                'daily': '0 9 * * *', 'weekly': '0 9 * * 1'}
CRON_LIMITS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


def cron_fields(expression):
    """Parse a five-field crontab line (numbers, *, a-b, lists, /step) into sets of values."""
    text = CRON_ALIASES.get(str(expression).strip(), str(expression).strip())
    parts = text.split()
    if len(parts) != 5:
        raise ValueError('Schedule: five crontab fields, e.g. 0 9 * * *')
    fields = []
    for part, (low, high) in zip(parts, CRON_LIMITS):
        values = set()
        for item in part.split(','):
            match = re.fullmatch(r'(\*|[0-9]{1,2}(?:-[0-9]{1,2})?)(?:/([0-9]{1,2}))?', item)
            if not match:
                raise ValueError(f'Schedule: cannot read "{item}"')
            base, step = match.group(1), int(match.group(2) or 1)
            if base == '*':
                first, last = low, high
            elif '-' in base:
                first, last = (int(x) for x in base.split('-'))
            else:
                first = int(base)
                last = high if match.group(2) else first
            if step < 1 or not low <= first <= last <= high:
                raise ValueError(f'Schedule: "{item}" is out of range {low}-{high}')
            values.update(range(first, last + 1, step))
        fields.append(values)
    if 7 in fields[4]:
        fields[4].add(0)                                  # both 0 and 7 mean Sunday
    return fields


def cron_due(fields, moment):
    """Does a local time.struct_time fall on the schedule? Day of month and weekday follow cron's OR rule."""
    minute, hour, days, months, weekdays = fields
    if moment.tm_min not in minute or moment.tm_hour not in hour or moment.tm_mon not in months:
        return False
    any_day, any_weekday = days == set(range(1, 32)), weekdays >= set(range(0, 7))
    on_day, on_weekday = moment.tm_mday in days, (moment.tm_wday + 1) % 7 in weekdays
    if any_day or any_weekday:
        return on_day and on_weekday
    return on_day or on_weekday


def _controller_errors():
    """The panel's translations of controller errors (0.50), from locales/ next to this file.
    The token check run by the installer has no panel beside it: errors then stay as they are."""
    try:
        from panelkit import error_translator
        table = json.loads((Path(__file__).resolve().with_name('locales') / 'controller-errors.json').read_text(encoding='utf-8'))
        return {lang: error_translator(entries) for lang, entries in table.items()}
    except (ImportError, OSError, ValueError):
        return {}


CONTROLLER_ERRORS = _controller_errors()


def bot_when(moment, lang, form='dt'):
    """A moment (a number, or ISO text from the root side) as the panel shows it, in UTC."""
    from panelkit import nice_moment
    try:
        at = (datetime.fromtimestamp(moment, timezone.utc) if isinstance(moment, (int, float))
              else datetime.fromisoformat(str(moment).replace('Z', '+00:00')))
    except (TypeError, ValueError, OverflowError, OSError): return str(moment or '')
    return nice_moment(at, lang, form) + ('' if form == 'd' else ' UTC')


TEXT = {
    'ru': {
        'menu': '<b>AmneziaWG 3.1 Console</b>\nВыберите раздел.',
        'b_servers': '🖥 Серверы', 'b_clients': '👥 Клиенты', 'b_status': '📈 Состояние', 'b_backup': '💾 Бэкап',
        'b_help': '❓ Помощь', 'b_back': '« Назад', 'b_menu': '« Меню', 'b_add': '➕ Добавить клиента',
        'b_conf': '📄 Конфиг', 'b_qr': '🔳 QR', 'b_on': '▶️ Включить', 'b_off': '⏸ Отключить',
        'b_exp': '⏳ Срок', 'b_quota': '📊 Лимит', 'b_del': '🗑 Удалить', 'b_yes': '✅ Да', 'b_no': '✖️ Отмена',
        'b_start': '▶️ Запустить', 'b_stop': '⏹ Остановить', 'b_restart': '🔄 Перезапустить',
        'b_refresh': '🔄 Обновить', 'b_make_backup': '💾 Создать бэкап', 'b_nolimit': 'Без лимита', 'b_days': '+{n} дн.', 'b_gib': '{n} ГиБ', 'b_noexp': 'Без срока',
        'servers': '<b>Серверы</b>', 'no_servers': 'Серверов нет. Создайте сервер в веб-панели.',
        'running': 'работает', 'stopped': 'остановлен',
        'server': '<b>{iface}</b> — {state}\nПодсеть: <code>{subnet}</code>\nUDP-порт: <code>{port}</code>\nРежим: {mode}\nКлиентов: {clients}',
        'clients': '<b>Клиенты {iface}</b> — {count}', 'no_clients': 'Клиентов пока нет.',
        'client': ('<b>{name}</b> · {iface}\nСостояние: {state}\nVPN-адрес: <code>{ip}</code>\n'
                   'Трафик: ↓ {rx} · ↑ {tx}\nИспользовано: {used}{quota}\nПоследнее соединение: {seen}\nСрок: {expiry}{speed}{comment}{owner}{stale}'),
        'enabled': 'включён', 'disabled': 'отключён', 'reason_expired': ' (истёк срок)', 'reason_quota': ' (лимит трафика)',
        'never': 'не было', 'no_expiry': 'без срока', 'of_quota': ' из {quota}', 'comment': '\nКомментарий: {text}',
        'stale': '\n⚠️ Настройки изменились: клиенту нужна новая конфигурация.',
        'ask_name': 'Отправьте имя нового клиента для <b>{iface}</b>: латиница, цифры, «-», «_», до 32 символов.',
        'bad_name': 'Имя не подходит: латиница, цифры, «-», «_», первый символ — буква или цифра, до 32 символов.',
        'created': '✅ Клиент <b>{name}</b> создан на {iface}.',
        'conf_caption': 'Конфигурация {name} ({iface}). В файле приватный ключ: не пересылайте его в общие чаты.',
        'qr_caption': 'QR-код {name} ({iface}) для приложения AmneziaWG.',
        'qr_too_big': 'Конфигурация слишком велика для QR-кода (длинный I1). Используйте файл.',
        'ask_exp': 'Срок действия <b>{name}</b>. Выберите или отправьте дату в формате ДД.ММ.ГГГГ.',
        'ask_quota': 'Лимит трафика <b>{name}</b>. Выберите или отправьте число в ГиБ (0 — без лимита).',
        'bad_quota': 'Нужно число ГиБ от 0 до 100000.',
        'saved': '✅ Сохранено.', 'confirm_del': 'Удалить клиента <b>{name}</b> с {iface}? Отменить будет нельзя.',
        'confirm_stop': 'Остановить <b>{iface}</b>? Все его клиенты потеряют соединение.',
        'confirm_restart': 'Перезапустить <b>{iface}</b>? Клиенты ненадолго отключатся.',
        'deleted': '🗑 Клиент <b>{name}</b> удалён.', 'done': '✅ Готово.', 'cancelled': 'Отменено.',
        'error': '⚠️ Ошибка: {message}', 'expired_input': 'Время ожидания ввода истекло. Начните заново из меню.',
        'status': '<b>Состояние</b>', 'st_server': '{icon} <b>{iface}</b>: {state}, клиентов {clients}, на связи {online}',
        'st_module': 'Модуль ядра: {value}', 'st_panel': 'Веб-панель: {value}', 'st_kernel': 'Ядро: {value}',
        'backup': '<b>Резервные копии</b>\nАрхивов на сервере: {count}', 'backup_note': '\n\nАрхив содержит все ключи, поэтому в Telegram не отправляется: скачайте его в веб-панели.',
        'backup_last': '\nПоследний: <code>{name}</code>', 'backup_done': '✅ Бэкап создан: <code>{name}</code> ({size})',
        'help': ('<b>Что умеет бот</b>\n• клиенты: создать, выдать конфиг и QR, включить и отключить, срок, лимит, новый ключ, удалить\n• приглашение: одноразовая ссылка, по которой человек сам становится владельцем клиента\n• владелец клиента (Telegram ID) видит в боте состояние своего доступа\n'
                 '• серверы: состояние, запуск, остановка, перезапуск\n• резервная копия: создать\n• уведомления о событиях\n\n'
                 'Удаление сервера, восстановление из бэкапа, настройки сервера и пароль панели доступны только в веб-панели и консоли.\n\n'
                 'Команды: /menu /servers /clients /status /backup /help'),
        'n_down': '🔴 Сервер <b>{iface}</b> остановлен.', 'n_up': '🟢 Сервер <b>{iface}</b> снова работает.',
        'n_allow_missing': '⚠️ <b>{service}</b> · Файрвол больше не разрешает прежний доступ к {port}. Проверьте раздел «Порты».',
        'n_udp_diff': '⚠️ <b>{iface}</b> · В настройках UDP {port}, интерфейс слушает UDP {live}.',
        'n_udp_match': '🟢 <b>{iface}</b> · Интерфейс снова слушает настроенный порт UDP {port}.',
        'n_allow_back': '🟢 <b>{service}</b> · Файрвол снова разрешает прежний доступ к {port}.',
        'n_fw_undo': '↩️ <b>{iface}</b> · Время подтверждения истекло. Изменения правил отменены ({ports}).',
        'n_mon_down': '<b>{target}</b> · Нет ответа после трёх проверок',
        'n_mon_back': '<b>{target}</b> · Связь восстановлена',
        'n_mon_poor': '<b>{target}</b> · Высокая задержка или потери',
        'n_mon_ip': '<b>{target}</b> · Изменился внешний IP',
        'n_module_bad': '🔴 Модуль ядра AmneziaWG недоступен ({detail}). После обновления ядра запустите установщик ещё раз: он пересоберёт модуль.',
        'n_module_ok': '🟢 Модуль ядра AmneziaWG снова загружен.',
        'n_panel_bad': '🔴 Веб-панель не работает (служба awg31-panel: {detail}).', 'n_panel_ok': '🟢 Веб-панель снова работает.',
        'n_disabled': '⏸ Клиент <b>{target}</b> отключён автоматически (срок или лимит).',
        'n_expiring': '⏳ У клиента <b>{name}</b> ({iface}) срок истекает {when}.',
        'n_login': '🔐 Вход в веб-панель с адреса <code>{target}</code>.',
        'n_login_failed': '⚠️ Неудачные попытки входа в веб-панель: {count} (последний адрес <code>{target}</code>).',
        'n_password': '🔑 Пароль веб-панели изменён.',
        'n_panel_allow': '🛡 Изменён список адресов панели: {target}',
        'n_panel_allow_back': '↩️ Список адресов панели возвращён: {target}',
        'n_by': ' Учётная запись: <b>{who}</b>.',
        'n_account_created': '👤 В веб-панели создана учётная запись <code>{target}</code>.',
        'n_account_changed': '👤 Учётная запись веб-панели изменена: <code>{target}</code>.',
        'n_account_deleted': '👤 Учётная запись веб-панели удалена: <code>{target}</code>.',
        'b_tg': '👤 Telegram ID', 'ask_tg': 'Отправьте числовой Telegram ID владельца <b>{name}</b>. Он сможет смотреть состояние этого клиента в боте (только просмотр). 0 — убрать.',
        'bad_tg': 'Нужен числовой ID (только цифры), а не @имя. 0 — убрать.', 'owner': '\nВладелец (Telegram ID): {id}',
        'my': '<b>Ваш VPN</b>', 'my_client': ('<b>{name}</b>\nСостояние: {state}\nИспользовано: {used}{quota}\n'
                                              'Последнее соединение: {seen}\nДействует до: {expiry}'),
        'my_hint': 'По вопросам доступа обратитесь к администратору.',
        'my_owner': '<b>{name}</b>: устройств {devices}\nОбщий трафик: {used}{quota}\nОбщий срок: {expiry}{state}',
        'my_owner_quota': ' из {quota}', 'my_owner_month': ' (в месяц)', 'my_owner_blocked_quota': '\n⛔ Общий трафик исчерпан: устройства отключены.',
        'my_owner_blocked_expired': '\n⛔ Общий срок истёк: устройства отключены.',
        'b_add_device': '➕ Добавить устройство', 'ask_kind': 'Какое устройство добавить? Будет создана отдельная конфигурация.',
        'kind_phone': '📱 Телефон', 'kind_laptop': '💻 Компьютер', 'kind_tablet': '📟 Планшет', 'kind_router': '📡 Роутер', 'kind_tv': '📺 Телевизор',
        'device_added': '✅ Устройство <b>{name}</b> добавлено. Импортируйте конфигурацию в приложение AmneziaVPN или AmneziaWG.',
        'device_refused': 'Не получилось добавить устройство: {reason}',
        'n_device_added': '➕ {who} добавил(а) устройство <b>{name}</b> ({iface}) владельцу «{owner}».',
        'n_owner_blocked': '⛔ Владелец «{name}»: {reason}, отключено устройств: {count}.',
        'n_owner_unblocked': '▶️ Владелец «{name}»: лимит снова позволяет, включено устройств: {count}.',
        'n_user_owner_blocked': '⛔ Ваш VPN отключён на всех устройствах: {reason}. Обратитесь к администратору.',
        'n_user_owner_unblocked': '▶️ Ваш VPN снова работает на всех устройствах.',
        'why_owner_quota': 'израсходован общий трафик', 'why_owner_expired': 'истёк общий срок',
        'reason_owner_quota': ' (общий трафик владельца)', 'reason_owner_expired': ' (общий срок владельца)',
        'read_only': 'У вас доступ только для просмотра.',
        'n_next_kernel_bad': '⚠️ Установлено новое ядро <b>{version}</b>, но модуль AmneziaWG для него не собран. После перезагрузки VPN не запустится. До перезагрузки выполните на сервере: <code>sudo awg31 update</code>',
        'n_next_kernel_ok': '🟢 Модуль AmneziaWG для нового ядра собран: перезагружать сервер можно.',
        'n_upload_failed': '⚠️ Резервная копия не отправлена во внешнее хранилище: {target}',
        'n_verify_failed': '⚠️ Проверка резервной копии не пройдена: {target}. Из такой копии восстановиться может не получиться.',
        'reason_schedule': ' (вне расписания)', 'reason_shared': ' (одним конфигом пользовались несколько устройств)', 'my_schedule': '\n   Доступ по расписанию: {when}',
        'request_offer': 'Это частный VPN-бот. Можно попросить доступ: администратор получит вашу заявку и решит.',
        'b_request': '🙋 Запросить доступ', 'request_sent': 'Заявка отправлена администратору. Ответ придёт сюда.',
        'request_pending': 'Заявка уже у администратора — ответ придёт сюда.',
        'request_refused': 'Администратор отклонил заявку. Повторить можно через неделю.',
        'request_busy': 'Сейчас слишком много заявок. Попробуйте позже.',
        'n_request': '🙋 <b>Запрос доступа</b>\n{who}', 'b_grant': '✅ Выдать',
        'request_gone': 'Эта заявка уже обработана.', 'request_no': 'Администратор отклонил заявку на доступ.',
        'request_ok': '✅ Доступ выдан: клиент <code>{name}</code>. Ниже — ваши подключения.',
        'request_refused_admin': 'Заявка отклонена: {who}', 'request_granted_admin': '✅ Выдано: {who} → <code>{iface}/{name}</code>',
        'logs_test': 'Пробное сообщение: так придёт ошибка службы.',
        'b_broadcast': '📣 Рассылка', 'ask_broadcast': 'Напишите сообщение для владельцев клиентов (сейчас их {n}). До 1000 символов.',
        'broadcast_preview': 'Сообщение получат владельцы: {n}.', 'b_send': '📨 Отправить', 'b_send_button': '📨 С кнопкой «Мои подключения»',
        'broadcast_long': 'Слишком длинно: не больше {n} символов.', 'broadcast_sending': 'Отправляю…',
        'broadcast_done': '📣 Сообщение владельцам отправлено: {sent} из {total}.', 'broadcast_head': '📣 <b>Сообщение администратора</b>\n\n',
        'b_my': '📱 Мои подключения',
        'speed': '\nСкорость: до {n} Мбит/с', 'speed_split': '\nСкорость: ↓ {down} · ↑ {up} (Мбит/с)', 'monthly': ' в месяц', 'b_speed': '🚦 Скорость', 'b_nospeed': 'Без ограничения',
        'b_mbit': '{n} Мбит/с', 'ask_speed': 'Ограничение скорости <b>{name}</b> (в обе стороны).',
        'b_renew': '🙏 Продлить {name}', 'renew_sent': 'Запрос на продление <b>{name}</b> отправлен администратору.',
        'renew_wait': 'Запрос по <b>{name}</b> уже отправлен. Повторить можно через сутки.',
        'renew_ask': '🙏 Владелец клиента <b>{name}</b> ({iface}, Telegram ID {owner}) просит продлить доступ.\nСейчас: {expiry}',
        'b_refuse': '✖️ Отказать', 'renew_done': '✅ <b>{name}</b> продлён до {when}.', 'renew_refused': '✖️ В продлении <b>{name}</b> отказано.',
        'n_user_renewed': '✅ Ваш VPN-доступ <b>{name}</b> продлён до {when}.',
        'n_user_refused': 'В продлении VPN-доступа <b>{name}</b> отказано. Обратитесь к администратору.',
        'n_user_disabled': '⏸ Ваш VPN-доступ <b>{name}</b> отключён: {reason}.', 'why_expired': 'истёк срок', 'why_quota': 'израсходован лимит трафика',
        'n_user_enabled': '▶️ Ваш VPN-доступ <b>{name}</b> снова работает: начался новый месяц, счётчик трафика сброшен.',
        'n_user_quota': '📊 По VPN-доступу <b>{name}</b> израсходовано {percent}% лимита ({used} из {quota}).',
        'n_quota': '📊 Клиент <b>{name}</b> ({iface}) израсходовал {percent}% лимита ({used} из {quota}).',
        'n_enabled': '▶️ Клиент <b>{target}</b> включён автоматически: новый месяц, счётчик трафика сброшен.',
        'n_backup_file': 'Зашифрованная резервная копия. Для расшифровки нужен пароль шифрования копий.',
        'dg_title': '📊 <b>Сводка {period}</b>', 'dg_day': 'за сутки', 'dg_week': 'за неделю',
        'dg_hour': 'за час', 'dg_hours': 'за {n} ч', 'dg_days': 'за {n} дн.',
        'n_cpu': '🔥 Загрузка процессора {value}% уже {minutes} мин (порог {limit}%).',
        'n_cpu_ok': '🟢 Загрузка процессора снова ниже порога: {value}%.',
        'n_memory': '🧠 Занято памяти {value}% (порог {limit}%), свободно {free}.',
        'n_memory_ok': '🟢 Память снова ниже порога: занято {value}%.',
        'n_disk': '💽 Диск заполнен на {value}% (порог {limit}%), свободно {free}.',
        'n_disk_ok': '🟢 Диск снова ниже порога: заполнен на {value}%.',
        'dg_server': '{icon} <b>{iface}</b>: клиентов {clients}, на связи {online}, отключено {off}',
        'dg_traffic': 'Трафик клиентов: {total}', 'dg_top': 'Самые активные:', 'dg_top_row': '• {name} ({iface}) — {used}',
        'dg_expiring': 'Срок истекает в течение 7 дней: {names}', 'dg_idle': 'Не подключались более 30 дней: {names}',
        'dg_first': 'Трафик за период появится в следующей сводке.',
        'b_tg_export_on': '🔓 Разрешить владельцу конфиг', 'b_tg_export_off': '🔒 Запретить владельцу конфиг',
        'owner_export': ' · может получить конфиг', 'my_conf_caption': 'Конфигурация {name}. В файле приватный ключ: никому его не пересылайте.',
        'my_qr_caption': 'QR-код {name} для приложения AmneziaWG. Никому его не показывайте.',
        'n_owner_export': '📤 Владелец получил конфигурацию клиента <b>{target}</b> через бота.',
        'n_user_expiring': '⏳ Срок вашего VPN-доступа <b>{name}</b> истекает {when}. Обратитесь к администратору.',
        'test': '✅ Бот AmneziaWG 3.1 Console подключён. Отправьте /menu.',
        'your_id': 'Ваш Telegram ID: <code>{id}</code>',
        'n_backup': '💾 Создана резервная копия <code>{target}</code>.', 'n_backup_failed': '⚠️ Резервная копия по расписанию не создана: {target}',
        'b_invite': '✉️ Пригласить', 'b_rekey': '🔑 Новый ключ',
        'ask_invite': ('Приглашение для <b>{name}</b>: одноразовая ссылка. Человек открывает её, нажимает «Старт» '
                       'и становится владельцем клиента{export}. Сколько дней ссылка действует?'),
        'invite_export_note': ' и может сам получить конфигурацию', 'b_invite_days': '{n} дн.',
        'invite_link': ('✉️ Приглашение для <b>{name}</b> ({iface}), действует до {when} UTC, один раз:\n{link}\n\n'
                        'Перешлите ссылку человеку. Прежняя ссылка этого клиента больше не работает.'),
        'invite_no_username': 'Не удалось узнать имя бота. Отправьте человеку команду: <code>/start {code}</code>',
        'invite_ok': '✅ Готово: VPN-доступ <b>{name}</b> теперь ваш.',
        'invite_bad': 'Приглашение недействительно: истёк срок, оно уже использовано или отозвано. Попросите новое у администратора.',
        'invite_wait': 'Слишком много попыток. Попробуйте позже.',
        'n_invite': '✉️ Приглашение использовано: <b>{name}</b> ({iface}) теперь у {who}.',
        'n_confirm_blocked': '🚨 В открытой сессии панели 5 раз подряд ввели неверный пароль для подтверждения действия (учётная запись <b>{target}</b>). Если это не вы, завершите сессии в «Обслуживание → Доступ → Сессии» и смените пароль.',
        'n_totp_recovery': '🔐 Вход в веб-панель по резервному коду. Осталось кодов: {left}.',
        'n_release': '⬆️ Вышла новая версия панели: <b>{target}</b>. Обновить можно в «Обслуживание → Обновление».', 'n_release_open': 'Открыть обновление',
        'n_updated': '⬆️ Панель обновлена: {target}.', 'n_update_failed': '⚠️ Обновление панели не удалось: {target}. Ход — в «Обслуживание → Обновление».',
        'n_rolled_back': '↩️ Панель откачена: {target}.', 'n_checked': 'Проверка: всё как было до обновления.',
        'n_checked_bad': '⚠️ После обновления {target} не всё как было: {what}. Подробности и откат: «Обслуживание → Обновление».',
        'b_probe': '📡 Пакеты 15 с', 'b_rotate': '🔀 Сменить порт',
        'confirm_rotate': ('Сменить порт и параметры обфускации <b>{iface}</b>? Сервер перезапустится. Роутеры с подпиской '
                           'получат новые параметры сами, остальным клиентам нужно импортировать конфигурацию заново.'),
        'rotated': '🔀 <b>{iface}</b>: порт {old} → <b>{port}</b>, обфускация новая. Откройте порт в облачном файрволе, если он есть.',
        'probe_wait': '📡 Слушаю UDP-порт <b>{iface}</b> 15 секунд — включите VPN на клиенте…',
        'probe_result': '📡 <b>{iface}</b>, {port}/udp за 15 с\nОт клиентов: <b>{incoming}</b>\nОтветов сервера: <b>{outgoing}</b>\nОткуда: {sources}\n\n{verdict}',
        'probe_none': 'Пакеты не доходят до сервера: проверьте облачный файрвол; если открыт — порт или протокол режет провайдер.',
        'probe_no_answer': 'Пакеты доходят, но сервер не отвечает: у клиента другие ключи или обфускация. Нужна свежая конфигурация.',
        'probe_ok': 'Пакеты доходят, сервер отвечает.',
        'n_user_newconf': '🔄 Параметры VPN-сервера изменились. Новая конфигурация <b>{name}</b> ниже: импортируйте её заново, прежняя больше не работает.',
        'n_user_changed': '🔄 Параметры VPN-сервера изменились: конфигурация <b>{name}</b> больше не работает. Попросите у администратора новую.',
        'n_delivered': '📨 Новые конфигурации отправлены владельцам: {count}.',
        'n_silent': ('🚫 Клиенты пропали все сразу: {target}. Возможно, порт или протокол заблокирован. '
                     'Проверьте входящие пакеты (📡 в меню сервера) или смените порт (🔀).'),
        'n_back': '✅ Клиенты снова подключаются: {target}.',
        'n_dns_failed': '🛡 Блокировка рекламы через DNS не работает: {target}. Интернет у клиентов есть: они спрашивают свой обычный DNS. Подробности в панели: сервер → DNS.',
        'n_dns_failed_strict': '🛑 DNS-фильтр не работает: {target}. Включён строгий режим, поэтому у клиентов этих серверов сайты сейчас не открываются. Подробности в панели: сервер → DNS. Пустить клиентов к их обычному DNS: <code>sudo awg31 dns strict-off awg0</code> (укажите свой сервер).',
        'n_cert_late': '🔒 Сертификат панели {host} не продлился вовремя, осталось дней: {days}. Проверьте на сервере: <code>sudo certbot renew --dry-run</code>. Для собственного сертификата замените файл или запустите <code>sudo awg31 nginx</code>.',
        'n_cert_expired': '🔒 Сертификат панели {host} истёк: браузер будет предупреждать, ссылки подписок могут не работать. Проверьте на сервере: <code>sudo certbot renew</code> или <code>sudo awg31 nginx</code>.',
        'n_node_down': '🔴 <b>{name}</b>: узел не на связи.\nПричина: {why}.',
        'n_node_up': '🟢 <b>{name}</b>: узел снова на связи, не было {n} мин.',
        'nd_title': '<b>Узлы</b>: на связи {up} из {all}', 'nd_people': 'Клиенты онлайн: {on} из {all}', 'nd_none': 'Узлов пока нет. Добавьте их в панели управления.',
        'nd_row': '{icon} <b>{name}</b> · онлайн {on} из {all}{note}', 'nd_gone': '{icon} <b>{name}</b> · {note}', 'nd_stopped': 'остановлен {names}', 'nd_disk': 'диск {n} %', 'nd_paused': 'на паузе', 'nd_wait': 'ждём ответа',
        'nd_hint': 'Отправьте имя клиента, и бот покажет, на каком узле он сейчас.', 'nd_nobody': 'Клиентов с таким именем нет.', 'nd_found_on': '🟢 <b>{name}</b> · {where}', 'nd_found_off': '⚪️ <b>{name}</b> · не в сети, был {when}',
        'nd_found_never': '⚪️ <b>{name}</b> · ещё не подключался', 'nd_more': '…и ещё {n}',
        'n_cert_renewed': '✅ Сертификат панели {host} продлён, осталось дней: {days}.',
        'n_dns_back': '✅ Блокировка рекламы через DNS снова работает: {target}.',
        'n_shared': ('👥 Похоже, одним конфигом <b>{name}</b> пользуются несколько устройств: за 15 минут адрес '
                     'несколько раз перескакивал между {networks} сетями. {action}'),
        'shared_notify': 'Клиент работает, отметка видна в панели.',
        'shared_disable': 'Клиент отключён.',
        'shared_rekey': 'Клиенту выпущен новый ключ, прежний конфиг больше не работает.',
        'n_sub_other': ('🔒 Ссылку подписки <b>{name}</b> запросило другое устройство ({addr}). Конфиг не выдан: '
                        'подписка привязана к первому роутеру. Если роутер заменили, нажмите «Отвязать» в панели.'),
        'why_shared': 'одним конфигом пользовались несколько устройств',
        'n_set_back': '↩️ Новые настройки сервера не подтвердили, вернулись прежние: {target}.', 'n_set_stuck': '⚠️ Не удалось вернуть прежние настройки сервера: {target}.',
        'n_rotated': '🔀 Параметры сервера сменены: {target}.', 'n_rotate_failed': '⚠️ Смена параметров сервера не удалась: {target}.',
        'confirm_rekey': ('Выпустить для <b>{name}</b> новый ключ? Текущая конфигурация перестанет работать сразу, '
                          'клиенту нужно будет импортировать новую. Адрес, лимиты, срок и владелец сохранятся.'),
        'rekeyed': '🔑 Ключ <b>{name}</b> перевыпущен. Новая конфигурация ниже.',
        'n_user_rekeyed': '🔑 Ключ вашего VPN-доступа <b>{name}</b> перевыпущен: прежняя конфигурация больше не работает. {how}',
        'how_bot': 'Получите новую кнопкой «Конфиг» в /start.', 'how_admin': 'Новую конфигурацию выдаст администратор.',
    },
    'en': {
        'menu': '<b>AmneziaWG 3.1 Console</b>\nChoose a section.',
        'b_servers': '🖥 Servers', 'b_clients': '👥 Clients', 'b_status': '📈 Status', 'b_backup': '💾 Backup',
        'b_help': '❓ Help', 'b_back': '« Back', 'b_menu': '« Menu', 'b_add': '➕ Add client',
        'b_conf': '📄 Config', 'b_qr': '🔳 QR', 'b_on': '▶️ Enable', 'b_off': '⏸ Disable',
        'b_exp': '⏳ Expiry', 'b_quota': '📊 Quota', 'b_del': '🗑 Delete', 'b_yes': '✅ Yes', 'b_no': '✖️ Cancel',
        'b_start': '▶️ Start', 'b_stop': '⏹ Stop', 'b_restart': '🔄 Restart',
        'b_refresh': '🔄 Refresh', 'b_make_backup': '💾 Create backup', 'b_nolimit': 'Unlimited', 'b_days': '+{n} d', 'b_gib': '{n} GiB', 'b_noexp': 'No expiry',
        'servers': '<b>Servers</b>', 'no_servers': 'No servers. Create one in the web panel.',
        'running': 'running', 'stopped': 'stopped',
        'server': '<b>{iface}</b> — {state}\nSubnet: <code>{subnet}</code>\nUDP port: <code>{port}</code>\nMode: {mode}\nClients: {clients}',
        'clients': '<b>Clients of {iface}</b> — {count}', 'no_clients': 'No clients yet.',
        'client': ('<b>{name}</b> · {iface}\nState: {state}\nVPN address: <code>{ip}</code>\n'
                   'Traffic: ↓ {rx} · ↑ {tx}\nUsed: {used}{quota}\nLast handshake: {seen}\nExpiry: {expiry}{speed}{comment}{owner}{stale}'),
        'enabled': 'enabled', 'disabled': 'disabled', 'reason_expired': ' (expired)', 'reason_quota': ' (traffic quota)',
        'never': 'never', 'no_expiry': 'none', 'of_quota': ' of {quota}', 'comment': '\nComment: {text}',
        'stale': '\n⚠️ Settings changed: this client needs a new configuration.',
        'ask_name': 'Send the name of the new client for <b>{iface}</b>: Latin letters, digits, “-”, “_”, up to 32 characters.',
        'bad_name': 'Invalid name: Latin letters, digits, “-”, “_”, starting with a letter or digit, up to 32 characters.',
        'created': '✅ Client <b>{name}</b> created on {iface}.',
        'conf_caption': 'Configuration of {name} ({iface}). The file contains a private key: do not forward it to shared chats.',
        'qr_caption': 'QR code of {name} ({iface}) for the AmneziaWG app.',
        'qr_too_big': 'The configuration is too large for a QR code (long I1). Use the file.',
        'ask_exp': 'Expiry of <b>{name}</b>. Choose, or send a date as YYYY-MM-DD.',
        'ask_quota': 'Traffic quota of <b>{name}</b>. Choose, or send a number of GiB (0 = unlimited).',
        'bad_quota': 'Send a number of GiB between 0 and 100000.',
        'saved': '✅ Saved.', 'confirm_del': 'Delete client <b>{name}</b> from {iface}? This cannot be undone.',
        'confirm_stop': 'Stop <b>{iface}</b>? All its clients lose the connection.',
        'confirm_restart': 'Restart <b>{iface}</b>? Clients disconnect for a moment.',
        'deleted': '🗑 Client <b>{name}</b> deleted.', 'done': '✅ Done.', 'cancelled': 'Cancelled.',
        'error': '⚠️ Error: {message}', 'expired_input': 'Input timed out. Start again from the menu.',
        'status': '<b>Status</b>', 'st_server': '{icon} <b>{iface}</b>: {state}, {clients} clients, {online} online',
        'st_module': 'Kernel module: {value}', 'st_panel': 'Web panel: {value}', 'st_kernel': 'Kernel: {value}',
        'backup': '<b>Backups</b>\nArchives on the server: {count}', 'backup_note': '\n\nAn archive contains every key, so it is not sent to Telegram: download it in the web panel.',
        'backup_last': '\nLatest: <code>{name}</code>', 'backup_done': '✅ Backup created: <code>{name}</code> ({size})',
        'help': ('<b>What the bot can do</b>\n• clients: create, hand out config and QR, enable and disable, expiry, quota, new key, delete\n• invitation: a one-time link with which a person becomes the client’s owner\n• a client’s owner (Telegram ID) sees the state of their access in the bot\n'
                 '• servers: status, start, stop, restart\n• backup: create\n• event notifications\n\n'
                 'Deleting a server, restoring a backup, server settings and the panel password are available only in the web panel and the console.\n\n'
                 'Commands: /menu /servers /clients /status /backup /help'),
        'n_down': '🔴 Server <b>{iface}</b> is stopped.', 'n_up': '🟢 Server <b>{iface}</b> is running again.',
        'n_allow_missing': '⚠️ <b>{service}</b> · The firewall no longer permits the previous access to {port}. Check Ports.',
        'n_udp_diff': '⚠️ <b>{iface}</b> · Configured for UDP {port}, listening on UDP {live}.',
        'n_udp_match': '🟢 <b>{iface}</b> · Listening on the configured UDP port {port} again.',
        'n_allow_back': '🟢 <b>{service}</b> · The firewall allows the previous access to {port} again.',
        'n_fw_undo': '↩️ <b>{iface}</b> · Confirmation timed out. Firewall changes reverted ({ports}).',
        'n_mon_down': '<b>{target}</b> · No reply after three checks',
        'n_mon_back': '<b>{target}</b> · Connection restored',
        'n_mon_poor': '<b>{target}</b> · High latency or packet loss',
        'n_mon_ip': '<b>{target}</b> · External IP changed',
        'n_module_bad': '🔴 The AmneziaWG kernel module is unavailable ({detail}). After a kernel update run the installer again: it rebuilds the module.',
        'n_module_ok': '🟢 The AmneziaWG kernel module is loaded again.',
        'n_panel_bad': '🔴 The web panel is down (service awg31-panel: {detail}).', 'n_panel_ok': '🟢 The web panel is running again.',
        'n_disabled': '⏸ Client <b>{target}</b> was disabled automatically (expiry or quota).',
        'n_expiring': '⏳ Client <b>{name}</b> ({iface}) expires {when}.',
        'n_login': '🔐 Sign-in to the web panel from <code>{target}</code>.',
        'n_login_failed': '⚠️ Failed sign-in attempts to the web panel: {count} (last address <code>{target}</code>).',
        'n_password': '🔑 The web panel password was changed.',
        'n_panel_allow': '🛡 The panel address list was changed: {target}',
        'n_panel_allow_back': '↩️ The panel address list was put back: {target}',
        'n_by': ' Account: <b>{who}</b>.',
        'n_account_created': '👤 A web panel account was created: <code>{target}</code>.',
        'n_account_changed': '👤 A web panel account was changed: <code>{target}</code>.',
        'n_account_deleted': '👤 A web panel account was deleted: <code>{target}</code>.',
        'b_tg': '👤 Telegram ID', 'ask_tg': 'Send the numeric Telegram ID of the owner of <b>{name}</b>. That person can view the state of this client in the bot (read only). 0 removes it.',
        'bad_tg': 'Send a numeric ID (digits only), not a @username. 0 removes it.', 'owner': '\nOwner (Telegram ID): {id}',
        'my': '<b>Your VPN</b>', 'my_client': ('<b>{name}</b>\nState: {state}\nUsed: {used}{quota}\n'
                                               'Last handshake: {seen}\nValid until: {expiry}'),
        'my_hint': 'For access questions contact the administrator.',
        'my_owner': '<b>{name}</b>: {devices} devices\nShared traffic: {used}{quota}\nShared term: {expiry}{state}',
        'my_owner_quota': ' of {quota}', 'my_owner_month': ' (a month)', 'my_owner_blocked_quota': '\n⛔ The shared traffic is used up: the devices are off.',
        'my_owner_blocked_expired': '\n⛔ The shared term has ended: the devices are off.',
        'b_add_device': '➕ Add a device', 'ask_kind': 'Which device to add? It gets a configuration of its own.',
        'kind_phone': '📱 Phone', 'kind_laptop': '💻 Computer', 'kind_tablet': '📟 Tablet', 'kind_router': '📡 Router', 'kind_tv': '📺 TV',
        'device_added': '✅ Device <b>{name}</b> added. Import the configuration into the AmneziaVPN or AmneziaWG app.',
        'device_refused': 'The device was not added: {reason}',
        'n_device_added': '➕ {who} added a device <b>{name}</b> ({iface}) for the owner “{owner}”.',
        'n_owner_blocked': '⛔ Owner “{name}”: {reason}, devices switched off: {count}.',
        'n_owner_unblocked': '▶️ Owner “{name}”: the limit allows again, devices switched on: {count}.',
        'n_user_owner_blocked': '⛔ Your VPN is off on all your devices: {reason}. Contact the administrator.',
        'n_user_owner_unblocked': '▶️ Your VPN works again on all your devices.',
        'why_owner_quota': 'the shared traffic is used up', 'why_owner_expired': 'the shared term has ended',
        'reason_owner_quota': ' (owner’s shared traffic)', 'reason_owner_expired': ' (owner’s shared term)',
        'read_only': 'You have read-only access.',
        'n_next_kernel_bad': '⚠️ A new kernel <b>{version}</b> is installed, but the AmneziaWG module is not built for it. After a reboot the VPN will not start. Before rebooting run on the server: <code>sudo awg31 update</code>',
        'n_next_kernel_ok': '🟢 The AmneziaWG module for the new kernel is built: the server can be rebooted.',
        'n_upload_failed': '⚠️ The backup was not sent to the remote storage: {target}',
        'n_verify_failed': '⚠️ A backup failed its check: {target}. A restore from it may not work.',
        'reason_schedule': ' (outside its schedule)', 'reason_shared': ' (used on several devices)', 'my_schedule': '\n   Access on schedule: {when}',
        'request_offer': 'This is a private VPN bot. You can ask for access: the administrator gets your request and decides.',
        'b_request': '🙋 Ask for access', 'request_sent': 'The request went to the administrator. The answer comes here.',
        'request_pending': 'Your request is with the administrator; the answer comes here.',
        'request_refused': 'The administrator refused the request. You can ask again in a week.',
        'request_busy': 'Too many requests right now. Try later.',
        'n_request': '🙋 <b>Access request</b>\n{who}', 'b_grant': '✅ Grant',
        'request_gone': 'This request was already answered.', 'request_no': 'The administrator refused your access request.',
        'request_ok': '✅ Access granted: client <code>{name}</code>. Your connections are below.',
        'request_refused_admin': 'Request refused: {who}', 'request_granted_admin': '✅ Granted: {who} → <code>{iface}/{name}</code>',
        'logs_test': 'A test message: an error of a service will look like this.',
        'b_broadcast': '📣 Message owners', 'ask_broadcast': 'Write a message for the client owners ({n} now). Up to 1000 characters.',
        'broadcast_preview': 'Owners who get the message: {n}.', 'b_send': '📨 Send', 'b_send_button': '📨 With a “My connections” button',
        'broadcast_long': 'Too long: at most {n} characters.', 'broadcast_sending': 'Sending…',
        'broadcast_done': '📣 Message to owners sent: {sent} of {total}.', 'broadcast_head': '📣 <b>Message from the administrator</b>\n\n',
        'b_my': '📱 My connections',
        'speed': '\nSpeed: up to {n} Mbit/s', 'speed_split': '\nSpeed: ↓ {down} · ↑ {up} (Mbit/s)', 'monthly': ' per month', 'b_speed': '🚦 Speed', 'b_nospeed': 'Unlimited',
        'b_mbit': '{n} Mbit/s', 'ask_speed': 'Speed limit of <b>{name}</b> (both directions).',
        'b_renew': '🙏 Extend {name}', 'renew_sent': 'The request to extend <b>{name}</b> was sent to the administrator.',
        'renew_wait': 'A request for <b>{name}</b> was already sent. You can repeat it in a day.',
        'renew_ask': '🙏 The owner of client <b>{name}</b> ({iface}, Telegram ID {owner}) asks to extend the access.\nNow: {expiry}',
        'b_refuse': '✖️ Refuse', 'renew_done': '✅ <b>{name}</b> extended until {when}.', 'renew_refused': '✖️ Extension of <b>{name}</b> refused.',
        'n_user_renewed': '✅ Your VPN access <b>{name}</b> was extended until {when}.',
        'n_user_refused': 'The extension of VPN access <b>{name}</b> was refused. Contact the administrator.',
        'n_user_disabled': '⏸ Your VPN access <b>{name}</b> was disabled: {reason}.', 'why_expired': 'it expired', 'why_quota': 'the traffic quota is used up',
        'n_user_enabled': '▶️ Your VPN access <b>{name}</b> works again: a new month started and the traffic counter was reset.',
        'n_user_quota': '📊 VPN access <b>{name}</b> has used {percent}% of its quota ({used} of {quota}).',
        'n_quota': '📊 Client <b>{name}</b> ({iface}) has used {percent}% of its quota ({used} of {quota}).',
        'n_enabled': '▶️ Client <b>{target}</b> was enabled automatically: a new month, the traffic counter was reset.',
        'n_backup_file': 'Encrypted backup. Decrypting it needs the backup passphrase.',
        'dg_title': '📊 <b>Digest {period}</b>', 'dg_day': 'for the last day', 'dg_week': 'for the last week',
        'dg_hour': 'for the last hour', 'dg_hours': 'for the last {n} h', 'dg_days': 'for the last {n} days',
        'n_cpu': '🔥 CPU load has been {value}% for {minutes} min (threshold {limit}%).',
        'n_cpu_ok': '🟢 CPU load is below the threshold again: {value}%.',
        'n_memory': '🧠 Memory use is {value}% (threshold {limit}%), {free} free.',
        'n_memory_ok': '🟢 Memory use is below the threshold again: {value}%.',
        'n_disk': '💽 The disk is {value}% full (threshold {limit}%), {free} free.',
        'n_disk_ok': '🟢 The disk is below the threshold again: {value}% full.',
        'dg_server': '{icon} <b>{iface}</b>: {clients} clients, {online} online, {off} disabled',
        'dg_traffic': 'Client traffic: {total}', 'dg_top': 'Most active:', 'dg_top_row': '• {name} ({iface}) — {used}',
        'dg_expiring': 'Expire within 7 days: {names}', 'dg_idle': 'No connection for over 30 days: {names}',
        'dg_first': 'Traffic for the period appears in the next digest.',
        'b_tg_export_on': '🔓 Let the owner get the config', 'b_tg_export_off': '🔒 Stop config for the owner',
        'owner_export': ' · may get the config', 'my_conf_caption': 'Configuration of {name}. The file contains a private key: do not forward it to anybody.',
        'my_qr_caption': 'QR code of {name} for the AmneziaWG app. Do not show it to anybody.',
        'n_owner_export': '📤 The owner fetched the configuration of client <b>{target}</b> through the bot.',
        'n_user_expiring': '⏳ Your VPN access <b>{name}</b> expires {when}. Contact the administrator.',
        'test': '✅ The AmneziaWG 3.1 Console bot is connected. Send /menu.',
        'your_id': 'Your Telegram ID: <code>{id}</code>',
        'n_backup': '💾 Backup <code>{target}</code> was created.', 'n_backup_failed': '⚠️ The scheduled backup was not created: {target}',
        'b_invite': '✉️ Invite', 'b_rekey': '🔑 New key',
        'ask_invite': ('An invitation for <b>{name}</b>: a one-time link. The person opens it, presses Start '
                       'and becomes the owner of the client{export}. How many days is the link valid?'),
        'invite_export_note': ' and can get the configuration themselves', 'b_invite_days': '{n} d',
        'invite_link': ('✉️ Invitation for <b>{name}</b> ({iface}), valid until {when} UTC, once:\n{link}\n\n'
                        'Forward the link to the person. The previous link of this client no longer works.'),
        'invite_no_username': 'Could not learn the bot name. Send the person this command: <code>/start {code}</code>',
        'invite_ok': '✅ Done: the VPN access <b>{name}</b> is now yours.',
        'invite_bad': 'The invitation is not valid: it expired, was used or was revoked. Ask the administrator for a new one.',
        'invite_wait': 'Too many attempts. Try again later.',
        'n_invite': '✉️ Invitation used: <b>{name}</b> ({iface}) now belongs to {who}.',
        'n_confirm_blocked': '🚨 A wrong password was entered 5 times in a row to confirm an action in an open panel session (account <b>{target}</b>). If it was not you, end the sessions in Maintenance → Access → Sessions and change the password.',
        'n_totp_recovery': '🔐 Sign-in to the web panel with a recovery code. Codes left: {left}.',
        'n_release': '⬆️ A new version of the panel is out: <b>{target}</b>. Install it in Maintenance → Update.', 'n_release_open': 'Open the update',
        'n_updated': '⬆️ The panel was updated: {target}.', 'n_update_failed': '⚠️ The panel update failed: {target}. The log is under Maintenance → Update.',
        'n_rolled_back': '↩️ The panel was rolled back: {target}.', 'n_checked': 'Checked: everything is as before the update.',
        'n_checked_bad': '⚠️ After the update {target} not everything is as it was: {what}. Details and the rollback: Maintenance → Update.',
        'b_probe': '📡 Packets 15 s', 'b_rotate': '🔀 Change port',
        'confirm_rotate': ('Change the port and obfuscation parameters of <b>{iface}</b>? The server restarts. Routers with a '
                           'subscription pick up the new parameters by themselves; other clients must import the configuration again.'),
        'rotated': '🔀 <b>{iface}</b>: port {old} → <b>{port}</b>, new obfuscation. Open the port in a cloud firewall if there is one.',
        'probe_wait': '📡 Listening on the UDP port of <b>{iface}</b> for 15 seconds: switch the VPN on at the client…',
        'probe_result': '📡 <b>{iface}</b>, {port}/udp in 15 s\nFrom clients: <b>{incoming}</b>\nServer answers: <b>{outgoing}</b>\nFrom: {sources}\n\n{verdict}',
        'probe_none': 'Packets do not reach the server: check the cloud firewall; if it is open, the provider drops the port or protocol.',
        'probe_no_answer': 'Packets arrive but the server does not answer: the client has other keys or obfuscation. It needs a fresh configuration.',
        'probe_ok': 'Packets arrive and the server answers.',
        'n_user_newconf': '🔄 The VPN server settings changed. The new configuration of <b>{name}</b> is below: import it again, the old one no longer works.',
        'n_user_changed': '🔄 The VPN server settings changed: the configuration of <b>{name}</b> no longer works. Ask the administrator for a new one.',
        'n_delivered': '📨 New configurations sent to their owners: {count}.',
        'n_silent': ('🚫 All clients vanished at once: {target}. The port or protocol may be blocked. '
                     'Check incoming packets (📡 in the server menu) or change the port (🔀).'),
        'n_back': '✅ Clients connect again: {target}.',
        'n_dns_failed': '🛡 Blocking ads through DNS does not work: {target}. The clients are online: they ask their usual DNS. Details in the panel: server → DNS.',
        'n_dns_failed_strict': '🛑 The DNS filter does not work: {target}. Strict mode is on, so sites do not open for the clients of these servers now. Details in the panel: server → DNS. To let the clients use their usual DNS: <code>sudo awg31 dns strict-off awg0</code> (name your server).',
        'n_cert_late': '🔒 The certificate of the panel {host} was not renewed in time, days left: {days}. Check on the server: <code>sudo certbot renew --dry-run</code>. For a certificate of your own replace the file or run <code>sudo awg31 nginx</code>.',
        'n_cert_expired': '🔒 The certificate of the panel {host} has expired: browsers will warn, and subscription links may not work. Check on the server: <code>sudo certbot renew</code> or <code>sudo awg31 nginx</code>.',
        'n_node_down': '🔴 <b>{name}</b>: the node is gone.\nReason: {why}.',
        'n_node_up': '🟢 <b>{name}</b>: the node is back after {n} min.',
        'nd_title': '<b>Nodes</b>: {up} of {all} connected', 'nd_people': 'Clients online: {on} of {all}', 'nd_none': 'No nodes yet. Add them in the management panel.',
        'nd_row': '{icon} <b>{name}</b> · {on} of {all} online{note}', 'nd_gone': '{icon} <b>{name}</b> · {note}', 'nd_stopped': 'stopped: {names}', 'nd_disk': 'disk {n}%', 'nd_paused': 'paused', 'nd_wait': 'waiting for an answer',
        'nd_hint': 'Send the name of a client to see which node it is on now.', 'nd_nobody': 'No client with this name.', 'nd_found_on': '🟢 <b>{name}</b> · {where}', 'nd_found_off': '⚪️ <b>{name}</b> · offline, last seen {when}',
        'nd_found_never': '⚪️ <b>{name}</b> · never connected', 'nd_more': '…and {n} more',
        'n_cert_renewed': '✅ The certificate of the panel {host} is renewed, days left: {days}.',
        'n_dns_back': '✅ Blocking ads through DNS works again: {target}.',
        'n_shared': ('👥 The configuration <b>{name}</b> seems to be used on several devices: within 15 minutes its address '
                     'jumped back and forth between {networks} networks. {action}'),
        'shared_notify': 'The client still works; the panel shows the mark.',
        'shared_disable': 'The client was disabled.',
        'shared_rekey': 'The client got a new key; the old configuration no longer works.',
        'n_sub_other': ('🔒 Another device ({addr}) asked for the subscription link of <b>{name}</b>. Nothing was sent: '
                        'the subscription is tied to the first router. If the router was replaced, press "Unbind" in the panel.'),
        'why_shared': 'one configuration was used on several devices',
        'n_set_back': '↩️ The new server settings were not confirmed, the former ones are back: {target}.', 'n_set_stuck': '⚠️ The former server settings could not be restored: {target}.',
        'n_rotated': '🔀 Server parameters changed: {target}.', 'n_rotate_failed': '⚠️ The server parameter change failed: {target}.',
        'confirm_rekey': ('Issue a new key for <b>{name}</b>? The current configuration stops working at once and '
                          'the client must import the new one. Address, limits, expiry and owner stay.'),
        'rekeyed': '🔑 The key of <b>{name}</b> was replaced. The new configuration follows.',
        'n_user_rekeyed': '🔑 The key of your VPN access <b>{name}</b> was replaced: the old configuration no longer works. {how}',
        'how_bot': 'Get the new one with the Config button in /start.', 'how_admin': 'The administrator will give you the new configuration.',
    },
}


class BotError(Exception):
    """A message that is safe to show to the administrator."""


def log(message):
    print(message, file=sys.stderr, flush=True)


def human_size(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return '—'
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if number < 1024 or unit == 'TiB':
            return f'{number:.0f} {unit}' if unit == 'B' else f'{number:.1f} {unit}'
        number /= 1024


def ctl(command, data=None):
    """Run one allowlisted controller command as root (control helper, else sudo); data travels as JSON."""
    # Token helpers use only the standard library and must also work outside /opt.
    import awg31client
    try:
        code, stdout, stderr = awg31client.call(command, json.dumps(data) if data is not None else None, 90)
    except (OSError, ConnectionError, subprocess.TimeoutExpired) as exc:
        raise BotError(type(exc).__name__) from None
    except RuntimeError as exc:
        raise BotError(str(exc)) from None
    if code:
        try:
            message = json.loads(stderr).get('error', 'controller error')
        except ValueError:
            message = 'controller error (not permitted or unavailable)'
        raise BotError(str(message)[:300])
    try:
        return json.loads(stdout)
    except ValueError:
        raise BotError('unexpected controller reply') from None


class Api:
    """Minimal Telegram Bot API client on the standard library. Never logs the token."""

    def __init__(self, token, base='https://api.telegram.org'):
        if not TOKEN_RE.fullmatch(token):
            raise ValueError('Malformed bot token')
        self._root = f'{base.rstrip("/")}/bot{token}/'

    def _open(self, request, timeout):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as reply:
                body = json.load(reply)
        except urllib.error.HTTPError as exc:
            try:
                detail = json.load(exc).get('description', '')
            except ValueError:
                detail = ''
            raise BotError(f'Telegram API {exc.code} {detail}'.strip()) from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            # str(exc) of these never contains the request URL, hence never the token.
            raise BotError(f'Telegram API unreachable: {type(exc).__name__}') from None
        if not body.get('ok'):
            raise BotError('Telegram API: ' + str(body.get('description', 'error'))[:200])
        return body.get('result')

    def call(self, method, http_timeout=30, **params):
        payload = json.dumps({k: v for k, v in params.items() if v is not None}).encode()
        request = urllib.request.Request(self._root + method, data=payload, headers={'Content-Type': 'application/json'})
        return self._open(request, http_timeout)

    def send_file(self, method, field, chat_id, filename, content, caption):
        boundary = 'awg31' + secrets.token_hex(16)
        parts = []
        for name, value in (('chat_id', str(chat_id)), ('caption', caption)):
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
                     'Content-Type: application/octet-stream\r\n\r\n'.encode() + content + b'\r\n')
        parts.append(f'--{boundary}--\r\n'.encode())
        request = urllib.request.Request(self._root + method, data=b''.join(parts),
                                         headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
        return self._open(request, 60)


def load_config(path=CONFIG):
    data = json.loads(Path(path).read_text())
    admins = {int(item) for item in data.get('admins', [])}
    if not admins:
        raise ValueError('No administrators configured')
    lang = data.get('lang', 'ru')
    groups = {key: bool((data.get('notify') or {}).get(key, True)) for key in ('server', 'clients', 'security', 'backups')}
    chosen = data.get('events') if isinstance(data.get('events'), dict) else {}
    # Older settings had one switch per group: each event starts from its group's switch.
    events = {key: bool(chosen.get(key, groups.get(group, group != 'ports' and key != 'mon_ip'))) for key, group in EVENTS.items()}
    limits = data.get('thresholds') if isinstance(data.get('thresholds'), dict) else {}
    thresholds = {}
    for key, default in THRESHOLDS.items():
        try:
            thresholds[key] = min(100, max(10, int(limits.get(key, default))))
        except (TypeError, ValueError):
            thresholds[key] = default
    digest = str(data.get('digest') or 'off').strip()
    if digest != 'off':
        try:
            cron_fields(digest)
        except ValueError:
            digest = 'off'
    return {'token': str(data['token']), 'admins': admins, 'lang': lang if lang in TEXT else 'ru',
            'events': events, 'thresholds': thresholds, 'backup_file': bool(data.get('backup_file', groups['backups'])),
            'monitor_options':data.get('monitor_options') or {},
            # Viewers see the menus and get notifications but cannot change anything.
            'viewers': {int(item) for item in data.get('viewers', [])} - admins,
            'digest': CRON_ALIASES.get(digest, digest), 'quality': data.get('quality') if isinstance(data.get('quality'), dict) else {},
            'log_alerts': data.get('log_alerts') if isinstance(data.get('log_alerts'), dict) else {},
            'api_base': str(data.get('api_base') or 'https://api.telegram.org'),
            'username': str(data.get('username') or ''),
            'requests': request_settings(data.get('requests'))}


def request_settings(raw):
    """Access requests from strangers (0.28): off unless the administrator turned them on."""
    raw = raw if isinstance(raw, dict) else {}
    def number(key, low, high):
        try: return min(high, max(low, int(raw.get(key) or 0)))
        except (TypeError, ValueError): return 0
    server = str(raw.get('server') or '')
    return {'enabled': raw.get('enabled') is True, 'server': server if IFACE_RE.fullmatch(server) else '',
            'days': number('days', 0, 3650), 'quota_gb': number('quota_gb', 0, 100000), 'speed': number('speed', 0, 10000),
            'export': raw.get('export', True) is not False}


def schedule_label(raw, lang):
    try: rule = json.loads(raw) if isinstance(raw, str) and raw else None
    except ValueError: rule = None
    if not rule: return ''
    names = ('Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс') if lang == 'ru' else ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
    days = sorted(rule.get('days') or [])
    label = ('ежедневно' if lang == 'ru' else 'daily') if len(days) == 7 else ', '.join(names[d] for d in days if 0 <= d <= 6)
    return f"{label} {rule.get('from')}–{rule.get('to')} ({rule.get('tz')})"


def parse_expiry(text, now=None):
    """DD.MM.YYYY or YYYY-MM-DD -> ISO date; must be today or later."""
    value = text.strip()
    for pattern in ('%d.%m.%Y', '%Y-%m-%d'):
        try:
            day = datetime.strptime(value, pattern).date()
        except ValueError:
            continue
        if day < (now or datetime.now(timezone.utc)).date():
            raise ValueError('past')
        return day.isoformat()
    raise ValueError('format')


class Bot:
    def __init__(self, config, api=None, controller=ctl, state_path=STATE, clock=time.time):
        self.config = config
        self.api = api or Api(config['token'], config['api_base'])
        self.ctl = controller
        self.state_path = Path(state_path)
        self.clock = clock
        self.manager = None          # 2.0: asked once
        self.pending = {}            # admin id -> (kind, iface, name, deadline)
        self.own_actions = {}        # things the bot did itself: no notification about them
        self.state = self._load_state()
        self.next_tick = 0
        self.owners_map, self.owners_at = {}, None    # Telegram ID -> [(iface, client)], refreshed at most every OWNERS_TTL
        self.owner_seen = {}                          # Telegram ID -> time of the last answered request
        self.viewing = False                          # the update being handled comes from a viewer
        self.invite_tries = {}                        # Telegram ID -> times of recent invitation attempts
        self.broadcasts = {}                          # admin id -> text waiting for confirmation
        self.sleep = time.sleep

    # ------------------------------------------------------------ helpers
    def t(self, key, **values):
        return TEXT[self.config['lang']][key].format(**{k: html.escape(str(v)) for k, v in values.items()})

    def error_text(self, exc):
        """A controller error in the bot's language (the controller speaks Russian or English)."""
        translate = CONTROLLER_ERRORS.get(self.config.get('lang', 'ru'))
        return translate(str(exc)) if translate else str(exc)

    def plain(self, key, **values):
        """Unescaped text for use as a value of t(), which escapes it once."""
        return TEXT[self.config['lang']][key].format(**values)

    def _load_state(self):
        try:
            data = json.loads(self.state_path.read_text())
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self):
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.state_path.with_suffix('.tmp')
            temporary.write_text(json.dumps(self.state))
            os.replace(temporary, self.state_path)
        except OSError as exc:
            log(f'cannot save state: {exc}')

    def audit(self, event, target, admin):
        try:
            self.ctl('audit', {'event': event, 'target': f'{target} (telegram {admin})'[:120]})
        except BotError:
            pass

    def keyboard(self, rows):
        return {'inline_keyboard': [[{'text': text, 'callback_data': data} for text, data in row] for row in rows]}

    def show(self, chat, text, rows=None, message_id=None):
        if self.viewing and rows:
            rows = [[button for button in row if button[1].split(':')[0] in READ_KINDS] for row in rows]
            rows = [row for row in rows if row]
        markup = self.keyboard(rows) if rows else None
        if message_id:
            try:
                self.api.call('editMessageText', chat_id=chat, message_id=message_id, text=text, parse_mode='HTML',
                              reply_markup=markup, disable_web_page_preview=True)
                return
            except BotError:
                pass                 # message too old or unchanged: send a new one
        self.api.call('sendMessage', chat_id=chat, text=text, parse_mode='HTML', reply_markup=markup,
                      disable_web_page_preview=True)

    def servers(self):
        return [s for s in self.ctl('servers', {}).get('servers', []) if IFACE_RE.fullmatch(str(s.get('interface', '')))]

    def clients(self, iface):
        return self.ctl('list', {'interface': iface}).get('clients', [])

    def client(self, iface, name):
        for item in self.clients(iface):
            if item.get('name') == name:
                return item
        raise BotError('client not found')

    def default_server(self):
        servers = self.servers()
        if not servers:
            raise BotError(TEXT[self.config['lang']]['no_servers'])
        return servers[0]['interface']

    # ------------------------------------------------------------ 2.0: on a management panel
    NODE_WHY = {'name': ('домен не найден', 'the domain is not found'), 'timeout': ('не отвечает', 'no answer'), 'refused': ('порт закрыт', 'the port is closed'),
                'network': ('сервер недоступен', 'the server cannot be reached'), 'certificate': ('сертификат недействителен', 'the certificate is not valid'),
                'tls': ('ошибка защищённого соединения', 'the secure connection failed'), 'key': ('ключ не принят', 'the key is refused'), 'denied': ('узел не пускает с этого адреса', 'the node refuses this address'),
                'off': ('доступ на узле отключён', 'access is off on the node')}

    def managing(self):
        """A management panel has nodes instead of servers of its own; the role is given at the installation."""
        if self.manager is None:
            try: self.ctl('nodes', {})
            except BotError as exc:
                if 'not a management panel' in str(exc): self.manager = False
                return False
            self.manager = True
        return self.manager

    def node_why(self, word):
        return self.NODE_WHY.get(word, ('ошибка', 'an error'))[self.config.get('lang', 'ru') == 'en']

    def node_people(self, nodes):
        """{name: [(client, node, online)]}: the same name on several nodes is one client."""
        found = {}
        for n in nodes:
            data = n.get('data') or {}
            for c in data.get('clients', []):
                on = n['state'] == 'ok' and c['enabled'] and c['handshake'] and data['at'] - c['handshake'] <= 180
                found.setdefault(c['name'].casefold(), []).append((c, n, bool(on)))
        return found

    def screen_nodes(self):
        nodes = [n for n in self.ctl('nodes', {}).get('nodes', [])]
        buttons = [[(self.t('b_refresh'), 'm'), (self.t('b_backup'), 'bk')]]
        if not nodes: return self.t('nd_none'), buttons
        rows, watched = [], [n for n in nodes if n['state'] != 'off']
        for n in sorted(nodes, key=lambda n: ({'down': 0}.get(n['state'], 1), n['name'].casefold())):
            data = n.get('data')
            if n['state'] != 'ok' or not data:
                rows.append(self.t('nd_gone', icon={'down': '🔴', 'off': '⏸'}.get(n['state'], '⚪️'), name=n['name'],
                                   note=self.node_why(n.get('error')) if n['state'] == 'down' else self.t('nd_paused' if n['state'] == 'off' else 'nd_wait')))
                continue
            notes = []
            stopped = [s['interface'] for s in data['servers'] if not s['running']]
            if stopped: notes.append(self.t('nd_stopped', names=', '.join(stopped)))
            if (data['host'].get('disk') or 0) >= 90: notes.append(self.t('nd_disk', n=round(data['host']['disk'])))
            rows.append(self.t('nd_row', icon='🟡' if notes else '🟢', name=n['name'], on=sum(s['online'] for s in data['servers']), all=sum(s['clients'] for s in data['servers']),
                               note=' · ' + '; '.join(html.unescape(x) for x in notes) if notes else ''))
        people = self.node_people(watched)
        head = [self.t('nd_title', up=sum(n['state'] == 'ok' for n in watched), all=len(watched)), self.t('nd_people', on=sum(any(x[2] for x in v) for v in people.values()), all=len(people))]
        return '\n'.join([*head, '', *rows, '', self.t('nd_hint')]), buttons

    def screen_find(self, text):
        """Where is this client now?"""
        found = [v for k, v in sorted(self.node_people(self.ctl('nodes', {}).get('nodes', [])).items()) if text.casefold() in k]
        lines = []
        for rows in found[:10]:
            on = [f'{n["name"]} · {c["interface"]}' for c, n, here in rows if here]; name = rows[0][0]['name']
            last = max(c['handshake'] for c, _, _ in rows)
            lines.append(self.t('nd_found_on', name=name, where=', '.join(on)) if on else self.t('nd_found_off', name=name, when=bot_when(datetime.fromtimestamp(last, timezone.utc).isoformat(), self.config.get('lang', 'ru')))
                         if last else self.t('nd_found_never', name=name))
        if len(found) > 10: lines.append(self.t('nd_more', n=len(found) - 10))
        return '\n'.join(lines) or self.t('nd_nobody'), [[(self.t('b_menu'), 'm')]]

    def manager_text(self, chat, text):
        command = text.split()[0].split('@')[0].lower()
        if command == '/backup': self.show(chat, *self.screen_backup())
        elif text.startswith('/'): self.show(chat, *self.screen_nodes())
        else: self.show(chat, *self.screen_find(text.strip()[:64]))

    # ------------------------------------------------------------ screens
    def screen_menu(self):
        if self.managing(): return self.screen_nodes()
        return self.t('menu'), [[(self.t('b_servers'), 's'), (self.t('b_clients'), 'cl')],
                                [(self.t('b_status'), 'st'), (self.t('b_backup'), 'bk')],
                                [(self.t('b_broadcast'), 'bc'), (self.t('b_help'), 'h')]]

    def screen_servers(self):
        servers = self.servers()
        if not servers:
            return self.t('no_servers'), [[(self.t('b_menu'), 'm')]]
        rows = [[(f"{'🟢' if s.get('running') else '🔴'} {s['interface']} · {s.get('clients', 0)}", f"s:{s['interface']}")] for s in servers]
        return self.t('servers'), rows + [[(self.t('b_menu'), 'm')]]

    def screen_server(self, iface):
        info = next((s for s in self.servers() if s['interface'] == iface), None)
        if info is None:
            raise BotError('server not found')
        running = bool(info.get('running'))
        text = self.t('server', iface=iface, state=self.t('running' if running else 'stopped'), subnet=info.get('subnet', ''),
                      port=info.get('port', ''), mode=info.get('mode', ''), clients=info.get('clients', 0))
        actions = ([(self.t('b_restart'), f'sa:{iface}:restart'), (self.t('b_stop'), f'sa:{iface}:stop')] if running
                   else [(self.t('b_start'), f'sa:{iface}:start')])
        return text, [[(self.t('b_clients'), f'cl:{iface}:0'), (self.t('b_add'), f'add:{iface}')], actions,
                      [(self.t('b_probe'), f'pr:{iface}'), (self.t('b_rotate'), f'ro:{iface}')],
                      [(self.t('b_back'), 's')]]

    def screen_clients(self, iface, page=0):
        clients = self.clients(iface)
        pages = max(1, (len(clients) + PAGE - 1) // PAGE)
        page = min(max(page, 0), pages - 1)
        rows = [[(f"{'🟢' if c.get('enabled') else '⏸'} {c['name']}", f"c:{iface}:{c['name']}")]
                for c in clients[page * PAGE:(page + 1) * PAGE]]
        nav = []
        if page > 0: nav.append(('‹', f'cl:{iface}:{page - 1}'))
        if pages > 1: nav.append((f'{page + 1}/{pages}', f'cl:{iface}:{page}'))
        if page < pages - 1: nav.append(('›', f'cl:{iface}:{page + 1}'))
        if nav: rows.append(nav)
        rows.append([(self.t('b_add'), f'add:{iface}'), (self.t('b_back'), f's:{iface}')])
        text = self.t('clients', iface=iface, count=len(clients))
        if not clients:
            text += '\n' + self.t('no_clients')
        return text, rows

    def screen_client(self, iface, name):
        c = self.client(iface, name)
        stats = c.get('stats') or {}
        enabled = bool(c.get('enabled'))
        state = self.plain('enabled' if enabled else 'disabled')
        reason = c.get('disabled_reason')
        if not enabled and reason in ('expired', 'quota', 'shared'):
            state += self.plain('reason_' + reason)
        handshake = int(stats.get('handshake') or 0)
        seen = bot_when(handshake, self.config.get('lang', 'ru')) if handshake else self.plain('never')
        limit = int(c.get('traffic_limit_bytes') or 0)
        text = self.t('client', name=name, iface=iface, state=state, ip=c.get('ip', ''),
                      rx=human_size(stats.get('received', 0)), tx=human_size(stats.get('sent', 0)),
                      used=human_size(c.get('used_bytes', 0)),
                      quota=(self.plain('of_quota', quota=human_size(limit))
                             + (self.plain('monthly') if c.get('quota_period') == 'monthly' else '')) if limit else '', seen=seen,
                      expiry=bot_when(c.get('expires_at'), self.config.get('lang', 'ru'), 'd') or self.plain('no_expiry'),
                      speed=self.speed_text(c),
                      comment=self.plain('comment', text=c['comment']) if c.get('comment') else '',
                      owner=(self.plain('owner', id=c['telegram_id']) + (self.plain('owner_export') if c.get('owner_export') else ''))
                      if c.get('telegram_id') else '',
                      stale=self.plain('stale') if c.get('config_stale') else '')
        toggle = (self.t('b_off'), f'ca:{iface}:{name}:off') if enabled else (self.t('b_on'), f'ca:{iface}:{name}:on')
        rows = [[(self.t('b_conf'), f'ca:{iface}:{name}:conf'), (self.t('b_qr'), f'ca:{iface}:{name}:qr')],
                [toggle, (self.t('b_exp'), f'ca:{iface}:{name}:exp'), (self.t('b_quota'), f'ca:{iface}:{name}:quota')],
                [(self.t('b_speed'), f'ca:{iface}:{name}:speed'), (self.t('b_tg'), f'ca:{iface}:{name}:tg'),
                 (self.t('b_del'), f'ca:{iface}:{name}:del'),
                 (self.t('b_refresh'), f'c:{iface}:{name}')],
                [(self.t('b_invite'), f'ca:{iface}:{name}:inv'), (self.t('b_rekey'), f'ca:{iface}:{name}:key')]]
        if c.get('telegram_id'):
            rows.append([(self.t('b_tg_export_off'), f'ca:{iface}:{name}:xoff')] if c.get('owner_export')
                        else [(self.t('b_tg_export_on'), f'ca:{iface}:{name}:xon')])
        rows.append([(self.t('b_back'), f'cl:{iface}:0')])
        return text, rows

    def screen_status(self):
        lines = [self.t('status')]
        servers = self.servers()
        now = self.clock()
        for s in servers:
            iface = s['interface']
            try:
                clients = self.clients(iface)
            except BotError:
                clients = []
            online = sum(1 for c in clients if c.get('enabled') and int((c.get('stats') or {}).get('handshake') or 0) > now - 180)
            lines.append(self.t('st_server', icon='🟢' if s.get('running') else '🔴', iface=iface,
                                state=self.t('running' if s.get('running') else 'stopped'), clients=len(clients), online=online))
        if servers:
            try:
                diag = self.ctl('diagnostics', {'interface': servers[0]['interface']})
                lines.append(self.t('st_kernel', value=(diag.get('kernel') or {}).get('output', '—')))
                lines.append(self.t('st_module', value=(diag.get('loaded_module') or {}).get('output', '—')))
                lines.append(self.t('st_panel', value=(diag.get('panel') or {}).get('output', '—')))
                if not (diag.get('next_kernel') or {}).get('ok', True):
                    lines.append(self.t('n_next_kernel_bad', version=diag['next_kernel'].get('output') or '?'))
            except BotError:
                pass
        else:
            lines.append(self.t('no_servers'))
        return '\n'.join(lines), [[(self.t('b_refresh'), 'st'), (self.t('b_menu'), 'm')]]

    def screen_backup(self):
        backups = self.ctl('backup-list', {}).get('backups', [])
        text = self.t('backup', count=len(backups))
        if backups:
            text += self.t('backup_last', name=backups[0]['name'])
        text += self.t('backup_note')
        return text, [[(self.t('b_make_backup'), 'bky')], [(self.t('b_menu'), 'm')]]

    # ------------------------------------------------------------ actions
    def send_config(self, chat, iface, name, as_qr, owner=False):
        export = self.ctl('download', {'interface': iface, 'name': name, 'mark': True})
        captions = ('my_qr_caption', 'my_conf_caption') if owner else ('qr_caption', 'conf_caption')
        config = export['config']
        if as_qr:
            import qrcode
            try:
                image = qrcode.make(config, error_correction=qrcode.constants.ERROR_CORRECT_L)
            except (qrcode.exceptions.DataOverflowError, ValueError):
                self.show(chat, self.t('qr_too_big'))
                return
            buffer = io.BytesIO()
            image.save(buffer, format='PNG')
            self.api.send_file('sendPhoto', 'photo', chat, f'{name}-qr.png', buffer.getvalue(),
                               TEXT[self.config['lang']][captions[0]].format(name=name, iface=iface))
        else:
            self.api.send_file('sendDocument', 'document', chat, f'{name}.conf', config.encode(),
                               TEXT[self.config['lang']][captions[1]].format(name=name, iface=iface))

    def add_client(self, chat, admin, iface, name):
        if not NAME_RE.fullmatch(name):
            self.show(chat, self.t('bad_name'))
            return False
        self.ctl('add', {'interface': iface, 'name': name})
        self.audit('client_added', f'{iface}/{name}', admin)
        self.show(chat, self.t('created', name=name, iface=iface))
        self.send_config(chat, iface, name, as_qr=False)
        self.send_config(chat, iface, name, as_qr=True)
        self.show(chat, *self.screen_client(iface, name))
        return True

    def set_policy(self, admin, iface, name, **fields):
        self.ctl('client-policy', {'interface': iface, 'name': name, **fields})
        self.audit('client_modified', f'{iface}/{name}', admin)

    # ------------------------------------------------------------ updates
    def authorized(self, user, chat):
        if not user or (chat or {}).get('type') != 'private':
            return False
        user_id = int(user.get('id', 0))
        self.viewing = user_id in self.config.get('viewers', ())
        return user_id in self.config['admins'] or self.viewing

    # A client owner is somebody whose Telegram ID the administrator put on a
    # client. They get one read-only screen with their own clients and nothing else.
    def owners(self):
        now = self.clock()
        if self.owners_at is None or now - self.owners_at > OWNERS_TTL:
            found = {}
            for s in self.servers():
                for c in self.clients(s['interface']):
                    if str(c.get('telegram_id') or '').isdigit():
                        found.setdefault(int(c['telegram_id']), []).append((s['interface'], c))
            # An owner with no device yet may still add one themselves.
            for owner in self.owner_records():
                if str(owner.get('telegram_id') or '').isdigit() and owner.get('self_add'):
                    found.setdefault(int(owner['telegram_id']), [])
            self.owners_map, self.owners_at = found, now
        return self.owners_map

    def owner_records(self, telegram=None):
        try:
            result = self.ctl('owners', {'telegram_id': str(telegram)} if telegram else {})
        except BotError:
            return []
        owners = result.get('owners') if isinstance(result, dict) else None
        return [o for o in owners if isinstance(o, dict)] if isinstance(owners, list) else []

    def owner_summary(self, owner):
        limit = int(owner.get('traffic_limit_bytes') or 0)
        devices = str(owner.get('device_count', 0)) + (f" / {owner['max_devices']}" if owner.get('max_devices') else '')
        quota = (self.plain('my_owner_quota', quota=human_size(limit))
                 + (self.plain('my_owner_month') if owner.get('quota_period') == 'monthly' else '')) if limit else ''
        state = self.plain('my_owner_blocked_' + owner['blocked']) if owner.get('blocked') in ('quota', 'expired') else ''
        return self.t('my_owner', name=owner.get('name', ''), devices=devices, used=human_size(owner.get('used_bytes') or 0),
                      quota=quota, expiry=bot_when(owner.get('expires_at'), self.config.get('lang', 'ru'), 'd') or self.plain('no_expiry'), state=state)

    def can_self_add(self, owner):
        return bool(owner and owner.get('self_add') and owner.get('max_devices') and not owner.get('blocked')
                    and int(owner.get('device_count') or 0) < int(owner['max_devices']))

    def self_add(self, user, sender, chat, kind):
        try:
            made = self.ctl('owner-device-add', {'telegram_id': str(user), 'kind': kind})
        except BotError as exc:
            self.show(chat, self.t('device_refused', reason=self.error_text(exc)[:200]))
            return
        self.owners_at = None
        self.show(chat, self.t('device_added', name=made['name']))
        for as_qr in (False, True):
            try:
                self.send_config(chat, made['interface'], made['name'], as_qr=as_qr, owner=True)
            except BotError as exc:
                log(f'cannot send the new device configuration: {exc}')
        if self.on('invite'):
            self.notify(self.t('n_device_added', who=self.person(sender, user), name=made['name'], iface=made['interface'],
                               owner=made.get('owner', '')))

    @staticmethod
    def person(sender, user):
        who = re.sub(r'[^\w .@-]', '', ' '.join(str((sender or {}).get(k) or '') for k in ('first_name', 'last_name')).strip())[:40]
        handle = re.sub(r'[^A-Za-z0-9_]', '', str((sender or {}).get('username') or ''))[:32]
        return f"{(who + (f' @{handle}' if handle else '')).strip() or user} (ID {user})"

    def serve_guest(self, user, chat, message_id=None, callback_id=None, data=''):
        if not user or (chat or {}).get('type') != 'private':
            return
        try:
            known = int(user.get('id', 0)) in self.owners()
        except BotError:
            known = False
        if known:
            self.serve_owner(user, chat, message_id, callback_id, data)
        else:
            self.serve_stranger(user, chat, message_id, callback_id, data)

    # ------------------------------------------------------------ access requests (0.28)
    def requests(self):
        items = self.state.get('requests')
        if not isinstance(items, dict):
            items = self.state['requests'] = {}
        now = self.clock()
        for key in [k for k, v in items.items() if not isinstance(v, dict) or now - float(v.get('at', 0)) > 30 * 86400]:
            items.pop(key, None)
        return items

    def serve_stranger(self, user, chat, message_id=None, callback_id=None, data=''):
        settings = self.config.get('requests') or {}
        if not settings.get('enabled'):
            return                                    # as before: strangers get no reply at all
        uid = int(user.get('id', 0))
        now = self.clock()
        if callback_id:
            try:
                self.api.call('answerCallbackQuery', callback_query_id=callback_id)
            except BotError:
                pass
        elif now - self.owner_seen.get(uid, -STRANGER_INTERVAL) < STRANGER_INTERVAL:
            return
        self.owner_seen[uid] = now
        items = self.requests()
        mine = items.get(str(uid)) or {}
        try:
            if mine.get('status') == 'pending':
                self.show(chat['id'], self.t('request_pending'), message_id=message_id)
            elif mine.get('status') == 'rejected' and now - float(mine.get('at', 0)) < REQUEST_COOLDOWN:
                self.show(chat['id'], self.t('request_refused'), message_id=message_id)
            elif data == 'rq':
                if sum(1 for v in items.values() if v.get('status') == 'pending') >= REQUEST_PENDING_MAX:
                    self.show(chat['id'], self.t('request_busy'), message_id=message_id)
                    return
                who = self.person(user, uid)
                items[str(uid)] = {'status': 'pending', 'at': now, 'who': who[:80],
                                   'username': re.sub(r'[^A-Za-z0-9_]', '', str(user.get('username') or ''))[:32],
                                   'first': re.sub(r'[^\w .-]', '', str(user.get('first_name') or ''))[:32]}
                self._save_state()
                for admin in sorted(self.config['admins']):
                    try:
                        self.api.call('sendMessage', chat_id=admin, parse_mode='HTML', text=self.t('n_request', who=who),
                                      reply_markup=self.keyboard([[(self.t('b_grant'), f'ra:{uid}'), (self.t('b_refuse'), f'rj:{uid}')]]))
                    except BotError as exc:
                        log(f'cannot tell {admin} about a request: {exc}')
                self.show(chat['id'], self.t('request_sent'), message_id=message_id)
            else:
                self.show(chat['id'], self.t('request_offer'), [[(self.t('b_request'), 'rq')]], message_id)
        except BotError as exc:
            log(f'stranger request failed: {exc}')

    def request_name(self, uid, item, iface):
        base = (item.get('username') or item.get('first') or '').lower()
        base = re.sub(r'[^a-z0-9_-]', '', base.replace(' ', '-'))[:20] or str(uid)
        name = f'tg-{base}'[:28]
        taken = {c['name'] for c in self.clients(iface)}
        candidate, number = name, 2
        while candidate in taken:
            candidate, number = f'{name}-{number}', number + 1
        return candidate

    def answer_request(self, chat, admin, uid, grant, message_id):
        items = self.requests()
        item = items.get(str(uid))
        if not item or item.get('status') != 'pending':
            self.show(chat, self.t('request_gone'), message_id=message_id)
            return
        if not grant:
            item.update(status='rejected', at=self.clock())
            self._save_state()
            self.audit('access_request_refused', item.get('who', str(uid)), admin)
            try:
                self.api.call('sendMessage', chat_id=uid, text=self.t('request_no'))
            except BotError:
                pass
            self.show(chat, self.t('request_refused_admin', who=item.get('who', str(uid))), message_id=message_id)
            return
        settings = self.config.get('requests') or {}
        iface = settings.get('server') or self.default_server()
        if iface not in {s['interface'] for s in self.servers()}:
            iface = self.default_server()
        name = self.request_name(uid, item, iface)
        payload = {'interface': iface, 'name': name, 'telegram_id': str(uid), 'owner_export': bool(settings.get('export', True)),
                   'comment': f"Telegram: {item.get('who', '')}"[:200]}
        if settings.get('days'):
            payload['expires_at'] = (datetime.now(timezone.utc) + timedelta(days=int(settings['days']))).date().isoformat()
        if settings.get('quota_gb'):
            payload['traffic_limit_bytes'] = int(settings['quota_gb']) * 1024 ** 3
        if settings.get('speed'):
            payload['speed_limit_mbit'] = payload['speed_up_mbit'] = int(settings['speed'])
        self.ctl('add', payload)
        item.update(status='approved', at=self.clock(), client=f'{iface}/{name}')
        self._save_state()
        self.audit('access_request_granted', f'{iface}/{name} for {item.get("who", uid)}', admin)
        self.owners_at = None
        self.owner_seen.pop(uid, None)
        try:
            self.api.call('sendMessage', chat_id=uid, parse_mode='HTML', text=self.t('request_ok', name=name))
            self.serve_owner({'id': uid}, {'id': uid, 'type': 'private'})
        except BotError as exc:
            log(f'cannot tell {uid} about the new access: {exc}')
        self.show(chat, self.t('request_granted_admin', who=item.get('who', str(uid)), name=name, iface=iface), message_id=message_id)

    # ------------------------------------------------------------ messages to owners (0.28)
    def send_broadcast(self, text, button=False):
        """One message to every client owner; returns (sent, total)."""
        self.owners_at = None
        recipients = sorted(self.owners())
        markup = self.keyboard([[(self.t('b_my'), 'me')]]) if button else None
        sent = 0
        for uid in recipients:
            try:
                self.api.call('sendMessage', chat_id=uid, parse_mode='HTML', text=self.t('broadcast_head') + html.escape(text),
                              reply_markup=markup, disable_web_page_preview=True)
                sent += 1
            except BotError as exc:
                log(f'cannot send the message to {uid}: {exc}')
            self.sleep(0.05)                          # Telegram allows about 30 messages a second
        return sent, len(recipients)

    def queued_broadcast(self):
        """A message the panel left for the owners."""
        try:
            data = json.loads(BROADCAST.read_text())
        except (OSError, ValueError):
            return
        try:
            BROADCAST.unlink()
        except OSError as exc:
            log(f'cannot take the queued message: {exc}')
            return
        text = str((data or {}).get('text') or '').strip()[:BROADCAST_MAX] if isinstance(data, dict) else ''
        if not text:
            return
        sent, total = self.send_broadcast(text, bool(data.get('button')))
        try:
            self.ctl('audit', {'event': 'owners_broadcast', 'target': f'{sent}/{total} owners (panel)'})
        except BotError:
            pass
        self.notify(self.t('broadcast_done', sent=sent, total=total))

    def serve_owner(self, user, chat, message_id=None, callback_id=None, data=''):
        """Answer a non-administrator; returns silently unless they own a client."""
        if not user or (chat or {}).get('type') != 'private':
            return
        try:
            user_id = int(user.get('id', 0))
            now = self.clock()
            # Strangers cost one dictionary lookup: the list is rebuilt at most once a minute.
            if user_id not in self.owners() or now - self.owner_seen.get(user_id, -OWNER_INTERVAL) < OWNER_INTERVAL:
                return
            self.owner_seen[user_id] = now
            if callback_id:
                try:
                    self.api.call('answerCallbackQuery', callback_query_id=callback_id)
                except BotError:
                    pass
            self.owners_at = None                       # a known owner gets fresh numbers
            mine = self.owners().get(user_id)
            if mine is None:
                return
            wanted = data.split(':')
            record = next(iter(self.owner_records(user_id)), None)
            if wanted == ['ma'] and self.can_self_add(record):
                kinds = [(self.t('kind_' + k), f'mk:{k}') for k in ('phone', 'laptop', 'tablet', 'router', 'tv')]
                self.show(chat['id'], self.t('ask_kind'), [kinds[:3], kinds[3:], [(self.t('b_refresh'), 'me')]], message_id)
                return
            if (len(wanted) == 2 and wanted[0] == 'mk' and wanted[1] in ('phone', 'laptop', 'tablet', 'router', 'tv')
                    and self.can_self_add(record)):
                self.self_add(user_id, user, chat['id'], wanted[1])
                return
            if len(wanted) == 3 and wanted[0] in ('mc', 'mq'):
                # The request is checked against the fresh list: the client must be this
                # person's, enabled, and the administrator must have allowed the export.
                for iface, c in mine:
                    if (iface, c['name']) == (wanted[1], wanted[2]) and c.get('owner_export') and c.get('enabled'):
                        self.send_config(chat['id'], iface, c['name'], as_qr=wanted[0] == 'mq', owner=True)
                        try:
                            self.ctl('audit', {'event': 'client_config_sent', 'target': f'{iface}/{c["name"]} (owner {user_id})'})
                        except BotError:
                            pass
                        return
            if len(wanted) == 3 and wanted[0] == 'mr':
                for iface, c in mine:
                    if (iface, c['name']) == (wanted[1], wanted[2]) and c.get('expires_at'):
                        self.ask_renewal(chat['id'], user_id, iface, c)
                        return
            parts = [self.t('my')]
            if record:
                parts.append(self.owner_summary(record))
            rows = []
            for iface, c in mine:
                enabled = bool(c.get('enabled'))
                state = self.plain('enabled' if enabled else 'disabled')
                if not enabled and c.get('disabled_reason') in ('expired', 'quota', 'owner_quota', 'owner_expired', 'schedule', 'shared'):
                    state += self.plain('reason_' + c['disabled_reason'])
                if c.get('schedule'):
                    state += self.plain('my_schedule', when=schedule_label(c['schedule'], self.config['lang']))
                handshake = int((c.get('stats') or {}).get('handshake') or 0)
                limit = int(c.get('traffic_limit_bytes') or 0)
                parts.append(self.t('my_client', name=c['name'], state=state, used=human_size(c.get('used_bytes', 0)),
                                    quota=self.plain('of_quota', quota=human_size(limit)) if limit else '',
                                    seen=bot_when(handshake, self.config.get('lang', 'ru')) if handshake else self.plain('never'),
                                    expiry=bot_when(c.get('expires_at'), self.config.get('lang', 'ru'), 'd') or self.plain('no_expiry')))
                if c.get('owner_export') and enabled:
                    rows.append([(f"{self.t('b_conf')} {c['name']}", f"mc:{iface}:{c['name']}"),
                                 (f"{self.t('b_qr')} {c['name']}", f"mq:{iface}:{c['name']}")])
                if c.get('expires_at') and (enabled or c.get('disabled_reason') == 'expired'):
                    rows.append([(self.t('b_renew', name=c['name']), f"mr:{iface}:{c['name']}")])
            parts.append(self.t('my_hint'))
            if self.can_self_add(record):
                rows.append([(self.t('b_add_device'), 'ma')])
            self.show(chat['id'], '\n\n'.join(parts), rows + [[(self.t('b_refresh'), 'me')]], message_id)
        except BotError as exc:
            log(f'owner request failed: {exc}')

    def ask_renewal(self, chat, owner, iface, c):
        """An owner asks for more time: administrators get the request with ready answers."""
        asked = self.state.setdefault('renew_asked', {})
        key = f"{iface}/{c['name']}"
        if self.clock() - asked.get(key, 0) < RENEW_INTERVAL:
            self.show(chat, self.t('renew_wait', name=c['name']))
            return
        asked[key] = self.clock()
        text = self.t('renew_ask', name=c['name'], iface=iface, owner=owner, expiry=bot_when(c.get('expires_at'), self.config.get('lang', 'ru'), 'd'))
        buttons = self.keyboard([[(self.t('b_days', n=n), f"rn:{iface}:{c['name']}:{n}") for n in (7, 30, 90)],
                                 [(self.t('b_refuse'), f"rn:{iface}:{c['name']}:0")]])
        for admin in sorted(self.config['admins']):             # viewers cannot grant it
            try:
                self.api.call('sendMessage', chat_id=admin, text=text, parse_mode='HTML', reply_markup=buttons)
            except BotError as exc:
                log(f'cannot notify {admin}: {exc}')
        self.show(chat, self.t('renew_sent', name=c['name']))
        self._save_state()

    def renew(self, chat, admin, iface, name, days, message_id):
        c = self.client(iface, name)
        self.state.setdefault('renew_asked', {}).pop(f'{iface}/{name}', None)
        if not days:
            self.show(chat, self.t('renew_refused', name=name), message_id=message_id)
            self.tell_owner(c, self.t('n_user_refused', name=name))
            return
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        try:
            current = datetime.fromisoformat(c.get('expires_at') or '')
            if current.tzinfo is None:
                current = current.replace(tzinfo=timezone.utc)
        except ValueError:
            current = now
        when = (max(current, now) + timedelta(days=days)).date().isoformat()
        self.set_policy(admin, iface, name, expires_at=when)
        if not c.get('enabled') and c.get('disabled_reason') == 'expired':
            self.ctl('enable', {'interface': iface, 'name': name})
            self.audit('client_enabled', f'{iface}/{name}', admin)
        self.show(chat, self.t('renew_done', name=name, when=when), [[(self.t('b_clients'), f'c:{iface}:{name}')]], message_id)
        self.tell_owner(c, self.t('n_user_renewed', name=name, when=when))

    def tell_id(self, user):
        asked = getattr(self, 'id_asked', {})
        now = self.clock()
        self.id_asked = {key: stamp for key, stamp in asked.items() if now - stamp < 30}
        if user in self.id_asked:
            return                                        # one answer per person every 30 seconds
        self.id_asked[user] = now
        try:
            self.api.call('sendMessage', chat_id=user, parse_mode='HTML', text=self.t('your_id', id=user))
        except BotError as exc:
            log(f'cannot answer /id: {exc}')

    def speed_text(self, c):
        down, up = int(c.get('speed_limit_mbit') or 0), int(c.get('speed_up_mbit') or 0)
        if not down and not up:
            return ''
        if down == up:
            return self.plain('speed', n=down)
        unlimited = self.plain('b_nospeed').lower()
        return self.plain('speed_split', down=down or unlimited, up=up or unlimited)

    def deliver_new_configs(self, iface, names=None):
        """After the server's parameters changed: owners allowed to export get the new .conf and QR code,
        other owners are told to ask for one. Routers with a subscription fetch theirs and are skipped."""
        try:
            clients = self.clients(iface)
        except BotError:
            return 0
        sent = 0
        for c in clients:
            owner = str(c.get('telegram_id') or '')
            if names is not None and c.get('name') not in names:
                continue
            if not owner.isdigit() or int(owner) in self.config['admins'] or c.get('subscription') or not c.get('enabled'):
                continue
            if not c.get('owner_export'):
                self.tell_owner(c, self.t('n_user_changed', name=c['name']))
                continue
            try:
                self.api.call('sendMessage', chat_id=int(owner), parse_mode='HTML', text=self.t('n_user_newconf', name=c['name']))
                self.send_config(int(owner), iface, c['name'], as_qr=False, owner=True)
                self.send_config(int(owner), iface, c['name'], as_qr=True, owner=True)
                sent += 1
            except BotError as exc:             # usually: the owner never started the bot
                log(f'cannot send the new configuration of {c.get("name")}: {exc}')
        return sent

    def after_server_change(self, event, target):
        """Which clients got a new configuration from a rotation, a masking profile or a move."""
        if event == 'client_moved':
            match = re.match(r'awg[0-9]{1,2}/([A-Za-z0-9_-]{1,32}) → (awg[0-9]{1,2})/', target)
            return self.deliver_new_configs(match.group(2), {match.group(1)}) if match else 0
        if event == 'client_routes_updated':
            # A client's own routing changed (the panel, or the daily refresh of sites and country lists).
            match = re.match(r'(awg[0-9]{1,2})/([A-Za-z0-9_-]{1,32})(?: |$)', target)
            return self.deliver_new_configs(match.group(1), {match.group(2)}) if match else 0
        match = re.match(r'(awg[0-9]{1,2}): ', target)
        if not match:
            return 0
        if event == 'server_settings_changed' and not re.match(r'awg[0-9]{1,2}: [1-9][0-9]* client configurations changed', target):
            return 0
        if event == 'mask_profile_applied':
            changed = re.search(r', ([0-9]+) clients, port ([0-9]+) → ([0-9]+)', target)
            if not changed or (changed.group(1) == '0' and changed.group(2) == changed.group(3)):
                return 0
        return self.deliver_new_configs(match.group(1))

    def tell_owner(self, c, text):
        """A message to the person whose Telegram ID is on the client; never fatal."""
        owner = str(c.get('telegram_id') or '')
        if not owner.isdigit() or int(owner) in self.config['admins']:
            return
        try:
            self.api.call('sendMessage', chat_id=int(owner), parse_mode='HTML', text=text)
        except BotError as exc:                 # usually: the owner never started the bot
            log(f'cannot write to the owner of {c.get("name")}: {exc}')

    def redeem_invite(self, sender, chat, code):
        user = int(sender['id'])
        now = self.clock()
        tries = [stamp for stamp in self.invite_tries.get(user, []) if now - stamp < INVITE_WINDOW]
        self.invite_tries = {k: v for k, v in self.invite_tries.items() if v and now - v[-1] < INVITE_WINDOW}
        if len(tries) >= INVITE_TRIES:
            if len(tries) == INVITE_TRIES:          # say it once, then stay quiet
                tries.append(now)
                self.invite_tries[user] = tries
                self.api.call('sendMessage', chat_id=chat, text=self.t('invite_wait'))
            return
        self.invite_tries[user] = tries + [now]
        found = None
        try:
            for server in self.servers():
                result = self.ctl('invite-redeem', {'interface': server['interface'], 'code': code, 'telegram_id': str(user),
                                                    'owner_name': self.person(sender, user).rsplit(' (ID ', 1)[0][:40]})
                if result.get('found'):
                    found = (server['interface'], result)
                    break
        except BotError as exc:
            log(f'invitation check failed: {exc}')
        if not found:
            self.api.call('sendMessage', chat_id=chat, text=self.t('invite_bad'))
            return
        iface, result = found
        name = result['name']
        self.invite_tries.pop(user, None)
        try:
            self.ctl('audit', {'event': 'client_invite_used', 'target': f'{iface}/{name} (owner {user})'})
        except BotError:
            pass
        self.owners_at = None
        self.owner_seen.pop(user, None)
        self.api.call('sendMessage', chat_id=chat, parse_mode='HTML', text=self.t('invite_ok', name=name))
        who = re.sub(r'[^\w .@-]', '', ' '.join(str(sender.get(k) or '') for k in ('first_name', 'last_name')).strip())[:40]
        handle = re.sub(r'[^A-Za-z0-9_]', '', str(sender.get('username') or ''))[:32]
        label = (who + (f' @{handle}' if handle else '')).strip() or str(user)
        if self.on('invite'):
            self.notify(self.t('n_invite', name=name, iface=iface, who=f'{label} (ID {user})'))
        self.serve_owner(sender, {'id': chat, 'type': 'private'})

    def bot_username(self):
        if not self.config.get('username'):
            try:
                self.config['username'] = str(self.api.call('getMe').get('username') or '')
            except BotError:
                return ''
        name = self.config['username']
        return name if re.fullmatch(r'[A-Za-z0-9_]{3,32}', name) else ''

    def invite(self, chat, admin, iface, name, days, message_id):
        result = self.ctl('client-invite', {'interface': iface, 'name': name, 'days': days, 'export': True})
        self.audit('client_invite_created', f'{iface}/{name}', admin)
        username = self.bot_username()
        when = bot_when(result.get('expires_at', ''), self.config.get('lang', 'ru')).removesuffix(' UTC')
        if username:
            text = self.t('invite_link', name=name, iface=iface, when=when, link=f"https://t.me/{username}?start={result['code']}")
        else:
            text = self.t('invite_no_username', code=result['code'])
        self.show(chat, text, [[(self.t('b_back'), f'c:{iface}:{name}')]], message_id)

    def rekey(self, chat, admin, iface, name, message_id):
        before = self.client(iface, name)
        self.ctl('client-rekey', {'interface': iface, 'name': name})
        self.audit('client_rekeyed', f'{iface}/{name}', admin)
        self.show(chat, self.t('rekeyed', name=name), message_id=message_id)
        self.send_config(chat, iface, name, as_qr=False)
        self.send_config(chat, iface, name, as_qr=True)
        how = 'how_bot' if before.get('owner_export') and before.get('enabled') else 'how_admin'
        self.tell_owner(before, self.t('n_user_rekeyed', name=name, how=self.plain(how)))
        self.show(chat, *self.screen_client(iface, name))

    def find_client(self, target):
        """'awg0/name ...' from an audit record -> (iface, client) or None."""
        match = re.match(r'(awg[0-9]{1,2})/([A-Za-z0-9_-]{1,32})', target)
        if not match:
            return None
        try:
            return match.group(1), self.client(match.group(1), match.group(2))
        except BotError:
            return None

    def handle_update(self, update):
        if 'callback_query' in update:
            query = update['callback_query']
            message = query.get('message') or {}
            if not self.authorized(query.get('from'), message.get('chat')):
                self.serve_guest(query.get('from'), message.get('chat'), message.get('message_id'), query.get('id'),
                                 str(query.get('data', '')))
                return
            try:
                self.api.call('answerCallbackQuery', callback_query_id=query['id'])
            except BotError:
                pass
            self.guarded(message['chat']['id'], lambda: self.on_callback(message['chat']['id'], int(query['from']['id']),
                                                                         str(query.get('data', '')), message.get('message_id')))
        elif 'message' in update:
            message = update['message']
            sender, chat = message.get('from') or {}, message.get('chat') or {}
            command = str(message.get('text') or '').strip().split('@')[0].lower()
            if command == '/id' and chat.get('type') == 'private' and sender.get('id'):
                self.tell_id(int(sender['id']))           # anyone may learn their own ID, to give it to the administrator
                return
            words = str(message.get('text') or '').strip().split()
            if (len(words) == 2 and words[0].split('@')[0].lower() == '/start' and chat.get('type') == 'private'
                    and sender.get('id') and INVITE_RE.fullmatch(words[1])):
                # t.me/<bot>?start=<code>: anybody may hold an invitation, administrators included.
                self.redeem_invite(sender, int(chat['id']), words[1])
                return
            if not self.authorized(message.get('from'), message.get('chat')):
                # Group chats get no reply; a client owner gets their status; a stranger may ask for access
                # when the administrator allowed requests, else gets no reply at all.
                self.serve_guest(message.get('from'), message.get('chat'))
                return
            text = str(message.get('text') or '').strip()
            if text:
                self.guarded(message['chat']['id'], lambda: self.on_text(message['chat']['id'], int(message['from']['id']), text))

    def guarded(self, chat, action):
        try:
            action()
        except BotError as exc:
            try:
                self.show(chat, self.t('error', message=self.error_text(exc)))
            except BotError as failure:
                log(f'cannot report an error: {failure}')
        except Exception as exc:              # a broken handler must not stop the bot
            log(f'handler failed: {type(exc).__name__}: {exc}')
            try:
                self.show(chat, self.t('error', message=type(exc).__name__))
            except BotError:
                pass

    def on_text(self, chat, admin, text):
        if self.managing():
            self.manager_text(chat, text)
            return
        if text.startswith('/'):
            self.pending.pop(admin, None)
            command = text.split()[0].split('@')[0].lower()
            argument = text.split(maxsplit=1)[1].strip() if ' ' in text else ''
            if command in ('/start', '/menu'):
                self.show(chat, *self.screen_menu())
            elif command == '/servers':
                self.show(chat, *self.screen_servers())
            elif command == '/clients':
                self.show(chat, *self.screen_clients(self.default_server(), 0))
            elif command == '/status':
                self.show(chat, *self.screen_status())
            elif command == '/backup':
                self.show(chat, *self.screen_backup())
            elif command == '/add' and argument:
                if self.viewing:
                    raise BotError(self.plain('read_only'))
                self.add_client(chat, admin, self.default_server(), argument)
            else:
                self.show(chat, self.t('help'), [[(self.t('b_menu'), 'm')]])
            return
        waiting = self.pending.get(admin)
        if not waiting:
            self.show(chat, *self.screen_menu())
            return
        kind, iface, name, deadline = waiting
        if self.clock() > deadline:
            self.pending.pop(admin, None)
            self.show(chat, self.t('expired_input'), [[(self.t('b_menu'), 'm')]])
            return
        if kind == 'bc':
            if len(text) > BROADCAST_MAX:
                self.show(chat, self.t('broadcast_long', n=BROADCAST_MAX))
                return
            self.pending.pop(admin, None)
            self.broadcasts[admin] = text
            self.owners_at = None
            self.show(chat, self.t('broadcast_preview', n=len(self.owners())) + '\n\n' + html.escape(text),
                      [[(self.t('b_send'), 'bs:plain'), (self.t('b_send_button'), 'bs:button')], [(self.t('b_no'), 'm')]])
            return
        if kind == 'add':
            if self.add_client(chat, admin, iface, text):
                self.pending.pop(admin, None)
        elif kind == 'exp':
            try:
                day = parse_expiry(text)
            except ValueError:
                self.show(chat, self.t('ask_exp', name=name))
                return
            self.pending.pop(admin, None)
            self.set_policy(admin, iface, name, expires_at=day)
            self.show(chat, *self.screen_client(iface, name))
        elif kind == 'quota':
            if not re.fullmatch(r'[0-9]{1,6}(?:[.,][0-9]{1,3})?', text) or float(text.replace(',', '.')) > 100000:
                self.show(chat, self.t('bad_quota'))
                return
            self.pending.pop(admin, None)
            self.set_policy(admin, iface, name, traffic_limit_bytes=int(float(text.replace(',', '.')) * 1024 ** 3))
            self.show(chat, *self.screen_client(iface, name))
        elif kind == 'tg':
            if not re.fullmatch(r'0|[1-9][0-9]{2,14}', text):
                self.show(chat, self.t('bad_tg'))
                return
            self.pending.pop(admin, None)
            self.set_policy(admin, iface, name, telegram_id='' if text == '0' else text)
            self.owners_at = None
            self.show(chat, *self.screen_client(iface, name))

    def on_callback(self, chat, admin, data, message_id):
        self.pending.pop(admin, None)
        parts = data.split(':')
        kind = parts[0]
        if self.viewing and kind not in READ_KINDS:
            raise BotError(self.plain('read_only'))
        if self.managing() and kind not in ('m', 'bk', 'bky'): kind = 'm'
        if kind in ('ra', 'rj') and len(parts) == 2 and re.fullmatch(r'[1-9][0-9]{2,14}', parts[1]):
            self.answer_request(chat, admin, int(parts[1]), kind == 'ra', message_id)
            return
        if kind == 'bc':
            self.pending[admin] = ('bc', '', '', self.clock() + PENDING_SECONDS)
            self.owners_at = None
            self.show(chat, self.t('ask_broadcast', n=len(self.owners())), [[(self.t('b_no'), 'm')]], message_id)
            return
        if kind == 'bs' and len(parts) == 2 and parts[1] in ('plain', 'button'):
            text = self.broadcasts.pop(admin, '')
            if not text:
                self.show(chat, self.t('expired_input'), [[(self.t('b_menu'), 'm')]], message_id)
                return
            self.show(chat, self.t('broadcast_sending'), message_id=message_id)
            sent, total = self.send_broadcast(text, parts[1] == 'button')
            self.audit('owners_broadcast', f'{sent}/{total} owners', admin)
            self.show(chat, self.t('broadcast_done', sent=sent, total=total), [[(self.t('b_menu'), 'm')]])
            return
        iface = parts[1] if len(parts) > 1 else ''
        if iface and not IFACE_RE.fullmatch(iface):
            raise BotError('bad request')
        name = parts[2] if len(parts) > 2 else ''
        if kind in ('c', 'ca', 'cy', 'ce', 'cq', 'cs', 'rn', 'iv', 'ky') and not NAME_RE.fullmatch(name):
            raise BotError('bad request')
        value = parts[3] if len(parts) > 3 else ''
        if kind == 'm':
            self.show(chat, *self.screen_menu(), message_id=message_id)
        elif kind == 'h':
            self.show(chat, self.t('help'), [[(self.t('b_menu'), 'm')]], message_id)
        elif kind == 's':
            screen = self.screen_server(iface) if iface else self.screen_servers()
            self.show(chat, *screen, message_id=message_id)
        elif kind == 'sa' and name in ('start', 'stop', 'restart'):
            if name == 'start':
                self.server_action(chat, admin, iface, 'start', message_id)
            else:
                self.show(chat, self.t('confirm_' + name, iface=iface),
                          [[(self.t('b_yes'), f'sy:{iface}:{name}'), (self.t('b_no'), f's:{iface}')]], message_id)
        elif kind == 'sy' and name in ('stop', 'restart'):
            self.server_action(chat, admin, iface, name, message_id)
        elif kind == 'pr' and iface:
            self.probe(chat, admin, iface, message_id)
        elif kind == 'ro' and iface:
            self.show(chat, self.t('confirm_rotate', iface=iface),
                      [[(self.t('b_yes'), f'ry:{iface}:go'), (self.t('b_no'), f's:{iface}')]], message_id)
        elif kind == 'ry' and iface and name == 'go':
            self.own_actions[f'server:{iface}'] = self.clock()
            result = self.ctl('rotate', {'interface': iface, 'parts': ['port', 'obfuscation']})
            self.audit('server_rotated', f"{iface}: port, obfuscation, port {result.get('old_port')} → {result.get('port')}", admin)
            self.show(chat, self.t('rotated', iface=iface, old=result.get('old_port', '?'), port=result.get('port', '?')),
                      [[(self.t('b_back'), f's:{iface}')]], message_id)
        elif kind == 'cl':
            target = iface or self.default_server()
            self.show(chat, *self.screen_clients(target, int(name) if name.isdigit() else 0), message_id=message_id)
        elif kind == 'c':
            self.show(chat, *self.screen_client(iface, name), message_id=message_id)
        elif kind == 'add':
            self.pending[admin] = ('add', iface, '', self.clock() + PENDING_SECONDS)
            self.show(chat, self.t('ask_name', iface=iface), [[(self.t('b_no'), f'cl:{iface}:0')]], message_id)
        elif kind == 'ca':
            self.client_action(chat, admin, iface, name, value, message_id)
        elif kind == 'cy' and value == 'del':
            self.ctl('delete', {'interface': iface, 'name': name})
            self.audit('client_deleted', f'{iface}/{name}', admin)
            self.show(chat, self.t('deleted', name=name), message_id=message_id)
            self.show(chat, *self.screen_clients(iface, 0))
        elif kind == 'ce' and value in ('0', '7', '30', '90'):
            day = '' if value == '0' else (datetime.now(timezone.utc) + timedelta(days=int(value))).date().isoformat()
            self.set_policy(admin, iface, name, expires_at=day)
            self.show(chat, *self.screen_client(iface, name), message_id=message_id)
        elif kind == 'cq' and value in ('0', '10', '50', '100', '500'):
            self.set_policy(admin, iface, name, traffic_limit_bytes=int(value) * 1024 ** 3)
            self.show(chat, *self.screen_client(iface, name), message_id=message_id)
        elif kind == 'cs' and value in ('0', '5', '10', '20', '50', '100'):
            self.set_policy(admin, iface, name, speed_limit_mbit=int(value), speed_up_mbit=int(value))   # both directions
            self.show(chat, *self.screen_client(iface, name), message_id=message_id)
        elif kind == 'iv' and value in tuple(str(n) for n in INVITE_DAYS):
            self.invite(chat, admin, iface, name, int(value), message_id)
        elif kind == 'ky' and value == 'yes':
            self.rekey(chat, admin, iface, name, message_id)
        elif kind == 'rn' and value in ('0', '7', '30', '90'):
            self.renew(chat, admin, iface, name, int(value), message_id)
        elif kind == 'st':
            self.show(chat, *self.screen_status(), message_id=message_id)
        elif kind == 'bk':
            self.show(chat, *self.screen_backup(), message_id=message_id)
        elif kind == 'bky':
            result = self.ctl('backup-create', {})
            self.own_actions['backup:' + str(result.get('name'))] = self.clock()
            self.show(chat, self.t('backup_done', name=result.get('name', ''), size=human_size(result.get('size', 0))),
                      [[(self.t('b_menu'), 'm')]], message_id)
        else:
            raise BotError('bad request')

    def probe(self, chat, admin, iface, message_id):
        self.show(chat, self.t('probe_wait', iface=iface), message_id=message_id)
        result = self.ctl('probe', {'interface': iface, 'seconds': 15})
        self.audit('packet_probe', f"{iface}: in {result.get('incoming', 0)}, out {result.get('outgoing', 0)}", admin)
        incoming, outgoing = int(result.get('incoming', 0)), int(result.get('outgoing', 0))
        verdict = 'probe_none' if not incoming else 'probe_no_answer' if not outgoing else 'probe_ok'
        sources = ', '.join(f'{addr} ×{count}' for addr, count in result.get('sources', [])[:5]) or '—'
        self.show(chat, self.t('probe_result', iface=iface, port=result.get('port', '?'), incoming=incoming,
                               outgoing=outgoing, sources=html.escape(sources), verdict=self.plain(verdict)),
                  [[(self.t('b_probe'), f'pr:{iface}'), (self.t('b_back'), f's:{iface}')]])

    def server_action(self, chat, admin, iface, action, message_id):
        self.own_actions[f'server:{iface}'] = self.clock()
        self.ctl('server-' + action, {'interface': iface})
        self.audit({'start': 'server_started', 'stop': 'server_stopped', 'restart': 'server_restarted'}[action], iface, admin)
        self.show(chat, *self.screen_server(iface), message_id=message_id)

    def client_action(self, chat, admin, iface, name, action, message_id):
        if action in ('conf', 'qr'):
            self.send_config(chat, iface, name, as_qr=action == 'qr')
        elif action in ('on', 'off'):
            self.ctl('enable' if action == 'on' else 'disable', {'interface': iface, 'name': name})
            self.audit('client_enabled' if action == 'on' else 'client_disabled', f'{iface}/{name}', admin)
            self.show(chat, *self.screen_client(iface, name), message_id=message_id)
        elif action == 'del':
            self.show(chat, self.t('confirm_del', name=name, iface=iface),
                      [[(self.t('b_yes'), f'cy:{iface}:{name}:del'), (self.t('b_no'), f'c:{iface}:{name}')]], message_id)
        elif action == 'exp':
            self.pending[admin] = ('exp', iface, name, self.clock() + PENDING_SECONDS)
            self.show(chat, self.t('ask_exp', name=name),
                      [[(self.t('b_days', n=n), f'ce:{iface}:{name}:{n}') for n in (7, 30, 90)],
                       [(self.t('b_noexp'), f'ce:{iface}:{name}:0'), (self.t('b_no'), f'c:{iface}:{name}')]], message_id)
        elif action == 'speed':
            self.show(chat, self.t('ask_speed', name=name),
                      [[(self.t('b_mbit', n=n), f'cs:{iface}:{name}:{n}') for n in (5, 10, 20)],
                       [(self.t('b_mbit', n=n), f'cs:{iface}:{name}:{n}') for n in (50, 100)],
                       [(self.t('b_nospeed'), f'cs:{iface}:{name}:0'), (self.t('b_no'), f'c:{iface}:{name}')]], message_id)
        elif action == 'inv':
            self.show(chat, self.t('ask_invite', name=name, export=self.plain('invite_export_note')),
                      [[(self.t('b_invite_days', n=n), f'iv:{iface}:{name}:{n}') for n in INVITE_DAYS],
                       [(self.t('b_no'), f'c:{iface}:{name}')]], message_id)
        elif action == 'key':
            self.show(chat, self.t('confirm_rekey', name=name),
                      [[(self.t('b_yes'), f'ky:{iface}:{name}:yes'), (self.t('b_no'), f'c:{iface}:{name}')]], message_id)
        elif action in ('xon', 'xoff'):
            self.set_policy(admin, iface, name, owner_export=action == 'xon')
            self.owners_at = None
            self.show(chat, *self.screen_client(iface, name), message_id=message_id)
        elif action == 'tg':
            self.pending[admin] = ('tg', iface, name, self.clock() + PENDING_SECONDS)
            self.show(chat, self.t('ask_tg', name=name), [[(self.t('b_no'), f'c:{iface}:{name}')]], message_id)
        elif action == 'quota':
            self.pending[admin] = ('quota', iface, name, self.clock() + PENDING_SECONDS)
            self.show(chat, self.t('ask_quota', name=name),
                      [[(self.t('b_gib', n=n), f'cq:{iface}:{name}:{n}') for n in (10, 50, 100, 500)],
                       [(self.t('b_nolimit'), f'cq:{iface}:{name}:0'), (self.t('b_no'), f'c:{iface}:{name}')]], message_id)
        else:
            raise BotError('bad request')

    # ------------------------------------------------------------ notifications
    def notify(self, text):
        for admin in sorted(self.config['admins'] | self.config.get('viewers', set())):
            try:
                self.api.call('sendMessage', chat_id=admin, text=text, parse_mode='HTML', disable_web_page_preview=True)
            except BotError as exc:
                log(f'cannot notify {admin}: {exc}')

    def recently_own(self, key, window=180):
        stamp = self.own_actions.get(key)
        return stamp is not None and self.clock() - stamp < window

    def tick(self):
        """Look for things worth telling the administrators about. Called once a minute."""
        try:
            self.check_audit()
        except Exception as exc:              # a failed check must not stop the bot
            log(f'audit check failed: {type(exc).__name__}: {exc}')
        try:                                      # runs always: owners are warned about expiry even with admin groups off
            self.check_servers()
        except Exception as exc:
            log(f'server check failed: {type(exc).__name__}: {exc}')
        try:
            self.check_host()
        except Exception as exc:
            log(f'host check failed: {type(exc).__name__}: {exc}')
        try:
            self.queued_broadcast()
        except Exception as exc:
            log(f'queued message failed: {type(exc).__name__}: {exc}')
        self.own_actions = {key: stamp for key, stamp in self.own_actions.items() if self.clock() - stamp < 600}
        self._save_state()

    def on(self, event):
        return bool(self.config.get('events', {}).get(event, EVENTS.get(event) != 'ports' and event != 'mon_ip'))

    def link_alert(self, event, target, info):
        if not info or event=='mon_ip':
            return self.t('n_'+event,target=target)
        ru = self.config['lang']=='ru'
        prefs = self.config.get('monitor_options',{})
        iface = target.split('/')[0]
        name = info.get('name','')
        if not IFACE_RE.fullmatch(iface) or not NAME_RE.fullmatch(name):
            return self.t('n_'+event,target=target)
        recovery = event=='mon_back'
        head = {'mon_back':('Связь восстановлена','Connection restored'),
                'mon_down':('Нет ответа','No reply'),
                'mon_poor':('Ухудшение связи','Link degraded')}[event][not ru]
        lines = ['<b>'+head+'</b>',f'{name} · {iface}']
        if prefs.get('addr',False):
            lines.append('VPN · '+html.escape(info['ip']))
        if info.get('label'):
            lines.append('LAN'+(' · '+html.escape(info['label']+' · '+info['address']) if prefs.get('lan') else ''))
        behind = info.get('behind') if self.branch() else None
        if behind:                                          # 1.29: one message about a site, not one for each device in it
            shown = ', '.join(html.escape(label+' · '+ip) for label,ip in behind) if prefs.get('lan') else ''
            lines.append((('Ещё не отвечают за ним' if recovery else 'За ним не отвечают') if ru else ('Still silent behind it' if recovery else 'Silent behind it'))
                         +f" · {len(behind)}/{info.get('devices',len(behind))}"+('\n'+shown if shown else ''))
        since = int(info['since'])
        lines.append(('Начало' if ru else 'Started')+' · '+bot_when(since,'ru' if ru else 'en'))
        lines.append(('Проверок подряд' if ru else 'Consecutive checks')+' · '+str(info['count']))
        if recovery:
            lines.append(('Длительность' if ru else 'Duration')+' · '+str(timedelta(seconds=max(0,info['first']-since))))
        if info.get('avg') is not None and (not recovery or prefs.get('recovery',True)):
            ms = ' мс' if ru else ' ms'
            lines.append('Ping · '+str(info['avg'])+ms+' · '+('потери' if ru else 'loss')+' '+str(info['loss'])+' %')
            if info.get('jitter') is not None:
                lines.append(('Джиттер' if ru else 'Jitter')+' · '+str(info['jitter'])+ms)
            if info.get('threshold'):
                metric = {'loss':('Потери','Loss'),'rtt':('Ping','Ping'),'jitter':('Джиттер','Jitter')}[info['cause']][not ru]
                lines.append(('Порог' if ru else 'Threshold')+' · '+metric+' '+str(info['threshold'])+(' %' if info['cause']=='loss' else ms))
        if prefs.get('hs',True) and info.get('handshake'):
            lines.append(('Рукопожатие' if ru else 'Handshake')+' · '+bot_when(info['handshake'],'ru' if ru else 'en'))
        if prefs.get('others',True) and info.get('others') is not None:
            lines.append(('Другие VPN отвечают' if ru else 'Other VPN peers replying')+f" · {info['others']}/{info['total']}")
        url = prefs.get('url','')
        if prefs.get('link') and re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?',url):
            lines.append(f'<a href="{url}/servers/{iface}/clients/{name}/diagnostics">'+('Открыть диагностику' if ru else 'Open diagnostics')+'</a>')
        return '\n'.join(lines)

    def branch(self):
        """1.29: one message about a site when its router is gone. On unless switched off."""
        return (self.config.get('monitor_options') or {}).get('insight',{}).get('branch',True) is True

    def branch_alerts(self,fresh,dealt):
        """Devices behind one client that fell silent, or came back, in the same check are one message. Returns the entries dealt with."""
        if not self.branch():
            return set()
        ru,groups,done = self.config['lang']=='ru',{},set()
        for index,entry in enumerate(fresh):
            info,iface = entry.get('monitor') or {},str(entry.get('target','')).split('/')[0]
            if (index in dealt or entry.get('event') not in ('mon_down','mon_back','mon_poor') or not info.get('label') or info.get('held') or info.get('reminder')
                    or not IFACE_RE.fullmatch(iface) or not NAME_RE.fullmatch(info.get('name',''))):
                continue
            groups.setdefault((iface,info['name'],entry['event'],info.get('at')),[]).append((index,info))
        for (iface,name,event,_),rows in groups.items():
            if len(rows)<2:
                continue
            done |= {index for index,_ in rows}
            if not self.on(event):
                continue
            lan = self.config.get('monitor_options',{}).get('lan')
            title = {'mon_down':('Устройства не отвечают','Devices do not reply'),'mon_back':('Устройства снова отвечают','Devices reply again'),
                     'mon_poor':('Ухудшение связи с устройствами','Link to devices degraded')}[event][not ru]
            lines = [f'<b>{title} · {len(rows)}</b>',f'{name} · {iface}']+([', '.join(html.escape(i['label']+' · '+i['address']) for _,i in rows)] if lan else [])
            if event=='mon_down':
                lines.append('Сам клиент на связи' if ru else 'The client itself is connected')
            lines.append(('Начало' if ru else 'Started')+' · '+bot_when(min(int(i['since']) for _,i in rows),'ru' if ru else 'en'))
            self.notify('\n'.join(lines)+self.insight_link(f'/servers/{iface}/clients/{name}/diagnostics','Открыть диагностику' if ru else 'Open diagnostics'))
        return done

    def service_alerts(self,services):
        ru = self.config['lang']=='ru'
        prev = self.state.setdefault('monitor_health',{})
        for iface,value in services.items():
            state = value['condition']
            old = prev.get(iface)
            prev[iface] = state
            if old==state or state=='ok' and (not old or not value.get('recovery')):
                continue
            title = {'ok':('Проверки возобновились','Checks resumed'),
                     'queue':('Растёт очередь проверок','Checks are backlogged'),
                     'stale':('Нет свежих циклов проверки','No recent monitoring cycles')}[state][not ru]
            self.notify('<b>'+title+'</b> · '+html.escape(iface))

    def grouped_message(self,iface,event,names):
        ru = self.config['lang']=='ru'
        title = {'mon_down':('Нет ответа VPN','No VPN reply'),'mon_poor':('Ухудшение связи','Link degraded'),
                 'partial':('Частичное восстановление','Partial recovery'),
                 'mon_back':('Связь восстановлена','Connection restored')}[event][not ru]
        text = f'<b>{title}</b> · {html.escape(iface)} · {len(names)}\n'+', '.join(html.escape(n) for n in names[:50])
        if len(names)>50:
            text+=' …'
        opts = self.config.get('monitor_options',{})
        url = opts.get('url','')
        if opts.get('link') and re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?',url):
            text += f'\n<a href="{url}/monitor?server={iface}">'+('Открыть мониторинг' if ru else 'Open monitoring')+'</a>'
        self.notify(text)

    def flush_link_alerts(self,now,force_name=None):
        g = self.config.get('monitor_options',{}).get('grouping',{})
        pending = self.state.setdefault('link_pending',{})
        groups = self.state.setdefault('link_groups',[])
        for key,item in list(pending.items()):
            iface,event = key.split('/')
            rows = item['rows']
            enabled = g.get('enabled') and g.get(event[4:])
            if enabled and now<item['until'] and (not force_name or force_name[0]!=iface or force_name[1] not in rows):
                continue
            del pending[key]
            if not self.on(event):
                continue
            if enabled and len(rows)>=g['count']:
                self.grouped_message(iface,event,list(rows))
                groups.append(dict(iface=iface,names=list(rows),remaining=list(rows)))
            else:
                for target,info in rows.values():
                    self.notify(self.link_alert(event,target,info))

    def monitor_event(self,event,target,info):
        if info and (info.get('held') if self.branch() else info.get('late') or info.get('only')):
            return                                          # the message about the client says it, or the separate ones did
        opts = self.config.get('monitor_options',{})
        mute,g = opts.get('mute',{}),opts.get('grouping',{})
        iface = target.split('/')[0]
        name = (info or {}).get('name','')
        if not info or event=='mon_ip' or not IFACE_RE.fullmatch(iface) or not NAME_RE.fullmatch(name):
            if self.on(event):
                self.notify(self.link_alert(event,target,info))
            return
        if info.get('reminder') and mute.get('until',0)>self.clock():
            scope = mute['scope']
            if scope=='all' or (mute['iface']==iface and (scope=='server' or
                    mute['name']==(name if scope=='client' else info.get('group')))):
                return
        if info.get('label') or info.get('reminder'):
            if self.on(event):
                self.notify(self.link_alert(event,target,info))
            return
        # Compare actual sample times, even when a poll returned several cycles.
        at = info.get('at',self.clock())
        self.flush_link_alerts(at,(iface,name))
        groups = self.state['link_groups']
        grouped = False
        for group in groups[:]:
            if group['iface']!=iface or name not in group['remaining']:
                continue
            group['remaining'].remove(name)
            if not group['remaining']:
                groups.remove(group)
            if event=='mon_back' and g.get('enabled') and self.on(event):
                grouped = True
                if not group['remaining'] and g.get('full'):
                    self.grouped_message(iface,event,group['names'])
                elif group['remaining'] and g.get('partial'):
                    self.grouped_message(iface,'partial',[name])
        if grouped or not self.on(event):
            return
        if g.get('enabled') and event in ('mon_down','mon_poor') and g.get(event[4:]):
            bucket = self.state['link_pending'].setdefault(iface+'/'+event,dict(until=at+g['window'],rows={}))
            bucket['rows'][name] = [target,info]
        else:
            self.notify(self.link_alert(event,target,info))

    def insight_link(self, path, title):
        """The address of a page of the panel, when links are allowed in the messages."""
        opts = self.config.get('monitor_options') or {}
        url = opts.get('url', '')
        if not opts.get('link') or not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?', url):
            return ''
        return f'\n<a href="{html.escape(url + path)}">{html.escape(title)}</a>'

    def mass_alerts(self, fresh):
        """1.20: many clients of one server gone at once are one message with the likely reason. Returns the entries it has dealt with."""
        from panelkit import MASS_TEXT, mass_back, mass_message
        told = self.state.setdefault('mass', {})                   # server/id: names, those still away, when, who are back since
        if (self.config.get('monitor_options') or {}).get('insight', {}).get('mass', True) is not True:
            told.clear()
            return set()
        lang, done, gone, returned = self.config['lang'], set(), {}, []
        for index, entry in enumerate(fresh):
            info = entry.get('monitor') or {}
            iface, name = str(entry.get('target', '')).split('/')[0], info.get('name', '')
            if info.get('label') or info.get('reminder') or not IFACE_RE.fullmatch(iface) or not NAME_RE.fullmatch(name):
                continue
            if entry.get('event') == 'mon_down':
                gone.setdefault(iface, {})[name] = index
            elif entry.get('event') == 'mon_back':
                returned.append((iface, name, index))
        for iface, names in gone.items():
            if len(names) < 2:
                continue
            try:
                items = self.ctl('insight', {'interface': iface, 'view': 'mass'}).get('items', [])
            except BotError as exc:
                log(f'cannot look at the outage of {iface}: {exc}')      # the usual messages are sent instead
                continue
            for item in items:
                members = {c['name'] for c in item['clients']}
                if len(members & set(names)) < 2 or f"{iface}/{item['id']}" in told:
                    continue
                told[f"{iface}/{item['id']}"] = dict(names=sorted(members), left=sorted(members), at=self.clock())
                done |= {names[n] for n in members & set(names)}
                if self.on('mon_down'):
                    started = bot_when(item['start'], lang)
                    self.notify(mass_message(item, iface, lang, started)
                                + self.insight_link(f"/monitor?view=mass&server={iface}&id={item['id']}", MASS_TEXT[lang]['open']))
        for iface, name, index in returned:
            for key, mass in told.items():
                if key.split('/')[0] == iface and name in mass['left']:
                    mass['left'].remove(name)
                    mass.setdefault('back', self.clock())
                    done.add(index)
        for key, mass in list(told.items()):
            # One message when all are back; ten minutes after the first return those still away are named, and come one by one.
            if mass['left'] and (self.clock() - mass.get('back', self.clock()) < 600) and self.clock() - mass['at'] < 30 * 86400:
                continue
            del told[key]
            if mass.get('back') and self.on('mon_back'):
                self.notify(mass_back(mass['names'], mass['left'], key.split('/')[0], lang))
        return done

    def check_worse(self, servers):
        """1.20: links that became worse than usual. Off until switched on; once an hour, and once a day for one client."""
        if (self.config.get('monitor_options') or {}).get('insight', {}).get('worse') is not True:
            self.state.pop('worse', None)
            return
        now = self.clock()
        state = self.state.setdefault('worse', {'at': 0, 'told': {}})
        if now - state['at'] < 3600:
            return
        from panelkit import MASS_TEXT, worse_message
        state['at'] = now
        state['told'] = {k: v for k, v in state['told'].items() if now - v < 86400}
        found = []
        for server in servers:
            try:
                answer = self.ctl('insight', {'interface': server['interface'], 'view': 'worse'})
            except BotError as exc:
                log(f"cannot compare the links of {server['interface']}: {exc}")
                continue
            found += [dict(c, iface=server['interface']) for c in answer.get('clients', []) if f"{server['interface']}/{c['name']}" not in state['told']]
        if found:
            state['told'].update({f"{c['iface']}/{c['name']}": now for c in found})
            self.notify(worse_message(found, self.config['lang']) + self.insight_link('/monitor?view=worse', MASS_TEXT[self.config['lang']]['open']))

    def check_audit(self):
        audit = self.ctl('audit-list')
        self.service_alerts(audit.get('monitor_health',{}))
        entries = audit.get('entries', [])
        seen = self.state.get('audit_seen')
        stamps = [str(e.get('timestamp', '')) for e in entries]
        if seen is None:
            # First start: do not replay history.
            self.state['audit_seen'] = max(stamps, default='')
            return
        fresh = [e for e in entries if str(e.get('timestamp', '')) > seen]
        if not fresh:
            self.mass_alerts([])
            self.flush_link_alerts(self.clock())
            return
        self.state['audit_seen'] = max(str(e.get('timestamp', '')) for e in fresh)
        failed = [e for e in fresh if e.get('event') == 'login_failed']
        if failed and self.on('login_failed'):
            self.notify(self.t('n_login_failed', count=len(failed), target=failed[-1].get('target', '')))
        dealt = self.mass_alerts(fresh)
        dealt |= self.branch_alerts(fresh, dealt)
        for index, entry in enumerate(fresh):
            if index in dealt:
                continue
            event, target = entry.get('event'), str(entry.get('target', ''))
            if event in ('server_rotated', 'mask_profile_applied', 'client_moved', 'server_settings_changed', 'client_routes_updated'):
                # Owners get their new configuration whoever made the change, the bot included.
                delivered = self.after_server_change(event, target)
                if delivered and self.on('rotation'):
                    self.notify(self.t('n_delivered', count=delivered))
            if event == 'client_config_sent':
                if self.on('owner_export'):
                    self.notify(self.t('n_owner_export', target=target))
                continue
            if '(telegram ' in target:
                continue                    # the administrator did this through the bot and already saw the result
            who = str(entry.get('actor', ''))
            if event == 'login_success' and self.on('login'):
                self.notify(self.t('n_login', target=target) + (self.t('n_by', who=html.escape(who)) if who else ''))
            elif event=='network_alert' and re.fullmatch(r'awg[0-9]{1,2}',target):
                info = entry.get('monitor') or {}
                ru = self.config.get('lang')=='ru'
                titles = {'one':('Односторонний обмен','One-way traffic'),'quiet':('Нет ожидаемого трафика','Expected traffic absent'),
                          'back':('Обмен восстановлен','Exchange restored'),'blocked':('Запрет FORWARD','FORWARD denied'),
                          'conflict':('Новые замечания сети','New network issues'),'resolved':('Устранено замечаний','Network issues resolved')}
                if info.get('kind') not in titles:
                    continue
                text = '<b>'+titles[info['kind']][not ru]+'</b> · '+target+'\n'+html.escape(info['label'])
                if info.get('packets'):
                    text+=' · '+html.escape(info['packets'])
                url = self.config.get('monitor_options',{}).get('url','')
                if info.get('link') and re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?',url):
                    path = (f'/monitor?view=pairs&server={target}&id={int(info["pair"])}' if info.get('pair')
                            else f'/servers/{target}/network?view=issues')
                    text+=f'\n<a href="{html.escape(url+path)}">'+('Открыть' if ru else 'Open')+'</a>'
                self.notify(text)
            elif event in ('mon_down','mon_back','mon_poor','mon_ip'):
                self.monitor_event(event,target,entry.get('monitor'))
            elif event == 'firewall_reverted' and self.on('fw_undo'):
                match = re.fullmatch(r'(awg[0-9]{1,2}) [\w-]+ ((?:UDP|TCP) \d+(?: (?:UDP|TCP) \d+)?) timeout', target)
                if match:
                    self.notify(self.t('n_fw_undo', iface=match[1], ports=match[2]))
            elif event == 'panel_release_found':          # its own switch: Maintenance -> Update
                self.notify(self.t('n_release', target=html.escape(target))
                            + self.insight_link('/maintenance?tab=update', self.t('n_release_open')))
            elif event in ('panel_updated', 'panel_update_failed', 'panel_rolled_back') and self.on('update'):
                key = {'panel_updated': 'n_updated', 'panel_update_failed': 'n_update_failed', 'panel_rolled_back': 'n_rolled_back'}[event]
                # 1.28: the comparison is written just before; a good one is a line of this message, not one more message.
                good, self.checked_ok = getattr(self, 'checked_ok', False) and event == 'panel_updated', False
                self.notify(self.t(key, target=target or '?') + (' ' + self.t('n_checked') if good else ''))
            elif event in ('update_checked', 'update_checked_bad'):
                self.checked_ok = event == 'update_checked'
                if event == 'update_checked_bad' and self.on('update'):
                    way, _, keys = target.partition(': ')
                    ru = self.config.get('lang', 'ru') != 'en'
                    words = {'vpn': ('VPN-серверы', 'VPN servers'), 'clients': ('клиенты и базы', 'clients and databases'), 'routes': ('маршруты', 'routes'), 'rules': ('файрвол и NAT', 'firewall and NAT'),
                             'dns': ('DNS-фильтр', 'DNS filter'), 'panel': ('панель', 'panel'), 'services': ('службы', 'services'), 'files': ('файлы программы', 'program files')}
                    what = ', '.join(words[k][not ru] for k in keys.split(', ') if k in words)
                    self.notify(self.t('n_checked_bad', target=html.escape(way), what=what or '?') + self.insight_link('/maintenance?tab=update#update-health', self.t('n_release_open')))
            elif event in ('server_silent', 'server_back') and self.on('blocking'):
                self.notify(self.t('n_silent' if event == 'server_silent' else 'n_back', target=html.escape(target)))
            elif event in ('node_down', 'node_up') and self.on('node'):
                name, _, rest = target.rpartition(': ')
                self.notify(self.t('n_node_down', name=name, why=self.node_why(rest)) if event == 'node_down' else self.t('n_node_up', name=name, n=rest.split(' ')[0]))
            elif event in ('cert_expiring', 'cert_renewed') and self.on('cert'):
                host, _, left = target.partition(': ')
                days = re.match(r'([0-9]+) days', left)
                self.notify(self.t('n_cert_renewed' if event == 'cert_renewed' else 'n_cert_late' if days else 'n_cert_expired', host=html.escape(host), days=days[1] if days else '0'))
            elif event in ('dns_failed', 'dns_failed_strict', 'dns_back') and self.on('dns'):
                self.notify(self.t('n_' + event, target=html.escape(target)))
            elif event == 'config_shared':
                self.config_shared(target)
            elif event == 'subscription_other_device' and self.on('shared'):
                match = re.match(r'awg[0-9]{1,2}/([A-Za-z0-9_-]{1,32}): (.{0,60})', target)
                if match:
                    self.notify(self.t('n_sub_other', name=html.escape(match.group(1)), addr=html.escape(match.group(2))))
            elif event in ('server_settings_reverted', 'server_settings_revert_failed') and self.on('rotation'):
                self.notify(self.t('n_set_back' if event == 'server_settings_reverted' else 'n_set_stuck', target=html.escape(target or '?')))
            elif event in ('server_rotated', 'server_rotate_failed') and self.on('rotation'):
                self.notify(self.t('n_rotated' if event == 'server_rotated' else 'n_rotate_failed', target=html.escape(target or '?')))
            elif event in ('owner_blocked', 'owner_unblocked'):
                self.owner_limit_changed(event, target)
            elif event == 'confirm_blocked' and self.on('login_failed'):
                self.notify(self.t('n_confirm_blocked', target=html.escape(target)))
            elif event == 'totp_recovery_used' and self.on('totp_recovery'):
                left = re.search(r'([0-9]+) left', target)
                self.notify(self.t('n_totp_recovery', left=left.group(1) if left else '?') + (self.t('n_by', who=html.escape(who)) if who else ''))
            elif event in ('panel_allow_changed', 'panel_allow_reverted') and self.on('password'):
                key = 'n_panel_allow' if event == 'panel_allow_changed' else 'n_panel_allow_back'
                self.notify(self.t(key, target=target) + (self.t('n_by', who=who) if who else ''))
            elif event == 'password_changed' and self.on('password'):
                self.notify(self.t('n_password') + (self.t('n_by', who=html.escape(who)) if who else ''))
            elif event in ('account_created', 'account_changed', 'account_deleted') and self.on('password'):
                self.notify(self.t('n_' + event, target=html.escape(target)) + (self.t('n_by', who=html.escape(who)) if who else ''))
            elif event in ('client_disabled', 'client_enabled') and target.endswith('(auto)'):
                if self.on('client_auto'):
                    self.notify(self.t('n_disabled' if event == 'client_disabled' else 'n_enabled', target=target[:-len('(auto)')].strip()))
                found = self.find_client(target)
                if found and event == 'client_enabled':
                    self.tell_owner(found[1], self.t('n_user_enabled', name=found[1]['name']))
                elif found:
                    reason = 'why_quota' if found[1].get('disabled_reason') == 'quota' else 'why_expired'
                    self.tell_owner(found[1], self.t('n_user_disabled', name=found[1]['name'], reason=self.plain(reason)))
            elif event == 'backup_created' and self.config.get('backup_file', True) and target.endswith('.gpg'):
                # An encrypted archive is safe to keep in Telegram: it goes to the administrators as a file.
                content = base64.b64decode(self.ctl('backup-export-encrypted', {'name': target})['content'])
                for admin in sorted(self.config['admins']):
                    try:
                        self.api.send_file('sendDocument', 'document', admin, target, content, self.plain('n_backup_file'))
                    except BotError as exc:
                        log(f'cannot send the backup to {admin}: {exc}')
            elif event == 'backup_created' and self.on('backup_created') and not self.recently_own('backup:' + target, 600):
                self.notify(self.t('n_backup', target=target))
            elif event == 'backup_failed' and self.on('backup_failed'):
                self.notify(self.t('n_backup_failed', target=target))
            elif event == 'backup_upload_failed' and self.on('upload_failed'):
                self.notify(self.t('n_upload_failed', target=target))
            elif event == 'backup_verify_failed' and self.on('verify_failed'):
                self.notify(self.t('n_verify_failed', target=target))

        self.flush_link_alerts(self.clock())

    def config_shared(self, target):
        match = re.match(r'(awg[0-9]{1,2})/([A-Za-z0-9_-]{1,32}): ([0-9]+) networks, (notify|disable|rekey)$', target)
        if not match:
            return
        iface, name, networks, action = match.groups()
        if self.on('shared'):
            self.notify(self.t('n_shared', name=html.escape(name), networks=networks, action=self.plain('shared_' + action)))
        if action == 'rekey':
            self.deliver_new_configs(iface, {name})       # the owner gets the new configuration, the copy stops
        elif action == 'disable':
            try:
                client = self.client(iface, name)
            except BotError:
                return
            self.tell_owner(client, self.t('n_user_disabled', name=html.escape(name), reason=self.plain('why_shared')))

    def owner_limit_changed(self, event, target):
        match = re.match(r'(.{1,40}) \((o[0-9a-f]{10})\): (quota|expired), ([0-9]+) devices', target)
        if not match:
            return
        name, owner_id, reason, count = match.groups()
        if self.on('owner_limit'):
            if event == 'owner_blocked':
                self.notify(self.t('n_owner_blocked', name=name, reason=self.plain('why_owner_' + reason), count=count))
            else:
                self.notify(self.t('n_owner_unblocked', name=name, count=count))
        owner = next((o for o in self.owner_records() if o.get('id') == owner_id), None)
        if owner and str(owner.get('telegram_id') or '').isdigit():
            text = (self.t('n_user_owner_blocked', reason=self.plain('why_owner_' + reason)) if event == 'owner_blocked'
                    else self.t('n_user_owner_unblocked'))
            self.tell_owner({'telegram_id': owner['telegram_id'], 'name': name}, text)

    def check_ports(self, servers):
        """Compare consecutive known observations. A failed probe is not a denied port."""
        if not (self.on('udp_diff') or self.on('allow_missing')):
            self.state.pop('port_watch', None)
            return
        previous = self.state.get('port_watch', {})
        current = {}
        notified = set()
        def lost_permission(key, verdict):
            if verdict in ('accept', 'policy'):
                current[key] = True
            elif verdict in ('missing', 'blocked', 'restricted'):
                current[key] = False
            elif key in previous:
                current[key] = previous[key]
            return previous.get(key) is True and current.get(key) is False

        # Track only incidents we announced. An initial denied baseline is not an incident.
        def access_event(prefix, verdicts, service, port):
            if prefix in notified:
                return
            notified.add(prefix)
            pending = set(previous.get(prefix+'alert', []))
            lost = [i for i, verdict in enumerate(verdicts) if lost_permission(prefix+str(i), verdict)]
            pending.update(lost)
            if lost:
                self.notify(self.t('n_allow_missing', service=service, port=port))
            if pending:
                if all(i < len(verdicts) and verdicts[i] in ('accept', 'policy') for i in pending):
                    self.notify(self.t('n_allow_back', service=service, port=port))
                else:
                    current[prefix+'alert'] = sorted(pending)

        # A second VPN on the same device may have no sample. It cannot restore an old HTTPS alert.
        measured = {s.get('uplink', '') for s in servers if (s.get('port_health') or {}).get('https')}
        for server in servers:
            running = server.get('running')
            iface = server['interface']
            sample = server.get('port_health') or {}
            port = str(server.get('port', ''))
            dev = server.get('uplink', '')
            base = f'{iface}/{dev}/{port}'
            if not sample:
                for key, value in previous.items():
                    if ((running and key.startswith(base+'/') and
                         self.on('udp_diff' if key.endswith('/listen') else 'allow_missing'))
                            or (dev not in measured and self.on('allow_missing') and key.startswith('https/'+dev+'/'))):
                        current.setdefault(key, value)
                continue
            live = sample.get('live')
            if running and self.on('udp_diff') and live:
                key = base + '/listen'
                current[key] = live
                if live != port and previous.get(key) != live:
                    self.notify(self.t('n_udp_diff', iface=iface, port=port, live=live))
                elif live == port and previous.get(key) and previous[key] != port:
                    self.notify(self.t('n_udp_match', iface=iface, port=port))
            elif running and self.on('udp_diff') and base+'/listen' in previous:
                current[base+'/listen'] = previous[base+'/listen']
            if not self.on('allow_missing'):
                continue

            if running:
                access_event(base+'/udp/', [sample.get('udp')], iface, 'UDP '+port)
            https = sample.get('https')
            if not https:
                if dev not in measured and sample.get('udp') == 'unknown':
                    for key, value in previous.items():
                        if key.startswith('https/'+dev+'/'):
                            current.setdefault(key, value)
                continue
            # One notification for a shared HTTPS port, even on multi-server hosts.
            prefix = f'https/{dev}/{https}/{sample["scope"]}/'
            access_event(prefix, sample['access'], 'Nginx · '+dev, 'TCP '+https)
        self.state['port_watch'] = current

    def check_servers(self):
        servers = self.servers()
        self.check_ports(servers)
        known = self.state.setdefault('running', {})
        for s in servers:
            iface, running = s['interface'], bool(s.get('running'))
            before = known.get(iface)
            known[iface] = running
            if self.on('server_state') and before is not None and before != running and not self.recently_own(f'server:{iface}'):
                self.notify(self.t('n_up' if running else 'n_down', iface=iface))
        for iface in [name for name in known if name not in {s['interface'] for s in servers}]:
            known.pop(iface)
        if servers and (self.on('module') or self.on('panel') or self.on('kernel')):
            diag = self.ctl('diagnostics', {'interface': servers[0]['interface']})
            for key, part, event, bad_text, ok_text in (('module_ok', 'loaded_module', 'module', 'n_module_bad', 'n_module_ok'),
                                                        ('panel_ok', 'panel', 'panel', 'n_panel_bad', 'n_panel_ok')):
                item = diag.get(part) or {}
                healthy = bool(item.get('ok')) and (part != 'panel' or item.get('output') == 'active')
                before = self.state.get(key)
                self.state[key] = healthy
                if before is not None and before != healthy and self.on(event):
                    self.notify(self.t(ok_text) if healthy else self.t(bad_text, detail=item.get('output') or 'not loaded'))
            # A newer kernel is installed but the module is not built for it: said once, before the reboot.
            upcoming = diag.get('next_kernel') or {}
            problem = '' if upcoming.get('ok', True) else str(upcoming.get('output') or '?')
            if problem != self.state.get('next_kernel_problem', ''):
                self.state['next_kernel_problem'] = problem
                if self.on('kernel'):
                    self.notify(self.t('n_next_kernel_bad', version=problem) if problem else self.t('n_next_kernel_ok'))
        warned = self.state.setdefault('expiry_warned', {})
        quota_warned = self.state.setdefault('quota_warned', {})
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        current = set()
        snapshot = []
        for s in servers:
            for c in self.clients(s['interface']):
                snapshot.append((s, c))
                limit, used = int(c.get('traffic_limit_bytes') or 0), int(c.get('used_bytes') or 0)
                quota_key = f"{s['interface']}/{c['name']}"
                if limit and c.get('enabled') and used >= limit * QUOTA_WARNING:
                    if quota_warned.get(quota_key) != limit:
                        quota_warned[quota_key] = limit
                        values = dict(name=c['name'], percent=int(used * 100 / limit), used=human_size(used), quota=human_size(limit))
                        if self.on('client_quota'):
                            self.notify(self.t('n_quota', iface=s['interface'], **values))
                        self.tell_owner(c, self.t('n_user_quota', **values))
                elif used < limit * QUOTA_WARNING or not limit:
                    quota_warned.pop(quota_key, None)       # a raised quota or a monthly reset re-arms the warning
                expiry = c.get('expires_at')
                if not expiry or not c.get('enabled'):
                    continue
                key = f"{s['interface']}/{c['name']}/{expiry}"
                current.add(key)
                try:
                    moment = datetime.fromisoformat(expiry)
                except ValueError:
                    continue
                if moment.tzinfo is None:
                    moment = moment.replace(tzinfo=timezone.utc)
                if now < moment <= now + EXPIRY_WARNING and key not in warned:
                    warned[key] = True
                    if self.on('client_expiring'):
                        self.notify(self.t('n_expiring', name=c['name'], iface=s['interface'], when=bot_when(expiry, self.config.get('lang', 'ru'), 'd')))
                    self.tell_owner(c, self.t('n_user_expiring', name=c['name'], when=bot_when(expiry, self.config.get('lang', 'ru'), 'd')))
        for key in [k for k in warned if k not in current]:
            warned.pop(key)
        self.maybe_digest(servers, snapshot)
        self.maybe_quality(servers)
        self.check_worse(servers)
        self.queued_logs()
        self.check_logs()

    def host_sample(self):
        """CPU counters, memory and the root file system, read the same way as the panel does."""
        sample = {}
        try:
            counters = [int(v) for v in Path('/proc/stat').read_text().split('\n', 1)[0].split()[1:]]
            sample['cpu'] = (sum(counters), counters[3] + counters[4])
        except (OSError, ValueError, IndexError):
            pass
        try:
            memory = {}
            for line in Path('/proc/meminfo').read_text().splitlines():
                key, _, raw = line.partition(':')
                if key in ('MemTotal', 'MemAvailable'):
                    memory[key] = int(raw.split()[0]) * 1024
            sample['memory'] = (memory['MemTotal'], memory['MemAvailable'])
        except (OSError, ValueError, IndexError, KeyError):
            pass
        try:
            fs = os.statvfs('/')
            sample['disk'] = (fs.f_blocks * fs.f_frsize, fs.f_bavail * fs.f_frsize)
        except OSError:
            pass
        return sample

    def check_host(self):
        """CPU, memory and disk above the thresholds set in the panel: told once, and once when it passes."""
        keys = [key for key in ('cpu', 'memory', 'disk') if self.on(key)]
        alarms = self.state.setdefault('host_alarm', {})
        for key in [k for k in alarms if k not in keys]:
            alarms.pop(key)
        if not keys:
            return
        sample, limits = self.host_sample(), self.config.get('thresholds', THRESHOLDS)
        values, free = {}, {}
        previous, self.cpu_previous = getattr(self, 'cpu_previous', None), sample.get('cpu')
        if previous and sample.get('cpu') and sample['cpu'][0] > previous[0]:
            busy = 1 - (sample['cpu'][1] - previous[1]) / (sample['cpu'][0] - previous[0])
            values['cpu'] = max(0, min(100, round(busy * 100)))
        for key in ('memory', 'disk'):
            total, available = sample.get(key) or (0, 0)
            if total:
                values[key], free[key] = round((1 - available / total) * 100), human_size(available)
        streak = getattr(self, 'cpu_streak', 0)
        if 'cpu' in values:
            streak = streak + 1 if values['cpu'] >= limits['cpu'] else 0
        self.cpu_streak = streak
        for key in keys:
            if key not in values:
                continue
            value, limit = values[key], limits[key]
            high = streak >= LOAD_MINUTES if key == 'cpu' else value >= limit
            if high and not alarms.get(key):
                alarms[key] = True
                self.notify(self.t('n_' + key, value=value, limit=limit, minutes=streak, free=free.get(key, '')))
            elif alarms.get(key) and value < limit - 5:        # a margin, so a value near the line does not chatter
                alarms[key] = False
                self.notify(self.t(f'n_{key}_ok', value=value))

    def period_text(self, seconds):
        hours = seconds / 3600
        if hours < 1.5:
            return self.plain('dg_hour')
        if 20 <= hours <= 28:
            return self.plain('dg_day')
        if 6 * 24 <= hours <= 8 * 24:
            return self.plain('dg_week')
        if hours < 48:
            return self.plain('dg_hours', n=round(hours))
        return self.plain('dg_days', n=round(hours / 24))

    def schedule_due(self, key, schedule):
        """Has a minute of this crontab line come since the last look? `key` keeps the last look in the state."""
        if schedule == 'off':
            self.state.pop(key, None)
            return False
        fields = cron_fields(schedule)
        minute = int(self.clock() // 60)
        last = self.state.get(key)
        self.state[key] = minute
        if last is None:
            return False               # just switched on or first start: wait for the next scheduled minute
        # The loop can run a little late: look at every minute since the last check (at most three hours).
        return any(cron_due(fields, time.localtime(m * 60)) for m in range(max(int(last) + 1, minute - 180), minute + 1))

    @staticmethod
    def take_queued(path):
        """What the panel left for the bot in this file, once; None without it."""
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            log(f'cannot read {path.name}: {exc}')
            data = None
        with contextlib.suppress(OSError):
            path.unlink()
        return data if isinstance(data, dict) else None

    def queued_logs(self):
        from panelkit import log_alert
        queued = self.take_queued(LOGS_NOW)
        if queued is None:
            return
        for admin in sorted(self.config['admins']):
            try:
                if queued.get('test'):
                    sample = dict(level='error', source='server:awg0', count=3, text='RTNETLINK answers: File exists')
                    self.api.call('sendMessage', chat_id=admin, parse_mode='HTML', disable_web_page_preview=True,
                                  text=self.t('logs_test') + '\n\n' + log_alert([sample], 0, self.config['lang']))
                else:
                    name = time.strftime('awg31-logs-%Y%m%dT%H%M%SZ.txt', time.gmtime(self.clock()))
                    self.api.send_file('sendDocument', 'document', admin, name, str(queued.get('text') or '-').encode(), '')
            except BotError as exc:
                log(f'cannot send the logs to {admin}: {exc}')

    def check_logs(self):
        """1.19: errors of the services for the administrators; the same line again only after the chosen time."""
        settings = self.config.get('log_alerts') or {}
        if settings.get('enabled') is not True:
            self.state.pop('logs_at', None)
            return
        from panelkit import log_alert
        now = self.clock()
        since = self.state.get('logs_at')
        if since is None:                          # just switched on: from now on
            self.state['logs_at'] = now
            return
        try:
            entries = self.ctl('logs-errors', {'since': since, 'level': settings.get('level', 'error')})['entries']
        except BotError as exc:
            log(f'service logs: {exc}')            # asked again in a minute, from the same place
            return
        repeat = settings.get('repeat') if settings.get('repeat') in (3600, 21600, 86400) else 21600
        told = {k: v for k, v in self.state.get('logs_told', {}).items() if now - v < repeat}
        fresh = []
        for entry in entries:
            since = max(since, entry['at'])
            # Numbers differ from line to line (process IDs, times): the words decide whether it is the same.
            key = entry['source'] + ' ' + re.sub(r'[0-9]+', '#', entry['text'])[:160]
            if key not in told:
                told[key] = now
                fresh.append(entry)
        self.state['logs_at'], self.state['logs_told'] = since, dict(list(told.items())[-200:])
        if not fresh:
            return
        quiet = settings.get('quiet') is True and not 8 <= time.localtime(now).tm_hour < 22
        for admin in sorted(self.config['admins']):
            try:
                self.api.call('sendMessage', chat_id=admin, text=log_alert(fresh, len(fresh) - 5, self.config['lang']), parse_mode='HTML',
                              disable_web_page_preview=True, disable_notification=quiet)
            except BotError as exc:
                log(f'cannot notify {admin}: {exc}')

    def maybe_quality(self, servers):
        """1.19: the report on link quality, on its own schedule or when the panel asks for it. Administrators only."""
        settings = self.config.get('quality') or {}
        try:
            due = self.schedule_due('quality_minute', str(settings.get('schedule') or 'off') if settings.get('enabled') is True else 'off')
        except ValueError:
            due = False
        queued = self.take_queued(QUALITY_NOW)
        if queued is not None:
            settings, due = queued, True
        if due:
            self.send_quality(servers, settings)

    def send_quality(self, servers, settings):
        from panelkit import quality_csv, quality_report
        clients, first, last = [], 0, 0
        offset = time.localtime(self.clock()).tm_gmtoff
        for s in servers:
            try:
                data = self.ctl('analytics', {'interface': s['interface'], 'days': 30 if settings.get('days') == 30 else 7,
                                              'finished': True, 'worst': True, 'offset': offset})
            except BotError as exc:
                log(f"quality report, {s['interface']}: {exc}")
                continue
            first, last = data['first'], data['last']
            clients += [dict(c, iface=s['interface']) for c in data['clients']]
        if not last:
            return
        lang = self.config['lang']
        text = quality_report(clients, first, last, lang, settings)
        table = quality_csv(clients, lang, settings.get('group', '')) if settings.get('csv') else ''
        for admin in sorted(self.config['admins']):
            try:
                self.api.call('sendMessage', chat_id=admin, text=text[:4000], parse_mode='HTML', disable_web_page_preview=True)
                if table:
                    self.api.send_file('sendDocument', 'document', admin, 'awg31-quality.csv', table.encode('utf-8-sig'), '')
            except BotError as exc:
                log(f'cannot send the report to {admin}: {exc}')

    def maybe_digest(self, servers, snapshot):
        """The summary on the crontab schedule set in the panel (server local time)."""
        if not self.schedule_due('digest_minute', self.config.get('digest', 'off')):
            return
        if self.managing():
            self.notify(self.screen_nodes()[0])
            return
        now = self.clock()
        since = self.state.get('digest_at')
        self.state['digest_at'] = now
        before = self.state.get('digest_used')
        self.state['digest_used'] = {f"{s['interface']}/{c['name']}": int(c.get('used_bytes') or 0) for s, c in snapshot}
        lines = [self.t('dg_title', period=self.period_text(now - since) if since else '')]
        for s in servers:
            mine = [c for server, c in snapshot if server is s]
            online = sum(1 for c in mine if c.get('enabled') and int((c.get('stats') or {}).get('handshake') or 0) > now - 180)
            lines.append(self.t('dg_server', icon='🟢' if s.get('running') else '🔴', iface=s['interface'], clients=len(mine),
                                online=online, off=sum(1 for c in mine if not c.get('enabled'))))
        if before is None:
            lines.append(self.t('dg_first'))
        else:
            deltas = []
            for s, c in snapshot:
                used = int(c.get('used_bytes') or 0)
                earlier = int(before.get(f"{s['interface']}/{c['name']}", 0))
                deltas.append((used - earlier if used >= earlier else used, c['name'], s['interface']))   # a reset counter starts from zero
            lines.append(self.t('dg_traffic', total=human_size(sum(d for d, _, _ in deltas))))
            top = [row for row in sorted(deltas, reverse=True)[:5] if row[0] > 0]
            if top:
                lines.append(self.t('dg_top'))
                lines.extend(self.t('dg_top_row', name=name, iface=iface, used=human_size(delta)) for delta, name, iface in top)
        horizon = datetime.fromtimestamp(now, timezone.utc) + timedelta(days=7)
        expiring = [c['name'] for _, c in snapshot if c.get('enabled') and c.get('expires_at') and c['expires_at'][:10] <= horizon.date().isoformat()]
        idle = [c['name'] for _, c in snapshot if c.get('enabled') and 0 < int((c.get('stats') or {}).get('handshake') or 0) < now - 30 * 86400]
        for key, names in (('dg_expiring', expiring), ('dg_idle', idle)):
            if names:
                lines.append(self.t(key, names=', '.join(names[:10]) + (' …' if len(names) > 10 else '')))
        self.notify('\n'.join(lines))

    # ------------------------------------------------------------ main loop
    def run(self):
        try:
            self.api.call('deleteWebhook', drop_pending_updates=False)     # long polling needs no webhook
        except BotError as exc:
            log(f'deleteWebhook: {exc}')
        log('awg31 bot started')
        offset = self.state.get('offset')
        delay = 1
        while True:
            if self.clock() >= self.next_tick:
                self.next_tick = self.clock() + 60
                self.tick()
            try:
                updates = self.api.call('getUpdates', http_timeout=40, offset=offset, timeout=25,
                                        allowed_updates=['message', 'callback_query'])
                delay = 1
            except BotError as exc:
                log(f'getUpdates: {exc}')
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            for update in updates or []:
                offset = int(update['update_id']) + 1
                self.state['offset'] = offset
                self.handle_update(update)
            if updates:
                self._save_state()


def setup_helper(mode):
    """Helpers for `sudo awg31 telegram`. The token arrives on stdin, never in argv."""
    base = os.environ.get('AWG31_TELEGRAM_API') or 'https://api.telegram.org'
    try:
        if mode == 'send-test':
            config = load_config()
            api = Api(config['token'], config['api_base'])
            for admin in sorted(config['admins']):
                api.call('sendMessage', chat_id=admin, text=TEXT[config['lang']]['test'])
            return 0
        api = Api(sys.stdin.readline().strip(), base)
        if mode == 'check-token':
            print(api.call('getMe').get('username', ''))
            return 0
        # Discovery always requires a subsequent explicit administrator choice in
        # the panel: being first to write to a public bot is not authorization.
        if mode == 'list-candidates':
            api.call('deleteWebhook')
            deadline, offset, found = time.time() + 25, None, {}
            while time.time() <= deadline and not found:
                updates=api.call('getUpdates',http_timeout=20,offset=offset,timeout=15,allowed_updates=['message']) or []
                for update in updates:
                    offset=int(update['update_id'])+1
                    message=update.get('message') or {}
                    sender=message.get('from') or {}
                    if (message.get('chat') or {}).get('type')=='private' and sender.get('id'):
                        name=' '.join(str(sender.get(k,'')) for k in ('first_name','last_name')).strip()
                        label=re.sub(r'[^\w .@-]','',f"{name} @{sender.get('username','')}")[:100]
                        found[str(int(sender['id']))]=label
            print(json.dumps([{'id':int(key),'label':value} for key,value in found.items()]))
            return 0
        # Backward-compatible console setup; it separately asks for confirmation.
        api.call('deleteWebhook', drop_pending_updates=True)
        deadline, offset = time.time() + 120, None
        while time.time() < deadline:
            for update in api.call('getUpdates', http_timeout=20, offset=offset, timeout=10, allowed_updates=['message']) or []:
                offset = int(update['update_id']) + 1
                message = update.get('message') or {}
                sender = message.get('from') or {}
                if (message.get('chat') or {}).get('type') == 'private' and sender.get('id'):
                    name = ' '.join(str(sender.get(k, '')) for k in ('first_name', 'last_name')).strip()
                    label = re.sub(r'[^\w .@-]', '', f"{name} @{sender.get('username', '')}")[:80]
                    print(f"{int(sender['id'])}\t{label}")
                    return 0
        return 3
    except (BotError, ValueError, OSError, KeyError) as exc:
        log(str(exc) if isinstance(exc, (BotError, ValueError)) else type(exc).__name__)
        return 1


def main():
    if len(sys.argv) == 2 and sys.argv[1] in ('check-token', 'find-admin', 'list-candidates', 'send-test'):
        return setup_helper(sys.argv[1])
    try:
        config = load_config()
    except (OSError, ValueError, KeyError) as exc:
        log(f'Cannot read {CONFIG}: {type(exc).__name__}. Run: sudo awg31 telegram')
        return 2
    Bot(config).run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
