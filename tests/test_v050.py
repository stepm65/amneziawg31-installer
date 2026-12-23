"""0.50: every controller error reaches the panel and the bot in their language, values included."""
import json
from pathlib import Path

import pytest

from panelkit import error_translator
from test_telegram_bot import bot_module, env  # noqa: F401  (pytest fixture)
from test_workflows import ui  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
ERRORS = json.loads((ROOT / 'src/locales/controller-errors.json').read_text(encoding='utf-8'))


@pytest.mark.parametrize('lang, sent, shown', [
    ('en', 'Клиент не найден', 'Client not found'),
    ('en', 'Строка 3: пустое значение', 'Line 3: empty value'),
    ('en', 'Строка 12: PostUp задаёт панель — измените его в настройках сервера или клиента',
           'Line 12: PostUp is set by the panel — change it in the server or client settings'),
    ('en', 'Порт: нужно целое число из цифр 0-9', 'Port: a whole number of digits 0-9'),           # the label too
    ('en', 'Компании (AS): не больше 20', 'Companies (AS): at most 20'),
    ('en', 'У владельца «Ольга» уже 3 из 3 устройств', 'Owner “Ольга” already has 3 of 3 devices'),  # a name stays
    ('ru', 'VPN subnet overlaps awg1', 'VPN-сеть пересекается с awg1'),
    ('ru', 'H1 overlaps H2', 'H1 пересекается с H2'),                         # the general template comes last
    ('ru', 'Report schedule: "61" is out of range 0-59', 'Расписание отчёта: «61» вне диапазона 0–59'),
    ('ru', 'Invalid backup file', 'Файл копии повреждён'),
    ('ru', 'Something nobody has translated', 'Something nobody has translated'),
    ('en', 'Что-то новое', 'Что-то новое'),
])
def test_messages_are_translated_with_their_values(lang, sent, shown):
    assert error_translator(ERRORS[lang])(sent) == shown


def test_a_message_in_the_reader_language_is_left_alone():
    assert error_translator(ERRORS['ru'])('Клиент не найден') == 'Клиент не найден'
    assert error_translator(ERRORS['en'])('Client not found') == 'Client not found'


def test_the_panel_shows_controller_errors_in_its_language(ui):
    app, client, calls = ui
    assert app.controller_message('en', RuntimeError('Строка 4: пустое значение')) == 'Line 4: empty value'
    assert app.controller_message('ru', 'Route overlaps client bob: 10.0.0.0/24') == 'Сеть пересекается с клиентом bob: 10.0.0.0/24'
    assert app.controller_message('xx', 'Клиент не найден') == 'Клиент не найден'

    def refuse(op, data=None):
        raise RuntimeError('Расписание: неизвестный часовой пояс')
    app.ctl = refuse
    client.cookies.set('awg31_lang', 'en')
    reply = client.get('/api/update-status')
    assert reply.status_code == 400 and reply.json() == {'error': 'Schedule: unknown time zone'}


def test_the_bot_shows_controller_errors_in_its_language(env):
    bot, api, controller, _ = env
    assert bot.config['lang'] == 'en'
    assert bot.error_text(bot_module.BotError('Добавлять устройства самому не разрешено')) == 'Adding devices by oneself is not allowed'
    bot.config['lang'] = 'ru'
    assert bot.error_text(bot_module.BotError('Client not found')) == 'Клиент не найден'
    shown = []
    bot.show = lambda chat, text, *a, **k: shown.append(text)

    def fail():
        raise bot_module.BotError('Invalid client name')
    bot.guarded(1, fail)
    assert shown and 'Неверное имя клиента' in shown[0]
