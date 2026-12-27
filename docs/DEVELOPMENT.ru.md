# Разработка

[English](DEVELOPMENT.md) · **Русский** · ← [README](../README.ru.md)

```bash
python -m pip install -r src/requirements.txt          # точные версии с хешами
python -m pip install pytest httpx cryptography
python -m pytest -q
```

Пакеты Python закреплены в `src/requirements.txt` с хешами; чтобы обновить их, поменяйте диапазоны в `src/requirements.in` и выполните `bash scripts/lock-requirements.sh` (нужен `uv`), затем тесты на Python 3.12 и на самом новом.

Панель: `src/web.py` содержит ядро (настройки, вход, сеансы, каркас страницы) и выполняет части из `src/webparts/` — по файлу на раздел — в своём пространстве имён, в порядке `web.PARTS` (маршруты сопоставляются в порядке добавления). У части нет своих импортов, она пользуется любым именем панели; тесты подменяют `web.ctl` и подобное и достают до каждой части. Тексты — в `src/locales/{ru,en}.json`, ошибки контроллера — в `src/locales/controller-errors.json`, чистые вспомогательные функции — в `src/panelkit.py`. Линтер для web.py вместе с частями как одного модуля: `python3 tests/websource.py | ruff check --stdin-filename src/web_full.py -`.

Светлая тема выводится из тёмной скриптом: после правок `src/panel.css` или `src/md3.css` выполните `python3 scripts/light-theme.py` (тест проверяет, что сгенерированная часть `md3.css` актуальна). Браузерные тесты идут в Chromium; `AWG31_TEST_BROWSERS=chromium,firefox,webkit` добавляет Firefox и WebKit (нужен `python -m playwright install firefox webkit`).

Каждый понедельник workflow «Weekly upkeep» собирает закреплённый модуль для самых новых ядер каждой поддерживаемой системы (`tests/kmod/build-check.sh` тем же `scripts/kmod-source.sh`, что и установщик), проверяет upstream AmneziaWG (`tests/upkeep/upstream.sh`) и пакеты Python (`tests/upkeep/python-outdated.py`) и ведёт одно issue «Еженедельная проверка» с найденным. Вручную — во вкладке Actions (Run workflow).

Релизы собирает GitHub Actions: укажите номер в `VERSION`, затем отправьте тег `vX.Y.Z` или опубликуйте релиз с этим тегом на github.com, и workflow прогонит тесты, соберёт `awg31-console-vX.Y.Z.tar.gz` с файлом `.sha256` и опубликует релиз.

Сторонние компоненты и лицензии шрифтов перечислены в [THIRD_PARTY.md](../THIRD_PARTY.md).
