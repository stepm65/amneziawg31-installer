# Разработка

[English](DEVELOPMENT.md) · **Русский** · ← [README](../README.ru.md)

```bash
python -m pip install -r src/requirements.txt          # точные версии с хешами
python -m pip install pytest httpx cryptography
python -m pytest -q
```

Пакеты Python закреплены в `src/requirements.txt` с хешами; чтобы обновить их, поменяйте диапазоны в `src/requirements.in` и выполните `bash scripts/lock-requirements.sh` (нужен `uv`), затем тесты на Python 3.9 и на самом новом.

Светлая тема выводится из тёмной скриптом: после правок `src/panel.css` или `src/md3.css` выполните `python3 scripts/light-theme.py` (тест проверяет, что сгенерированная часть `md3.css` актуальна). Браузерные тесты идут в Chromium; `AWG31_TEST_BROWSERS=chromium,firefox,webkit` добавляет Firefox и WebKit (нужен `python -m playwright install firefox webkit`).

Релизы собирает GitHub Actions: укажите номер в `VERSION`, затем отправьте тег `vX.Y.Z` или опубликуйте релиз с этим тегом на github.com, и workflow прогонит тесты, соберёт `awg31-console-vX.Y.Z.tar.gz` с файлом `.sha256` и опубликует релиз.

Сторонние компоненты и лицензии шрифтов перечислены в [THIRD_PARTY.md](../THIRD_PARTY.md).
