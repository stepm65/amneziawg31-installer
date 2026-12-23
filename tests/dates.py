"""The date a page or the bot shows (1.22): the tests stay true after New Year, when a past year appears in it."""
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from panelkit import nice_moment  # noqa: E402


def seen(text, lang='ru'):
    form = 'd' if len(text) == 10 else 'dt' if len(text) == 16 else 'dts'
    return nice_moment(datetime.fromisoformat(text).replace(tzinfo=timezone.utc), lang, form)
