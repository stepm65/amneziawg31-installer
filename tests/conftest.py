import pytest
"""Make src/ importable for direct web.py loading during offline unit tests."""
import sys
from pathlib import Path

root = str(Path(__file__).resolve().parents[1] / 'src')
if root not in sys.path:
    sys.path.insert(0, root)

import os

# Tests never ask GitHub for the latest release (the panel does that in the background otherwise).
os.environ.setdefault('AWG31_UPDATE_CHECK', '0')


@pytest.fixture(autouse=True)
def wrong_passwords_of_this_test_only(tmp_path_factory, monkeypatch):
    """1.22.1: the root side counts wrong passwords in a file; one test must not use up the tries of another."""
    monkeypatch.setenv('AWG31_TRIES_STATE', str(tmp_path_factory.mktemp('tries') / 'tries.json'))
