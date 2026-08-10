import os
import sys
import tempfile

import pytest

# scanner.py imports `from db import (...)` as a bare top-level module, which
# only resolves because the Docker CMD runs it as `python app/scanner.py`
# (adding scanner/app/ to sys.path[0]). Replicate that here for tests.
_APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
sys.path.insert(0, _APP_DIR)

# scanner.py raises/creates a real DB at import time using these env vars,
# so they must be set before it's ever imported.
_tmp_db_fd, _tmp_db_path = tempfile.mkstemp(suffix=".db")
os.close(_tmp_db_fd)
os.environ.setdefault("NETWORK_SEGMENT", "10.0.0.0/24")
os.environ.setdefault("DB_PATH", _tmp_db_path)
os.environ.setdefault("XMLS_PATH", tempfile.gettempdir())

import scanner  # noqa: E402


@pytest.fixture(autouse=True)
def app_context():
    """Push an app context and start each test with empty tables."""
    ctx = scanner.app.app_context()
    ctx.push()
    for table in reversed(scanner.db.metadata.sorted_tables):
        scanner.db.session.execute(table.delete())
    scanner.db.session.commit()
    yield
    scanner.db.session.remove()
    ctx.pop()


@pytest.fixture
def fixture_path():
    def _fixture_path(name):
        return os.path.join(os.path.dirname(__file__), "fixtures", name)

    return _fixture_path
