"""Shared pytest configuration ensuring isolated databases and MonitorStore per test."""

import os
import sys
import tempfile
import uuid
from pathlib import Path
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_TMP_DIR = Path(tempfile.mkdtemp(prefix="btl_pytest_"))
os.environ["BTL_DATABASE_URL"] = f"sqlite:///{(_TMP_DIR / 'shared_test.db').as_posix()}"
os.environ["BTL_MONITOR_DB"] = str(_TMP_DIR / "monitor_init.db")


@pytest.fixture(autouse=True)
def isolated_db_and_monitor():
    """Reset SQL tables and isolate MonitorStore before every test function."""
    from app import main as app_main
    from app.models import Base
    from monitor import MonitorStore

    Base.metadata.drop_all(bind=app_main.engine)
    Base.metadata.create_all(bind=app_main.engine)
    mon_path = _TMP_DIR / f"monitor_{uuid.uuid4().hex[:8]}.db"
    app_main.monitor_store = MonitorStore(str(mon_path))
    yield
    app_main.engine.dispose()
