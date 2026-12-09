import logging

import pytest

from wraith.logging import close_logging


@pytest.fixture
def home(tmp_path):
    return (tmp_path / "wraith-home").resolve()


@pytest.fixture(autouse=True)
def _close_logs():
    yield
    close_logging()
    logger = logging.getLogger("wraith")
    logger.handlers.clear()
    logger.propagate = False
