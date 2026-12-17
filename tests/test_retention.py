import pytest

from netpacapp.services.retention import (HISTORY_RETENTION_DEFAULT, HISTORY_RETENTION_MAX, HISTORY_RETENTION_MIN,
                       parse_retention_days, stored_retention_days)


@pytest.mark.parametrize("value, days", [
    ("0", 0), (str(HISTORY_RETENTION_MIN), HISTORY_RETENTION_MIN), ("180", 180), (" 90 ", 90),
    (str(HISTORY_RETENTION_MAX), HISTORY_RETENTION_MAX), (30, 30),
])
def test_valid_days(value, days):
    assert parse_retention_days(value) == days


@pytest.mark.parametrize("value", [
    "", "abc", "1.5", "-1", None, str(HISTORY_RETENTION_MIN - 1), str(HISTORY_RETENTION_MAX + 1),
])
def test_invalid_days(value):
    with pytest.raises(ValueError):
        parse_retention_days(value)


def test_stored_value_falls_back_to_default():
    assert stored_retention_days(None) == HISTORY_RETENTION_DEFAULT
    assert stored_retention_days("garbage") == HISTORY_RETENTION_DEFAULT
    assert stored_retention_days("1") == HISTORY_RETENTION_DEFAULT
    assert stored_retention_days("0") == 0
    assert stored_retention_days("30") == 30
