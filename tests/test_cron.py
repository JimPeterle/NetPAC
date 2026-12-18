import pytest

from netpacapp.core.cron import cron_weekdays


@pytest.mark.parametrize("field, days", [
    ("*", "*"),
    ("0", "sun"), ("1", "mon"), ("6", "sat"), ("7", "sun"),
    ("1-5", "mon,tue,wed,thu,fri"),
    ("0,6", "sun,sat"),
    ("5-7", "sun,fri,sat"),
    ("0-6", "sun,mon,tue,wed,thu,fri,sat"),
    ("*/2", "sun,tue,thu,sat"),
    ("1-5/2", "mon,wed,fri"),
    ("2/2", "tue,thu,sat"),
    ("sun", "sun"), ("MON-Fri", "mon,tue,wed,thu,fri"), ("sat-sun", "sun,sat"), ("mon,3", "mon,wed"),
])
def test_weekdays_mean_the_same_as_in_cron(field, days):
    assert cron_weekdays(field) == days


@pytest.mark.parametrize("field", ["8", "", "1,", "5-1", "monday", "*/0", "1-", "-1", "a b", "10"])
def test_invalid_weekdays(field):
    with pytest.raises(ValueError):
        cron_weekdays(field)
