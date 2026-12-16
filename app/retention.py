"""Retention of the job history: how many days finished jobs are kept."""

HISTORY_RETENTION_DEFAULT = 180
HISTORY_RETENTION_MIN = 7
HISTORY_RETENTION_MAX = 3650
HISTORY_RETENTION_SETTING = "history_retention_days"


def parse_retention_days(value):
    """Returns the number of days from a form value; 0 means keep forever. Raises ValueError if invalid."""

    try:
        days = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError("Retention must be a whole number of days") from None
    if days != 0 and not HISTORY_RETENTION_MIN <= days <= HISTORY_RETENTION_MAX:
        raise ValueError(f"Retention must be between {HISTORY_RETENTION_MIN} and {HISTORY_RETENTION_MAX} days, "
                         "or 0 to keep jobs forever")
    return days


def stored_retention_days(value):
    """Returns the days from the stored setting, or the default if it is missing or invalid."""

    if value is None:
        return HISTORY_RETENTION_DEFAULT
    try:
        return parse_retention_days(value)
    except ValueError:
        return HISTORY_RETENTION_DEFAULT
