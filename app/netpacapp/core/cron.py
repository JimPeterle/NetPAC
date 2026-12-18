"""Weekdays of cron expressions: cron counts from Sunday (0 or 7), APScheduler from Monday (0)."""

import re

WEEKDAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")

WEEKDAY_PART_RE = re.compile(r"(?:(?P<all>\*)|(?P<first>[a-z]{3}|\d)(?:-(?P<last>[a-z]{3}|\d))?)(?:/(?P<step>\d+))?\Z")


def weekday_number(value):
    """Returns the cron number (0-7) of a weekday given as number or name."""

    number = int(value) if value.isdigit() else WEEKDAYS.index(value) if value in WEEKDAYS else None
    if number is None or number > 7:
        raise ValueError(f"invalid weekday '{value}' (0-7 or sun-sat, 0 and 7 are Sunday)")
    return number


def cron_weekdays(field):
    """Translates the weekday field of a cron expression into weekday names, which mean the same everywhere."""

    if field == "*":
        return field
    days = set()
    for part in field.lower().split(","):
        match = WEEKDAY_PART_RE.match(part)
        step = int(match["step"] or 1) if match else 0
        if step < 1:
            raise ValueError(f"invalid weekday '{part}'")
        if match["all"]:
            first, last = 0, 6
        else:
            first = weekday_number(match["first"])
            last = weekday_number(match["last"]) if match["last"] else 6 if match["step"] else first
            if last == 0 and first > 0:
                last = 7  # up to Sunday, e.g. sat-sun
        if last < first:
            raise ValueError(f"invalid weekday range '{part}'")
        days.update(day % 7 for day in range(first, last + 1, step))
    return ",".join(WEEKDAYS[day] for day in sorted(days))
