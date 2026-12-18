import pytest

from netpacapp.core.usernames import match_radius_name

ACCOUNTS = {"admin": "local", "jan": "radius", "olga@example.com": "radius", "DOM\\paul": "radius"}


@pytest.mark.parametrize("username, expected", [
    ("jan", ("jan", None)),
    ("JAN", ("jan", None)),
    ("j\u00e1n", ("jan", None)),
    ("ja\u200bn", ("jan", None)),
    ("Admin", ("admin", None)),
    ("Olga@Example.com", ("olga@example.com", None)),
    ("anna", ("anna", None)),
    # only the domain differs: no second account
    ("jan@example.com", ("jan@example.com", "jan")),
    ("EXAMPLE\\JAN", ("EXAMPLE\\JAN", "jan")),
    ("olga", ("olga", "olga@example.com")),
    ("paul@example.com", ("paul@example.com", "DOM\\paul")),
    # a local account has its own password and doesn't count here
    ("admin@example.com", ("admin@example.com", None)),
])
def test_other_spellings_are_the_same_account(username, expected):
    assert match_radius_name(username, ACCOUNTS) == expected


def test_exact_name_wins():
    assert match_radius_name("JAN", {"jan": "radius", "JAN": "radius"}) == ("JAN", None)
