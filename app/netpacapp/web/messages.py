"""Messages shown on the next page (flash)."""

MAX_ERROR_LENGTH = 1000


def error_excerpt(text):
    """Shortens the error output of a program for a message; beginning and end usually name the problem.

    Messages are kept in the session cookie. Browsers drop cookies over 4 KB, and the message with them.
    """

    text = (text or "").strip()
    if len(text) <= MAX_ERROR_LENGTH:
        return text
    half = MAX_ERROR_LENGTH // 2
    return f"{text[:half]}\n… (complete text in netpac.log) …\n{text[-half:]}"
