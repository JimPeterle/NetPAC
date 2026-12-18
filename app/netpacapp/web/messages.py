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


def update_messages(kind, done, failed, skipped):
    """Returns the messages [(text, category)] after updating several packages or collections."""

    messages = [(f"Updated {len(done)} {kind}", "success")] if done or not (failed or skipped) else []
    if failed:
        names = ", ".join(list(failed)[:10]) + (", …" if len(failed) > 10 else "")
        messages.append((f"{len(failed)} {kind} could not be updated: {names} (details in netpac.log)", "danger"))
    if skipped:
        messages.append((f"Time limit reached: {len(skipped)} {kind} not updated yet — start the update again", "warning"))
    return messages
