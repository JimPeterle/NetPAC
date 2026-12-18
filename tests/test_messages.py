from netpacapp.web.messages import MAX_ERROR_LENGTH, error_excerpt, update_messages


def test_short_errors_are_unchanged():
    assert error_excerpt(" not found\n") == "not found"
    assert error_excerpt(None) == ""


def test_long_errors_keep_beginning_and_end():
    text = error_excerpt("first line\n" + "x" * 50000 + "\nERROR: the reason")
    assert text.startswith("first line") and text.endswith("ERROR: the reason")
    assert "netpac.log" in text and len(text) < MAX_ERROR_LENGTH + 100


def test_update_messages():
    assert update_messages("packages", [], {}, []) == [("Updated 0 packages", "success")]
    messages = update_messages("packages", ["a"], {"b": "error"}, ["c", "d"])
    assert [category for _, category in messages] == ["success", "danger", "warning"]
    assert "b" in messages[1][0] and "2 packages" in messages[2][0]
