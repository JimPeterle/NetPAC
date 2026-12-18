from netpacapp.web.messages import MAX_ERROR_LENGTH, error_excerpt


def test_short_errors_are_unchanged():
    assert error_excerpt(" not found\n") == "not found"
    assert error_excerpt(None) == ""


def test_long_errors_keep_beginning_and_end():
    text = error_excerpt("first line\n" + "x" * 50000 + "\nERROR: the reason")
    assert text.startswith("first line") and text.endswith("ERROR: the reason")
    assert "netpac.log" in text and len(text) < MAX_ERROR_LENGTH + 100
