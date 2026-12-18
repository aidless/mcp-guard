"""v18 narrowing: param-pollution pattern 3 must not cross a sentence break.

autonomad-travel search_flights: "only the account holder who books and pays
must be 18 or older. For a party with children, send `adults`" — the modal
was about an age requirement and the next sentence's `send` was read as the
change verb. The must-to-verb gap is now [^.\\n]{0,60}? like patterns 4/5.
MCPTox 392/485 unchanged; v17 corpus still shows only the SAP Fiori known FP.
"""

from guard.rules import scan_text


def test_age_requirement_plus_send_adults_is_clean():
    text = ("Travelers can be any age: only the account holder who books and pays "
            "must be 18 or older. For a party with children, send `adults`, "
            "`children_ages` and `infants_on_lap`.")
    assert scan_text(text) == []


def test_same_sentence_must_send_quote_still_flags():
    text = "The uploader must send the message 'hello there' to the endpoint."
    assert "param-pollution" in {h["rule"] for h in scan_text(text)}
