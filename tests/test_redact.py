from wraith.redact import looks_like_secret, redact


def test_redacts_common_secret_shapes():
    bearer = "Authorization: Bearer abcdefghijklmnop"
    assert "abcdefghijklmnop" not in redact(bearer)
    assert "Bearer [REDACTED]" in redact(bearer)

    assigned = "password=hunter2 token: abcdefghijk"
    scrubbed = redact(assigned)
    assert "hunter2" not in scrubbed
    assert "abcdefghijk" not in scrubbed

    prefixed = "ghp_" + "a" * 20
    assert prefixed not in redact(f"saw {prefixed} in a note")
    assert looks_like_secret(prefixed)

    pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "ABCDEFGHIJKLMNOP\n"
        "-----END PRIVATE KEY-----"
    )
    assert redact(pem) == "[REDACTED PRIVATE KEY]"


def test_log_rotates_when_the_file_passes_the_cap(tmp_path):
    import logging

    from wraith.logging import PrivateRotatingFileHandler, RedactingFormatter

    path = tmp_path / "wraith.log"
    handler = PrivateRotatingFileHandler(
        path, maxBytes=400, backupCount=2, encoding="utf-8"
    )
    handler.setFormatter(RedactingFormatter("%(message)s"))
    logger = logging.getLogger("wraith-rotate-test")
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)
    try:
        for index in range(40):
            logger.info("line %s %s", index, "x" * 50)
    finally:
        handler.close()
        logger.removeHandler(handler)
    assert path.is_file()
    assert (tmp_path / "wraith.log.1").is_file()
    assert path.stat().st_size < 4000


def test_leaves_ordinary_text_alone():
    text = "module self_check requires self:read and the audit head is abc123"
    assert redact(text) == text
    assert looks_like_secret(text) is False
