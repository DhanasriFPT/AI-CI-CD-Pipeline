from cicd_agent.secret_patterns import mask, scan_text


def test_detects_known_token_shapes():
    text = "\n".join([
        "key: AKIAIOSFODNN7EXAMPLE",
        "token: ghp_" + "a1B2" * 9,
        "-----BEGIN RSA PRIVATE KEY-----",
        "url: postgresql://user:S3cretPassw0rd@db:5432/app",
        "SLACK=xoxb-123456789012-abcdefghij",
    ])
    rules = {h.rule for h in scan_text(text)}
    assert {"aws-access-key-id", "github-token", "private-key", "db-url-with-password", "slack-token"} <= rules


def test_references_and_placeholders_are_not_secrets():
    text = "\n".join([
        "password: ${{ secrets.DB_PASSWORD }}",
        "API_KEY=${API_KEY}",
        "TOKEN: <REPLACE_ME>",
        "client_secret: changeme",
        "url: postgresql://user:${DB_PASSWORD}@db/app",
    ])
    assert scan_text(text) == []


def test_generic_high_entropy_assignment():
    assert scan_text("DB_PASSWORD = 'k8Jd9!xQ2mZp4Lw7'")[0].rule == "generic-secret-assignment"


def test_mask_never_reveals_full_value():
    m = mask("AKIAIOSFODNN7EXAMPLE")
    assert m.startswith("AKIA") and "IOSFODNN7EXAMPLE" not in m
    assert mask("short") == "*****"
