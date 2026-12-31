"""The JWT key must be configured, and stored secrets can have a key of their own.

Before: with no JWT key configured, each process generated one at import. The two gunicorn
workers held different keys, so a login from one failed on the other; every restart made a
new one, so every stored secret became undecryptable; and ``_decrypt`` then returned the
CIPHERTEXT as if it were the value. The at-rest key was also derived from the JWT key, so
leaking the one (C1 in the audit read it straight off disk) leaked both.

Now:
  * the app and the job worker refuse to start without a JWT key;
  * ``CONFIG_ENCRYPTION_KEY`` (optional) encrypts stored secrets; rows under the legacy
    JWT-derived key still read, and are re-encrypted under the new key at boot;
  * a value that IS ciphertext and will not decrypt reads as "" and is logged, never as
    the ciphertext. A plain-text legacy row still reads as itself.

Runs standalone:
    python tests/test_config_encryption_keys.py
"""
import base64
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

_TMPDIR = tempfile.mkdtemp(prefix="config-keys-test-")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{os.path.join(_TMPDIR, 'test.db')}")
os.environ.setdefault("JWT_SECRET_KEY", "config-keys-test-jwt")

from cryptography.fernet import InvalidToken  # noqa: E402

from web_dashboard.config import Settings, settings  # noqa: E402
from web_dashboard.database import (AppConfig, Base, NotificationEndpoint,  # noqa: E402
                                    SessionLocal, engine)
from web_dashboard.services import config_service as cs  # noqa: E402

Base.metadata.create_all(bind=engine)


class _Keys:
    """Set the two keys for one block, then put them back."""

    def __init__(self, jwt=None, enc=""):
        self.jwt, self.enc = jwt, enc

    def __enter__(self):
        self.saved = (settings.jwt_secret_key, settings.config_encryption_key)
        if self.jwt is not None:
            settings.jwt_secret_key = self.jwt
        settings.config_encryption_key = self.enc
        return self

    def __exit__(self, *exc):
        settings.jwt_secret_key, settings.config_encryption_key = self.saved


# ── the JWT key is required ───────────────────────────────────────────────────

def test_there_is_no_generated_default():
    saved = os.environ.pop("JWT_SECRET_KEY", None)
    try:
        assert Settings(_env_file=None).jwt_secret_key == ""
    finally:
        if saved is not None:
            os.environ["JWT_SECRET_KEY"] = saved


def test_a_server_process_refuses_to_start_without_one():
    with _Keys(jwt=""):
        try:
            settings.require_jwt_secret_key()
        except RuntimeError as exc:
            assert "JWT_SECRET_KEY" in str(exc) and "JWT_SECRET_KEY_FILE" in str(exc)
        else:
            raise AssertionError("started without a JWT key")
    settings.require_jwt_secret_key()  # configured: no error


def test_both_entry_points_check_before_touching_the_database():
    for rel, func in (("main.py", "async def lifespan("), ("jobs_worker.py", "def main(")):
        with open(os.path.join(_ROOT, "web_dashboard", rel), encoding="utf-8") as fh:
            body = fh.read().split(func, 1)[1]
        assert "require_jwt_secret_key()" in body, rel
        assert body.index("require_jwt_secret_key()") < body.index("init_db()"), rel


def test_the_encryption_key_loads_from_a_file():
    path = os.path.join(_TMPDIR, "enc_key")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("from-a-file\n")
    s = Settings(_env_file=None, jwt_secret_key="x", config_encryption_key_file=path)
    assert s.config_encryption_key == "from-a-file"


# ── decrypt never returns ciphertext ──────────────────────────────────────────

def test_plain_text_legacy_values_still_read_as_themselves():
    for plain in ("hunter2", "", "aws_sm://prod/db", "gAAAA-not-really"):
        assert cs._decrypt(plain) == plain


def test_ciphertext_under_another_key_reads_as_empty_not_as_ciphertext():
    with _Keys(jwt="the-old-key"):
        token = cs._encrypt("root-password")
    with _Keys(jwt="a-different-key"):
        assert cs._decrypt(token) == "", "ciphertext was handed back as the value"
        assert cs.decrypt_value(token) == ""


# ── the separate encryption key ───────────────────────────────────────────────

def test_without_the_new_key_nothing_changes():
    with _Keys(enc=""):
        token = cs._encrypt("v")
        assert cs._derive(settings.jwt_secret_key).decrypt(token.encode()) == b"v"


def test_with_the_new_key_new_values_are_under_it_and_old_ones_still_read():
    with _Keys(enc=""):
        old = cs._encrypt("written-before")
    with _Keys(enc="the-data-key"):
        assert cs._decrypt(old) == "written-before"
        new = cs._encrypt("written-after")
        assert cs._decrypt(new) == "written-after"
        try:
            cs._derive(settings.jwt_secret_key).decrypt(new.encode())
        except InvalidToken:
            pass
        else:
            raise AssertionError("a new value is still readable with the JWT-derived key")
        assert cs.decrypt_value_strict(new) == "written-after"


def test_boot_moves_long_lived_secrets_onto_the_new_key():
    db = SessionLocal()
    db.query(AppConfig).delete()
    db.query(NotificationEndpoint).delete()
    db.commit()
    with _Keys(enc=""):
        db.add(AppConfig(key="proxmox_password", value=cs._encrypt("pve-root")))
        db.add(AppConfig(key="plain_legacy", value="not-encrypted"))
        db.add(NotificationEndpoint(name="hook", url=cs.encrypt_value("https://hook/x"),
                                    secret=cs.encrypt_value("hmac-key")))
        db.commit()
        assert cs.reencrypt_stored_secrets(db) == 0, "no new key: nothing to move"

    with _Keys(enc="the-data-key"):
        assert cs.reencrypt_stored_secrets(db) == 3
        assert cs.reencrypt_stored_secrets(db) == 0, "a second boot has nothing left"
        legacy = cs._derive(settings.jwt_secret_key)
        row = db.query(AppConfig).filter(AppConfig.key == "proxmox_password").one()
        ep = db.query(NotificationEndpoint).one()
        for value in (row.value, ep.url, ep.secret):
            try:
                legacy.decrypt(value.encode())
            except InvalidToken:
                continue
            raise AssertionError("a moved value is still readable with the JWT-derived key")
        assert cs._decrypt(row.value) == "pve-root"
        assert cs.decrypt_value(ep.url) == "https://hook/x"
        plain = db.query(AppConfig).filter(AppConfig.key == "plain_legacy").one()
        assert plain.value == "not-encrypted", "a plain-text row is not touched"
    db.close()


# ── AES-256-GCM (v2) ──────────────────────────────────────────────────────────

class _Aes256:
    """The v2 format on for one block, over an otherwise empty app_config."""

    def __enter__(self):
        self.db = SessionLocal()
        self.db.query(AppConfig).delete()
        self.db.query(NotificationEndpoint).delete()
        self.db.commit()
        cs.invalidate()
        cs.set(cs.AES256_KEY, "1")
        return self.db

    def __exit__(self, *exc):
        self.db.rollback()
        self.db.query(AppConfig).delete()
        self.db.commit()
        self.db.close()
        cs.invalidate()


def _refused(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except InvalidToken:
        return True
    return False


def test_v2_round_trips_and_any_change_is_refused():
    with _Aes256():
        for plain in ("", "x", "p" * 31, "p" * 32, "p" * 33, "gAAAAA", "schlüssel", "k" * 9000):
            token = cs._encrypt(plain)
            assert cs._is_v2(token) and cs._looks_encrypted(token), plain
            assert cs._decrypt(token) == plain == cs.decrypt_value_strict(token)
        assert cs._encrypt("same") != cs._encrypt("same")
        assert len(cs._encrypt("a")) == len(cs._encrypt("a" * 31)), "the length shows"
        raw = base64.urlsafe_b64decode(cs._encrypt("secret"))
        for i in range(len(raw)):
            bad = base64.urlsafe_b64encode(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]).decode()
            assert _refused(cs.decrypt_value_strict, bad), f"byte {i} is not authenticated"


def test_a_release_that_knows_only_fernet_reads_v2_as_empty_not_as_the_secret():
    """The previous release's _decrypt: InvalidToken, then this shape check, decides between
    "" and handing the stored string to a caller as the password."""
    with _Aes256():
        for plain in ("", "x", "p" * 500):
            token = cs._encrypt(plain)
            assert _refused(cs._fernet().decrypt, token.encode())
            raw = base64.urlsafe_b64decode(token)
            assert token.startswith("gAAAAA") and len(token) >= 76
            assert len(raw) >= 57 and raw[0] == 0x80


def test_a_strict_read_honours_the_ttl():
    real = cs.time.time
    with _Aes256():
        token = cs._encrypt("handle")
        try:
            cs.time.time = lambda: real() + 100
            assert cs.decrypt_value_strict(token, ttl=200) == "handle"
            assert _refused(cs.decrypt_value_strict, token, ttl=50)
            cs.time.time = lambda: real() - 3600
            assert _refused(cs.decrypt_value_strict, token, ttl=200), "minted in the future"
        finally:
            cs.time.time = real


def test_v2_uses_the_separate_key_and_still_reads_the_jwt_derived_one():
    with _Aes256():
        with _Keys(enc=""):
            old = cs._encrypt("before")
        with _Keys(enc="the-data-key"):
            assert cs._decrypt(old) == "before"
            new = cs._encrypt("after")
        with _Keys(enc=""):
            assert cs._decrypt(new) == "", "readable without the data key"


def test_switching_moves_everything_both_ways():
    with _Aes256() as db:
        cs.set_aes256(db, False)
        cs.set("proxmox_password", "pve-root")
        db.add(NotificationEndpoint(name="hook", url=cs.encrypt_value("https://hook/x"),
                                    secret=cs.encrypt_value("hmac-key")))
        db.add(AppConfig(key="plain_legacy", value="not-encrypted"))
        db.commit()
        assert cs.encryption_status(db)["aes256"] == 0

        cs.set_aes256(db, True)
        status = cs.encryption_status(db)
        assert status["aes256_enabled"] and status["fernet"] == 0 and status["aes256"] == 4
        assert cs.reencrypt_stored_secrets(db) == 0, "a second run has nothing left"
        assert cs.get("proxmox_password") == "pve-root"

        cs.set_aes256(db, False)                      # before going back a release
        status = cs.encryption_status(db)
        assert status["aes256"] == 0 and status["fernet"] == 4
        legacy = cs._derive(settings.jwt_secret_key)
        row = db.query(AppConfig).filter(AppConfig.key == "proxmox_password").one()
        assert legacy.decrypt(row.value.encode()) == b"pve-root"
        db.expire_all()
        ep = db.query(NotificationEndpoint).one()
        assert cs.decrypt_value(ep.url) == "https://hook/x"
        assert db.query(AppConfig).filter(
            AppConfig.key == "plain_legacy").one().value == "not-encrypted"


def test_a_value_saved_during_the_move_is_kept():
    """The move reads everything, then writes. A password changed in between must win."""
    with _Aes256() as db:
        cs.set_aes256(db, False)
        cs.set("proxmox_password", "old")
        real, done = cs._open, []

        def open_then_someone_saves(token, ttl=None):
            plain = real(token, ttl)
            if plain == "old" and not done:
                done.append(1)
                cs.set("proxmox_password", "new")
            return plain
        cs._open = open_then_someone_saves
        try:
            cs.set_aes256(db, True)
        finally:
            cs._open = real
        assert done and cs.get_fresh("proxmox_password") == "new"


def test_an_unreadable_value_is_counted_and_left_alone():
    with _Aes256() as db:
        with _Keys(jwt="lost"):
            token = cs._seal_v2("gone")
        db.add(AppConfig(key="orphan", value=token))
        db.commit()
        assert cs.encryption_status(db)["unreadable"] == 1
        cs.reencrypt_stored_secrets(db)
        db.expire_all()
        assert db.query(AppConfig).filter(AppConfig.key == "orphan").one().value == token


def test_only_an_empty_install_starts_on_v2():
    from web_dashboard.database import User
    with _Aes256() as db:
        db.query(AppConfig).delete()
        db.commit()
        cs.invalidate()
        assert db.query(User).count() == 0
        cs.start_new_install_post_quantum(db)
        assert cs.aes256_enabled()
        db.query(AppConfig).delete()
        db.commit()
        cs.invalidate()
        cs.set("setup_complete", "1")                 # an install that predates the setting
        cs.start_new_install_post_quantum(db)
        assert not cs.aes256_enabled(), "an existing install was switched without being asked"


def test_the_setting_does_not_travel_to_another_instance():
    from web_dashboard.scripts.config_migrate import classify
    assert cs.AES256_KEY in classify._INSTANCE_LOCAL


def test_every_encrypted_column_is_moved_or_named_as_short_lived():
    """A column that is neither would be left behind by a key or format change."""
    from web_dashboard import database
    moved = {f"{m}.{c}" for m, c in cs._REENCRYPT_COLUMNS}
    enc = {f"{mapper.class_.__name__}.{col.key}" for mapper in Base.registry.mappers
           for col in mapper.columns if col.key.endswith("_enc")}
    short = {n for n in enc if n.split(".")[1] in ("stdin_enc", "stdout_enc", "stderr_enc")}
    assert enc - short <= moved, sorted(enc - short - moved)
    assert all(hasattr(database, m.split(".")[0]) for m in moved)


def test_the_encryption_routes_need_an_administrator():
    from fastapi import FastAPI, HTTPException
    from fastapi.testclient import TestClient
    from web_dashboard.api import auth, secrets as secrets_api
    app = FastAPI()
    app.include_router(secrets_api.router)
    client = TestClient(app)
    saved = auth.admin_username_from_request

    def refuse(_request):
        raise HTTPException(status_code=403, detail="no")
    with _Aes256() as db:
        try:
            auth.admin_username_from_request = refuse
            assert client.get("/api/secrets/encryption").status_code == 403
            assert client.post("/api/secrets/encryption",
                               json={"aes256": False}).status_code == 403
            assert cs.aes256_enabled()
            auth.admin_username_from_request = lambda _request: "root"
            off = client.post("/api/secrets/encryption", json={"aes256": False}).json()
            assert off["aes256_enabled"] is False and off["aes256"] == 0, off
            on = client.post("/api/secrets/encryption", json={"aes256": True}).json()
            assert on["moved"] >= 1 and on["fernet"] == 0, on
            assert client.get("/api/secrets/encryption").json()["aes256_enabled"] is True
            from web_dashboard.database import AuditLog
            assert db.query(AuditLog).filter(
                AuditLog.action == "stored_secret_encryption_changed").count() == 2
        finally:
            auth.admin_username_from_request = saved


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            import traceback
            traceback.print_exc()
            print(f"FAIL {fn.__name__}: {exc}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
