# SPDX-License-Identifier: Apache-2.0
"""Tests for unlocking.py and service-secrets.py's use of it (docker compose faked)."""

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unlocking as ul  # noqa: E402

from cryptography.hazmat.primitives import serialization as s  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "service_secrets", os.path.join(os.path.dirname(os.path.abspath(__file__)), "service-secrets.py"))
ss = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ss)


class FakeCompose:
    """Records docker compose calls; answers as a running proxy would."""

    def __init__(self, running=("credentials-proxy",)):
        self.calls, self.running = [], running

    def __call__(self, args, value=None):
        self.calls.append((args, value))
        if args[0] == "ps":
            return 0, "abc\n" if args[-1] in self.running else "", ""
        if "push" in args:
            return 0, ("tls: ready\n" if args[args.index("push") + 1] == ul.CERT_SLOT
                       else "pushed slot '%s'\n" % args[args.index("push") + 1]), ""
        if "python3" in args:
            assert "security-proxy-token" in value and "gate-token" not in " ".join(args)
            return 0, "43fd71705f29a075ffff\n", ""
        return 1, "", "unexpected"


REAL_TRUSTED = ul.trusted_key_ids


class UnlockingTest(unittest.TestCase):
    def setUp(self):
        self.real, self.fake = ul._compose, FakeCompose()
        ul._compose = self.fake
        self.tmp = tempfile.TemporaryDirectory()
        self.admin = mock.patch.object(ul, "ADMIN_KEY", os.path.join(self.tmp.name, "no-admin-key"))
        self.admin.start()                  # never the checkout's own
        self.trusted = mock.patch.object(ul, "trusted_key_ids", lambda: None)
        self.trusted.start()                # nor its bits' keys

    def tearDown(self):
        self.trusted.stop()
        self.admin.stop()
        ul._compose = self.real
        self.tmp.cleanup()

    def key(self, passphrase=b"test-pass"):
        key = Ed25519PrivateKey.generate()
        path = os.path.join(self.tmp.name, "k.enc.pem")
        with open(path, "wb") as f:
            f.write(key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                      s.BestAvailableEncryption(passphrase)))
        return path, key

    def test_unlock_signer(self):
        path, key = self.key()
        said, keyid = ul.unlock_signer(b"test-pass", path, os.path.join(self.tmp.name, "none"))
        self.assertEqual((said, keyid), ("pushed slot 'bits-sign-key'\n", "43fd71705f29a075ffff"))
        args, value = self.fake.calls[0]
        self.assertEqual(args, ["exec", "-T", "security-proxy", "security-proxy", "push", "bits-sign-key",
                                "--socket", ul.INGEST])
        import base64
        raw = key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
        self.assertEqual(value, base64.b64encode(raw).decode())

    def test_the_signing_key_is_one_bits_trusts(self):
        # U6: checked before it is pushed, with bits' own key id (trust.key_id).
        import hashlib
        path, key = self.key()
        kid = hashlib.sha256(key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).hexdigest()[:16]
        keys = os.path.join(self.tmp.name, "bits", "keys")
        os.makedirs(os.path.join(keys, "restricted"))
        with open(os.path.join(keys, "public-key.pem"), "wb") as f:        # another key
            f.write(Ed25519PrivateKey.generate().public_key().public_bytes(
                s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
        with open(os.path.join(keys, "key-policy.json"), "w") as f:
            f.write("{}")
        os.mkfifo(os.path.join(keys, "fifo.pem"))                          # never opened
        none = os.path.join(self.tmp.name, "none")
        env = {}
        with mock.patch.object(ul, "DIR", self.tmp.name), mock.patch.object(ul, "_env_file", lambda: env), \
                mock.patch.object(ul, "trusted_key_ids", REAL_TRUSTED):
            with self.assertRaisesRegex(ul.UnlockError, "%s is not one bits trusts" % kid):
                ul.unlock_signer(b"test-pass", path, none)
            self.assertEqual(self.fake.calls, [])                          # nothing pushed
            ul.unlock_signer(b"test-pass", path, none, expected=kid)       # the key bits does not ship
            env["BITS_SIGNING_KEY_ID16"] = kid.upper() + "  # a testbed's"   # as written by hand
            ul.unlock_signer(b"test-pass", path, none)
            with self.assertRaisesRegex(ul.UnlockError, "not the expected"):
                ul.unlock_signer(b"test-pass", path, none, expected="0" * 16)
            with open(os.path.join(keys, "public-key.pem"), "wb") as f:    # now bits ships it
                f.write(key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
            del env["BITS_SIGNING_KEY_ID16"]
            self.assertEqual(ul.trusted_key_ids(), {kid})
            ul.unlock_signer(b"test-pass", path, none)

    def test_keys_in_boxes_and_rewrap(self):
        # U1: a passphrase PEM is PBKDF2 with 2048 rounds; the keys go in scrypt boxes.
        import base64
        path, key = self.key()                                           # an old-style PEM
        store = os.path.join(self.tmp.name, "store.enc.pem")
        ul.store_token_key(b"test-pass", store, path)
        self.assertEqual({k: v for k, v in json.load(open(store)).items() if k in ul.BOX}, ul.BOX)
        secrets = os.path.join(self.tmp.name, "service-secrets.enc")
        ul.save_service_secrets(b"test-pass", {"gitlab-read": "glpat-r"}, secrets)
        keys = (path, store, os.path.join(self.tmp.name, "absent.enc.pem"))
        before = {p: open(p).read() for p in (path, store, secrets)}
        for bad in ((b"wrong-pass", None), (b"test-pass", b"too-short")):
            with self.assertRaises(ul.UnlockError):
                ul.rewrap(*bad, keys=keys, secrets_path=secrets)
        self.assertEqual({p: open(p).read() for p in before}, before)   # nothing written
        new = b"a-new-passphrase-of-25-ch"
        held = []
        real_lock = ul.service_secrets_lock

        @contextlib.contextmanager
        def watched(p):
            with real_lock(p):
                held.append(p)
                yield
                held.remove(p)
        with mock.patch.object(ul, "service_secrets_lock", watched), \
                mock.patch.object(ul, "_replace_secret", lambda p, box, real=ul._replace_secret: (
                    self.assertEqual(held, [secrets]), real(p, box))[1]):
            self.assertEqual(ul.rewrap(b"test-pass", new, keys, secrets), [path, store, secrets])
        raw = key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
        self.assertEqual(base64.b64decode(ul.decrypt_signing_seed(path, new)), raw)
        self.assertTrue(open(path).read().startswith("{"))
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        self.assertEqual(ul.load_service_secrets(new, secrets), {"gitlab-read": "glpat-r"})
        with self.assertRaises(ul.WrongPassphrase):
            ul.decrypt_signing_seed(store, b"test-pass")
        # one stopped half-way (a write failed): the same command finishes it
        newer = b"another-passphrase-of-25c"
        ul._replace_secret(store, ul.seal(newer, base64.b64decode(ul.decrypt_signing_seed(store, new)), ul.SEED))
        with self.assertRaises(ul.WrongPassphrase):                     # mixed, and no new one given
            ul.rewrap(new, None, keys, secrets)
        self.assertEqual(len(ul.rewrap(new, newer, keys, secrets)), 3)
        self.assertEqual(len(ul.decrypt_signing_seed(path, newer)), 44)
        self.assertEqual(ul.load_service_secrets(newer, secrets), {"gitlab-read": "glpat-r"})

    def test_the_store_tokens_key(self):
        import base64
        path, _ = self.key()
        store = os.path.join(self.tmp.name, "store.enc.pem")
        with self.assertRaises(ul.WrongPassphrase):                       # not the signing key's
            ul.store_token_key(b"other-pass", store, path)
        self.assertFalse(os.path.exists(store))
        pub = ul.store_token_key(b"test-pass", store, path)
        self.assertEqual(oct(os.stat(store).st_mode & 0o777), "0o600")
        self.assertEqual(ul.store_token_key(b"test-pass", store, path), pub)   # made once
        seed = base64.b64decode(ul.decrypt_signing_seed(store, b"test-pass"))
        raw = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            s.Encoding.Raw, s.PublicFormat.Raw)
        self.assertEqual(base64.urlsafe_b64decode(pub + "="), raw)
        said, _ = ul.unlock_signer(b"test-pass", path, store)           # its proxy is not running
        self.assertIn("bits-store-token-key not pushed: store-token-signer is not running", said)
        self.assertEqual([a[a.index("push") + 1] for a, _ in self.fake.calls if "push" in a],
                         ["bits-sign-key"])
        real_push = ul.push

        def refusing(slot, value, service):                             # a failed push only reports
            if service == "store-token-signer":
                raise ul.UnlockError("refused")
            return real_push(slot, value, service)
        with mock.patch.object(ul, "push", refusing):
            self.fake.running = ("store-token-signer",)
            said, _ = ul.unlock_signer(b"test-pass", path, store)
        self.assertIn("bits-store-token-key not pushed: refused", said)
        self.fake.running, self.fake.calls[:] = ("store-token-signer",), []
        ul.unlock_signer(b"test-pass", path, store)                     # into its own proxy
        pushed = {a[a.index("push") + 1]: (a[2], v) for a, v in self.fake.calls if "push" in a}
        self.assertEqual(pushed, {"bits-sign-key": ("security-proxy", mock.ANY),
                                  "bits-store-token-key": ("store-token-signer",
                                                           base64.b64encode(seed).decode())})
        with open(store, "wb") as f:                                    # one it cannot decrypt
            f.write(b"damaged")
        self.fake.calls.clear()
        with self.assertRaises(ul.UnlockError):
            ul.unlock_signer(b"test-pass", path, store)
        self.assertEqual(self.fake.calls, [])                           # nothing pushed
        self.assertEqual([f for f in os.listdir(self.tmp.name) if f.startswith("tmp")], [])

    def test_the_build_tokens_key_goes_in_beside_it(self):
        path, _ = self.key()
        store, build = (os.path.join(self.tmp.name, n) for n in ("store.enc.pem", "build.enc.pem"))
        pubs = {ul.store_token_key(b"test-pass", store, path), ul.store_token_key(b"test-pass", build, path)}
        self.assertEqual(len(pubs), 2)                                  # two keys
        self.fake.running = ("store-token-signer",)
        ul.unlock_signer(b"test-pass", path, store, build)
        pushed = {a[a.index("push") + 1]: a[2] for a, _ in self.fake.calls if "push" in a}
        self.assertEqual(pushed, {"bits-sign-key": "security-proxy",
                                  "bits-store-token-key": "store-token-signer",
                                  "bits-store-build-token-key": "store-token-signer"})
        self.fake.calls.clear()
        ul.unlock_signer(b"test-pass", path, store, os.path.join(self.tmp.name, "none"))
        self.assertNotIn("bits-store-build-token-key",
                         [a[a.index("push") + 1] for a, _ in self.fake.calls if "push" in a])

    def test_the_admin_tokens_key(self):
        path, _ = self.key()
        admin = os.path.join(self.tmp.name, "admin.enc.pem")
        pub = ul.store_token_key(b"test-pass", admin, path)
        self.fake.running = ("store-token-signer",)
        none = os.path.join(self.tmp.name, "none")
        ul.unlock_signer(b"test-pass", path, none, none, none, admin)
        pushed = {a[a.index("push") + 1]: a[2] for a, _ in self.fake.calls if "push" in a}
        self.assertEqual(pushed, {"bits-sign-key": "security-proxy",
                                  "bits-store-admin-token-key": "store-token-signer"})
        out = io.StringIO()
        def made(_, p):
            self.assertEqual(p, ul.ADMIN_KEY)                           # its own key, no other
            return pub
        with mock.patch.object(ul, "store_token_key", made), \
             mock.patch.object(ul, "_env_file", lambda: {}), \
             mock.patch.object(ul.getpass, "getpass", lambda *a: "test-pass"), \
             contextlib.redirect_stdout(out):
            ul.main(["store-admin-token-key"])
        self.assertIn('"admin-1": {"x": "%s", "signer": "admin"}' % pub, out.getvalue())
        for cmd, env, want in (("store-token-key", {"BITS_STORE_TOKEN_KID": "console-2"}, '"console-2": {"x": "P", "signer": "user"}'),
                               ("store-build-token-key", {}, '"builds-1": {"x": "P", "signer": "build"}')):
            out = io.StringIO()
            with mock.patch.object(ul, "store_token_key", lambda *a: "P"), \
                 mock.patch.object(ul, "_env_file", lambda: env), \
                 mock.patch.object(ul.getpass, "getpass", lambda *a: "test-pass"), \
                 contextlib.redirect_stdout(out):
                ul.main([cmd])
            self.assertIn(want, out.getvalue())

    def test_the_restricted_builds_key(self):
        import base64
        import hashlib
        path, _ = self.key()
        restricted = os.path.join(self.tmp.name, "restricted.enc.pem")
        pub = ul.store_token_key(b"test-pass", restricted, path)
        self.fake.running = ("store-token-signer",)
        none = os.path.join(self.tmp.name, "none")
        ul.unlock_signer(b"test-pass", path, none, none, restricted)
        pushed = {a[a.index("push") + 1]: a[2] for a, _ in self.fake.calls if "push" in a}
        self.assertEqual(pushed, {"bits-sign-key": "security-proxy",
                                  "bits-restricted-sign-key": "store-token-signer"})
        pem, kid = ul.restricted_pem(pub)
        raw = s.load_pem_public_key(pem.encode()).public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
        self.assertEqual(raw, base64.urlsafe_b64decode(pub + "="))
        self.assertEqual(kid, hashlib.sha256(raw).hexdigest()[:16])     # bits' key_id
        out = io.StringIO()
        def made(_, path):
            self.assertEqual(path, ul.RESTRICTED_KEY)                     # its own key, no other
            return pub
        with mock.patch.object(ul, "store_token_key", made), \
             mock.patch.object(ul.getpass, "getpass", lambda *a: "test-pass"), \
             contextlib.redirect_stdout(out):
            ul.main(["restricted-sign-key"])
        self.assertIn(pem, out.getvalue())
        self.assertIn("keys/restricted/", out.getvalue())
        self.assertIn("key id %s" % kid, out.getvalue())
        # bits' key_id of a fixed key (RFC 8032's test 1 public key)
        fixed = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        self.assertEqual(ul.restricted_pem(fixed)[1], "21fe31dfa154a261")

    def test_wrong_passphrase_pushes_nothing(self):
        path, _ = self.key()
        with self.assertRaises(ul.UnlockError) as e:
            ul.unlock_signer(b"wrong", path)
        self.assertEqual(str(e.exception), "wrong passphrase for %s" % path)
        self.assertEqual(self.fake.calls, [])

    def test_service_secrets_round_trip_and_push(self):
        ss.FILE = os.path.join(self.tmp.name, "service-secrets.enc")
        ss.save(b"secret-pass", {"gitlab-read": "glpat-r", "s3-access-b": "AK", "gitlab-mirror": "glpat-m"})
        secrets = ul.load_service_secrets(b"secret-pass", ss.FILE)
        self.assertEqual(oct(os.stat(ss.FILE).st_mode & 0o777), "0o600")
        self.assertEqual([f for f in os.listdir(self.tmp.name) if f.startswith(".service-secrets.")], [])
        with self.assertRaises(ul.UnlockError):
            ul.load_service_secrets(b"wrong-pass", ss.FILE)
        self.fake.running = ("credentials-proxy", "store-writer")
        where = ul.push_service_secrets(secrets)
        self.assertEqual(where, {"credentials-proxy": ["gitlab-read"],
                                 "store-writer": ["gitlab-mirror", "s3-access-b"]})
        pushes = [a[a.index("push") + 1] for a, _ in self.fake.calls if "push" in a]
        self.assertEqual(pushes[:2], [ul.CERT_SLOT, ul.CERT_SLOT])  # certificates first

    def test_service_secrets_lock(self):
        import fcntl
        path = os.path.join(self.tmp.name, "service-secrets.enc")
        with ul.service_secrets_lock(path):
            fd = os.open(self.tmp.name, os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)            # held
            finally:
                os.close(fd)
        fd = os.open(self.tmp.name, os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)                         # released
        os.close(fd)

    def test_github_read_is_pushed_as_a_header(self):
        self.fake.running = ("credentials-proxy",)
        ul.push_service_secrets({"github-read": "ghp_x", "gitlab-read": "glpat-r"})
        pushed = {a[a.index("push") + 1]: i for a, i in self.fake.calls if "push" in a}
        self.assertEqual(pushed["github-read"], "Bearer ghp_x")
        self.assertEqual(pushed["gitlab-read"], "glpat-r")
        ul.push_service_secrets({"github-read": "Bearer ghp_x"})               # stored with it: once
        pushed = [i for a, i in self.fake.calls if "push" in a and a[a.index("push") + 1] == "github-read"]
        self.assertEqual(pushed[-1], "Bearer ghp_x")

    def test_push_if_running_skips_a_stopped_proxy(self):
        self.fake.running = ()
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["service-secrets.py", "push", "--if-running"]), \
                mock.patch.object(ss, "passphrase", lambda new=False: self.fail("asked for the passphrase")), \
                contextlib.redirect_stdout(out):
            ss.main()
        self.assertIn("not pushed: credentials-proxy is not running", out.getvalue())
        self.assertFalse([a for a, _ in self.fake.calls if "push" in a])
        self.fake.running = ("credentials-proxy",)                             # running: it goes on
        with mock.patch.object(sys, "argv", ["service-secrets.py", "push", "--if-running"]), \
                mock.patch.object(ss, "passphrase", mock.Mock(side_effect=KeyboardInterrupt)) as asked:
            with self.assertRaises(KeyboardInterrupt):
                ss.main()
        asked.assert_called_once()

    def test_writer_configured_but_down(self):
        real = ul._writer_configured
        ul._writer_configured = lambda: True
        try:
            with self.assertRaises(ul.UnlockError) as e:
                ul.push_service_secrets({"s3-access-b": "AK"})
            with self.assertRaises(ul.UnlockError):         # U3: the manifests' push token too
                ul.push_service_secrets({"gitlab-read": "glpat-r", "gitlab-mirror": "glpat-m"})
        finally:
            ul._writer_configured = real
        self.assertIn("store-writer is configured but not running", str(e.exception))
        self.assertFalse([a for a, _ in self.fake.calls if "push" in a])


if __name__ == "__main__":
    unittest.main()


class RealPassphraseTest(unittest.TestCase):
    """The helper's lockout counts WrongPassphrase: both real paths raise it."""

    def test_both_raise_wrong_passphrase(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k.enc.pem")
            with open(path, "wb") as f:
                f.write(Ed25519PrivateKey.generate().private_bytes(
                    s.Encoding.PEM, s.PrivateFormat.PKCS8, s.BestAvailableEncryption(b"right")))
            with self.assertRaises(ul.WrongPassphrase):
                ul.decrypt_signing_seed(path, b"wrong")
            ss.FILE = os.path.join(d, "service-secrets.enc")
            ss.save(b"right-pass", {"a": "b"})
            with self.assertRaises(ul.WrongPassphrase):
                ul.load_service_secrets(b"wrong-pass", ss.FILE)
            box = json.load(open(ss.FILE))
            for damaged in (dict(box, n=2 ** 40), dict(box, salt="!"), dict(box, ct="AAAA"), {"v": 1}, "[]"):    # U4
                with open(ss.FILE, "w") as f:
                    f.write(damaged if isinstance(damaged, str) else json.dumps(damaged))
                with self.assertRaises(ul.UnlockError) as e:
                    ul.load_service_secrets(b"right-pass", ss.FILE)
                self.assertNotIsInstance(e.exception, ul.WrongPassphrase, damaged)
            with self.assertRaises(ul.UnlockError) as e:
                ul.decrypt_signing_seed(os.path.join(d, "missing.pem"), b"x")
            self.assertNotIsInstance(e.exception, ul.WrongPassphrase)
            from cryptography.hazmat.primitives.asymmetric import ec
            for what, pem in (
                    ("not encrypted", Ed25519PrivateKey.generate().private_bytes(
                        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())),
                    ("not Ed25519", ec.generate_private_key(ec.SECP256R1()).private_bytes(
                        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.BestAvailableEncryption(b"right"))),
                    ("not a key", b"hello\n")):
                with open(path, "wb") as f:
                    f.write(pem)
                with self.assertRaises(ul.UnlockError, msg=what) as e:
                    ul.decrypt_signing_seed(path, b"right")
                self.assertNotIsInstance(e.exception, ul.WrongPassphrase, what)

    def test_a_new_secrets_file_takes_a_long_passphrase(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(ss, "FILE", os.path.join(d, "new.enc")):
            with mock.patch.object(ss.getpass, "getpass", lambda prompt: "eight-ch"), \
                    self.assertRaisesRegex(SystemExit, "20 characters at least"):
                ss.passphrase(new=True)
            with mock.patch.object(ss.getpass, "getpass", lambda prompt: "a" * 20):
                self.assertEqual(ss.passphrase(new=True), b"a" * 20)
            open(ss.FILE, "w").close()                   # an existing file keeps its passphrase
            with mock.patch.object(ss.getpass, "getpass", lambda prompt: "eight-ch"):
                self.assertEqual(ss.passphrase(new=True), b"eight-ch")

    def test_push_error_keeps_the_detail_apart(self):
        real = ul._compose
        ul._compose = lambda args, value=None: (1, "", "error: bad value " + (value or ""))
        try:
            with self.assertRaises(ul.UnlockError) as e:
                ul.push("slot", "s3cr3t-value", "credentials-proxy")
        finally:
            ul._compose = real
        self.assertEqual(str(e.exception), "push slot into credentials-proxy failed (exit 1)")
        self.assertNotIn("s3cr3t", str(e.exception))
