#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""unlocking.py — what `make unlock` does, as functions the host helper reuses.

    tools/unlocking.py unlock-signer [secrets/bits-sign-key.enc.pem] [EXPECTED_KEYID16]
    tools/unlocking.py store-token-key
    tools/unlocking.py store-build-token-key
    tools/unlocking.py restricted-sign-key
    tools/unlocking.py store-admin-token-key
    tools/unlocking.py rewrap        # every key and the service secrets in scrypt boxes, a new passphrase if given

decrypts the signing key on the host (the passphrase read from the terminal) and
pushes the raw seed into the running security proxy's ingest socket, then reads
the loaded key's id back through its sign route. Nothing touches disk. The store
tokens' keys, the /restricted builds' and the store admin tokens' (store-token-key,
store-build-token-key, restricted-sign-key, store-admin-token-key: made once, same
passphrase) go in with it.

The keys are scrypt + AES-GCM boxes, as the service secrets (the files keep their
.enc.pem names); a key still in a passphrase PEM (PBKDF2, 2048 rounds: U1) is read,
and `rewrap` turns it into a box.
"""

import base64
import contextlib
import datetime
import getpass
import json
import os
import subprocess
import sys
import tempfile

DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INGEST = "/run/security-proxy-ingest/ingest.sock"
AGENT = "/run/security-proxy/agent.sock"
SIGNER = os.environ.get("SECURITY_PROXY_SERVICE", "security-proxy")
SIGN_SLOT = os.environ.get("SIGN_KEY_SLOT", "bits-sign-key")
SIGN_ROUTE = os.environ.get("SIGN_ROUTE_SERVICE", "bits-manifest-sign")
SIGN_KEY = os.path.join(DIR, "secrets", "bits-sign-key.enc.pem")
# The store tokens' key: in a proxy of its own, which the backend reaches (M8b).
STORE_SIGNER = os.environ.get("STORE_TOKEN_SIGNER_SERVICE", "store-token-signer")
STORE_SLOT = "bits-store-token-key"
STORE_KEY = os.path.join(DIR, "secrets", "bits-store-token-key.enc.pem")
# ... and the build jobs' tokens' key, in the same proxy, on a route of its own.
BUILD_SLOT = "bits-store-build-token-key"
BUILD_KEY = os.path.join(DIR, "secrets", "bits-store-build-token-key.enc.pem")
# ... and bits-store's, signing the builds it keeps in /restricted: a route of its own there.
RESTRICTED_SLOT = "bits-restricted-sign-key"
RESTRICTED_KEY = os.path.join(DIR, "secrets", "bits-restricted-sign-key.enc.pem")
# ... and the admin tokens of bits-store's admin API (the console's Store page).
ADMIN_SLOT = "bits-store-admin-token-key"
ADMIN_KEY = os.path.join(DIR, "secrets", "bits-store-admin-token-key.enc.pem")
SECRETS_FILE = os.environ.get("SERVICE_SECRETS", os.path.join(DIR, "secrets", "service-secrets.enc"))
KEY_FILES = (SIGN_KEY, STORE_KEY, BUILD_KEY, RESTRICTED_KEY, ADMIN_KEY)
MIN_PASSPHRASE = 20          # a new passphrase's characters at least
SEED = b"signing-seed/1"     # what a key's box is for (its AES-GCM associated data)
CRED_PROXY = os.environ.get("CREDENTIALS_PROXY_SERVICE", "credentials-proxy")
# The store writer (M8a): the store's keypair goes there, out of the backend's reach.
WRITER = os.environ.get("STORE_WRITER_SERVICE", "store-writer")
CERT_SLOT = "client-cert"
# Run inside the signer's container: the gate token never leaves it (no argv on the host).
PUBKEY = r'''
import sys, json, subprocess, urllib.request
route, agent = sys.argv[1], sys.argv[2]
token = subprocess.check_output(["security-proxy-token", route, "--socket", agent], text=True).strip()
addr = subprocess.check_output(["security-proxy-token", "--addr", "--socket", agent], text=True).strip()
req = urllib.request.Request(addr + "/sign/bits/pubkey", headers={"Authorization": "Bearer " + token})
print(json.load(urllib.request.urlopen(req))["keyid"])
'''


class UnlockError(Exception):
    """A step failed; the message names it, never a value. detail: what docker said,
    shown at the terminal only (the host helper does not pass it on)."""

    def __init__(self, message, detail=""):
        super().__init__(message)
        self.detail = detail


class WrongPassphrase(UnlockError):
    """The passphrase did not decrypt (counted by the host helper's lockout)."""


def _compose(args, value=None, env=None):
    try:
        r = subprocess.run(["docker", "compose"] + args, cwd=DIR, capture_output=True, timeout=120,
                           input=value.encode() if value is not None else None, env=env)
    except FileNotFoundError:
        raise UnlockError("docker is not installed or not on PATH")
    except subprocess.TimeoutExpired:
        raise UnlockError("docker compose %s did not answer in 120 s" % args[0])
    return r.returncode, r.stdout.decode(), r.stderr.decode()


def decrypt_signing_seed(enc_path, passphrase):
    """The raw Ed25519 seed of the encrypted key (a box, or a passphrase PEM), base64."""
    from cryptography.hazmat.primitives import serialization as s
    try:
        with open(enc_path, "rb") as f:
            pem = f.read()
    except OSError:
        raise UnlockError("no encrypted key at: %s (run encrypt-signing-key.sh first)" % enc_path)
    if pem.lstrip().startswith(b"{"):
        try:
            box = json.loads(pem)
        except ValueError:
            raise UnlockError("%s is damaged, or not one this version writes" % enc_path)
        seed = unseal(box, passphrase, SEED, enc_path)
        if len(seed) != 32:
            raise UnlockError("%s does not hold an Ed25519 key" % enc_path)
        return base64.b64encode(seed).decode()
    # Only a passphrase that does not open an encrypted PEM is a wrong one (the lockout counts it).
    from cryptography.hazmat.primitives.asymmetric import ed25519
    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in pem:
        raise UnlockError("%s is not an encrypted key (a box or an encrypted PEM)" % enc_path)
    try:
        key = s.load_pem_private_key(pem, password=passphrase)
    except (ValueError, TypeError):
        raise WrongPassphrase("wrong passphrase for %s" % enc_path)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise UnlockError("%s does not hold an Ed25519 key" % enc_path)
    return base64.b64encode(key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())).decode()


def push(slot, value, service):
    """Pushes a value into a proxy's in-memory slot; returns what the proxy said."""
    code, out, err = _compose(["exec", "-T", service, "security-proxy", "push", slot,
                               "--socket", INGEST], value)
    if code:
        raise UnlockError("push %s into %s failed (exit %d)" % (slot, service, code), (err or out).strip()[:300])
    return out


def signing_key_id(service=SIGNER, route=SIGN_ROUTE):
    """The full key id the signer has loaded, read through its sign route."""
    code, keyid, err = _compose(["exec", "-T", service, "python3", "-", route, AGENT], PUBKEY)
    if code:
        raise UnlockError("the sign route did not answer (exit %d)" % code, err.strip()[-300:])
    return keyid.strip()


def trusted_key_ids():
    """The ids of the keys bits trusts for manifests (keys/*.pem of the bits checkout the
    backend is built from, BITS_SRC), or None when there is none to compare with."""
    import hashlib
    from cryptography.hazmat.primitives import serialization as s
    d = os.path.join(DIR, _env_file().get("BITS_SRC") or "./bits", "keys")
    ids = set()
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else ():
        if not name.endswith((".pem", ".pub")) or not os.path.isfile(os.path.join(d, name)):
            continue                                # the policy, restricted/, never a FIFO
        try:
            with open(os.path.join(d, name), "rb") as f:
                pub = s.load_pem_public_key(f.read())
            ids.add(hashlib.sha256(pub.public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).hexdigest()[:16])
        except (OSError, ValueError, TypeError, AttributeError):
            continue
    return ids or None


def _key_id16(seed_b64):
    """bits' id of the key with this seed (trust.key_id): sha256 of the raw public key."""
    import hashlib
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pub = Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64)).public_key()
    return hashlib.sha256(pub.public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).hexdigest()[:16]


def check_signing_key(seed_b64, expected=""):
    """Before it is pushed (U6): the key is *expected* (else .env's BITS_SIGNING_KEY_ID16,
    for a key bits does not ship), else one of bits' keys/*.pem when there are any."""
    kid = _key_id16(seed_b64)
    expected = (expected or _env_file().get("BITS_SIGNING_KEY_ID16", "")).split("#")[0].strip().lower()
    if expected and kid != expected:
        raise UnlockError("the key is %s, not the expected %s: not pushed" % (kid, expected))
    trusted = None if expected else trusted_key_ids()
    if trusted and kid not in trusted:
        raise UnlockError("the key %s is not one bits trusts (keys/*.pem: %s): not pushed; for a key bits"
                          " does not ship, set BITS_SIGNING_KEY_ID16 in .env" % (kid, ", ".join(sorted(trusted))))


def unlock_signer(passphrase, enc_path=SIGN_KEY, store_path=STORE_KEY, build_path=BUILD_KEY,
                  restricted_path=RESTRICTED_KEY, admin_path=None, expected=""):
    """Decrypts and pushes the signing key, once check_signing_key took it, and the
    store-token signer's keys there are; returns (what the proxy said, key id)."""
    seeds = [(SIGN_SLOT, decrypt_signing_seed(enc_path, passphrase), SIGNER)]  # all, before pushing
    check_signing_key(seeds[0][1], expected)
    for slot, path in ((STORE_SLOT, store_path), (BUILD_SLOT, build_path),
                       (RESTRICTED_SLOT, restricted_path), (ADMIN_SLOT, admin_path or ADMIN_KEY)):
        if os.path.isfile(path):
            seeds.append((slot, decrypt_signing_seed(path, passphrase), STORE_SIGNER))
    said = ""
    for slot, seed, service in seeds:
        if service != STORE_SIGNER:
            said += push(slot, seed, service)
            continue
        try:                    # the manifest signer's key is in: this one only reports
            if not running(STORE_SIGNER):
                raise UnlockError("%s is not running" % STORE_SIGNER)
            said += push(slot, seed, service)
        except UnlockError as e:
            said += "%s not pushed: %s\n" % (slot, e)
    return said, signing_key_id()


def store_token_key(passphrase, path=STORE_KEY, sign_path=SIGN_KEY):
    """The store tokens' public key, base64url (bits-store's "x"), of the key at
    *path*: made first if missing, encrypted with the signing key's passphrase."""
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    decrypt_signing_seed(sign_path, passphrase)          # the signing key's passphrase
    if not os.path.isfile(path):          # written whole beside it, then linked in place
        seed = Ed25519PrivateKey.generate().private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
        pem = json.dumps(seal(passphrase, seed, SEED)).encode()
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
            with contextlib.suppress(FileExistsError):          # made meanwhile: that one
                os.link(tmp, path)
        finally:
            os.unlink(tmp)
    seed = base64.b64decode(decrypt_signing_seed(path, passphrase))
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        s.Encoding.Raw, s.PublicFormat.Raw)
    return base64.urlsafe_b64encode(pub).rstrip(b"=").decode()


def _scrypt(passphrase, salt, n=2 ** 15, r=8, p=1):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase)


# Every secret under the passphrase: scrypt and AES-256-GCM, the purpose bound as AD.
BOX = {"v": 1, "kdf": "scrypt", "n": 2 ** 15, "r": 8, "p": 1}


def seal(passphrase, plain, purpose):
    """*plain* (bytes) in a box this module opens, as a dict."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_scrypt(passphrase, salt)).encrypt(nonce, plain, purpose)
    return dict(BOX, salt=base64.b64encode(salt).decode(), nonce=base64.b64encode(nonce).decode(),
                ct=base64.b64encode(ct).decode())


def unseal(box, passphrase, purpose, what):
    """The plain bytes of *box*. Only the parameters seal writes are taken (U4): a damaged
    or odd file is an UnlockError, not a wrong passphrase, so the lockout does not count it."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        if not isinstance(box, dict) or any(box.get(k) != v for k, v in BOX.items()):
            raise ValueError
        salt, nonce, ct = (base64.b64decode(box[k], validate=True) for k in ("salt", "nonce", "ct"))
        if len(salt) != 16 or len(nonce) != 12 or len(ct) < 16:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise UnlockError("%s is damaged, or not one this version writes" % what)
    try:
        return AESGCM(_scrypt(passphrase, salt)).decrypt(nonce, ct, purpose)
    except InvalidTag:
        raise WrongPassphrase("wrong passphrase for %s" % what)


def load_service_secrets(passphrase, path=SECRETS_FILE):
    """The service secrets ({slot: value}); {} when there is no file yet."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path) as f:
            box = json.load(f)
    except ValueError:
        raise UnlockError("%s is damaged, or not one this version writes" % path)
    return json.loads(unseal(box, passphrase, b"service-secrets/1", path))


def save_service_secrets(passphrase, secrets, path=SECRETS_FILE):
    """Encrypts *secrets* to *path* in one step, mode 600, its owner kept (a new file:
    its directory's), so `make secret` still reads what the host helper wrote."""
    _replace_secret(path, seal(passphrase, json.dumps(secrets, sort_keys=True).encode(), b"service-secrets/1"))


def _opened(open_one, passphrase, new):
    """open_one under *passphrase*, else under *new*: a rewrap that stopped half-way."""
    try:
        return open_one(passphrase)
    except WrongPassphrase:
        if new is None:
            raise
        return open_one(new)


def rewrap(passphrase, new=None, keys=KEY_FILES, secrets_path=SECRETS_FILE):
    """Every key file there is and the service secrets, written again as boxes under
    *new* (else the same passphrase); all are opened first, so a wrong passphrase
    writes nothing, and one already under *new* (an interrupted rewrap) is taken as it
    is. Returns the files written."""
    if new is not None and len(new.decode("utf-8", "replace")) < MIN_PASSPHRASE:
        raise UnlockError("a new passphrase has at least %d characters" % MIN_PASSPHRASE)
    with service_secrets_lock(secrets_path):     # no secret-set meanwhile, under either passphrase
        seeds = [(p, base64.b64decode(_opened(lambda pw, p=p: decrypt_signing_seed(p, pw), passphrase, new)))
                 for p in keys if os.path.isfile(p)]
        if not seeds:
            raise UnlockError("no encrypted key at: %s (run encrypt-signing-key.sh first)" % keys[0])
        secrets = (_opened(lambda pw: load_service_secrets(pw, secrets_path), passphrase, new)
                   if os.path.exists(secrets_path) else None)
        to = passphrase if new is None else new
        for path, seed in seeds:
            _replace_secret(path, seal(to, seed, SEED))
        if secrets is not None:
            save_service_secrets(to, secrets, secrets_path)
    return [p for p, _ in seeds] + ([secrets_path] if secrets is not None else [])


def _replace_secret(path, box):
    """*box* as JSON at *path*, replaced in one step, mode 600, its owner kept."""
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        os.makedirs(directory, mode=0o700)
        parent = os.stat(os.path.dirname(directory))
        if os.getuid() == 0:  # the host helper: the checkout's owner, not root
            os.chown(directory, parent.st_uid, parent.st_gid)
    st = os.lstat(path) if os.path.lexists(path) else os.stat(directory)
    fd, tmp = tempfile.mkstemp(prefix=".%s." % os.path.basename(path), dir=directory)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(fd, 0o600)
            if (st.st_uid, st.st_gid) != (os.getuid(), os.getgid()):
                os.fchown(fd, st.st_uid, st.st_gid)
            json.dump(box, f)
            f.flush()
            os.fsync(fd)
        os.replace(tmp, path)
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)  # the rename lasts a crash
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


@contextlib.contextmanager
def service_secrets_lock(path=SECRETS_FILE):
    """Held from load to save, by the host helper and service-secrets.py alike, so neither
    writes back an older copy over the other's change (a lock on the directory itself)."""
    import fcntl
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        yield
        return
    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _throwaway_cert():
    """A self-signed client certificate for the proxy's TLS client: required by
    the proxy, asked for by none of these upstreams, never written to disk."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bits credentials proxy")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM)
            + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())).decode()


def running(service):
    code, out, _ = _compose(["ps", "-q", "--status", "running", service])
    return code == 0 and bool(out.strip())


def _env_file():
    out = {}
    path = os.path.join(DIR, ".env")
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip("'\"")
    return out


def _writer_configured():
    """True when the store writer has a config: then s3-* slots must go there, not quietly
    into the credentials proxy."""
    d = os.environ.get("STORE_WRITER_CONFIG_DIR") or _env_file().get("STORE_WRITER_CONFIG_DIR") \
        or "./config/store-writer"
    return os.path.isfile(os.path.join(DIR, d, "config.json"))


# Slots the proxy puts verbatim into a header that wants a scheme first: kept bare.
AS_HEADER = {"github-read": "Bearer "}


def _writers(slot):
    """A slot for the store writer when it runs (the store's keypair, the manifests' push
    token): never the credentials proxy, which the web-facing backend reaches."""
    return slot.startswith("s3-") or slot == "gitlab-mirror"


def push_service_secrets(secrets):
    """Pushes the service secrets into the running proxies; returns {service: [slots]}."""
    if not secrets:
        raise UnlockError("no service secrets yet (tools/service-secrets.py set <slot>)")
    # (A new client certificate makes the proxy rebuild its HTTPS client:
    # requests in flight through it are cut, and retried by the services.)
    writer = running(WRITER)
    if not writer and _writer_configured() and any(_writers(k) for k in secrets):
        raise UnlockError("%s is configured but not running: start it first"
                          " (docker compose --profile store up -d %s), then push again"
                          % (WRITER, WRITER))
    for service in (CRED_PROXY, WRITER) if writer else (CRED_PROXY,):
        out = push(CERT_SLOT, _throwaway_cert(), service)
        if "tls: ready" not in out:
            raise UnlockError("%s did not take the client certificate: %s" % (service, out.strip()))
    where = {}
    for slot in sorted(secrets):
        service = WRITER if writer and _writers(slot) else CRED_PROXY
        value = secrets[slot]
        if slot in AS_HEADER and not value.startswith(AS_HEADER[slot]):
            value = AS_HEADER[slot] + value
        push(slot, value, service)
        where.setdefault(service, []).append(slot)
    return where


def restricted_pem(pub):
    """The PEM public key, and bits' key id, of a store_token_key answer: what bits
    trusts under keys/restricted/ (nothing else)."""
    import hashlib
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw = base64.urlsafe_b64decode(pub + "=")
    pem = Ed25519PublicKey.from_public_bytes(raw).public_bytes(
        s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo).decode()
    return pem, hashlib.sha256(raw).hexdigest()[:16]


def main(argv):
    if argv[:1] == ["rewrap"]:
        old = getpass.getpass("Passphrase: ").encode()
        new = getpass.getpass("New passphrase (%d characters at least; blank: keep it): " % MIN_PASSPHRASE).encode()
        if new and new != getpass.getpass("Confirm the new passphrase: ").encode():
            sys.exit("the new passphrases do not match")
        try:
            done = rewrap(old, new or None)
        except UnlockError as e:
            sys.exit(str(e))
        except OSError as e:       # written in part: the same command again finishes it
            sys.exit("rewrap stopped (%s): run it again with the same passphrases" % e.strerror)
        print("written as scrypt boxes: %s" % ", ".join(os.path.relpath(p, DIR) for p in done))
        if not new and len(old) < MIN_PASSPHRASE:
            print("the passphrase has fewer than %d characters: give a new one (make rewrap-keys)" % MIN_PASSPHRASE)
        return
    if argv[:1] == ["restricted-sign-key"]:
        try:
            pub = store_token_key(getpass.getpass("Signing key passphrase: ").encode(), RESTRICTED_KEY)
        except UnlockError as e:
            sys.exit(str(e))
        pem, kid = restricted_pem(pub)
        print("%s (key id %s): its public key, saved as a .pem under bits' keys/restricted/ (or\n"
              "restricted/ of a $BITS_TRUST_KEYS directory on the build hosts), then make unlock:\n%s"
              % (RESTRICTED_KEY, kid, pem), end="")
        return
    if argv[:1] in (["store-token-key"], ["store-build-token-key"], ["store-admin-token-key"]):
        # (its file, the backend's setting for its id, that id by default, the signer bits-store knows it as)
        path, kid_var, kid, signer = {
            "store-token-key": (STORE_KEY, "BITS_STORE_TOKEN_KID", "console-1", "user"),
            "store-build-token-key": (BUILD_KEY, "BITS_STORE_BUILD_TOKEN_KID", "builds-1", "build"),
            "store-admin-token-key": (ADMIN_KEY, "BITS_STORE_ADMIN_TOKEN_KID", "admin-1", "admin")}[argv[0]]
        try:
            pub = store_token_key(getpass.getpass("Signing key passphrase: ").encode(), path)
        except UnlockError as e:
            sys.exit(str(e))
        print("%s: in bits-store's config.json, under \"keys\":\n  \"%s\": "
              "{\"x\": \"%s\", \"signer\": \"%s\"}\nthen make unlock"
              % (path, _env_file().get(kid_var) or kid, pub, signer))
        return
    if not argv or argv[0] != "unlock-signer":
        sys.exit(__doc__.split("\n\n")[1])
    enc = argv[1] if len(argv) > 1 and argv[1] else "secrets/bits-sign-key.enc.pem"
    expect = argv[2] if len(argv) > 2 else ""
    if not os.path.isfile(enc):
        sys.exit("ERROR: no encrypted key at: %s (run encrypt-signing-key.sh first)" % enc)
    print(">> decrypting and pushing into slot '%s' (you will be prompted for the passphrase) ..."
          % SIGN_SLOT, flush=True)
    try:
        said, keyid = unlock_signer(getpass.getpass("Passphrase: ").encode(), enc, expected=expect)
    except UnlockError as e:
        sys.exit(str(e) + (": " + e.detail if e.detail else ""))
    sys.stdout.write(said)
    keyid16 = keyid[:16]
    print("   loaded key_id (16) = %s" % keyid16)
    if expect and keyid16 != expect:
        sys.exit("ERROR: loaded key_id %s != expected %s" % (keyid16, expect))
    print(">> OK: matches expected trust anchor %s" % expect if expect
          else ">> OK: checked before it was pushed (bits' keys/*.pem, or BITS_SIGNING_KEY_ID16)"
          if trusted_key_ids() or _env_file().get("BITS_SIGNING_KEY_ID16")
          else ">> compare %s against the key_id bits ships (keys/*.pem)." % keyid16)


if __name__ == "__main__":
    main(sys.argv[1:])
