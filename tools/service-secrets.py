#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""service-secrets.py — the services' secrets for the credentials proxy (M6).

The GitLab tokens and store keys the backend and the worker used to read from
.env live here instead: in one passphrase-encrypted file (secrets/
service-secrets.enc, scrypt + AES-256-GCM), pushed into the credentials proxy's
memory by `make unlock`. They never touch disk in the clear, and the services
never see them: the proxy adds them to requests on the way out.

    tools/service-secrets.py set <slot>     # prompts the value (or reads stdin)
    tools/service-secrets.py remove <slot>
    tools/service-secrets.py list           # slot names only
    tools/service-secrets.py import-env     # take the ones still in .env (once)
    tools/service-secrets.py push           # into the running proxy
    tools/service-secrets.py push --if-running   # make unlock's: skipped, said, if it is not
    tools/service-secrets.py check          # through the proxy, from the services

Each prompts for the passphrase. Slots (see security-proxy/credentials.sample.json):

    gitlab-read    read_api token: pipelines, jobs, logs, bits-manifests
    gitlab-ops     the project token for pipeline actions and variables
    gitlab-groups  read_api token that can read the admin groups' members
    gitlab-mirror  bits-manifests token that may push to main (M8b: the mirror),
                   pushed into the store writer, which only the worker reaches
    github-read    public-read GitHub token (no scopes): the catalog, the chat's
                   docs; stored bare, pushed as "Bearer <token>"
    s3-access-<bucket>, s3-secret-<bucket>    the store's keypair: pushed into
                   the store writer (M8a) when it runs, else the credentials proxy

Rotating one: `set` it, then `push` (or `make unlock`): the proxy uses the new
value at once; the services do not restart.
"""

import argparse
import getpass
import os
import subprocess
import sys

import unlocking
from unlocking import DIR, SECRETS_FILE as FILE, UnlockError, _env_file
# .env variables `import-env` takes, by slot.
# gitlab-read as the services read today: with the read token, else the ops token.
FROM_ENV = {"gitlab-read": ("BITS_FORGE_READ_TOKEN", "BITS_FORGE_OPS_TOKEN"),
            "gitlab-ops": ("BITS_FORGE_OPS_TOKEN",),
            "gitlab-groups": ("BITS_ADMIN_RESOLVE_TOKEN",),
            "gitlab-mirror": ("BITS_FORGE_MIRROR_TOKEN",),
            "github-read": ("BITS_GITHUB_TOKEN",)}


def load(passphrase):
    try:
        return unlocking.load_service_secrets(passphrase, FILE)
    except UnlockError as e:
        sys.exit(str(e) + (": " + e.detail if e.detail else ""))


def save(passphrase, secrets):
    unlocking.save_service_secrets(passphrase, secrets, FILE)


def passphrase(new=False):
    p = getpass.getpass("Service-secrets passphrase: ").encode()
    if new and not os.path.exists(FILE):
        if len(p.decode("utf-8", "replace")) < unlocking.MIN_PASSPHRASE:
            sys.exit("passphrase too short: %d characters at least" % unlocking.MIN_PASSPHRASE)
        if p != getpass.getpass("Confirm passphrase: ").encode():
            sys.exit("passphrases do not match")
    return p


def _value(slot):
    if sys.stdin.isatty():
        v = getpass.getpass("Value for %s: " % slot)
    else:
        v = sys.stdin.read()
    v = v.strip()
    if not v:
        sys.exit("empty value")
    return v


CHECK = r'''
import json, sys
from console_backend import config, credproxy, forge_ops
s = config.Settings()
out = {}
for kind in ("read", "ops", "groups"):
    if not credproxy.has(s, kind):
        out["gitlab-" + kind] = "no such route (not provided)"
        continue
    try:
        api, token = credproxy.gitlab(s, kind)
        import requests
        r = requests.get(api + "/user", headers={"PRIVATE-TOKEN": token}, timeout=20)
        out["gitlab-" + kind] = r.status_code if r.status_code != 200 else "ok as " + r.json().get("username", "?")
        # What the services read by path (a / inside a path segment), as they do.
        from urllib.parse import quote
        seg = lambda v: quote(credproxy.segment(s, v), safe="")
        paths = {"read": [s.orch_manifests_project, s.forge_project], "ops": [s.forge_project],
                 "groups": []}[kind]
        for proj in [p for p in paths if p]:
            r = requests.get(api + "/projects/" + seg(proj), headers={"PRIVATE-TOKEN": token}, timeout=20)
            out["gitlab-%s project %s" % (kind, proj)] = "ok" if r.status_code == 200 else r.status_code
        if kind == "groups" and s.admins_group:
            r = requests.get(api + "/groups/" + seg(s.admins_group) + "/members",
                             headers={"PRIVATE-TOKEN": token}, timeout=20)
            out["gitlab-groups group %s" % s.admins_group] = "ok" if r.status_code == 200 else r.status_code
    except Exception as e:
        out["gitlab-" + kind] = "%s: %s" % (type(e).__name__, e)
try:
    import requests
    api, auth = credproxy.github(s)                 # /rate_limit costs nothing
    r = requests.get(api + "/rate_limit", headers={"Authorization": auth} if auth else {}, timeout=20)
    straight = api.startswith("https://api.github.com")  # the proxy has no github-read route
    out["github (straight: the proxy has no github-read route)" if straight else "github (through the proxy)"] = (
        "ok, %s/hr" % r.json()["resources"]["core"]["limit"] if r.status_code == 200 else r.status_code)
except Exception as e:
    out["github"] = "%s: %s" % (type(e).__name__, e)
bucket = (s.orch_store or "").split("::")[0][len("b3://"):].split("/")[0]
if bucket:
    try:
        from console_backend.orch import kinds
        c, b = kinds.Deps(s).store()            # anonymous, or through the proxy
        c.list_objects_v2(Bucket=b, Prefix="MANIFESTS/", MaxKeys=1)
        out["s3 " + bucket] = "ok, " + ("anonymous" if s.orch_store_anonymous else "through the proxy")
    except Exception as e:
        out["s3 " + bucket] = "%s: %s" % (type(e).__name__, str(e)[:200])
    if s.store_writer_agent_socket:
        # The worker's way to write (M8a): a read through it shows the keypair works.
        try:
            credproxy.s3_writer(s)[0].list_objects_v2(Bucket=bucket, MaxKeys=1)
            out["s3 writer " + bucket] = "ok"
        except Exception as e:
            out["s3 writer " + bucket] = "%s: %s" % (type(e).__name__, str(e)[:200])
print(json.dumps(out, indent=1))
'''


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=["set", "remove", "list", "import-env", "push", "check"])
    ap.add_argument("slot", nargs="?")
    ap.add_argument("--if-running", action="store_true",
                    help="push: say so and do nothing when the credentials proxy is not running")
    a = ap.parse_args()
    if a.command == "push" and a.if_running and not unlocking.running(unlocking.CRED_PROXY):
        print(">> service secrets not pushed: %s is not running (docker compose --profile credentials"
              " up -d %s, then make unlock)" % (unlocking.CRED_PROXY, unlocking.CRED_PROXY))
        return
    if a.command == "check":
        r = subprocess.run(["docker", "compose", "exec", "-T", "-e",
                            "BITS_CRED_PROXY_AGENT_SOCKET=/run/credentials-proxy/agent.sock",
                            "bits-orchestrator", "python3", "-c", CHECK], cwd=DIR)
        sys.exit(r.returncode)
    if a.command in ("set", "remove") and not a.slot:
        ap.error("%s needs a slot name" % a.command)
    p = passphrase(new=a.command in ("set", "import-env"))
    value = _value(a.slot) if a.command == "set" else None  # asked before the lock is taken
    with unlocking.service_secrets_lock(FILE):  # bits-admin may change them meanwhile
        _change(a, p, value)


def _change(a, p, value):
    secrets = load(p)
    if a.command == "list":
        for k in sorted(secrets):
            print(k)
        return
    if a.command == "set":
        secrets[a.slot] = value
        save(p, secrets)
        print("stored %s (%d slot(s)); push it with: make unlock" % (a.slot, len(secrets)))
    elif a.command == "remove":
        if secrets.pop(a.slot, None) is None:
            sys.exit("no slot %s" % a.slot)
        save(p, secrets)
        print("removed %s" % a.slot)
    elif a.command == "import-env":
        env = dict(_env_file(), **{k: v for k, v in os.environ.items() if k.startswith("BITS_")})
        took = []
        for slot, names in FROM_ENV.items():
            var = next((n for n in names if env.get(n)), None)
            if var:
                secrets[slot] = env[var]
                took.append("%s <- %s" % (slot, var))
            elif slot == "gitlab-groups":
                took.append("gitlab-groups: none in .env -- remove that route from the proxy's"
                            " config, so admins' groups are read with their own tokens as now")
        bucket = (env.get("BITS_ORCH_STORE", "").split("::")[0][len("b3://"):].split("/")[0])
        if bucket and env.get("BITS_ORCH_S3_ACCESS_KEY_ID") and env.get("BITS_ORCH_S3_SECRET_ACCESS_KEY"):
            secrets["s3-access-" + bucket] = env["BITS_ORCH_S3_ACCESS_KEY_ID"]
            secrets["s3-secret-" + bucket] = env["BITS_ORCH_S3_SECRET_ACCESS_KEY"]
            took.append("s3-access/secret-%s <- BITS_ORCH_S3_*" % bucket)
        save(p, secrets)
        print("\n".join(took) or "nothing found in .env")
        print("Next: make unlock; check; then set BITS_CRED_PROXY_AGENT_SOCKET in .env and"
              " remove those variables.")
    elif a.command == "push":
        try:
            where = unlocking.push_service_secrets(secrets)
        except UnlockError as e:
            sys.exit(str(e))
        for service, slots in sorted(where.items()):
            print(">> pushed %d service secret(s) into %s: %s" % (len(slots), service,
                                                                 ", ".join(slots)))


if __name__ == "__main__":
    main()
