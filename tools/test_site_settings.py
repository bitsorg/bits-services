# SPDX-License-Identifier: Apache-2.0
"""Tests for site_settings.py."""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import site_profile  # noqa: E402
import site_settings  # noqa: E402

COMPOSE = """
services:
  override-only:
    ports: !reset []
  bits-console-backend:
    environment:
      GITLAB_API_URL: "${GITLAB_API_URL:-}"
      BITS_CATALOG_TTL: "${BITS_CATALOG_TTL:-300}"
      BITS_GITHUB_TOKEN: "${BITS_GITHUB_TOKEN:-}"
      BITS_CHAT_URL: "${BITS_CHAT_URL}"
      HOOK_URL: "${HOOK_URL:-}"
      MIRROR_URL: "${MIRROR_URL:-}"
      DB_PASSWORD: "${DB_PASSWORD:-bits}"
      EMPTY_IS_DEFAULT: "${EMPTY_IS_DEFAULT:-dflt}"
  victoriametrics:
    command: ["-retentionPeriod=${VM_RETENTION:-13}"]
    volumes:
      - ${MONITORING_DATA_DIR:-./data/monitoring}/vm:/data
volumes:
  data:
    name: "${DATA_VOLUME-bits-data}"
"""
EXAMPLE = """# header text, not a key's
# BITS_NOT_A_KEY_EXAMPLE is mentioned only

# ─── monitoring (Phase 4) ──────────────
# Host dir for VictoriaMetrics data.
# Retention in months.
MONITORING_DATA_DIR=./data/monitoring
VM_RETENTION=13

# ─── bits-console backend ──────────────
GITLAB_API_URL=https://gitlab.cern.ch/api/v4
# BITS_CHAT_URL=   (an Ollama, e.g. http://host.docker.internal:11434)
# Only about the catalog.
BITS_CATALOG_TTL=300
"""
ENV = """GITLAB_API_URL='https://gitlab.example.org/api/v4'
HOOK_URL='https://hooks.example.org/send?token=t0psecret'
MIRROR_URL='https://u:pa/ss@mirror.example.org'
EMPTY_IS_DEFAULT=''
BITS_OIDC_ISSUER='https://other.example.org'
BITS_GITHUB_TOKEN='ghp_secretvalue'
BITS_CHAT_URL='https://user:hunter2@chat.example.org/x'
VM_RETENTION='24'
"""


class SiteSettingsTest(unittest.TestCase):
    def collect(self, profile=None, env=ENV):
        d = tempfile.mkdtemp()
        paths = {}
        for name, text in (("env", env), ("compose", COMPOSE), ("example", EXAMPLE), ("profile", profile)):
            if text is not None:
                paths[name] = os.path.join(d, name)
                with open(paths[name], "w") as f:
                    f.write(text)
        return site_settings.collect(paths["env"], paths["compose"], paths["example"],
                                     paths.get("profile", os.path.join(d, "none")))

    def test_every_setting_once(self):
        got = {s["key"]: s for s in self.collect()["settings"]}
        self.assertEqual(got["VM_RETENTION"]["origin"], "set")
        self.assertEqual((got["VM_RETENTION"]["value"], got["VM_RETENTION"]["default"]), ("24", "13"))
        self.assertEqual(got["VM_RETENTION"]["services"], ["victoriametrics"])
        self.assertEqual(got["VM_RETENTION"]["section"], "monitoring (Phase 4)")
        self.assertEqual(got["VM_RETENTION"]["doc"], "Host dir for VictoriaMetrics data. Retention in months.")
        self.assertEqual(got["BITS_CATALOG_TTL"]["origin"], "default")
        self.assertEqual(got["GITLAB_API_URL"]["origin"], "derived")
        self.assertEqual(got["BITS_OIDC_ISSUER"]["origin"], "overridden")       # not gitlab_url
        self.assertEqual(got["BITS_OIDC_ISSUER"]["derived"], "https://gitlab.example.org")
        self.assertEqual(got["BITS_OIDC_JWKS_URL"]["origin"], "unset")          # derived, not in .env
        self.assertEqual((got["BITS_OIDC_ISSUER"]["by_hand"], got["VM_RETENTION"]["by_hand"]), (True, False))
        self.assertEqual(got["DATA_VOLUME"]["default"], "bits-data")
        self.assertEqual(got["BITS_CHAT_URL"]["doc"], "an Ollama, e.g. http://host.docker.internal:11434")
        self.assertNotIn("BITS_NOT_A_KEY_EXAMPLE", got)
        self.assertEqual(got["GITLAB_API_URL"]["doc"], "")                    # no comment of its own
        self.assertEqual(got["BITS_CATALOG_TTL"]["doc"], "Only about the catalog.")  # not BITS_CHAT_URL's

    def test_secrets_never(self):
        answer = self.collect()
        got = {s["key"]: s for s in answer["settings"]}
        self.assertEqual((got["BITS_GITHUB_TOKEN"]["secret"], got["BITS_GITHUB_TOKEN"]["set"],
                          got["BITS_GITHUB_TOKEN"]["value"]), (True, True, None))
        for key in ("BITS_CHAT_URL", "HOOK_URL", "MIRROR_URL"):  # credentials in them: withheld whole
            self.assertEqual((got[key]["origin"], got[key]["value"]), ("withheld", None), key)
        self.assertEqual(answer["withheld"], ["BITS_CHAT_URL", "HOOK_URL", "MIRROR_URL"])
        self.assertEqual(got["DB_PASSWORD"]["default"], None)  # a secret's default is no less one
        self.assertEqual(got["EMPTY_IS_DEFAULT"]["origin"], "default")  # X= with ${X:-d}: the default
        text = json.dumps(answer)
        for secret in ("ghp_secretvalue", "hunter2", "user:", "t0psecret", "pa/ss", '"bits"'):
            self.assertNotIn(secret, text)
        self.assertNotIn("BITS_CHAT_URL", answer["profile"]["env"])  # left out, not half-redacted
        self.assertEqual(answer["facts"], {"gitlab_url": "https://gitlab.example.org"})

    def test_credentials_never_become_facts(self):
        answer = self.collect(env="GITLAB_API_URL='https://oauth2:glpat-XXXX@gitlab.example.org/api/v4'\n")
        self.assertNotIn("glpat", json.dumps(answer))
        self.assertEqual(answer["facts"], {})

    def test_the_profile_file_compared(self):
        answer = self.collect(profile="facts: {gitlab_url: 'https://gitlab.example.org'}")
        self.assertTrue(any("BITS_OIDC_ISSUER" in d for d in answer["profile_file"]["diffs"]))
        self.assertIn("secret in .env: BITS_GITHUB_TOKEN (move it to service secrets)",
                      answer["profile_file"]["notes"])
        self.assertNotIn("hunter2", json.dumps(answer))
        self.assertIn("error", self.collect(profile="facts: [")["profile_file"])
        self.assertIn("error", self.collect(profile="")["profile_file"])     # an empty file
        self.assertIn("error", self.collect(profile="- a list")["profile_file"])
        self.assertNotIn("profile_file", self.collect())


class EditTest(unittest.TestCase):
    ENV = ("GITLAB_API_URL='https://gitlab.example.org/api/v4'\nBITS_OIDC_ISSUER='https://gitlab.example.org'\n"
           "BITS_OIDC_JWKS_URL='https://gitlab.example.org/oauth/discovery/keys'\nVM_RETENTION='13'\n"
           "BITS_GITHUB_TOKEN=ghp_kept_as_written\nBITS_CHAT_URL='https://u:pw@chat.example.org'\n")

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.env = os.path.join(self.dir, ".env")
        with open(self.env, "w") as f:
            f.write(self.ENV)
        with open(os.path.join(self.dir, "compose.yml"), "w") as f:
            f.write('services:\n  a:\n    environment:\n      BITS_CATALOG_TTL: "${BITS_CATALOG_TTL:-300}"\n')
        with open(os.path.join(self.dir, "example"), "w") as f:
            f.write("VM_RETENTION=13\nVL_RETENTION=30d\nBITS_HOOK_URL=\nCOMPOSE_PROJECT_NAME=bits\n")
        patch = mock.patch.multiple(site_settings, COMPOSE=os.path.join(self.dir, "compose.yml"),
                                    EXAMPLE=os.path.join(self.dir, "example"),
                                    PROFILE=os.path.join(self.dir, "site-profile.yaml"))
        patch.start()
        self.addCleanup(patch.stop)

    def test_plan_then_apply(self):
        changes = {"set": {"VM_RETENTION": "24", "BITS_CATALOG_TTL": "600"}}
        planned = site_settings.plan(changes, self.env)
        diff = {d["key"]: (d["old"], d["new"]) for d in planned["diff"]}
        self.assertEqual(diff["VM_RETENTION"], ("13", "24"))
        self.assertEqual(diff["BITS_CATALOG_TTL"], (None, "600"))
        self.assertEqual(set(diff), {"VM_RETENTION", "BITS_CATALOG_TTL"})        # nothing derived added
        self.assertNotIn("BITS_GITHUB_TOKEN", diff)
        self.assertNotIn("ghp_", json.dumps(planned) + json.dumps(diff))
        done = site_settings.apply(changes, planned["base"], self.env)
        self.assertTrue(done["written"])
        self.assertTrue(done["backup"].startswith(".env.bak-"))
        with open(self.env) as f:
            text = f.read()
        self.assertIn("VM_RETENTION='24'", text)
        self.assertIn("BITS_GITHUB_TOKEN=ghp_kept_as_written", text)              # as written
        self.assertIn("BITS_CHAT_URL='https://u:pw@chat.example.org'", text)      # withheld: kept
        self.assertEqual(oct(os.stat(self.env).st_mode & 0o777), "0o600")
        with self.assertRaises(site_settings.Refused):                                       # .env changed since
            site_settings.apply(changes, planned["base"], self.env)

    def test_what_cannot_be_changed_here(self):
        for changes, said in (({"set": {"BITS_GITHUB_TOKEN": "x"}}, "they are secrets"),
                              ({"set": {"BITS_CHAT_URL": "https://chat.example.org"}}, "they are secrets"),
                              ({"set": {"BITS_HOOK_URL": "https://a:b@h.example"}}, "they are secrets"),
                              ({"unset": ["GITLAB_API_URL"]}, "cannot be unset"),
                              ({"set": {"lower": "x"}}, "not a setting's name"),
                              ({"set": {"VM_RETENTION": "a'b"}}, "quote"),
                              ({"set": {"VM_RETENTION": "1\nBITS_GITHUB_TOKEN=x"}}, "on one line"),
                              ({"set": {"VM_RETENTION": "1\u2028BITS_GITHUB_TOKEN=x"}}, "on one line"),
                              ({"set": {"VM_NODES": "3"}}, "nor .env.example knows"),
                              ({"set": {"COMPOSE_PROJECT_NAME": "other"}}, "steer docker compose"),
                              ({"follow": ["VM_RETENTION"]}, "follow no fact"),
                              ({"facts": {"site": "x"}}, "not facts"),
                              ({"facts": {"gitlab_url": "nohost"}}, "has no host"),
                              ("nope", "mapping")):
            with self.assertRaises(site_settings.Refused, msg=changes) as e:
                site_settings.plan(changes, self.env)
            self.assertIn(said, str(e.exception), changes)
            self.assertNotIn("ghp_", str(e.exception))

    PROFILE = ("# our site\nfacts:\n  gitlab_url: https://gitlab.example.org\n"
               "env:\n  VM_RETENTION: '24'\n  BITS_CATALOG_TTL: 600\n")

    def test_what_the_site_trusts_is_changed_by_hand(self):
        # HH1: the helper takes bits-admin's word, so these never change through it.
        with open(os.path.join(self.dir, "example"), "a") as f:
            f.write("BITS_ADMINS_GROUP=\nBITS_ORCH_AUDIT_URL=\nBITS_WEBAUTHN_REQUIRE_UV=1\n"
                    "BITS_ORCH_OWNS_SET=\nBITS_IMAGE_TAG=\nBITS_ORCH_STORE_ANONYMOUS=\nBITS_FORGE_REFS=main\n")
        for changes in ({"set": {"BITS_ADMINS_GROUP": "evil"}}, {"set": {"BITS_ORCH_AUDIT_URL": ""}},
                        {"set": {"BITS_WEBAUTHN_REQUIRE_UV": "0"}}, {"set": {"BITS_ORCH_OWNS_SET": "0"}},
                        {"set": {"BITS_IMAGE_TAG": "other"}}, {"set": {"BITS_ORCH_STORE_ANONYMOUS": "1"}},
                        {"set": {"BITS_FORGE_REFS": "main,evil"}}, {"set": {"BITS_HOOK_URL": "https://h"}},
                        {"facts": {"gitlab_url": "https://gl.example.net"}}, {"facts": {"admins_group": "evil"}},
                        {"facts": {"console_project": "g/console"}},
                        {"profile": self.PROFILE.replace("gitlab.example.org", "gl.example.net")}):
            with self.assertRaises(site_settings.Refused, msg=changes) as e:
                site_settings.plan(changes, self.env)
            self.assertIn("by hand on the host", str(e.exception), changes)
        with open(self.env, "w") as f:                       # a derived key .env lacks is not added
            f.write("GITLAB_API_URL='https://gitlab.example.org/api/v4'\nVM_RETENTION='13'\n")
        diff = site_settings.plan({"set": {"VM_RETENTION": "24"}}, self.env)["diff"]
        self.assertEqual([d["key"] for d in diff], ["VM_RETENTION"])
        with open(self.env, "w") as f:
            f.write(self.ENV)
        with open(self.env) as f:
            self.assertEqual(f.read(), self.ENV)

    def test_a_profile_replaces_the_env(self):
        with open(self.env, "a") as f:
            f.write("VL_MAX_DISK='1GiB'\n")
        changes = {"profile": self.PROFILE}
        planned = site_settings.plan(changes, self.env)
        diff = {d["key"]: (d["old"], d["new"]) for d in planned["diff"]}
        self.assertEqual(diff["VM_RETENTION"], ("13", "24"))
        self.assertEqual(diff["BITS_CATALOG_TTL"], (None, "600"))
        self.assertEqual(diff["VL_MAX_DISK"], ("1GiB", None))                 # the profile does not name it
        self.assertFalse({"BITS_GITHUB_TOKEN", "BITS_CHAT_URL"} & set(diff))
        self.assertNotIn("ghp_", json.dumps(planned))
        done = site_settings.apply(changes, planned["base"], self.env)
        self.assertEqual(done["profile"], "site-profile.yaml")
        with open(self.env) as f:
            text = f.read()
        self.assertIn("BITS_GITHUB_TOKEN=ghp_kept_as_written", text)
        self.assertIn("BITS_CHAT_URL='https://u:pw@chat.example.org'", text)
        saved = os.path.join(self.dir, "site-profile.yaml")
        with open(saved) as f:
            self.assertEqual(f.read(), self.PROFILE)                      # as written, comments too
        self.assertEqual(oct(os.stat(saved).st_mode & 0o777), "0o600")
        again = site_settings.plan(changes, self.env)
        self.assertEqual(again["diff"], [])
        self.assertIsNone(site_settings.apply(changes, again["base"], self.env)["profile"])  # unchanged

    def test_what_a_profile_leaves_alone(self):
        with open(self.env, "a") as f:
            f.write("BITS_ORCH_AUDIT_TOKEN=/run/secrets/audit\nCOMPOSE_PROJECT_NAME=bits\n")
        planned = site_settings.plan({"profile": self.PROFILE + "  VL_RETENTION: 0x1f\n"}, self.env)
        diff = {d["key"]: d["new"] for d in planned["diff"]}
        self.assertFalse({"BITS_ORCH_AUDIT_TOKEN", "COMPOSE_PROJECT_NAME"} & set(diff))  # not named, kept
        self.assertEqual(diff["VL_RETENTION"], "0x1f")                     # as written, not 31
        self.assertTrue(any(n.startswith("COMPOSE_PROJECT_NAME: kept") for n in planned["notes"]))

    def test_a_profile_is_not_saved_through_a_link(self):
        planned = site_settings.plan({"profile": self.PROFILE}, self.env)
        os.symlink(self.env, os.path.join(self.dir, "site-profile.yaml"))
        with self.assertRaises(site_settings.Refused) as e:
            site_settings.apply({"profile": self.PROFILE}, planned["base"], self.env)
        self.assertIn("symbolic link", str(e.exception))
        with open(self.env) as f:
            self.assertEqual(f.read(), self.ENV)                            # nothing written
        os.unlink(self.env)
        os.mkfifo(self.env)
        with self.assertRaises(site_settings.Refused) as e:
            site_settings.plan({}, self.env)                                # no hang on a FIFO
        self.assertIn("not a file", str(e.exception))
        os.unlink(self.env)
        with open(self.env, "wb") as f:
            f.write(b"X='\xff'\n")
        with self.assertRaises(site_settings.Refused) as e:
            site_settings.plan({}, self.env)
        self.assertEqual(str(e.exception), ".env is not UTF-8 text")

    def test_a_profile_that_cannot_be_saved(self):
        planned = site_settings.plan({"profile": self.PROFILE}, self.env)
        real = site_profile.write_env
        failing = lambda path, text: (_ for _ in ()).throw(OSError(28, "No space")) if path.endswith(".yaml") \
            else real(path, text)
        with mock.patch.object(site_profile, "write_env", failing):
            done = site_settings.apply({"profile": self.PROFILE}, planned["base"], self.env)
        self.assertTrue(done["written"])                                   # .env is
        self.assertEqual((done["profile"], done["profile_error"]), (None, "site-profile.yaml not saved (OSError)"))

    def test_what_a_profile_cannot_do(self):
        for profile, said in (("env:\n  BITS_GITHUB_TOKEN: x\n", "they are secrets"),
                              ("facts: [\n", "not YAML (line"),
                              ("site: x\n", "nothing else"),
                              ("env: [a]\n", "are mappings"),
                              ("facts:\n  site: x\n", "not facts"),
                              ("env:\n  VM_RETENTION: true\n", "quote it"),
                              ("env:\n  VM_NODES: '3'\n", "nor .env.example knows"),
                              ("env:\n  BITS_HOOK_URL: https://a:b@h.example\n", "credential"),
                              ("env:\n  COMPOSE_PROJECT_NAME: other\n", "steer docker compose"),
                              ("env:\n  lower: x\n", "not settings' names"),
                              ("env:\n  1: x\n", "not settings' names"),
                              ("# from https://u:pw@h.example\nenv: {}\n", "credential on line 1"),
                              ('env:\n  BITS_HOOK_URL: "https://a:b\\x40h.example"\n', "credential in BITS_HOOK_URL")):
            with self.assertRaises(site_settings.Refused, msg=profile) as e:
                site_settings.plan({"profile": profile}, self.env)
            self.assertIn(said, str(e.exception), profile)
            self.assertNotIn("ghp_", str(e.exception))
        with self.assertRaises(site_settings.Refused) as e:
            site_settings.plan({"profile": self.PROFILE, "set": {"VM_RETENTION": "1"}}, self.env)
        self.assertIn("without other changes", str(e.exception))

    def test_a_derived_key_follows_the_facts_again(self):
        with open(self.env, "a") as f:
            f.write("BITS_FORGE_PROJECT='g/old'\n")
        changes = {"facts": {"console_project": "g/console"}, "follow": ["BITS_FORGE_PROJECT"]}
        with self.assertRaisesRegex(site_settings.Refused, "BITS_FORGE_PROJECT: only by hand"):
            site_settings.plan(changes, self.env)                    # every derived key is by hand
        diff = {d["key"]: d["new"] for d in site_settings.plan({"follow": ["GITLAB_API_URL"]}, self.env)["diff"]}
        self.assertNotIn("GITLAB_API_URL", diff)  # the fact it came from is kept

    def test_a_withheld_derived_key_stays_once(self):
        with open(self.env, "w") as f:
            f.write("GITLAB_API_URL='https://oauth2:glpat-X@gitlab.example.org/api/v4'\nVM_RETENTION='1'\n")
        site_settings.apply({"set": {"VM_RETENTION": "2"}}, site_settings.plan({"set": {"VM_RETENTION": "2"}},
                                                                           self.env)["base"], self.env)
        with open(self.env) as f:
            self.assertEqual(f.read().count("GITLAB_API_URL="), 1)
        planned = site_settings.plan({"set": {"VM_RETENTION": "3"}}, self.env)
        self.assertNotIn("glpat", json.dumps(planned))  # no fact comes from the withheld URL

    def test_unset_and_expansions(self):
        planned = site_settings.plan({"unset": ["VM_RETENTION"]}, self.env)
        self.assertEqual(planned["diff"], [{"key": "VM_RETENTION", "old": "13", "new": None}])
        with open(self.env, "a") as f:
            f.write("X=$HOME/x\n")
        with self.assertRaises(site_settings.Refused) as e:
            site_settings.plan({}, self.env)
        self.assertIn("compose would expand", str(e.exception))


if __name__ == "__main__":
    unittest.main()
