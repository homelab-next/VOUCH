"""VOUCH: the verbs, and a signature that holds or does not, with throwaway keys made by ssh-keygen in each test's own folder."""

import base64
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from tests import support as s
from vouch import core

ANSWER_KEYS = {"schema", "verb", "ok", "state", "note"}


def call(*argv, env=None):
    done = subprocess.run([sys.executable, "-m", "vouch", *argv], cwd=s.REPO, capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **(env or {})})
    return done.returncode, done.stdout, done.stderr


def verify(paths, scheme="ssh-sig", *more):
    code, out, err = call("verify", "--statement", paths[0], "--signature", paths[1], "--public", paths[2], "--scheme", scheme, *more, "--json")
    lines = out.splitlines()
    assert len(lines) == 1, (out, err)
    answer = json.loads(lines[0])
    assert set(answer) == ANSWER_KEYS and answer["schema"] == "hub-verify-answer/1" and answer["verb"] == "verify", answer
    assert len(answer["note"]) <= 200 and "\n" not in answer["note"]
    assert (answer["state"] == "holds") == answer["ok"] and answer["state"] in ("holds", "does not hold")
    return code, answer


@s.need_tool
class Describe(unittest.TestCase):
    def test_describe_is_hub_verifier_1_and_changes_nothing(self):
        before = sorted(os.listdir(s.REPO))
        code, out, err = call("describe", "--json")
        self.assertEqual(code, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc, {"schema": "hub-verifier/1", "name": "vouch", "version": doc["version"], "kind": "verify", "contract": 1, "schemes": ["ssh-sig"],
                               "verbs": ["describe", "verify"]})
        self.assertLessEqual(len(doc["version"]), 60)
        self.assertEqual(sorted(os.listdir(s.REPO)), before)

    def test_the_script_answers_as_the_module_does(self):
        done = subprocess.run([sys.executable, str(s.REPO / "bin" / "vouch"), "describe", "--json"], capture_output=True, text=True, cwd="/", env={"PATH": os.environ["PATH"]})
        self.assertEqual(json.loads(done.stdout)["name"], "vouch")

    def test_no_ssh_keygen_is_said_plainly(self):
        folder = s.tmp(self)
        code, out, err = call("describe", "--json", env={"PATH": str(folder)})
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("ssh-keygen was not found", err)

    def test_an_ssh_keygen_without_the_verify_mode_is_said_plainly(self):
        folder = s.tmp(self)
        fake = folder / "ssh-keygen"
        fake.write_text("#!/bin/sh\necho 'ssh-keygen: unknown option -- Y' >&2\nexit 1\n")
        fake.chmod(0o755)
        code, out, err = call("describe", "--json", env={"PATH": str(folder)})
        self.assertEqual(code, 1)
        self.assertIn("does not support `-Y verify`", err)

    def test_odd_calls_are_usage_errors(self):
        for argv in ([], ["nonsense"], ["describe", "--extra"], ["verify", "--json"], ["verify", "--statement", "a", "--statement", "b"]):
            code, out, err = call(*argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(out, "")


@s.need_tool
class Verify(unittest.TestCase):
    def setUp(self):
        self.folder = s.tmp(self)
        self.key = s.make_key(self.folder)
        self.public = s.public_line(self.key) + "\n"
        self.text = s.statement()

    def hand(self, text=None, signature=None, public=None):
        signature = s.sign(self.folder, self.key, self.text) if signature is None else signature
        return s.hand_in(self.folder, self.text if text is None else text, signature, self.public if public is None else public)

    def fails(self, paths, reason, scheme="ssh-sig"):
        code, answer = verify(paths, scheme)
        self.assertEqual((code, answer["ok"], answer["state"]), (0, False, "does not hold"), answer)
        self.assertIn(reason, answer["note"])
        self.assertTrue(answer["note"])

    def test_a_good_signature_holds(self):
        code, answer = verify(self.hand())
        self.assertEqual((code, answer), (0, {"schema": "hub-verify-answer/1", "verb": "verify", "ok": True, "state": "holds", "note": ""}))

    def test_a_good_signature_in_one_line_holds(self):
        sig = s.sign(self.folder, self.key, self.text)
        body = "".join(l for l in sig.splitlines() if "-----" not in l)
        self.assertTrue(verify(self.hand(signature=body))[1]["ok"])
        self.assertTrue(verify(self.hand(signature=" ".join(sig.split())))[1]["ok"])

    def test_a_public_line_with_a_comment_holds_and_the_comment_goes_nowhere(self):
        self.assertTrue(verify(self.hand(public=self.public.strip() + " some comment\n"))[1]["ok"])

    def test_a_changed_statement_fails(self):
        self.fails(self.hand(text=s.statement(payload="2"), signature=s.sign(self.folder, self.key, self.text)), "does not hold for this statement")

    def test_a_wrong_key_fails(self):
        other = s.make_key(self.folder, "other")
        self.fails(self.hand(public=s.public_line(other) + "\n"), "another key than the registered one")

    def test_a_wrong_namespace_fails(self):
        self.fails(self.hand(signature=s.sign(self.folder, self.key, self.text, namespace="file")), "namespace file, not hub-decision")

    def test_a_malformed_proof_fails(self):
        for signature, reason in (("", "not base64"), ("not a signature at all!", "not base64"), ("AAAA", "no SSHSIG header"), ("U1NIU0lH", "no SSHSIG header"), (base64.b64encode(b"SSHSIG\0\0\0\1\0\0\0\xff").decode(), "cut short"),
                                  ("-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n", "not base64")):
            with self.subTest(signature):
                self.fails(self.hand(signature=signature), reason)

    def test_a_signature_cut_short_or_flipped_fails(self):
        sig = s.sign(self.folder, self.key, self.text)
        lines = sig.splitlines()
        self.fails(self.hand(signature="\n".join(lines[:2] + lines[-1:]) + "\n"), "")
        flipped = lines[:]
        flipped[-2] = flipped[-2][:-6] + ("A" if flipped[-2][-6] != "A" else "B") + flipped[-2][-5:]
        code, answer = verify(self.hand(signature="\n".join(flipped) + "\n"))
        self.assertFalse(answer["ok"])

    def test_a_malformed_statement_or_public_line_fails(self):
        sig = s.sign(self.folder, self.key, self.text)
        self.fails(self.hand(text="hello\n", signature=sig), "not a hub-statement/1")
        self.fails(self.hand(text=self.text + "extra: line\n", signature=sig), "not a hub-statement/1")
        for public in ("", "ssh-rsa AAAA\n", "ssh-ed25519 !!!\n", self.public + self.public, "ssh-ed25519 AAAA\n", "sk-ssh-ed25519@openssh.com " + self.public.split()[1] + "\n"):
            with self.subTest(public):
                code, answer = verify(self.hand(signature=sig, public=public))
                self.assertFalse(answer["ok"])
                self.assertTrue(answer["note"])

    def test_another_scheme_fails_and_so_does_an_odd_word(self):
        paths = self.hand()
        self.fails(paths, "not one this verifier knows", scheme="example-scheme")
        self.fails(paths, "not one plain word", scheme="a b;rm")

    def test_hostile_names_are_refused(self):
        paths = self.hand()
        for bad in ("-rf", "a b", "$(x)", "..", "x" * 80, ";ls", "é"):
            with self.subTest(bad):
                folder = Path(paths[0]).parent
                odd = folder / bad
                try:
                    odd.write_text(self.text)
                except OSError:
                    continue
                self.fails([str(odd), paths[1], paths[2]], "name of the statement file is odd")

    def test_a_link_a_device_a_folder_and_a_missing_file_are_refused(self):
        paths = self.hand()
        folder = Path(paths[0]).parent
        (folder / "link").symlink_to(paths[0])
        self.fails([str(folder / "link"), paths[1], paths[2]], "not a plain file")
        self.fails(["/dev/null", paths[1], paths[2]], "not in one folder")
        self.fails([str(folder), paths[1], paths[2]], "")
        self.fails([str(folder / "absent"), paths[1], paths[2]], "cannot be read")

    def test_a_path_outside_the_folder_handed_in_is_not_followed(self):
        paths = self.hand()
        elsewhere = self.folder / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "statement").write_text(self.text)
        self.fails([str(elsewhere / "statement"), paths[1], paths[2]], "not in one folder")

    def test_a_folder_that_is_a_link_elsewhere_is_judged_by_where_it_really_is(self):
        paths = self.hand()
        real = Path(paths[0]).parent
        bridge = self.folder / "bridge"
        bridge.symlink_to(real)
        self.assertTrue(verify([str(bridge / "statement"), str(bridge / "signature"), str(bridge / "public")])[1]["ok"])

    def test_oversized_input_is_refused(self):
        for index, limit in enumerate((core.MAX_STATEMENT, core.MAX_SIGNATURE, core.MAX_PUBLIC)):
            paths = self.hand()
            Path(paths[index]).write_text("a" * (limit + 1))
            with self.subTest(index):
                self.fails(paths, "larger than")

    def test_the_input_is_never_run_by_a_shell(self):
        marker = self.folder / "pwned"
        hostile = f"hub-statement/1\npurpose: $(touch {marker})\nprincipal: `touch {marker}`\nkey: ;touch {marker}\nrecord: x\nsha256: |touch {marker}\n"
        sig = s.sign(self.folder, self.key, hostile)
        self.assertTrue(verify(self.hand(text=hostile, signature=sig))[1]["ok"])
        self.assertFalse(marker.exists())
        source = (s.REPO / "vouch" / "core.py").read_text() + (s.REPO / "vouch" / "cli.py").read_text()
        self.assertNotIn("shell=True", source)
        self.assertNotIn("os.system", source)
        self.assertNotIn("socket", source)
        self.assertEqual(source.count("subprocess.run("), 2)

    def test_a_temp_folder_is_left_behind_by_nothing(self):
        import tempfile
        mine = self.folder / "t"
        mine.mkdir()
        old = tempfile.tempdir
        tempfile.tempdir = str(mine)
        self.addCleanup(setattr, tempfile, "tempdir", old)
        self.assertTrue(core.verify(self.text.encode(), s.sign(self.folder, self.key, self.text).encode(), self.public.encode(), "ssh-sig")[0])
        self.assertEqual(os.listdir(mine), [])


@s.need_tool
class Register(unittest.TestCase):
    """The optional `--keys FILE`: a revoked or unregistered key never verifies (HUB sets those aside itself before it asks; this is for a caller without HUB)."""

    def setUp(self):
        self.folder = s.tmp(self)
        self.key = s.make_key(self.folder)
        self.text = s.statement()
        sig = s.sign(self.folder, self.key, self.text)
        self.paths = s.hand_in(self.folder, self.text, sig, s.public_line(self.key) + "\n")

    def register(self, **kw):
        entry = {"id": "KEY-0001", "principal": "person:owner", "scheme": "ssh-sig", "public": s.public_line(self.key), **kw}
        lines = ['schema = "hub-keys/1"', "", "[[key]]"] + [f"{k} = {json.dumps(v)}".replace("True", "true").replace("False", "false") for k, v in entry.items() if v is not None]
        path = self.folder / "keys.toml"
        path.write_text("\n".join(lines) + "\n")
        return str(path)

    def test_a_registered_key_holds(self):
        self.assertTrue(verify(self.paths, "ssh-sig", "--keys", self.register())[1]["ok"])

    def test_a_revoked_key_never_verifies(self):
        code, answer = verify(self.paths, "ssh-sig", "--keys", self.register(revoked=True))
        self.assertEqual((answer["ok"], answer["note"]), (False, "the key is revoked"))

    def test_an_unregistered_key_never_verifies(self):
        code, answer = verify(self.paths, "ssh-sig", "--keys", self.register(id="KEY-0009"))
        self.assertEqual((answer["ok"], answer["note"]), (False, "the key is not in the register"))

    def test_another_person_another_scheme_or_another_public_line_never_verifies(self):
        for kw, reason in (({"principal": "person:ann"}, "another person"), ({"scheme": "other"}, "scheme"),
                           ({"public": s.public_line(s.make_key(self.folder, "x"))}, "not the registered one")):
            with self.subTest(kw):
                code, answer = verify(self.paths, "ssh-sig", "--keys", self.register(**kw))
                self.assertFalse(answer["ok"])
                self.assertIn(reason, answer["note"])

    def test_a_register_that_is_not_readable_fails(self):
        path = self.folder / "bad.toml"
        path.write_text("[[[ nope")
        self.assertFalse(verify(self.paths, "ssh-sig", "--keys", str(path))[1]["ok"])


if __name__ == "__main__":
    unittest.main()
