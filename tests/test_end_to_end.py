"""End to end with HUB, when HUB is beside this repository (skipped otherwise): VOUCH is listed as the REAL verifier of a temp table, and a signed person's go gives go while
an unsigned one asks. HUB is only read: its example case and adapter are copied into this test's temp folder, and HUB runs from its folder as `python3 -m hublib`.

HUB refuses a real adapter where the account running it can write the table, the register or any path the verifier's command names, which must be absolute (`proving.can_write`, part 19 E2r). The test makes those files and their
folders read-only for this account (no patch of HUB). Where the account can still write them (root, a filesystem that ignores modes) HUB's refusal is the expected outcome:
the test says so and passes on that."""

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from tests import support as s

HUB = s.REPO.parent / "HUB"
REFUSED = "can be changed by the account running the hub"
ACTION = "action.isolate-workstation"
EVIDENCE = "ab" * 32


def hub(*argv):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-m", "hublib", *argv, "--json"], cwd=HUB, capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env, timeout=120)
    try:
        return done.returncode, json.loads(done.stdout)
    except ValueError:
        raise AssertionError((argv, done.stdout[-500:], done.stderr[-500:]))


@unittest.skipUnless(s.HAS_TOOL, "ssh-keygen is not installed")
@unittest.skipUnless((HUB / "hublib" / "__main__.py").is_file() and (HUB / "examples" / "cases" / "exec-demo").is_dir(), "HUB is not beside this repository (expected at ../HUB)")
class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.folder = s.tmp(self)
        self.case = self.folder / "store" / "cases" / "C-1"
        shutil.copytree(HUB / "examples" / "cases" / "exec-demo", self.case)                                           # a copy: nothing is written inside HUB
        (self.folder / "adapters").mkdir()
        (self.folder / "register").mkdir()
        for name in ("standin.py", "containment.json"):
            (self.folder / "adapters" / name).write_text((HUB / "examples" / "adapters" / name).read_text())
        (self.folder / "adapters" / "adapters.toml").write_text(
            '[act.containment]\ncommand = ["python3", "./standin.py", "--config", "./containment.json"]\nseconds = 20\n\n'            # no stand_in mark: REAL
            f'[verify.vouch]\ncommand = [{json.dumps(sys.executable)}, {json.dumps(str(s.REPO / "bin" / "vouch"))}]\nseconds = 30\n')
        self.key = s.make_key(self.folder)
        (self.folder / "register" / "keys.toml").write_text(
            f'schema = "hub-keys/1"\n\n[[key]]\nid = "KEY-0001"\nprincipal = "person:owner"\nscheme = "ssh-sig"\npublic = "{s.public_line(self.key)}"\n')
        (self.folder / "params.json").write_text('{"host": "ws-02"}')
        self.table, self.keys = str(self.folder / "adapters" / "adapters.toml"), str(self.folder / "register" / "keys.toml")
        for path in (self.table, self.keys):
            os.chmod(path, 0o444)
        for path in (self.folder / "adapters", self.folder / "register"):
            os.chmod(path, 0o555)

    def run_it(self, rid):
        return hub("exec", "run", str(self.case), rid, "--made-at", "2026-12-13T11:30:00Z", "--adapters", self.table, "--keys", self.keys)

    def test_a_signed_person_go_gives_go_and_an_unsigned_one_asks(self):
        code, made = hub("exec", "act", str(self.case), "--action", ACTION, "--params", str(self.folder / "params.json"), "--reason", "an intruder is active", "--evidence", EVIDENCE,
                         "--made-at", "2026-12-13T11:00:00Z", "--by", "model:helper", "--as-role", "incident-responder", "--adapters", self.table, "--keys", self.keys)
        message = json.dumps(made)
        if REFUSED in message:
            print(f"\n[end-to-end] expected outcome: HUB refused the real adapter because this account can write the table, the register or the verifier "
                  f"(proving.can_write); nothing was patched: {made['error']['message']}", file=sys.stderr)
            self.assertEqual(code, 1)
            return
        # the request exists though the model's own go is not proven; a person now decides
        newest = max((self.case / "exec" / "requests").glob("req-*.json"), key=lambda p: p.stat().st_mtime)
        request = json.loads(newest.read_text())
        decision = self.folder / "decision.json"
        decision.write_text(json.dumps({"schema": "phase-decision/1", "id": "dec-p-accept-1", "decision": "accept", "reason": "looked at it", "by": "person:owner",
                                        "made_at": "2026-12-13T11:10:00Z", "about": {"library": "hub", "item": request["id"], "item_sha256": request["sha256"]}}))
        code, said = hub("case", "add", str(self.case), "decisions", str(decision))
        self.assertEqual(code, 0, said)
        # 1. no proof: the gate asks and nothing runs
        code, said = self.run_it(request["id"])
        self.assertEqual(code, 3, said)
        self.assertEqual(said["data"]["gate"]["verdict"], "ask")
        self.assertIn("no proof is filed", json.dumps(said["data"]["gate"]))
        runs_before = sorted(p.name for p in (self.case / "exec" / "runs").glob("*"))
        # 2. the person signs the statement the hub built, with their key, namespace hub-decision
        code, said = hub("exec", "statement", str(self.case), "dec-p-accept-1", "--key", "KEY-0001", "--keys", self.keys)
        self.assertEqual(code, 0, said)
        signature = s.sign(self.folder, self.key, said["data"]["statement"])
        line = "".join(l for l in signature.splitlines() if "-----" not in l)
        (self.folder / "signature-line").write_text(line)
        code, said = hub("exec", "proof", str(self.case), "dec-p-accept-1", "--key", "KEY-0001", "--keys", self.keys, "--signature", str(self.folder / "signature-line"),
                         "--made-at", "2026-12-13T11:20:00Z")
        self.assertEqual(code, 0, said)
        # 3. with the proof filed, the verifier says it holds at the run and the gate passes
        code, said = self.run_it(request["id"])
        self.assertEqual(code, 0, said)
        gate = said["data"]["gate"]
        self.assertEqual(gate["verdict"], "go")
        self.assertIn("proven by KEY-0001 (ssh-sig), checked by vouch", json.dumps(gate))
        self.assertEqual(len(list((self.case / "exec" / "runs").glob("*"))), len(runs_before) + 1)


if __name__ == "__main__":
    unittest.main()
