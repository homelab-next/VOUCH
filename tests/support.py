"""Helpers: a temp folder per test, throwaway ed25519 keys made with ssh-keygen inside it, statements and signatures."""

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HAS_TOOL = shutil.which("ssh-keygen") is not None


def need_tool(cls):
    return unittest.skipUnless(HAS_TOOL, "ssh-keygen is not installed")(cls)


def tmp(test):
    """A folder of this test's own, removed (permissions restored first) when the test ends."""
    folder = Path(tempfile.mkdtemp(prefix="vouch-test-"))

    def remove():
        for root, dirs, files in os.walk(folder):
            for name in dirs:
                os.chmod(os.path.join(root, name), 0o755)
        shutil.rmtree(folder, ignore_errors=True)

    test.addCleanup(remove)
    return folder


def make_key(folder, name="key"):
    """A throwaway ed25519 key pair, no passphrase, in `folder`. Returns the path of the private file; `<path>.pub` is the public half."""
    path = Path(folder) / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway-test-key", "-f", str(path)], check=True, stdin=subprocess.DEVNULL, capture_output=True)
    return path


def public_line(key):
    return " ".join(Path(str(key) + ".pub").read_text().split()[:2])


def statement(principal="person:owner", key="KEY-0001", record="phase-decision/1 DEC-0001", payload="1"):
    digest = hashlib.sha256(payload.encode()).hexdigest()
    return f"hub-statement/1\npurpose: hub-go\nprincipal: {principal}\nkey: {key}\nrecord: {record}\nsha256: {digest}\n"


def sign(folder, key, text, namespace="hub-decision", name="to-sign"):
    """`ssh-keygen -Y sign`; returns the armoured signature text."""
    target = Path(folder) / name
    target.write_text(text, encoding="ascii")
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace, str(target)], check=True, stdin=subprocess.DEVNULL, capture_output=True)
    done = Path(str(target) + ".sig")
    out = done.read_text(encoding="ascii")
    done.unlink()
    return out


def hand_in(folder, text, signature, public):
    """The three files as HUB writes them, into a new sub-folder. Returns the three paths."""
    base = Path(folder) / "verify"
    base.mkdir(exist_ok=True)
    paths = []
    for name, value in (("statement", text), ("signature", signature), ("public", public)):
        path = base / name
        path.write_text(value, encoding="ascii")
        paths.append(str(path))
    return paths


def readonly(path):
    os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
