"""Check one SSH-format signature over one hub statement with `ssh-keygen -Y verify`.

Everything handed in is data. The only program started is ssh-keygen, as an argument list (never a shell), in a small environment, in a folder of its own that is
removed afterwards. No network is used."""

import base64
import binascii
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import tomllib

NAMESPACE = "hub-decision"
SCHEME = "ssh-sig"
NAME = "vouch"
SIGNER = "vouch-signer"                       # the one identity written into the allowed-signers file it builds
MAX_STATEMENT, MAX_SIGNATURE, MAX_PUBLIC, MAX_KEYS = 4096, 16384, 4096, 1 << 20
KEY_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com")
BEGIN, END = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"
NAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$")
WORD_OK = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
BASE64_OK = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
SSH_SECONDS = 20


class Refused(Exception):
    """A plain reason, one line, that the signature does not hold or the input is refused."""


def clip(text, n=200):
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 3] + "..."


def tool():
    return shutil.which("ssh-keygen")


def tool_problem():
    """None when ssh-keygen exists and knows `-Y verify`; else one plain sentence."""
    path = tool()
    if path is None:
        return "ssh-keygen was not found on PATH: install OpenSSH (7.8 or later) so that `ssh-keygen -Y verify` exists"
    try:
        done = subprocess.run([path, "-Y", "verify"], stdin=subprocess.DEVNULL, capture_output=True, timeout=SSH_SECONDS, env=small_env())
    except (OSError, subprocess.SubprocessError) as error:
        return clip(f"ssh-keygen at {path} could not be run: {error}")
    said = (done.stdout + done.stderr).decode("utf-8", "replace").lower()
    if "unknown option" in said or "illegal option" in said or "invalid option" in said or "unsupported" in said or "unknown signature" in said or not said.strip():
        return "this ssh-keygen does not support `-Y verify`: install OpenSSH 8.0 or later"
    if "namespace" not in said and "verify" not in said and "usage" not in said:
        return "this ssh-keygen did not answer `-Y verify` as OpenSSH does"
    return None


def small_env():
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "HOME": "/nonexistent"}


def read_bounded(path, limit, what):
    """Read one regular file (not a link, not a device) of at most `limit` bytes, whose folder holds no link in the way; else Refused."""
    path = str(path)
    base = os.path.basename(path)
    if not NAME_OK.match(base):
        raise Refused(f"the name of the {what} file is odd: only letters, digits, dot, dash and underscore are read")
    try:
        info = os.lstat(path)
    except OSError:
        raise Refused(f"the {what} file cannot be read") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise Refused(f"the {what} file is not a plain file")
    if info.st_size > limit:
        raise Refused(f"the {what} file is larger than {limit} bytes")
    try:
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        raise Refused(f"the {what} file cannot be read") from None
    if len(data) > limit:
        raise Refused(f"the {what} file is larger than {limit} bytes")
    return data


def same_folder(*paths):
    folders = {os.path.realpath(os.path.dirname(os.path.abspath(p))) for p in paths}
    if len(folders) != 1:
        raise Refused("the statement, signature and public files are not in one folder: nothing outside what the hub handed in is read")


def check_statement(data):
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("the statement is not plain ASCII text") from None
    lines = text.split("\n")
    if not text.endswith("\n") or len(lines) != 7 or lines[-1] != "" or lines[0] != "hub-statement/1" or any(not l.isprintable() for l in lines):
        raise Refused("the statement is not a hub-statement/1 of six lines")
    return {l.split(": ", 1)[0]: l.split(": ", 1)[1] for l in lines[1:6] if ": " in l}


def check_public(data):
    """One line: `ssh-ed25519 BASE64 [comment]`. Returns (type, base64). Options and comments are never carried into the allowed-signers file."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("the public key is not plain ASCII text") from None
    text = text.rstrip("\n")
    if "\n" in text or "\r" in text or not text.strip():
        raise Refused("the public key is not one line")
    parts = text.split(None, 2)
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise Refused("the public key is not an ssh-ed25519 or sk-ssh-ed25519@openssh.com key line")
    if not BASE64_OK.match(parts[1]):
        raise Refused("the public key is not base64")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise Refused("the public key is not base64") from None
    if len(blob) < 4:
        raise Refused("the public key is cut short")
    (n,) = struct.unpack(">I", blob[:4])
    if blob[4:4 + n] != parts[0].encode("ascii"):
        raise Refused("the public key line names one key type and carries another")
    return parts[0], parts[1], blob


def normalise_signature(data):
    """Accept the armoured signature as `ssh-keygen -Y sign` writes it, or one line (the armour words and the base64 body separated by spaces, or the body alone).
    Returns (armoured text, binary blob)."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("the signature is not plain ASCII text") from None
    body = text.replace(BEGIN, " ").replace(END, " ")
    body = "".join(body.split())
    if not body or not BASE64_OK.match(body):
        raise Refused("the signature is not an SSH signature: its body is not base64")
    try:
        blob = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        raise Refused("the signature is not an SSH signature: its body is not base64") from None
    rows = [body[i:i + 70] for i in range(0, len(body), 70)]
    return BEGIN + "\n" + "\n".join(rows) + "\n" + END + "\n", blob


def read_string(blob, at):
    if at + 4 > len(blob):
        raise Refused("the signature is cut short")
    (n,) = struct.unpack(">I", blob[at:at + 4])
    if n > len(blob) - at - 4:
        raise Refused("the signature is cut short")
    return blob[at + 4:at + 4 + n], at + 4 + n


def look_in_signature(blob):
    """The public-key blob and the namespace the signature carries (the SSHSIG layout), with no cryptography."""
    if blob[:6] != b"SSHSIG" or len(blob) < 10:
        raise Refused("the signature is not an SSH signature (no SSHSIG header)")
    key, at = read_string(blob, 10)
    namespace, at = read_string(blob, at)
    return key, namespace.decode("ascii", "replace")


def verify(statement, signature, public, scheme):
    """Return (holds, note). `statement`, `signature`, `public` are the bytes handed in."""
    if scheme != SCHEME:
        return False, f"the scheme {clip(scheme, 40)} is not one this verifier knows; it checks {SCHEME}"
    problem = tool_problem()
    if problem:
        return False, problem
    check_statement(statement)
    key_type, key_b64, key_blob = check_public(public)
    armoured, blob = normalise_signature(signature)
    signed_key, namespace = look_in_signature(blob)
    if namespace != NAMESPACE:
        return False, f"the signature was made for the namespace {clip(namespace, 40)}, not {NAMESPACE}"
    if signed_key != key_blob:
        return False, "the signature was made by another key than the registered one"
    work = tempfile.mkdtemp(prefix="vouch-")
    try:
        allowed, sig = os.path.join(work, "allowed_signers"), os.path.join(work, "signature")
        with open(allowed, "w", encoding="ascii") as handle:
            handle.write(f'{SIGNER} namespaces="{NAMESPACE}" {key_type} {key_b64}\n')
        with open(sig, "w", encoding="ascii") as handle:
            handle.write(armoured)
        try:
            done = subprocess.run([tool(), "-Y", "verify", "-f", allowed, "-I", SIGNER, "-n", NAMESPACE, "-s", sig], input=statement, capture_output=True,
                                  timeout=SSH_SECONDS, cwd=work, env=small_env())
        except subprocess.TimeoutExpired:
            return False, "ssh-keygen took too long"
        except OSError as error:
            return False, clip(f"ssh-keygen could not be run: {error}")
        if done.returncode == 0:
            return True, ""
        return False, "the signature does not hold for this statement and this key"
    finally:
        shutil.rmtree(work, ignore_errors=True)


def look_up(register_text, statement_fields, public_line):
    """Optional check against a hub-keys/1 register: the key of the statement must be listed, not revoked, registered to the statement's person and carry the same public line.
    Returns None when it passes, else a plain reason. HUB does this itself before it asks; this is for a caller that asks without HUB."""
    try:
        doc = tomllib.loads(register_text)
    except tomllib.TOMLDecodeError:
        return "the register of keys is not readable"
    if doc.get("schema") != "hub-keys/1" or not isinstance(doc.get("key"), list):
        return "the register of keys is not a hub-keys/1"
    found = [k for k in doc["key"] if isinstance(k, dict) and k.get("id") == statement_fields.get("key")]
    if not found:
        return "the key is not in the register"
    key = found[0]
    if key.get("revoked") is True:
        return "the key is revoked"
    if key.get("principal") != statement_fields.get("principal"):
        return "the key is registered to another person"
    if key.get("scheme") != SCHEME:
        return "the key's scheme is not " + SCHEME
    if " ".join(str(key.get("public", "")).split()[:2]) != " ".join(public_line.split()[:2]):
        return "the public key handed in is not the registered one"
    return None


def describe():
    return {"schema": "hub-verifier/1", "name": NAME, "version": "0.1.0", "kind": "verify", "contract": 1, "schemes": [SCHEME], "verbs": ["describe", "verify"]}


def answer(holds, note, failed=False):
    return {"schema": "hub-verify-answer/1", "verb": "verify", "ok": bool(holds), "state": "holds" if holds else ("failed" if failed else "does not hold"), "note": clip(note)}


def run_verify(statement_path, signature_path, public_path, scheme, keys_path=None):
    """Always returns a hub-verify-answer/1 dict; a refusal is `does not hold` with its reason."""
    try:
        if not WORD_OK.match(scheme or ""):
            raise Refused("the scheme is not one plain word")
        same_folder(statement_path, signature_path, public_path)
        statement = read_bounded(statement_path, MAX_STATEMENT, "statement")
        signature = read_bounded(signature_path, MAX_SIGNATURE, "signature")
        public = read_bounded(public_path, MAX_PUBLIC, "public key")
        if keys_path:
            fields = check_statement(statement)
            why = look_up(read_bounded(keys_path, MAX_KEYS, "register").decode("utf-8", "replace"), fields, public.decode("ascii", "replace"))
            if why:
                return answer(False, why)
        holds, note = verify(statement, signature, public, scheme)
        return answer(holds, note)
    except Refused as why:
        return answer(False, str(why))
    except Exception as error:                                   # never a traceback: a surprise is a failure to verify
        return answer(False, f"the verifier met a fault: {type(error).__name__}")


def dump(doc):
    return json.dumps(doc, sort_keys=True)
