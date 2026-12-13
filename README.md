# VOUCH

VOUCH is the signature verifier that HUB's part 19 calls as an adapter of kind `verify`. It checks one SSH-format signature over one `hub-statement/1` by running OpenSSH's `ssh-keygen -Y verify`. Apache-2.0. Python 3.11 or later, standard library only; it needs `ssh-keygen` (OpenSSH) on the path.

## Status

Built: the two verbs HUB's contract names, `describe` and `verify` (version 0.1.0), the `ssh-sig` scheme, and an optional `--keys FILE` register check for a caller without HUB. Not built: any other scheme, and any check of time. It is a verifier only: it makes no keys and signs nothing.

## Try it

From a checkout:

```sh
python3 -m vouch describe --json
python3 -m vouch verify --statement FILE --signature FILE --public FILE --scheme ssh-sig --json
```

`describe` prints one line, `hub-verifier/1` (name `vouch`, kind `verify`, scheme `ssh-sig`) and exits 0; it exits 1 and prints nothing on standard output if `ssh-keygen` is missing. `verify` prints one line, `hub-verify-answer/1`, and exits 0 either way:

- a statement of six lines, signed in the namespace `hub-decision` by the key handed in, gives `"state": "holds"`;
- the same statement with a seventh line added gives `"state": "does not hold"` and the note `the statement is not a hub-statement/1 of six lines`.

How to make a key and a signature to try it on is in `docs/keys.md`. `bin/vouch` is the same program as a script.

## The parts

| Part | What it is |
|---|---|
| `describe` | say what the verifier is, after checking that `ssh-keygen` knows `-Y verify` |
| `verify` | check one signature over one statement against one public key line; `--keys FILE` also checks a register |
| `vouch/core.py`, `vouch/cli.py` | the checks, and the command line |

## What it does not do

It starts one program, `ssh-keygen`, and opens no connection. It does not prove that the person held or touched the key, or read what they signed; a signature says who, never when. It trusts `ssh-keygen` as installed. The full list is in `docs/contract.md`.

## Where it sits in the family

HUB calls it to prove that a person decided (HUB's `docs/part-19.md`). Revoked, unregistered or other-person keys never reach it. The family is described in https://github.com/homelab-next/HUB/blob/main/docs/family.md.

## Read more

- `docs/contract.md`: the contract it keeps, what it checks, what it does not check
- `docs/keys.md`: how a person registers a key, signs, and how HUB lists VOUCH
- `docs/testing.md`: what the tests make and cover

Tests: `python3 -m unittest discover -s tests -t .`. Licence: Apache-2.0, see `LICENSE`.

Before a push: `tools/check` (leak scan, copies, the suite); `tools/install-prepush-hook.sh` runs it on every push.
