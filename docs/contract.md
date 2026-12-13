# What VOUCH keeps, checks and does not check

## The contract it keeps (HUB docs/part-19.md, section 3.4)

- `describe --json` prints one line, `hub-verifier/1`: name `vouch` (the name the table gives it), kind `verify`, contract 1, scheme `ssh-sig`, verbs `describe`
  and `verify`. It first checks that `ssh-keygen` exists and knows `-Y verify`; if not it prints nothing on standard output, says why on standard error (for example
  `ssh-keygen was not found on PATH`) and exits 1, which HUB reads as an unusable verifier.
- `verify ...` prints one line, `hub-verify-answer/1`: `ok`, `state` (`holds` or `does not hold`) and a plain `note` of at most 200 characters. It exits 0.
  Every refusal is `does not hold` with its reason; it never prints a traceback.

## What it checks

1. The scheme is `ssh-sig`; the three files are plain files (no link, no device) of one folder, with plain names, within size bounds
   (statement 4 KiB, signature 16 KiB, public line 4 KiB).
2. The statement is a `hub-statement/1` of six ASCII lines. The public line is one `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` key (an options field, a
   second line or a mismatched key type is refused; a comment is dropped).
3. The signature carries the namespace **`hub-decision`** and was made by the key that was handed in.
4. `ssh-keygen -Y verify -f ALLOWED -I vouch-signer -n hub-decision -s SIGNATURE < STATEMENT`, with an allowed-signers file that VOUCH builds in a temp folder of its
   own (one line, the one public key, restricted to the namespace) and removes afterwards. With a hardware key (`sk-`) OpenSSH also requires the touch flag
   (user presence) in the signature, as it does by default.

Revoked, unregistered, other-person or out-of-scheme keys never reach this program: HUB sets them aside from the register (`hub-keys/1`) and asks only about a key
that is listed, not revoked and registered to the person. For a caller without HUB, `verify` also takes `--keys FILE`: the statement's `key:` must be in that register,
not `revoked = true`, registered to the statement's `principal`, of scheme `ssh-sig`, with the same public line.

## What it does not check

- That the person held the key, or touched it, or read what they signed. A signature proves that a registered key signed these bytes (part 19, section 6).
- The statement's meaning: HUB builds it from the record and decides what a proof is worth.
- Time. A signature says who, never when. No expiry is read.
- Anything about the machine it runs on. It trusts `ssh-keygen` as installed.
