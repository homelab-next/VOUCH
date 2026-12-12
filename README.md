# VOUCH

VOUCH is the signature verifier that HUB's part 19 calls as an adapter of kind `verify`. It is a Python standard-library program (no dependencies) that checks one
SSH-format signature over one `hub-statement/1` by running OpenSSH's `ssh-keygen -Y verify`. `ssh-keygen` is the only program it starts. It opens no connection.

    python3 -m vouch describe --json
    python3 -m vouch verify --statement FILE --signature FILE --public FILE --scheme ssh-sig --json

`bin/vouch` is the same program as a script.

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

## How a person registers a key

No hardware key is needed. Make an ordinary ed25519 key pair, with a passphrase, as the OWNING account (the second account that owns HUB's adapter table
and key register), so its private half is a file the account that runs HUB and its models cannot read:

    ssh-keygen -t ed25519 -f KEYFILE

Keep `KEYFILE` readable by the owning account only (mode 600 in a folder the hub's account cannot enter), or on another machine, and never load it into an
ssh-agent the hub's account can reach. Take the public half as one line (type and base64, no comment) and add it to HUB's register, the file named by
`--keys` (`hub-keys/1`), with the owning account:

    [[key]]
    id = "KEY-0001"
    principal = "person:owner"
    scheme = "ssh-sig"
    public = "ssh-ed25519 AAAA...the second field of KEYFILE.pub..."

A hardware key (`-t ed25519-sk`, `sk-ssh-ed25519@openssh.com AAAA...`) works the same way and also asks for a touch, if you have one. Either way, a key
file the hub's account can read proves nothing.

## How a person signs

HUB prints the statement (`hub exec statement CASE RECORD-ID --key KEY-0001 --keys REGISTER`). Save its six lines as `statement.txt`, read the lines above it, then sign
as the owning account, with the namespace `hub-decision` (it asks for the passphrase):

    ssh-keygen -Y sign -f KEYFILE -n hub-decision statement.txt

That writes `statement.txt.sig`. HUB's `hub-proof/1` takes the signature as ONE printable line, so flatten the base64 body (VOUCH also accepts the armoured text and
the armour words on one line):

    grep -v -- '-----' statement.txt.sig | tr -d '\n' > signature-line

## How HUB lists it

In the table of adapters (`--adapters FILE`), owner-only (HUB refuses a real adapter where its own account can write OR OWNS the table, the register, or any file or folder the verifier's command names, or runs as uid 0):

    [verify.vouch]
    command = ["/usr/bin/python3", "/path/to/VOUCH/bin/vouch"]
    seconds = 30

HUB now checks every path the command names, and refuses a program or script that is not an absolute path (a bare `python3` is looked up on a PATH that may not be yours) or one that this account, or a folder above it, can write; the verifier also runs with a fixed environment (`PATH=/usr/bin:/bin`, no `PYTHONPATH`).

The name must be `vouch`, since `describe` says so. Then, in HUB: `hub exec proof CASE RECORD-ID --key KEY-0001 --keys REGISTER --signature signature-line --made-at TIME`,
and `hub exec run ... --adapters TABLE --keys REGISTER`.

## Tests

    python3 -m unittest discover -s tests -t .

The tests make throwaway ed25519 keys with `ssh-keygen` inside each test's own temp folder and remove it with the test; no real or hardware key is used. The
end-to-end tests run only when HUB is beside this folder (`../HUB`); they copy HUB's example case into their own temp folder and write nothing inside HUB. There are two. One uses
read-only files and no patch: HUB now also refuses what the running account owns, so on a one-account machine it ends in HUB's refusal and checks only that. The other
(`EndToEndOneAccount`) replaces HUB's one test seam, `proving.can_write`, and runs the real path (statement, `ssh-keygen -Y sign`, `hub exec proof`, `hub exec run` asking this
verifier) to a `go`; it fails if HUB refuses.

## Licence

Apache-2.0, see `LICENSE`.
