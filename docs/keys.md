# Keys: register, sign, list

## Try it on a throwaway key

In a folder of your own (a throwaway key, for trying VOUCH only; a real key is made as described below):

    ssh-keygen -q -t ed25519 -N "" -f k
    cut -d' ' -f1,2 k.pub > pub
    printf 'hub-statement/1\npurpose: hub-go\nprincipal: person:owner\nkey: KEY-0001\nrecord: phase-decision/1 DEC-0001\nsha256: %s\n' "$(printf 1 | sha256sum | cut -d' ' -f1)" > statement.txt
    ssh-keygen -q -Y sign -f k -n hub-decision statement.txt
    python3 -m vouch verify --statement statement.txt --signature statement.txt.sig --public pub --scheme ssh-sig --json

The last command prints `"state": "holds"`. Add a line to `statement.txt` and it prints `"state": "does not hold"`.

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
