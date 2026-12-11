"""The two verbs HUB calls: `describe --json` and `verify --statement F --signature F --public F --scheme W --json` (and, for a caller without HUB, an optional `--keys F`)."""

import sys

from vouch import core


def parse(argv, names, flags=()):
    """Every option once, no other word. Returns a dict or None."""
    found, i = {}, 0
    while i < len(argv):
        word = argv[i]
        if word in flags:
            found[word] = True
            i += 1
        elif word in names and i + 1 < len(argv) and word not in found:
            found[word] = argv[i + 1]
            i += 2
        else:
            return None
    return found


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    verb, rest = (argv[0] if argv else ""), argv[1:]
    if verb == "describe":
        if parse(rest, (), ("--json",)) is None:
            sys.stderr.write("usage: vouch describe --json\n")
            return 2
        problem = core.tool_problem()
        if problem:
            sys.stderr.write("vouch cannot work here: " + problem + "\n")
            return 1
        print(core.dump(core.describe()))
        return 0
    if verb == "verify":
        got = parse(rest, ("--statement", "--signature", "--public", "--scheme", "--keys"), ("--json",))
        if got is None or not all(k in got for k in ("--statement", "--signature", "--public", "--scheme")):
            sys.stderr.write("usage: vouch verify --statement FILE --signature FILE --public FILE --scheme WORD [--keys FILE] --json\n")
            return 2
        said = core.run_verify(got["--statement"], got["--signature"], got["--public"], got["--scheme"], got.get("--keys"))
        print(core.dump(said))
        return 0
    sys.stderr.write("usage: vouch describe --json | vouch verify --statement FILE --signature FILE --public FILE --scheme WORD --json\n")
    return 2
