# Testing


    python3 -m unittest discover -s tests -t .

The tests make throwaway ed25519 keys with `ssh-keygen` inside each test's own temp folder and remove it with the test; no real or hardware key is used. The
end-to-end tests run only when HUB is beside this folder (`../HUB`); they copy HUB's example case into their own temp folder and write nothing inside HUB. There are two. One uses
read-only files and no patch: HUB now also refuses what the running account owns, so on a one-account machine it ends in HUB's refusal and checks only that. The other
(`EndToEndOneAccount`) replaces HUB's one test seam, `proving.can_write`, and runs the real path (statement, `ssh-keygen -Y sign`, `hub exec proof`, `hub exec run` asking this
verifier) to a `go`; it fails if HUB refuses.
