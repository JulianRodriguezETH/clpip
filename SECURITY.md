# Security policy

## Reporting a vulnerability

If you find a security flaw in clpip, do not open a public issue. Report it
privately through the repository's **GitHub Security Advisories** (the *Security*
tab → *Report a vulnerability*) or by direct message to
[@julian9eth](https://x.com/julian9eth).

Include, if you can: the clpip version, steps to reproduce and the impact you
see. I aim to respond within a few days.

## Scope and responsible use

clpip generates malformed tokens and honeytokens for **defensive** purposes:
testing your own verifier and detecting intrusions in your systems. Use it only
against systems you own or have explicit written permission for. HTTP mode
rejects non-owned hosts by default for exactly this reason.

Using this tool against third-party systems without authorization may be illegal
and is not endorsed by the project.
