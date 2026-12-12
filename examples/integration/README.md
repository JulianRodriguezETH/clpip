# Integration test against real PyJWT

Shows clpip running against a real library, not a toy verifier. It compares a
vulnerable and a patched version of PyJWT using the same sloppy verifier
(`verifier_sloppy.py`): it accepts RS256 and HS256 with the same key and does not
check `exp` or `aud`.

## Set up

```bash
python3 -m venv /tmp/vuln_env
/tmp/vuln_env/bin/pip install "pyjwt==2.12.1" "cryptography>=42"
# generates /tmp/jwtdemo_*.pem and /tmp/jwtdemo_sample.txt with setup_keys.py
python3 examples/integration/setup_keys.py
```

## Run

```bash
# against PyJWT 2.12.1 (vulnerable)
clpip run --sample @/tmp/jwtdemo_sample.txt --pubkey /tmp/jwtdemo_pub.pem \
  --privkey /tmp/jwtdemo_priv.pem \
  -- /tmp/vuln_env/bin/python examples/integration/verifier_sloppy.py

# against the system version (patched)
clpip run --sample @/tmp/jwtdemo_sample.txt --pubkey /tmp/jwtdemo_pub.pem \
  --privkey /tmp/jwtdemo_priv.pem \
  -- python3 examples/integration/verifier_sloppy.py
```

## What it shows (the honest result)

- **PEM/DER algorithm confusion**: PyJWT 2.12.1 **rejects** it thanks to its
  anti-confusion guard (CVE-2022-29217). On that path the library is hardened.
  CVE-2026-48526 triggers on the `PyJWK`/`PyJWKClient` path (JWK-format keys),
  which is a different verifier configuration and not the one this example tests.
- **Claim validation**: the sloppy verifier accepts expired tokens, tokens with
  no `exp` and tokens with the wrong `aud`/`iss` - in **both** PyJWT versions.
  clpip detects it and fails the build. This is where most real incidents
  happen: not in breaking the crypto, but in misconfiguring the library.

Conclusion: clpip's value is not breaking a library, but detecting how you
misconfigure it. The DER and mutation variants of the `alg_confusion` battery do
catch hand-rolled verifiers that have no guard.
