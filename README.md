# avf-attestation

Verifies attestation evidence from Android protected VMs (pKVM, Android
Virtualization Framework).

A payload in a protected VM calls `AVmPayload_requestAttestation(challenge)`
and gets an X.509 chain whose leaf describes the VM. This library checks that
chain against a trusted root, checks the challenge, and matches the VM's
components against a policy you control.

## Status

v0.1. Tested against synthetic evidence with the structure of AVF's. Not yet
tested against a recorded device chain, and not audited.

## Install

```bash
pip install "git+https://github.com/enclave-ml/avf-attestation@v0.1.0"
```

## Use

```python
from avf_attestation import Policy, load_root, verify

roots = {load_root(open("google_root.pem", "rb").read())}
policy = Policy.load("policy.json")
claims = verify(certificates, challenge, roots, policy)  # raises AttestationError
```

`certificates` is the DER chain, leaf first. `challenge` is the exact value
the VM passed to `requestAttestation`.

To accept a new app build, add it to the policy from its APK:

```bash
avf-attestation add-build policy.json app.apk
```

To inspect or check evidence from the command line:

```bash
avf-attestation show evidence.json
avf-attestation verify evidence.json --root google_root.pem --policy policy.json --challenge <hex>
```

## Try it

No device needed:

```bash
pip install -e ".[test]" && python examples/verify_sample.py && pytest
```

## Docs

- [Approving a build](docs/approving-a-build.md)
- [Evidence format](docs/format.md)
- [What is and isn't checked](docs/security.md)
- [How the code is organised](docs/code.md)

## License

Apache-2.0
