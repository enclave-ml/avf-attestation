# avf-attestation

Python library and CLI that verifies attestation from Android protected VMs
(pKVM, AVF): the certificate chain, the challenge, and the VM's components
against a policy of approved builds.

## Get started

**[Startup guide](docs/startup-guide.md)**: set it up and use the command line. No phone needed.

```python
claims = verify(certificates, challenge, roots, Policy.load("policy.json"))
```

```bash
python -m avf_attestation add-build policy.json app.apk
```

## Docs

- [Approving a build](docs/approving-a-build.md), [evidence format](docs/format.md)
- [Code](docs/code.md)

Apache-2.0
