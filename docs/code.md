# How the code is organised

The package is `avf_attestation/`. To use it, copy it or add this repository
as a submodule, and put the repository on `PYTHONPATH`.

| Module | Does |
| --- | --- |
| `verify.py` | `verify()`: runs every check in order and returns the claims. `read_claims()` reads them without checking |
| `chain.py` | Certificate chain: validity, signatures, trusted root, CA constraints |
| `extension.py` | DER parser for the AVF attestation extension, and `VmComponent` |
| `policy.py` | `Policy` (which VMs to accept) and `add_build()` for policy files |
| `apk.py` | The component an APK reports, computed from the APK: manifest, Merkle root, signing certificate |
| `__main__.py` | The command line, `python -m avf_attestation` |
| `testing.py` | Builds synthetic chains for tests and examples |
| `errors.py` | `AttestationError`, raised by every failed check |

`verify()` checks in this order: the chain, the extension's encoding, the
challenge, `isVmSecure`, then the components. It stops at the first failure
and the error names it.

`apk.py` reads three APK structures with nothing but the standard library:
the binary `AndroidManifest.xml` (package and `versionCode`), the APK Signing
Block (v3, else v2, first signer's certificate), and the whole file for the
Merkle tree. Its tests use `tests/data/tiny.apk`, signed by the SDK tools.
