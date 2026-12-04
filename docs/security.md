# What is and isn't checked

## Checked

| Check | Fails with |
| --- | --- |
| Every certificate is within its validity period | `outside its validity period` |
| Each certificate is signed by the next; the last is self-signed | `not signed by the next certificate` |
| The root's public key is one you trust | `root is not trusted` |
| Issuers are CAs allowed to sign certificates, within path length | `not a CA`, `key usage`, `path length` |
| The extension is well-formed DER | `malformed extension: ...` |
| The challenge is exactly the expected one | `does not attest the expected challenge` |
| `isVmSecure` is true | `not reported as secure` |
| The components match one approved set exactly | `do not match an approved VM` |

With `require_secure_vm: false`, debuggable VMs pass this check. Their
memory is readable from the device, so use it only while developing; every
such VM accepted is logged as a warning.

The CA checks cannot be turned off. AVF gives each VM the private key of its
own leaf certificate, so any VM, even a debuggable one running another APK,
could sign a fake leaf that claims an approved VM and place it below its
genuine one. Every signature in such a chain verifies; only the rule that a
non-CA certificate may not issue certificates rejects it. These checks have
not been tried on a real device chain yet. If a genuine chain fails them,
please open an issue with the failing certificate's index.

## Not checked

- **Revocation.** Certificates are not checked against any revocation list.
- **The VM's OS and firmware.** Microdroid, pvmfw and pKVM are not listed in
  the components. You rely on Google's attestation service and `isVmSecure`
  for them. They are part of your trusted computing base.
- **Freshness.** Generate a fresh challenge per attestation, use it once, and
  bind anything you release to it. The library only compares bytes.
- **The device itself.** The chain says a genuine AVF stack attested this VM.
  It says nothing about the apps or the user on the device.

## Reporting issues

See [SECURITY.md](../SECURITY.md).
