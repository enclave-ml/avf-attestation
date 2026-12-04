# Approving a build

The policy lists the VMs the verifier accepts, each as its complete set of
components. Every new APK build has a new code hash, so it is rejected until
you approve it.

## From the APK

```bash
python -m avf_attestation add-build policy.json app.apk
```

This computes the component the VM will report and adds it to `policy.json`,
creating the file if needed. `--replace` also removes older builds of the
same app. To only print the component:
`python -m avf_attestation component app.apk`.

| Field | Where it comes from |
| --- | --- |
| `name` | `apk:` and the package name |
| `security_version` | The APK's `versionCode` |
| `code_hash` | Root of the APK's Merkle tree (SHA-256, 4 KiB blocks), the same as in its v4 signature |
| `authority_hash` | SHA-512 of the signing certificate |

Approve the APK you will install, not a rebuild of it: a different toolchain
or signing key changes the hashes.

## From evidence

If a device reports more components than the APK, approve what it reports:

1. Capture one evidence object from the build, for example from a debug
   server log, as `evidence.json`.
2. `python -m avf_attestation show evidence.json` prints its components.
3. Add them to `approved_vms` as one entry.

`show` verifies nothing, so check the values independently, at least the
`authority_hash` against your signing certificate.

## Debuggable VMs

A debuggable VM reports `isVmSecure = false`, and the default policy rejects
it. While developing, `"require_secure_vm": false` accepts it. Its memory can
be read from the device, so never release real secrets to it. The verifier
logs a warning every time it accepts such a VM.

## Keys

Sign approved builds with a release key you control. Debug keys are per
machine and easy to copy. Remove entries for builds you no longer accept.
