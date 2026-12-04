# Evidence format

`AVmPayload_requestAttestation` returns a certificate chain, leaf first, ending
in Google's root. The leaf's public key is a key the VM can use; this library
does not need it. The leaf carries one extension:

OID `1.3.6.1.4.1.11129.2.1.29.1`

The evidence is a certificate chain, leaf first. The verifier reads the
claims from the leaf and checks every link up to a trusted Google root:

![The certificate chain from the VM leaf to a Google root](images/certificate-chain.svg)

```text
AttestationExtension ::= SEQUENCE {
    attestationChallenge  OCTET STRING,       -- what the VM passed in, up to 64 bytes
    isVmSecure            BOOLEAN,            -- false for debuggable VMs
    vmComponents          SEQUENCE OF VmComponent,
}

VmComponent ::= SEQUENCE {
    name             UTF8String,              -- e.g. "apk:com.example.app"
    securityVersion  INTEGER,
    codeHash         OCTET STRING,
    authorityHash    OCTET STRING,            -- hash of the signing certificate
}
```

The parser accepts DER only: definite, minimal lengths and canonical integers.

## Unknowns

- Some device chains have an empty `SEQUENCE` after `vmComponents`. Its
  meaning is not documented. It is accepted by default and can be refused
  with `allow_trailing_empty_sequence: false`. Anything else after
  `vmComponents` is rejected.
- Which components appear depends on the VM. Prototype payloads have shown
  only their APK. Approve whatever set your build reports, completely.

## As JSON

When evidence travels as JSON, it uses the format from `model-delivery-spec`:

```json
{"format": "avf-x509", "certificates": ["<base64 DER, leaf first>"]}
```

The CLI reads this, or a PEM file with the chain.
