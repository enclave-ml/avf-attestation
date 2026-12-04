# Startup guide

Use the command line to approve app builds and check evidence. No phone is
needed. Run every command from the repository root.

## Set up once

You need Python 3.10 or later. The code is the `avf_attestation/` folder; there
is nothing to install except its one dependency:

```bash
pip install -r requirements.txt
```

## Use it

Add an app build to a policy, computed from its APK:

```bash
python -m avf_attestation add-build policy.json app.apk
```

Show what some evidence claims, without judging it:

```bash
python -m avf_attestation show evidence.json
```

Verify evidence against a root certificate and a policy:

```bash
python -m avf_attestation verify evidence.json --root google_root.pem --policy policy.json --challenge <hex>
```

To record real evidence from a phone, run the delivery server in
attested-model-delivery with `DELIVERY_SAVE_EVIDENCE` set.

From another project, add this repository as a submodule and put its folder on
`PYTHONPATH`, as attested-model-delivery does.

## Tests

```bash
pip install pytest
python -m pytest
python -m examples.verify_sample
```

The sample verifies evidence made up on the spot, so it shows the checks
without a device.
