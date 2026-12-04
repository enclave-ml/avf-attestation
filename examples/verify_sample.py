"""Verifies synthetic evidence against examples/policy.json. No device needed:

    python -m examples.verify_sample   (from the repository root)

The chain is generated here, so it shows the checks, not a real device."""

import hashlib
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from avf_attestation import AttestationError, Policy, verify
from avf_attestation.testing import SampleChain, extension

policy = Policy.load(Path(__file__).with_name("policy.json"))

# Server: a fresh nonce. pVM: a fresh key, and evidence over SHA-256(nonce || key).
nonce = secrets.token_bytes(32)
pvm_key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
challenge = hashlib.sha256(nonce + pvm_key).digest()
chain = SampleChain(extension(challenge))

claims = verify(chain.certificates, challenge, {chain.root_public_key}, policy)
print(f"accepted: secure={claims.is_vm_secure}, components={[c.name for c in claims.components]}")

try:
    verify(chain.certificates, hashlib.sha256(b"replayed").digest(), {chain.root_public_key}, policy)
except AttestationError as error:
    print(f"rejected as expected: {error}")
