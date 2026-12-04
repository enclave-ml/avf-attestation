"""Verifies AVF protected VM attestation evidence."""

import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509

from . import chain as chain_checks
from .errors import AttestationError
from .extension import EMPTY_SEQUENCE, VmComponent, parse
from .policy import Policy

logger = logging.getLogger("avf_attestation")


@dataclass(frozen=True)
class Claims:
    """What verified evidence says about the VM."""
    challenge: bytes
    is_vm_secure: bool
    components: tuple[VmComponent, ...]


def read_claims(certificates: list[bytes]) -> Claims:
    """Parses the leaf's claims WITHOUT verifying anything. Use it to inspect evidence,
    for example to record the components of a new build before approving them."""
    if not certificates:
        raise AttestationError("no certificates")
    extension = parse(_load(certificates)[0])
    return Claims(extension.challenge, extension.is_vm_secure, extension.components)


def verify(certificates: list[bytes], challenge: bytes, roots: set[bytes], policy: Policy,
           now: datetime | None = None) -> Claims:
    """Verifies a DER certificate chain (leaf first) from AVmPayload_requestAttestation.

    Checks the chain up to one of `roots` (public keys, DER), that the leaf attests
    exactly `challenge`, and that the VM satisfies `policy`. Returns the claims or
    raises AttestationError naming the failed check."""
    chain = _load(certificates)
    chain_checks.check(chain, roots, now or datetime.now(timezone.utc))

    extension = parse(chain[0])
    if extension.trailing:
        if not (policy.allow_trailing_empty_sequence and extension.trailing == EMPTY_SEQUENCE):
            raise AttestationError("unexpected data after vmComponents")
        logger.warning("Accepted the undocumented empty SEQUENCE after vmComponents")
    if extension.challenge != challenge:
        raise AttestationError("evidence does not attest the expected challenge")
    if policy.require_secure_vm and not extension.is_vm_secure:
        raise AttestationError("VM is not reported as secure")

    names = [c.name for c in extension.components]
    if not names or len(set(names)) != len(names):
        raise AttestationError("VM components are missing or have duplicate names")
    if frozenset(extension.components) not in policy.approved_vms:
        raise AttestationError("VM components do not match an approved VM")
    if not extension.is_vm_secure:
        logger.warning("Accepted a VM that is not secure, for example a debuggable one: "
                       "its host can read its memory")
    return Claims(extension.challenge, extension.is_vm_secure, extension.components)


def _load(certificates: list[bytes]) -> list[x509.Certificate]:
    try:
        return [x509.load_der_x509_certificate(der) for der in certificates]
    except ValueError:
        raise AttestationError("certificate is not valid DER")
