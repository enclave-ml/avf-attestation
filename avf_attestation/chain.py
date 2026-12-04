"""Certificate chain checks."""

from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from .errors import AttestationError


def public_key_der(certificate: x509.Certificate) -> bytes:
    return certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_root(data: bytes) -> bytes:
    """Loads a self-signed CA certificate (PEM or DER) and returns its public key (DER).

    Raises ValueError if it is not a valid, self-signed CA certificate."""
    try:
        certificate = x509.load_pem_x509_certificate(data)
    except ValueError:
        certificate = x509.load_der_x509_certificate(data)
    if certificate.subject != certificate.issuer:
        raise ValueError("root certificate is not self-issued")
    try:
        if not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError("root certificate is not a CA")
    except x509.ExtensionNotFound:
        raise ValueError("root certificate has no basic constraints")
    try:
        certificate.verify_directly_issued_by(certificate)
    except (InvalidSignature, ValueError, TypeError):
        raise ValueError("root certificate is not self-signed")
    return public_key_der(certificate)


def check(chain: list[x509.Certificate], roots: set[bytes], now: datetime) -> None:
    """Checks validity periods, signatures, issuer constraints and the trusted root.

    `chain` is leaf first and ends with the root, which must be self-signed and
    have its public key in `roots`."""
    if len(chain) < 2:
        raise AttestationError("chain must contain at least a leaf and a root")
    for index, certificate in enumerate(chain):
        if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
            raise AttestationError(f"certificate {index} is outside its validity period")

    for index, (certificate, issuer) in enumerate(zip(chain, chain[1:] + chain[-1:])):
        try:
            certificate.verify_directly_issued_by(issuer)
        except (InvalidSignature, ValueError, TypeError):
            raise AttestationError(f"certificate {index} is not signed by the next certificate")

    if public_key_der(chain[-1]) not in roots:
        raise AttestationError("root is not trusted")

    # Always enforced: AVF gives every VM the private key of its leaf certificate, so without
    # this a VM could sign a fake leaf below its genuine one. See docs/security.md.
    for index, issuer in enumerate(chain[1:], start=1):
        _check_issuer(index, issuer, certificates_below=index - 1)


def _check_issuer(index: int, issuer: x509.Certificate, certificates_below: int) -> None:
    """An issuing certificate must be a CA allowed to sign certificates.

    `certificates_below` counts the CA certificates between it and the leaf,
    which its path length constraint limits."""
    try:
        constraints = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        raise AttestationError(f"certificate {index} issues certificates but has no basic constraints")
    if not constraints.ca:
        raise AttestationError(f"certificate {index} issues certificates but is not a CA")
    if constraints.path_length is not None and certificates_below > constraints.path_length:
        raise AttestationError(f"certificate {index} exceeds its path length constraint")
    try:
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return
    if not usage.key_cert_sign:
        raise AttestationError(f"certificate {index} issues certificates but its key usage forbids it")
