"""Verifier for Android Virtualization Framework (pKVM) protected VM attestation."""

from .chain import load_root
from .errors import AttestationError
from .extension import VmComponent
from .policy import Policy, add_build
from .verify import Claims, read_claims, verify

__all__ = ["AttestationError", "Claims", "Policy", "VmComponent", "add_build", "load_root", "read_claims",
           "verify"]
__version__ = "0.1.0"
