"""The error every failed check raises."""


class AttestationError(Exception):
    """Evidence was rejected. The message names the failed check."""
