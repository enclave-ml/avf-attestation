"""What evidence the verifier accepts."""

import json
from dataclasses import dataclass
from pathlib import Path

from .extension import VmComponent


@dataclass(frozen=True)
class Policy:
    """`approved_vms` lists complete component sets; evidence must match one exactly.
    `require_secure_vm=False` also accepts debuggable VMs, which are not confidential.
    Use it only while developing."""
    approved_vms: tuple[frozenset[VmComponent], ...]
    require_secure_vm: bool = True
    allow_trailing_empty_sequence: bool = True

    def __post_init__(self):
        if not self.approved_vms or not all(self.approved_vms):
            raise ValueError("policy needs at least one nonempty approved VM")

    @classmethod
    def from_json(cls, value: dict) -> "Policy":
        known = {"approved_vms", "require_secure_vm", "allow_trailing_empty_sequence"}
        unknown = set(value) - known
        if unknown:
            raise ValueError(f"unknown policy fields: {sorted(unknown)}")
        approved = tuple(frozenset(VmComponent.from_json(c) for c in vm["components"])
                         for vm in value["approved_vms"])
        options = {k: value[k] for k in known - {"approved_vms"} if k in value}
        for name, option in options.items():
            # bool("false") is True, so a quoted value must not slip through.
            if not isinstance(option, bool):
                raise ValueError(f"{name} must be true or false, not {option!r}")
        return cls(approved, **options)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_json(json.loads(Path(path).read_text()))


def add_build(policy: dict, component: VmComponent, replace: bool = False) -> bool:
    """Adds a VM of one component to a policy in JSON form. With `replace`, first removes
    the VMs that are only an older build of the same component. Returns False if the
    build was already approved."""
    entry = {"components": [component.to_json()]}
    vms = policy.setdefault("approved_vms", [])
    if entry in vms:
        return False
    if replace:
        vms[:] = [vm for vm in vms if [c["name"] for c in vm["components"]] != [component.name]]
    vms.append(entry)
    Policy.from_json(policy)  # the result must still be a valid policy
    return True
