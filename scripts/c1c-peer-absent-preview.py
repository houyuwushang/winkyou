"""Read one unsigned peer-absent plan from stdin and print a redacted preview.

This standalone reviewer has no signing key, trust registry or product entry
point. A valid shape says nothing about the state of a host or its artifacts.
"""

import hashlib
import json
import re
import sys
from typing import NamedTuple


MAX_BYTES = 64 * 1024
HEADER = {
    "authority_schema_revision": "winkyou-gate-c1c-peer-absent/1",
    "document_kind": "unsigned_preview",
    "purpose": "peer_absent",
    "operator": "maintainer",
}
POLICY = {
    "layout": "disposable-endpoints-and-router/1",
    "scenario": "predictive_apdm_pair",
    "profile": "predictive_edm/1",
    "resource_class": "predictive_32/1",
    "exact_cost_reference": "gate-c/predictive_32/1",
    "mapping_set_role": None,
    "containment_authorization": None,
    "session_liveness_mode": "challenge_v1",
    "initiator_missed_rounds": 3,
    "responder_missed_rounds": 3,
    "absolute_session_ceiling": "2m0s",
    "endpoint_os": "linux",
    "topology": "isolated_test_net_pair/1",
    "allow_global_conntrack_ceiling": False,
    "allow_host_network_changes": False,
    "responder_staged": False,
    "responder_sshd": False,
    "stop_before_commit": True,
    "expected_terminal_and_fault_stage": {"terminal": "oob_stream_closed", "stage": "present"},
}
LIMITS = {
    "concurrent_sessions": 1,
    "pairings": 1,
    "router_starts": 1,
    "initiator_runs": 1,
    "ssh_processes": 1,
    "responder_runs": 0,
    "endpoint_udp_sockets": 0,
    "endpoint_udp_packets": 0,
    "candidates": 0,
    "attempt_retries": 0,
    "credential_window_seconds": 600,
}
PENDING = ("root_risk_accepted_by_operator", "unused_credential_verified", "single_invocation_verified")


class Rejected(ValueError):
    """Only fixed, non-sensitive labels may reach the CLI."""


class Bindings(NamedTuple):
    environment_sha256: str
    policy_sha256: str
    materials_sha256: str
    tools_sha256: str
    exact_sha: str
    toolchain: str
    initiator_binary_sha256: str
    responder_binary_sha256: str
    router_binary_sha256: str
    initiator_configuration_sha256: str
    responder_configuration_sha256: str
    dependency_and_configuration_sha256: str
    router_dependency_and_configuration_sha256: str


class RiskEvidence(NamedTuple):
    drop_privileges: str
    syscall_filesystem_isolation: str
    low_privilege_parser: str


class UnsignedPreview(NamedTuple):
    draft_sha256: str
    bindings: Bindings
    risks: RiskEvidence
    policy: dict
    limits: dict


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise Rejected("duplicate_key")
        obj[key] = value
    return obj


def reject_number(_):
    raise Rejected("number")


def count(token):
    # All integer fields in this revision are non-negative and at most 600.
    if token.startswith("-") or len(token) > 3:
        raise Rejected("number")
    return int(token)


def members(obj, fields, reason):
    if not isinstance(obj, dict) or obj.keys() != set(fields):
        raise Rejected(reason)


def fixed(value, expected, reason):
    # Python considers True equal to 1. Policy and resource limits distinguish them.
    if type(value) is not type(expected):
        raise Rejected(reason)
    if isinstance(expected, dict):
        members(value, expected, reason)
        for key, item in expected.items():
            # Only keys from the fixed schema may appear in a rejection label.
            fixed(value[key], item, reason + "." + key)
    elif value != expected:
        raise Rejected(reason)


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise Rejected("digest")
    return value


def bindings(obj):
    members(obj, Bindings._fields, "binding_fields")
    for key, value in obj.items():
        if key.endswith("_sha256"):
            digest(value)
    result = Bindings(**obj)
    if not isinstance(result.exact_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", result.exact_sha):
        raise Rejected("revision")
    if not isinstance(result.toolchain, str) or not re.fullmatch(r"go1\.[0-9]{1,3}\.[0-9]{1,3}", result.toolchain):
        raise Rejected("toolchain")
    if (result.initiator_binary_sha256 != result.responder_binary_sha256
            or result.router_binary_sha256 == result.initiator_binary_sha256):
        raise Rejected("image_roles")
    return result


def risks(obj):
    members(obj, RiskEvidence._fields, "hardening_fields")
    refs = {}
    for name, item in obj.items():
        members(item, ("status", "evidence_sha256"), "hardening_fields")
        fixed(item["status"], "not_implemented", "hardening_status")
        refs[name] = digest(item["evidence_sha256"])
    return RiskEvidence(**refs)


def parse(raw: bytes) -> UnsignedPreview:
    if not 0 < len(raw) <= MAX_BYTES:
        raise Rejected("size")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                         parse_int=count, parse_float=reject_number, parse_constant=reject_number)
    except Rejected:
        raise
    except (ValueError, RecursionError):
        raise Rejected("json") from None
    members(obj, (*HEADER, "policy", "limits", "bindings", "hardening", *PENDING), "fields")
    for key, expected in HEADER.items():
        fixed(obj[key], expected, key)
    for name in PENDING:
        if obj[name] is not None:
            raise Rejected("premature_confirmation." + name)
    fixed(obj["policy"], POLICY, "policy")
    fixed(obj["limits"], LIMITS, "limits")
    return UnsignedPreview(hashlib.sha256(raw).hexdigest(), bindings(obj["bindings"]),
                           risks(obj["hardening"]), obj["policy"], obj["limits"])


def inspect_draft(raw: bytes) -> dict:
    draft = parse(raw)
    # Project only checked fields. Do not echo arbitrary input or private identifiers.
    return {
        "result": "unsigned_preview",
        "authorization": "none",
        "purpose": HEADER["purpose"],
        "independent_review_count": 0,
        "draft_sha256": draft.draft_sha256,
        "declared_build": {
            "revision": draft.bindings.exact_sha,
            "toolchain": draft.bindings.toolchain,
            "field_sha256": draft.bindings.initiator_binary_sha256,
            "router_sha256": draft.bindings.router_binary_sha256,
        },
        "policy": draft.policy,
        "limits": draft.limits,
        "hardening_not_implemented": list(draft.risks._fields),
        "unverified": [*PENDING, "trusted_policy", "artifact_bytes", "risk_evidence", "host_isolation",
                       "before_snapshot", "owned_stop", "ledger", "ready"],
    }


def read_preview(stream):
    # A short read is not proof of EOF, especially on a nonblocking pipe.
    raw = bytearray()
    while len(raw) <= MAX_BYTES:
        chunk = stream.read(MAX_BYTES + 1 - len(raw))
        if chunk is None:
            raise Rejected("input")
        if not chunk:
            return inspect_draft(bytes(raw))
        raw.extend(chunk)
    raise Rejected("size")


def main():
    try:
        if len(sys.argv) != 1:
            raise Rejected("arguments")
        if sys.stdin is None:
            raise Rejected("input")
        report = read_preview(sys.stdin.buffer)
        code = 0
    except (Rejected, OSError) as err:
        reason = str(err) if isinstance(err, Rejected) else "input"
        report = {"result": "rejected", "authorization": "none", "class": reason}
        code = 65
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return code


if __name__ == "__main__":
    sys.exit(main())
