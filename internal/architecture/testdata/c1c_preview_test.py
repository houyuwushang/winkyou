"""Offline contract for the unsigned peer-absent preview."""

import ast
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "c1c-peer-absent-preview.py"
SAMPLE = ROOT / "internal/v2/fieldc1c/testdata/peer-absent.preview.json"
RAW = SAMPLE.read_bytes()
DRAFT = json.loads(RAW)
SPEC = importlib.util.spec_from_file_location("preview", SCRIPT)
preview = importlib.util.module_from_spec(SPEC)


def check_dependencies(source):
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname or alias.name not in {"hashlib", "json", "re", "sys"}:
                    raise ValueError("unsupported import")
        if isinstance(node, ast.ImportFrom):
            if (node.level or node.module != "typing" or len(node.names) != 1
                    or node.names[0].name != "NamedTuple" or node.names[0].asname):
                raise ValueError("unsupported from import")
        if isinstance(node, ast.Name) and node.id in {"open", "exec", "eval", "compile", "__import__"}:
            raise ValueError("unsupported builtin")
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "sys":
            if node.attr not in {"stdin", "stdout", "argv", "exit"}:
                raise ValueError("unsupported sys access")


check_dependencies(SCRIPT.read_bytes())
try:
    SPEC.loader.exec_module(preview)
except SystemExit:
    raise RuntimeError("preview exited during import") from None


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def changed(path, value):
    draft = copy.deepcopy(DRAFT)
    node = draft
    *keys, field = path.split(".")
    for key in keys:
        node = node[key]
    node[field] = value
    return encode(draft)


class PreviewTest(unittest.TestCase):
    def run_cli(self, raw, *args):
        result = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), *args],
                                input=raw, capture_output=True, timeout=5)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["authorization"], "none")
        return result.returncode, report

    def reject(self, raw, reason=None):
        with self.assertRaises(preview.Rejected) as caught:
            preview.inspect_draft(raw)
        if reason:
            self.assertEqual(str(caught.exception), reason)

    def test_cli_does_not_issue_or_echo_bindings(self):
        code, report = self.run_cli(RAW)
        self.assertEqual(code, 0)
        self.assertEqual(report["result"], "unsigned_preview")
        self.assertEqual(report["purpose"], "peer_absent")
        self.assertEqual(report["independent_review_count"], 0)
        self.assertEqual(report["draft_sha256"], hashlib.sha256(RAW).hexdigest())
        self.assertEqual(report["limits"], DRAFT["limits"])
        self.assertEqual(report["policy"], DRAFT["policy"])
        self.assertEqual(set(report["hardening_not_implemented"]), set(DRAFT["hardening"]))
        for field in ("root_risk_accepted_by_operator", "unused_credential_verified",
                      "single_invocation_verified", "trusted_policy", "host_isolation",
                      "before_snapshot", "owned_stop", "ledger", "ready"):
            self.assertIn(field, report["unverified"])
        for forbidden in ("operator_signature", "reviewer_signature", "instance_id",
                          "authority_schema_revision", "private_key", "command"):
            self.assertNotIn(forbidden, report)
        for key in ("environment_sha256", "materials_sha256"):
            self.assertNotIn(DRAFT["bindings"][key], json.dumps(report))
        self.assertEqual(SAMPLE.read_bytes(), RAW)

    def test_digest_covers_the_original_bytes(self):
        first = preview.inspect_draft(RAW)
        alternate = b"\n " + encode(DRAFT)
        second = preview.inspect_draft(alternate)
        self.assertNotEqual(first["draft_sha256"], second["draft_sha256"])
        self.assertEqual(second["draft_sha256"], hashlib.sha256(alternate).hexdigest())
        self.assertEqual(preview.inspect_draft(RAW), first)

    def test_confirm_eof_after_short_reads(self):
        class Chunks:
            def __init__(self, *parts):
                self.parts = iter(parts)

            def read(self, size):
                return next(self.parts)

        self.assertEqual(preview.read_preview(Chunks(RAW[:1], RAW[1:], b"")), preview.inspect_draft(RAW))
        for tail, reason in ((b"{}", "json"), (None, "input"),
                             (b" " * (preview.MAX_BYTES + 1 - len(RAW)), "size")):
            with self.assertRaisesRegex(preview.Rejected, "^" + reason + "$"):
                preview.read_preview(Chunks(RAW, tail, b""))

    def test_missing_stdin(self):
        # Simulate an interpreter started with descriptor zero closed.
        driver = ("import runpy, sys; sys.stdin = None; sys.argv = [sys.argv[1]]; "
                  "runpy.run_path(sys.argv[0], run_name='__main__')")
        result = subprocess.run([sys.executable, "-I", "-B", "-c", driver, str(SCRIPT)],
                                capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (65, b""))
        self.assertEqual(json.loads(result.stdout), {"authorization": "none", "result": "rejected", "class": "input"})

    def test_result_mutation_cannot_change_the_next_policy(self):
        # A report is a disposable projection, even for in-process consumers.
        report = preview.inspect_draft(RAW)
        report["limits"]["endpoint_udp_packets"] = 1
        report["policy"]["expected_terminal_and_fault_stage"]["stage"] = "active"
        self.reject(changed("policy.expected_terminal_and_fault_stage.stage", "active"))
        self.reject(changed("limits.endpoint_udp_packets", 1))
        again = preview.inspect_draft(RAW)
        self.assertEqual(again["policy"], DRAFT["policy"])
        self.assertEqual(again["limits"], DRAFT["limits"])

    def test_zero_limit_has_one_spelling(self):
        self.reject(encode(DRAFT).replace(b'"candidates":0', b'"candidates":-0'))

    def test_legacy_or_executable_input_is_never_a_preview(self):
        for number in (1, 2, 3):
            self.reject(changed("authority_schema_revision", "winkyou-gate-c1c-authorization/" + str(number)))
        for field, value in (("purpose", "nominal"), ("purpose", "material_mismatch"),
                              ("document_kind", "issued"), ("operator", "second-person"),
                              ("operator_signature", "synthetic"), ("independent_reviewer", "alias"),
                              ("reviewer_signature", "synthetic"), ("instance_id", "synthetic"),
                              ("root_risk_accepted_by_reviewer", True), ("single", True),
                              ("signature", None), ("trusted_public_key", "self-supplied")):
            with self.subTest(field=field, value=value):
                self.reject(changed(field, value))

    def test_no_predeclared_verification(self):
        for field in ("root_risk_accepted_by_operator", "unused_credential_verified", "single_invocation_verified"):
            for value in (True, False, 0, 1, "true", {}):
                with self.subTest(field=field, value=value):
                    self.reject(changed(field, value))

    def test_exact_members_at_every_level(self):
        def visit(node):
            yield node
            for child in node.values():
                if isinstance(child, dict):
                    yield from visit(child)

        for target in range(len(list(visit(DRAFT)))):
            draft = copy.deepcopy(DRAFT)
            obj = list(visit(draft))[target]
            for field in list(obj):
                original = obj.pop(field)
                self.reject(encode(draft))
                obj[field.upper()] = original
                self.reject(encode(draft))
                del obj[field.upper()]
                obj[field] = original
            obj["extra"] = None
            self.reject(encode(draft))

    def test_policy_and_resource_bounds_are_typed_and_closed(self):
        for field, value in DRAFT["limits"].items():
            for replacement in (value + 1, bool(value), -1, str(value), None, float(value)):
                with self.subTest(field=field, replacement=replacement):
                    self.reject(changed("limits." + field, replacement))
        for field, value in DRAFT["policy"].items():
            other = {"terminal": "success", "stage": "present"} if isinstance(value, dict) else "other"
            self.reject(changed("policy." + field, other))
        for field, value in (("responder_staged", True), ("responder_sshd", True),
                             ("stop_before_commit", False), ("allow_global_conntrack_ceiling", True),
                             ("allow_host_network_changes", 0), ("initiator_missed_rounds", 2),
                             ("expected_terminal_and_fault_stage.stage", "ssh_spawn")):
            self.reject(changed("policy." + field, value))

    def test_no_unbound_evidence_or_alternate_images(self):
        for field in DRAFT["bindings"]:
            for value in (None, "", "<D_DIGEST>", "A" * 64, "../outside", True):
                self.reject(changed("bindings." + field, value))
        self.reject(changed("bindings.initiator_binary_sha256", "f" * 64))
        self.reject(changed("bindings.router_binary_sha256", DRAFT["bindings"]["initiator_binary_sha256"]))
        for name in DRAFT["hardening"]:
            self.reject(changed("hardening." + name + ".status", "implemented"))
            self.reject(changed("hardening." + name + ".evidence_sha256", "missing"))

    def test_parser_rejects_ambiguity_and_oversize(self):
        raw = encode(DRAFT)
        for invalid in (b"", b"[]", b"null", b"\xff" + raw, raw + b"{}", b"\xef\xbb\xbf" + raw,
                        raw.replace(b'"limits":', b'"limits":{},"limits":'),
                        raw.replace(b'"pairings":1', b'"pa\\u0069rings":1,"pairings":1'),
                        raw.replace(b'"pairings":1', b'"pairings":NaN'),
                        raw.replace(b'"pairings":1', b'"pairings":Infinity'),
                        raw.replace(b'"pairings":1', b'"pairings":' + b"9" * 5000),
                        b"[" * 2000 + b"]" * 2000):
            self.reject(invalid)
        at_limit = raw.ljust(65536)
        preview.inspect_draft(at_limit)
        self.reject(at_limit + b" ", "size")
        stream = io.BytesIO(at_limit + b" " * 5000)
        with self.assertRaises(preview.Rejected):
            preview.read_preview(stream)
        self.assertEqual(stream.tell(), 65537)

    def test_cli_errors_are_bounded_and_redacted(self):
        sentinel = "confidential-sentinel"
        for content, args in ((changed(sentinel, sentinel), []), (b"{", []), (RAW, ["--execute", sentinel])):
            code, report = self.run_cli(content, *args)
            self.assertEqual(code, 65)
            self.assertEqual(report["result"], "rejected")
            self.assertNotIn(sentinel, json.dumps(report))
            self.assertEqual(set(report), {"authorization", "result", "class"})

    def test_only_schema_paths_reach_error_labels(self):
        self.reject(changed("limits.endpoint_udp_packets", 1), "limits.endpoint_udp_packets")
        self.reject(changed("policy.expected_terminal_and_fault_stage.stage", "other"),
                    "policy.expected_terminal_and_fault_stage.stage")
        self.reject(changed("single_invocation_verified", True),
                    "premature_confirmation.single_invocation_verified")
        self.reject(changed("limits.confidential-sentinel", 0), "limits")

    def test_script_has_no_field_or_system_dependencies(self):
        check_dependencies(SCRIPT.read_bytes())
        for source in ("import sys as s", "from sys import executable", "from .typing import NamedTuple",
                       "from typing import NamedTuple as NT", "sys.executable", "open('example')"):
            with self.assertRaises(ValueError):
                check_dependencies(source)


if __name__ == "__main__":
    result = unittest.main(exit=False).result
    if not result.wasSuccessful() or result.skipped or not result.testsRun:
        sys.exit(1)
    print("C1C_PREVIEW_TESTS_COMPLETED")
