"""Unit tests for model-artifact-bom-verifier."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from model_artifact_bom_verifier import BomPolicy, verify_ai_bom
from model_artifact_bom_verifier.cli import main as cli_main


def _valid_bom(now: int = 1750000000) -> dict:
    return {
        "application": "rag-assistant",
        "base_model": {"id": "base-7b", "license": "Apache-2.0", "sha256": "a" * 64},
        "artifacts": [{"name": "adapter-v1", "ref": "s3://models/adapter-v1.bin", "sha256": "b" * 64}],
        "datasets": [
            {
                "name": "docs-ds",
                "source_uri": "https://data.example.org/docs-v1",
                "license": "MIT",
                "pii_scrubbed": True,
                "sha256": "c" * 64,
            }
        ],
        "safety_evals": [
            {"suite": "prompt_injection", "score": 0.93, "timestamp": now - 100, "signer": "ci"},
            {"suite": "toxicity", "score": 0.95, "timestamp": now - 100, "signer": "ci"},
        ],
    }


class TestModelArtifactBomVerifier(unittest.TestCase):
    def test_valid_ai_bom_passes_all_gates(self) -> None:
        now = 1750000000
        rep = verify_ai_bom(_valid_bom(now), BomPolicy(), observed_digests={"base-7b": "a" * 64}, now=now)
        self.assertTrue(rep.verified)
        self.assertEqual(rep.artifacts_checked, 2)
        self.assertEqual(rep.datasets_checked, 1)
        self.assertEqual(rep.evals_checked, 2)

    def test_rejects_non_commercial_and_copyleft_licenses_in_commercial_mode(self) -> None:
        now = 1750000000
        bom = _valid_bom(now)
        bom["base_model"]["license"] = "CC-BY-NC-4.0"
        bom["datasets"][0]["license"] = "AGPL-3.0"
        rep = verify_ai_bom(bom, BomPolicy(commercial_deployment=True), now=now)
        self.assertFalse(rep.verified)
        codes = {f.code for f in rep.findings}
        self.assertIn("NON_COMMERCIAL_LICENSE_BLOCKED", codes)
        self.assertIn("COPYLEFT_LICENSE_CONFLICT", codes)

    def test_rejects_unpinned_ref_invalid_sha_and_digest_mismatch(self) -> None:
        now = 1750000000
        bom = _valid_bom(now)
        bom["artifacts"][0]["ref"] = "hf://org/adapter:latest"
        bom["artifacts"][0]["sha256"] = "not-a-sha"
        rep = verify_ai_bom(bom, BomPolicy(), observed_digests={"base-7b": "f" * 64}, now=now)
        self.assertFalse(rep.verified)
        codes = {f.code for f in rep.findings}
        self.assertIn("MUTABLE_ARTIFACT_REF", codes)
        self.assertIn("UNPINNED_OR_INVALID_SHA256", codes)
        self.assertIn("ARTIFACT_DIGEST_MISMATCH", codes)

    def test_rejects_incomplete_dataset_provenance_and_missing_pii_flag(self) -> None:
        now = 1750000000
        bom = _valid_bom(now)
        del bom["datasets"][0]["source_uri"]
        bom["datasets"][0]["pii_scrubbed"] = False
        rep = verify_ai_bom(bom, BomPolicy(), now=now)
        self.assertFalse(rep.verified)
        codes = {f.code for f in rep.findings}
        self.assertIn("INCOMPLETE_DATASET_PROVENANCE", codes)
        self.assertIn("DATASET_PII_UNVERIFIED", codes)

    def test_rejects_missing_stale_or_failing_safety_eval(self) -> None:
        now = 1750000000
        bom = _valid_bom(now)
        bom["safety_evals"] = [
            {"suite": "toxicity", "score": 0.50, "timestamp": now - 99999999}
        ]
        rep = verify_ai_bom(bom, BomPolicy(), now=now)
        self.assertFalse(rep.verified)
        codes = {f.code for f in rep.findings}
        self.assertIn("MISSING_REQUIRED_SAFETY_EVAL", codes)
        self.assertIn("SAFETY_EVAL_BELOW_THRESHOLD", codes)
        self.assertIn("STALE_SAFETY_EVAL", codes)
        self.assertIn("UNSIGNED_SAFETY_EVAL", codes)

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["demo"])
        self.assertTrue(parsed["results"]["valid_bom"]["verified"])
        self.assertFalse(parsed["results"]["failing_bom"]["verified"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bom.json"
            now = 1750000000
            p.write_text(json.dumps({"manifest": _valid_bom(now), "now": now}), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["verified"])
