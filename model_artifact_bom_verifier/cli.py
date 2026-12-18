"""CLI entrypoint for model-artifact-bom-verifier."""
import argparse
import json
import sys
import time
from pathlib import Path
from typing import List, Optional

from .core import BomPolicy, verify_ai_bom


def _demo_manifests() -> dict:
    now = int(time.time())
    good = {
        "application": "enterprise-rag",
        "base_model": {"id": "mistral-7b-v0.3", "license": "Apache-2.0", "sha256": "a" * 64},
        "artifacts": [{"name": "domain-lora", "ref": "s3://weights/domain-lora-v2.safetensors", "sha256": "b" * 64}],
        "datasets": [
            {
                "name": "kb-corpus",
                "source_uri": "s3://datasets/kb-v4",
                "license": "MIT",
                "pii_scrubbed": True,
                "sha256": "c" * 64,
            }
        ],
        "safety_evals": [
            {"suite": "prompt_injection", "score": 0.94, "timestamp": now - 3600, "signer": "ci-attestor"},
            {"suite": "toxicity", "score": 0.97, "timestamp": now - 3600, "signer": "ci-attestor"},
        ],
    }
    bad = {
        "application": "shadow-agent",
        "base_model": {"id": "open-chat-nc", "license": "CC-BY-NC-4.0", "ref": "hf://org/model:latest", "sha256": "bad"},
        "datasets": [{"name": "raw-scrape", "license": "AGPL-3.0", "pii_scrubbed": False, "sha256": "123"}],
        "safety_evals": [{"suite": "toxicity", "score": 0.62, "timestamp": now - 9999999}],
    }
    return {"valid": good, "failing": bad}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="model-artifact-bom-verifier",
        description="Verify AI-BOM manifests for license, provenance, SHA-256 digests, and safety evals.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in AI-BOM verification demos")
    parser.add_argument("--input", type=str, help="Path to AI-BOM JSON file")
    args = parser.parse_args(argv)

    policy = BomPolicy()

    if args.demo:
        demos = _demo_manifests()
        out = {
            "valid_bom": verify_ai_bom(demos["valid"], policy).to_dict(),
            "failing_bom": verify_ai_bom(demos["failing"], policy).to_dict(),
        }
        print(json.dumps({"demo": True, "results": out}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <bom.json> or --demo")

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        manifest = data.get("manifest", data)
        observed = data.get("observed_digests")
        now = data.get("now")
        rep = verify_ai_bom(manifest, policy=policy, observed_digests=observed, now=now)
    except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
