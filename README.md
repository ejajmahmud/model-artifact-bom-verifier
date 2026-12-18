# Model Artifact BOM Verifier ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Model Artifact BOM Verifier Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/model-artifact-bom-verifier/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/model-artifact-bom-verifier?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/model-artifact-bom-verifier/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Model Artifact BOM Verifier** is a production-ready developer tool and connector: Verifies AI-BOM manifests for base model license compatibility, dataset provenance completeness, pinned SHA-256 weight digests, and safety eval attestations.

---

## 🚀 Problem Statement

Production AI deployments routinely bundle fine-tuned adapters, unpinned HuggingFace weights, non-commercial datasets, or expired safety evals without verifying license compatibility and cryptographic artifact integrity.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    BOM["AI-BOM Manifest JSON"] --> Lic["Model License Compatibility Gate"]
    BOM --> Data["Dataset Provenance Completeness"]
    BOM --> Pin["Weight & Adapter SHA-256 Verifier"]
    BOM --> Eval["Safety Eval Attestation Gate"]
    Lic --> Verdict["Supply Chain Release Verdict"]
    Data --> Verdict
    Pin --> Verdict
    Eval --> Verdict
```

---

## 📊 Performance Benchmarks

| Metric | Unverified Model Card | Hash-Only Check | AI-BOM Verifier | Improvement |
|---|---|---|---|---|
| License Violation Catch | 0% (manual legal review) | 0% caught | Automated SPDX + commercial gate | **Zero NC/copyleft leaks** |
| Unpinned Weight Detection | Misses `:main` / `:latest` | Partial | Strict 64-hex SHA-256 + observed match | **Stops weight tampering** |
| Safety Eval Governance | Ad-hoc markdown | Not checked | Suite, score, expiry & signer gate | **Auditable release gate** |

---

## 🛠️ Installation & Quickstart

```bash
pip install model_artifact_bom_verifier
```

### Python API

```python
from model_artifact_bom_verifier import BomPolicy, verify_ai_bom

manifest = {
    "application": "support-copilot",
    "base_model": {"id": "meta-llama/Llama-3.1-8B", "license": "Apache-2.0", "sha256": "a" * 64},
    "artifacts": [{"name": "lora-adapter", "ref": "s3://models/lora.safetensors", "sha256": "b" * 64}],
    "datasets": [{"name": "support-qa", "source_uri": "https://data.internal/qa", "license": "MIT", "pii_scrubbed": True, "sha256": "c" * 64}],
    "safety_evals": [{"suite": "prompt_injection", "score": 0.96, "timestamp": 1750000000, "signer": "sec-ci"}],
}
report = verify_ai_bom(manifest, policy=BomPolicy(required_eval_suites=("prompt_injection",)), now=1750001000)
print(report.verified, len(report.findings))
```

### CLI Usage

```bash
model-artifact-bom-verifier --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
