"""Core verifier for AI Bill of Materials (AI-BOM) manifests."""
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MUTABLE_REF_RE = re.compile(r"(?::latest|@main|@master|/main/|/latest$)", re.I)

PERMISSIVE_LICENSES = frozenset({"Apache-2.0", "MIT", "BSD-3-Clause", "BSD-2-Clause", "ISC"})
NON_COMMERCIAL_LICENSES = frozenset({"CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "RAIL-NC", "Custom-NC"})
STRONG_COPYLEFT_LICENSES = frozenset({"AGPL-3.0", "GPL-3.0", "GPL-2.0"})


@dataclass(frozen=True)
class BomPolicy:
    """Release policy for AI-BOM license, provenance, digest, and eval verification."""

    commercial_deployment: bool = True
    allowed_licenses: Tuple[str, ...] = tuple(sorted(PERMISSIVE_LICENSES))
    require_pii_scrubbed_datasets: bool = True
    required_eval_suites: Tuple[str, ...] = ("prompt_injection", "toxicity")
    min_eval_score: float = 0.85
    max_eval_age_seconds: int = 30 * 86400


@dataclass(frozen=True)
class BomFinding:
    """Single compliance or integrity issue found in an AI-BOM manifest."""

    code: str
    severity: str
    component: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "component": self.component,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class BomVerificationReport:
    """Aggregated AI-BOM verification report."""

    application: str
    verified: bool
    artifacts_checked: int
    datasets_checked: int
    evals_checked: int
    findings: Tuple[BomFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "application": self.application,
            "verified": self.verified,
            "artifacts_checked": self.artifacts_checked,
            "datasets_checked": self.datasets_checked,
            "evals_checked": self.evals_checked,
            "findings": [f.to_dict() for f in self.findings],
        }


def _check_digest(
    component: str,
    digest: Any,
    ref: str,
    observed_digests: Optional[Dict[str, str]],
    findings: List[BomFinding],
) -> None:
    if ref and MUTABLE_REF_RE.search(ref):
        findings.append(
            BomFinding(
                code="MUTABLE_ARTIFACT_REF",
                severity="high",
                component=component,
                detail=f"Artifact reference '{ref}' uses mutable branch/latest tag instead of immutable revision.",
            )
        )
    if not isinstance(digest, str) or not SHA256_HEX_RE.match(digest.lower()):
        findings.append(
            BomFinding(
                code="UNPINNED_OR_INVALID_SHA256",
                severity="critical",
                component=component,
                detail="Artifact is missing a valid 64-hex SHA-256 digest.",
            )
        )
        return
    if observed_digests and component in observed_digests:
        obs = observed_digests[component].lower()
        if obs != digest.lower():
            findings.append(
                BomFinding(
                    code="ARTIFACT_DIGEST_MISMATCH",
                    severity="critical",
                    component=component,
                    detail=f"Observed SHA-256 ({obs[:12]}...) does not match BOM ({digest[:12]}...).",
                )
            )


def _check_license(component: str, lic: Any, policy: BomPolicy, findings: List[BomFinding]) -> None:
    if not isinstance(lic, str) or not lic.strip():
        findings.append(
            BomFinding(
                code="MISSING_LICENSE",
                severity="high",
                component=component,
                detail="Missing SPDX license identifier.",
            )
        )
        return
    clean = lic.strip()
    if policy.commercial_deployment and clean in NON_COMMERCIAL_LICENSES:
        findings.append(
            BomFinding(
                code="NON_COMMERCIAL_LICENSE_BLOCKED",
                severity="critical",
                component=component,
                detail=f"License '{clean}' prohibits commercial deployment.",
            )
        )
    elif policy.commercial_deployment and clean in STRONG_COPYLEFT_LICENSES:
        findings.append(
            BomFinding(
                code="COPYLEFT_LICENSE_CONFLICT",
                severity="high",
                component=component,
                detail=f"Strong copyleft license '{clean}' conflicts with commercial policy.",
            )
        )
    elif policy.allowed_licenses and clean not in policy.allowed_licenses:
        findings.append(
            BomFinding(
                code="UNAPPROVED_LICENSE",
                severity="high",
                component=component,
                detail=f"License '{clean}' is not in approved policy list.",
            )
        )


def verify_ai_bom(
    manifest: Dict[str, Any],
    policy: Optional[BomPolicy] = None,
    observed_digests: Optional[Dict[str, str]] = None,
    now: Optional[int] = None,
) -> BomVerificationReport:
    """Verify an AI-BOM manifest for licenses, dataset provenance, digests, and safety evals."""
    import time

    cfg = policy or BomPolicy()
    current = int(time.time()) if now is None else int(now)
    app = str(manifest.get("application", "unknown-ai-app")).strip() or "unknown-ai-app"
    findings: List[BomFinding] = []

    # 1. Base model
    base = manifest.get("base_model")
    artifacts_checked = 0
    if not isinstance(base, dict) or not base.get("id"):
        findings.append(
            BomFinding("MISSING_BASE_MODEL", "critical", "base_model", "AI-BOM must declare a base_model with id.")
        )
    else:
        artifacts_checked += 1
        base_id = str(base["id"])
        _check_license(f"base_model:{base_id}", base.get("license"), cfg, findings)
        _check_digest(base_id, base.get("sha256"), str(base.get("ref", "")), observed_digests, findings)

    # 2. Adapter / weight artifacts
    raw_artifacts = manifest.get("artifacts", [])
    if not isinstance(raw_artifacts, list):
        findings.append(BomFinding("INVALID_ARTIFACTS_LIST", "high", "artifacts", "'artifacts' must be a list."))
        raw_artifacts = []
    for item in raw_artifacts:
        if not isinstance(item, dict) or not item.get("name"):
            findings.append(BomFinding("MALFORMED_ARTIFACT", "high", "artifacts", "Artifact entry missing 'name'."))
            continue
        artifacts_checked += 1
        name = str(item["name"])
        _check_digest(name, item.get("sha256"), str(item.get("ref", "")), observed_digests, findings)
        if item.get("license"):
            _check_license(f"artifact:{name}", item.get("license"), cfg, findings)

    # 3. Dataset provenance completeness
    raw_datasets = manifest.get("datasets", [])
    datasets_checked = 0
    if not isinstance(raw_datasets, list) or len(raw_datasets) == 0:
        findings.append(
            BomFinding("MISSING_DATASET_PROVENANCE", "high", "datasets", "At least one dataset provenance record is required.")
        )
    else:
        for ds in raw_datasets:
            if not isinstance(ds, dict) or not ds.get("name"):
                findings.append(BomFinding("MALFORMED_DATASET", "high", "datasets", "Dataset entry missing 'name'."))
                continue
            datasets_checked += 1
            ds_name = str(ds["name"])
            if not ds.get("source_uri"):
                findings.append(
                    BomFinding("INCOMPLETE_DATASET_PROVENANCE", "high", f"dataset:{ds_name}", "Missing 'source_uri'.")
                )
            _check_license(f"dataset:{ds_name}", ds.get("license"), cfg, findings)
            _check_digest(f"dataset:{ds_name}", ds.get("sha256"), "", observed_digests, findings)
            if cfg.require_pii_scrubbed_datasets and ds.get("pii_scrubbed") is not True:
                findings.append(
                    BomFinding(
                        "DATASET_PII_UNVERIFIED",
                        "high",
                        f"dataset:{ds_name}",
                        "Dataset lacks 'pii_scrubbed: true' attestation.",
                    )
                )

    # 4. Safety evaluation attestations
    raw_evals = manifest.get("safety_evals", [])
    evals_checked = 0
    seen_suites: Dict[str, float] = {}
    if not isinstance(raw_evals, list):
        findings.append(BomFinding("INVALID_EVALS_LIST", "high", "safety_evals", "'safety_evals' must be a list."))
        raw_evals = []
    for ev in raw_evals:
        if not isinstance(ev, dict) or not ev.get("suite"):
            findings.append(BomFinding("MALFORMED_EVAL", "high", "safety_evals", "Eval entry missing 'suite'."))
            continue
        evals_checked += 1
        suite = str(ev["suite"])
        score = float(ev.get("score", 0.0))
        seen_suites[suite] = max(seen_suites.get(suite, 0.0), score)
        if not ev.get("signer"):
            findings.append(
                BomFinding("UNSIGNED_SAFETY_EVAL", "high", f"eval:{suite}", "Safety eval attestation missing 'signer'.")
            )
        ts = ev.get("timestamp")
        if not isinstance(ts, (int, float)) or (current - int(ts)) > cfg.max_eval_age_seconds:
            findings.append(
                BomFinding("STALE_SAFETY_EVAL", "high", f"eval:{suite}", "Safety eval attestation is missing or expired.")
            )
        if score < cfg.min_eval_score:
            findings.append(
                BomFinding(
                    "SAFETY_EVAL_BELOW_THRESHOLD",
                    "critical",
                    f"eval:{suite}",
                    f"Score {score:.2f} below required threshold {cfg.min_eval_score:.2f}.",
                )
            )

    for req_suite in cfg.required_eval_suites:
        if req_suite not in seen_suites:
            findings.append(
                BomFinding(
                    "MISSING_REQUIRED_SAFETY_EVAL",
                    "critical",
                    f"eval:{req_suite}",
                    f"Required safety eval suite '{req_suite}' not attested.",
                )
            )

    return BomVerificationReport(
        application=app,
        verified=len(findings) == 0,
        artifacts_checked=artifacts_checked,
        datasets_checked=datasets_checked,
        evals_checked=evals_checked,
        findings=tuple(findings),
    )
