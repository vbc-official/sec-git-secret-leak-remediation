#!/usr/bin/env python3
"""Python runner and input validator for sec-git-secret-leak-remediation."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "160",
  "slug": "sec-git-secret-leak-remediation",
  "title": "Detecting, Revoking, and Scrubbing Leaked Secrets from Git History",
  "description": "Provides a rapid, safe incident-response workflow to detect committed credentials, rotate and revoke exposed secrets, scrub Git history, and deploy pre-commit secret prevention.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Repository & Branches",
      "detail": "Local/remote Git repo path, default branches, tags, and forks/mirrors."
    },
    {
      "field": "Scanner Findings",
      "detail": "Gitleaks, TruffleHog, or GitHub Secret Scanning alert details."
    },
    {
      "field": "Secret Inventory",
      "detail": "Type of credential (AWS IAM, Stripe, DB password, SSH/TLS key) and owning service."
    },
    {
      "field": "Collaboration Impact",
      "detail": "Active developer count and whether force-pushing rewritten history is coordinated."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Triage and Rotate Exposed Credentials Immediately",
      "actions": [
        "Identify the exact secret type, issuing service, and commit timestamp of first exposure.",
        "Issue a replacement credential in the target service, update runtime secret stores, and revoke/delete the leaked credential."
      ]
    },
    {
      "stepTitle": "Audit Access Logs for Exploitation",
      "actions": [
        "Inspect CloudTrail, database logs, or API provider usage logs between the leak timestamp and revocation timestamp.",
        "Escalate to full incident containment if any unrecognized IP, user-agent, or privilege change appears."
      ]
    },
    {
      "stepTitle": "Scan Entire Git History",
      "actions": [
        "Run `gitleaks detect --source . --verbose` or `trufflehog git file://.` across all branches and tags.",
        "Confirm whether the secret appears in other branches, stashes, CI logs, or pull request comments."
      ]
    },
    {
      "stepTitle": "Scrub History with git-filter-repo",
      "actions": [
        "Back up the repository mirror, then use `git filter-repo --replace-text` or `--invert-paths` to remove the secret across all commits and tags.",
        "Coordinate a force-push (`git push --force --all` and `--tags`), purge remote PR/CI caches if supported, and instruct collaborators to re-clone."
      ]
    },
    {
      "stepTitle": "Install Prevention Guardrails",
      "actions": [
        "Enable GitHub/GitLab push protection and add a `.gitleaks.toml` CI check on every pull request.",
        "Configure `pre-commit` with Gitleaks locally and document `.env` / secrets-manager usage."
      ]
    }
  ],
  "rules": [
    "Order of Operations: 1. Rotate & Revoke -> 2. Check Audit Logs -> 3. Scrub Git History -> 4. Force-Push & Re-clone -> 5. Enable Push Protection.",
    "Zero Plaintext Rule: Secrets must be injected at runtime via environment/secrets manager (AWS Secrets Manager, Vault, 1Password), never committed in config files.",
    "Verification Rule: Re-run Gitleaks/TruffleHog after history rewrite and confirm zero remaining matches across all refs."
  ],
  "pitfalls": [
    "Rewriting Git history first while leaving the leaked key active for hours or days.",
    "Using `git filter-branch` instead of `git-filter-repo`, or forgetting to rewrite tags and release branches.",
    "Leaving the leaked secret visible in GitHub Actions build logs or issue/PR descriptions."
  ],
  "checklist": [
    "Confirmation of rotation and revocation for every exposed credential.",
    "Audit-log review summary covering the exposure window.",
    "Clean `gitleaks` / `trufflehog` scan across all branches and tags post-rewrite.",
    "Active CI secret-scanning workflow and push-protection policy."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
