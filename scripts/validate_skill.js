#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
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
};

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
