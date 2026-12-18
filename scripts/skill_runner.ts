import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
