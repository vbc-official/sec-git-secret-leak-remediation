# Detecting, Revoking, and Scrubbing Leaked Secrets from Git History (Phát hiện, thu hồi và xóa Secret bị lộ khỏi lịch sử Git)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-git-secret-leak-remediation` | **License:** MIT

- **EN:** Provides a rapid, safe incident-response workflow to detect committed credentials, rotate and revoke exposed secrets, scrub Git history, and deploy pre-commit secret prevention.
- **VI:** **Phát hiện, thu hồi và xóa Secret bị lộ khỏi lịch sử Git** - Cung cấp quy trình ứng cứu nhanh để phát hiện thông tin xác thực đã commit, xoay vòng và thu hồi secret bị lộ, dọn sạch lịch sử Git và chặn rò rỉ qua pre-commit.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Detecting, Revoking, and Scrubbing Leaked Secrets from Git History** (**Phát hiện, thu hồi và xóa Secret bị lộ khỏi lịch sử Git**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- An API key, database password, private key, or cloud credential was accidentally committed to a Git repository.
- Setting up organization-wide secret scanning in GitHub/GitLab and pre-commit hooks for developer workstations.
- Auditing legacy repository history before open-sourcing or transferring code to a third party.

**Sample Prompts (EN / VI):**
- *"Use `sec-git-secret-leak-remediation` to execute Detecting, Revoking, and Scrubbing Leaked Secrets from Git History for my current project."*
- *"Áp dụng skill `sec-git-secret-leak-remediation` (Phát hiện, thu hồi và xóa Secret bị lộ khỏi lịch sử Git) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Detecting, Revoking, and Scrubbing Leaked Secrets from Git History."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Assume any secret pushed to a remote repository (especially public ones) is already compromised; revoke and rotate FIRST before rewriting Git history.
- Never treat `git rm` or a new commit as remediation, because the secret remains readable in earlier commits.
- Verify blast radius via provider audit logs for unauthorized usage during the exposure window.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Repository & Branches** | Local/remote Git repo path, default branches, tags, and forks/mirrors. |
| **Scanner Findings** | Gitleaks, TruffleHog, or GitHub Secret Scanning alert details. |
| **Secret Inventory** | Type of credential (AWS IAM, Stripe, DB password, SSH/TLS key) and owning service. |
| **Collaboration Impact** | Active developer count and whether force-pushing rewritten history is coordinated. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Repository & Branches": "<Local/remote Git repo path, default branches, ta>",
  "Scanner Findings": "<Gitleaks, TruffleHog, or GitHub Secret Scanning >",
  "Secret Inventory": "<Type of credential (AWS IAM, Stripe, DB password>",
  "Collaboration Impact": "<Active developer count and whether force-pushing>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Triage and Rotate Exposed Credentials Immediately
  - Identify the exact secret type, issuing service, and commit timestamp of first exposure.
  - Issue a replacement credential in the target service, update runtime secret stores, and revoke/delete the leaked credential.

### Step 2: Audit Access Logs for Exploitation
  - Inspect CloudTrail, database logs, or API provider usage logs between the leak timestamp and revocation timestamp.
  - Escalate to full incident containment if any unrecognized IP, user-agent, or privilege change appears.

### Step 3: Scan Entire Git History
  - Run `gitleaks detect --source . --verbose` or `trufflehog git file://.` across all branches and tags.
  - Confirm whether the secret appears in other branches, stashes, CI logs, or pull request comments.

### Step 4: Scrub History with git-filter-repo
  - Back up the repository mirror, then use `git filter-repo --replace-text` or `--invert-paths` to remove the secret across all commits and tags.
  - Coordinate a force-push (`git push --force --all` and `--tags`), purge remote PR/CI caches if supported, and instruct collaborators to re-clone.

### Step 5: Install Prevention Guardrails
  - Enable GitHub/GitLab push protection and add a `.gitleaks.toml` CI check on every pull request.
  - Configure `pre-commit` with Gitleaks locally and document `.env` / secrets-manager usage.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Order of Operations: 1. Rotate & Revoke -> 2. Check Audit Logs -> 3. Scrub Git History -> 4. Force-Push & Re-clone -> 5. Enable Push Protection.
- Zero Plaintext Rule: Secrets must be injected at runtime via environment/secrets manager (AWS Secrets Manager, Vault, 1Password), never committed in config files.
- Verification Rule: Re-run Gitleaks/TruffleHog after history rewrite and confirm zero remaining matches across all refs.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Rewriting Git history first while leaving the leaked key active for hours or days.
- [!] Using `git filter-branch` instead of `git-filter-repo`, or forgetting to rewrite tags and release branches.
- [!] Leaving the leaked secret visible in GitHub Actions build logs or issue/PR descriptions.

### Verification Checklist
- [ ] Confirmation of rotation and revocation for every exposed credential.
- [ ] Audit-log review summary covering the exposure window.
- [ ] Clean `gitleaks` / `trufflehog` scan across all branches and tags post-rewrite.
- [ ] Active CI secret-scanning workflow and push-protection policy.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-git-secret-leak-remediation.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-git-secret-leak-remediation` (Windows) or `~/.gemini/config/plugins/sec-git-secret-leak-remediation` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-git-secret-leak-remediation/` into `.agents/skills/sec-git-secret-leak-remediation` or `.claude/skills/sec-git-secret-leak-remediation`.

### Repository Layout / Cấu trúc tệp
```text
sec-git-secret-leak-remediation/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-git-secret-leak-remediation/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
