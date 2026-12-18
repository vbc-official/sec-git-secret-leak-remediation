---
name: sec-git-secret-leak-remediation
description: >-
  Use when: An API key, database password, private key, or cloud credential was accidentally committed to a Git repository. Provides a rapid, safe incident-response workflow to detect committed credentials, rotate and revoke exposed secrets, scrub Git history, and deploy pre-commit secret prevention. Produces: Confirmation of rotation and revocation for every exposed credential. | Kích hoạt khi cần: Phát hiện, thu hồi và xóa Secret bị lộ khỏi lịch sử Git - Cung cấp quy trình ứng cứu nhanh để phát hiện thông tin xác thực đã commit, xoay vòng và thu hồi secret bị lộ, dọn sạch lịch sử Git và chặn rò rỉ qua pre-commit..
---

# Detecting, Revoking, and Scrubbing Leaked Secrets from Git History (Phát hiện, thu hồi và xóa Secret bị lộ khỏi lịch sử Git)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-git-secret-leak-remediation`
> **VI Summary:** Cung cấp quy trình ứng cứu nhanh để phát hiện thông tin xác thực đã commit, xoay vòng và thu hồi secret bị lộ, dọn sạch lịch sử Git và chặn rò rỉ qua pre-commit.

## 1. When to Use / Khi nào kích hoạt
- An API key, database password, private key, or cloud credential was accidentally committed to a Git repository.
- Setting up organization-wide secret scanning in GitHub/GitLab and pre-commit hooks for developer workstations.
- Auditing legacy repository history before open-sourcing or transferring code to a third party.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Assume any secret pushed to a remote repository (especially public ones) is already compromised; revoke and rotate FIRST before rewriting Git history.
- Never treat `git rm` or a new commit as remediation, because the secret remains readable in earlier commits.
- Verify blast radius via provider audit logs for unauthorized usage during the exposure window.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Repository & Branches** | Local/remote Git repo path, default branches, tags, and forks/mirrors. |
| **Scanner Findings** | Gitleaks, TruffleHog, or GitHub Secret Scanning alert details. |
| **Secret Inventory** | Type of credential (AWS IAM, Stripe, DB password, SSH/TLS key) and owning service. |
| **Collaboration Impact** | Active developer count and whether force-pushing rewritten history is coordinated. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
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

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Order of Operations: 1. Rotate & Revoke -> 2. Check Audit Logs -> 3. Scrub Git History -> 4. Force-Push & Re-clone -> 5. Enable Push Protection.
- Zero Plaintext Rule: Secrets must be injected at runtime via environment/secrets manager (AWS Secrets Manager, Vault, 1Password), never committed in config files.
- Verification Rule: Re-run Gitleaks/TruffleHog after history rewrite and confirm zero remaining matches across all refs.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Rewriting Git history first while leaving the leaked key active for hours or days.
- [!] Using `git filter-branch` instead of `git-filter-repo`, or forgetting to rewrite tags and release branches.
- [!] Leaving the leaked secret visible in GitHub Actions build logs or issue/PR descriptions.

### Verification Checklist
- [ ] Confirmation of rotation and revocation for every exposed credential.
- [ ] Audit-log review summary covering the exposure window.
- [ ] Clean `gitleaks` / `trufflehog` scan across all branches and tags post-rewrite.
- [ ] Active CI secret-scanning workflow and push-protection policy.
