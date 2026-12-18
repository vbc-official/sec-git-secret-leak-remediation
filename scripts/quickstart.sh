#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="160"
SKILL_SLUG="sec-git-secret-leak-remediation"
REPO_URL="https://github.com/vbc-official/sec-git-secret-leak-remediation.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Repository & Branches" "Local/remote Git repo path, default branches, tags, and forks/mirrors."
  printf '  - %s: %s\n' "Scanner Findings" "Gitleaks, TruffleHog, or GitHub Secret Scanning alert details."
  printf '  - %s: %s\n' "Secret Inventory" "Type of credential (AWS IAM, Stripe, DB password, SSH/TLS key) and owning service."
  printf '  - %s: %s\n' "Collaboration Impact" "Active developer count and whether force-pushing rewritten history is coordinated."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Confirmation of rotation and revocation for every exposed credential."
  printf '%s\n' "2. [ ] Audit-log review summary covering the exposure window."
  printf '%s\n' "3. [ ] Clean `gitleaks` / `trufflehog` scan across all branches and tags post-rewrite."
  printf '%s\n' "4. [ ] Active CI secret-scanning workflow and push-protection policy."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
