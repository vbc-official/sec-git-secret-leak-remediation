<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-git-secret-leak-remediation.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal', 'Playbook')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-git-secret-leak-remediation'
)

$ErrorActionPreference = 'Stop'
$SkillId = '160'
$SkillSlug = 'sec-git-secret-leak-remediation'
$RepoUrl = 'https://github.com/vbc-official/sec-git-secret-leak-remediation.git'

$RequiredInputs = @(
    @{ Field = 'Repository & Branches'; Detail = 'Local/remote Git repo path, default branches, tags, and forks/mirrors.' },
    @{ Field = 'Scanner Findings'; Detail = 'Gitleaks, TruffleHog, or GitHub Secret Scanning alert details.' },
    @{ Field = 'Secret Inventory'; Detail = 'Type of credential (AWS IAM, Stripe, DB password, SSH/TLS key) and owning service.' },
    @{ Field = 'Collaboration Impact'; Detail = 'Active developer count and whether force-pushing rewritten history is coordinated.' }
)
$Checklist = @(
    'Confirmation of rotation and revocation for every exposed credential.',
    'Audit-log review summary covering the exposure window.',
    'Clean `gitleaks` / `trufflehog` scan across all branches and tags post-rewrite.',
    'Active CI secret-scanning workflow and push-protection policy.'
)

$WorkflowSteps = @(
    @{ Step = 'Triage and Rotate Exposed Credentials Immediately'; Actions = @('Identify the exact secret type, issuing service, and commit timestamp of first exposure.', 'Issue a replacement credential in the target service, update runtime secret stores, and revoke/delete the leaked credential.') },
    @{ Step = 'Audit Access Logs for Exploitation'; Actions = @('Inspect CloudTrail, database logs, or API provider usage logs between the leak timestamp and revocation timestamp.', 'Escalate to full incident containment if any unrecognized IP, user-agent, or privilege change appears.') },
    @{ Step = 'Scan Entire Git History'; Actions = @('Run `gitleaks detect --source . --verbose` or `trufflehog git file://.` across all branches and tags.', 'Confirm whether the secret appears in other branches, stashes, CI logs, or pull request comments.') },
    @{ Step = 'Scrub History with git-filter-repo'; Actions = @('Back up the repository mirror, then use `git filter-repo --replace-text` or `--invert-paths` to remove the secret across all commits and tags.', 'Coordinate a force-push (`git push --force --all` and `--tags`), purge remote PR/CI caches if supported, and instruct collaborators to re-clone.') },
    @{ Step = 'Install Prevention Guardrails'; Actions = @('Enable GitHub/GitLab push protection and add a `.gitleaks.toml` CI check on every pull request.', 'Configure `pre-commit` with Gitleaks locally and document `.env` / secrets-manager usage.') }
)
$Rules = @(
    'Order of Operations: 1. Rotate & Revoke -> 2. Check Audit Logs -> 3. Scrub Git History -> 4. Force-Push & Re-clone -> 5. Enable Push Protection.',
    'Zero Plaintext Rule: Secrets must be injected at runtime via environment/secrets manager (AWS Secrets Manager, Vault, 1Password), never committed in config files.',
    'Verification Rule: Re-run Gitleaks/TruffleHog after history rewrite and confirm zero remaining matches across all refs.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Detecting, Revoking, and Scrubbing Leaked Secrets from Git History'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Playbook' {
        Write-Output "Playbook for $SkillSlug ($SkillId)"
        for ($i = 0; $i -lt $WorkflowSteps.Count; $i++) {
            Write-Output ("{0}. {1}" -f ($i + 1), $WorkflowSteps[$i].Step)
            foreach ($act in $WorkflowSteps[$i].Actions) { Write-Output "   - $act" }
        }
        Write-Output "Rules:"
        foreach ($r in $Rules) { Write-Output "  * $r" }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
