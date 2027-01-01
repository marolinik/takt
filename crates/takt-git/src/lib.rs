use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;
use takt_core::{LoopContract, PolicyConfig};
use takt_scars::ScarStore;
use takt_sec::{CapabilityAction, GateDecision, PolicyGate, SovereignGuard, Untrusted};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowCheckpoint {
    pub label: String,
    pub ref_name: String,
    pub sha: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForgeKind {
    GitHub,
    GitLab,
    Gitea,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeRemote {
    pub kind: ForgeKind,
    pub host: String,
    pub owner: String,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedPrRequest {
    pub branch: String,
    pub base: String,
    pub title: String,
    pub oracle_proof: String,
    pub human_approved: bool,
}

pub struct GitConnector;

impl GitConnector {
    /// Creates an invisible Shadow Checkpoint under `refs/takt/checkpoints/<label>`.
    /// Keeps `git log` and `git status` spotless while enabling 1-keystroke `r` Time-Travel.
    pub async fn save_shadow_checkpoint(
        repo_root: &Path,
        label: &str,
    ) -> Result<Option<ShadowCheckpoint>> {
        if !is_git_repo(repo_root).await {
            return Ok(None);
        }

        // Try `git stash create` (captures dirty working tree without touching index/stash list)
        let stash_out = Command::new("git")
            .current_dir(repo_root)
            .args(["stash", "create", label])
            .output()
            .await?;
        let mut sha = String::from_utf8_lossy(&stash_out.stdout)
            .trim()
            .to_string();

        // If working tree was clean, snapshot current HEAD
        if sha.is_empty() {
            let head_out = Command::new("git")
                .current_dir(repo_root)
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .await?;
            if head_out.status.success() {
                sha = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
            }
        }

        if sha.is_empty() {
            return Ok(None);
        }

        let safe_label: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let ref_name = format!("refs/takt/checkpoints/{}", safe_label);

        let upd = Command::new("git")
            .current_dir(repo_root)
            .args(["update-ref", &ref_name, &sha])
            .output()
            .await?;
        if !upd.status.success() {
            return Ok(None);
        }

        Ok(Some(ShadowCheckpoint {
            label: safe_label,
            ref_name,
            sha,
        }))
    }

    pub async fn list_shadow_checkpoints(repo_root: &Path) -> Result<Vec<ShadowCheckpoint>> {
        if !is_git_repo(repo_root).await {
            return Ok(Vec::new());
        }
        let out = Command::new("git")
            .current_dir(repo_root)
            .args([
                "for-each-ref",
                "--sort=-committerdate",
                "--format=%(refname) %(objectname)",
                "refs/takt/checkpoints",
            ])
            .output()
            .await?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut list = Vec::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(ref_name), Some(sha)) = (parts.next(), parts.next()) {
                let label = ref_name
                    .strip_prefix("refs/takt/checkpoints/")
                    .unwrap_or(ref_name)
                    .to_string();
                list.push(ShadowCheckpoint {
                    label,
                    ref_name: ref_name.to_string(),
                    sha: sha.to_string(),
                });
            }
        }
        Ok(list)
    }

    /// Instant Time-Travel Rewind (`r` keystroke) restoring files to a Shadow Checkpoint.
    pub async fn rewind_to_checkpoint(repo_root: &Path, ref_or_sha: &str) -> Result<()> {
        let out = Command::new("git")
            .current_dir(repo_root)
            .args(["checkout", ref_or_sha, "--", "."])
            .output()
            .await
            .context("Failed executing git rewind")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("Git rewind to {} failed: {}", ref_or_sha, stderr.trim());
        }
        Ok(())
    }

    /// Mines recent `fix`, `revert`, `hotfix`, and `bug` commits to pre-populate `.takt/scars.db`.
    pub async fn mine_historical_scars(
        repo_root: &Path,
        scars: &ScarStore,
        max_commits: usize,
    ) -> Result<usize> {
        if !is_git_repo(repo_root).await {
            return Ok(0);
        }
        let limit_str = max_commits.to_string();
        let out = Command::new("git")
            .current_dir(repo_root)
            .args([
                "log",
                "-n",
                &limit_str,
                "--regexp-ignore-case",
                "--grep=fix\\|revert\\|hotfix\\|bug",
                "--pretty=format:COMMIT::%s",
                "--name-only",
            ])
            .output()
            .await?;

        let text = String::from_utf8_lossy(&out.stdout);
        let mut count = 0usize;
        let mut current_msg = String::new();

        for line in text.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if let Some(msg) = l.strip_prefix("COMMIT::") {
                // Only whole words count: "debug" is not a bug, "prefix" is not a fix.
                let is_repair = msg.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
                    matches!(
                        w.to_ascii_lowercase().as_str(),
                        "fix"
                            | "fixes"
                            | "fixed"
                            | "fixing"
                            | "hotfix"
                            | "hotfixes"
                            | "bugfix"
                            | "bugfixes"
                            | "bug"
                            | "bugs"
                            | "revert"
                            | "reverts"
                            | "reverted"
                            | "reverting"
                    )
                });
                current_msg = if is_repair {
                    msg.trim().to_string()
                } else {
                    String::new()
                };
            } else if !current_msg.is_empty() {
                let sig = ScarStore::hash_error(l, &current_msg);
                let _ = scars.record_scar(
                    l,
                    &sig,
                    &format!("Historical fix: {}", current_msg),
                    "git_mine",
                );
                count += 1;
            }
        }
        Ok(count)
    }

    /// Auto-detects GitHub / GitLab / Gitea forge metadata from `git remote get-url origin`.
    pub async fn detect_forge(repo_root: &Path) -> Option<ForgeRemote> {
        let out = Command::new("git")
            .current_dir(repo_root)
            .args(["remote", "get-url", "origin"])
            .output()
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        parse_remote_url(&raw)
    }

    /// Pulls a Forge issue (GitHub/GitLab), sanitizes external untrusted text via `Untrusted<String>`,
    /// and returns an executable `LoopContract`.
    pub async fn pull_issue_to_contract(
        repo_root: &Path,
        issue_number: u64,
        target_file: &str,
        default_oracle: &str,
        sovereign: bool,
    ) -> Result<LoopContract> {
        let remote = Self::detect_forge(repo_root)
            .await
            .ok_or_else(|| anyhow::anyhow!("No Git origin remote detected for `takt pull`"))?;

        let api_url = match remote.kind {
            ForgeKind::GitHub => format!(
                "https://api.github.com/repos/{}/{}/issues/{}",
                remote.owner, remote.repo, issue_number
            ),
            ForgeKind::GitLab => format!(
                "https://{}/api/v4/projects/{}%2F{}/issues/{}",
                remote.host, remote.owner, remote.repo, issue_number
            ),
            _ => bail!("Unsupported forge host '{}' for issue pull", remote.host),
        };

        SovereignGuard::check_endpoint(&api_url, sovereign)?;

        let client = Client::builder()
            .user_agent("takt-forge/0.2")
            .timeout(std::time::Duration::from_secs(15))
            .build()?;

        let mut req = client.get(&api_url);
        if let Some(tok) = resolve_forge_token(remote.kind).await {
            req = match remote.kind {
                ForgeKind::GitLab => req.header("PRIVATE-TOKEN", tok),
                _ => req.bearer_auth(tok),
            };
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            bail!(
                "Forge API returned HTTP {} for issue #{}",
                resp.status(),
                issue_number
            );
        }
        let val: serde_json::Value = resp.json().await?;
        let raw_title = val["title"]
            .as_str()
            .unwrap_or("Untitled issue")
            .to_string();
        let raw_body = val["body"]
            .as_str()
            .or_else(|| val["description"].as_str())
            .unwrap_or("")
            .to_string();

        // Mandatory Type-Level Taint Sanitization against prompt injection inside public issues!
        let clean_title = Untrusted::new(raw_title)
            .sanitize_for_distillation(format!("issue#{}", issue_number), 140)
            .content;
        let clean_body = Untrusted::new(raw_body)
            .sanitize_for_distillation(format!("issue#{}", issue_number), 600)
            .content;

        let goal = format!("Issue #{}: {} — {}", issue_number, clean_title, clean_body);
        Ok(LoopContract::new(
            format!("issue-{}", issue_number),
            target_file,
            goal,
            default_oracle,
        ))
    }

    /// CI Failure -> Self-Heal Loop (`takt ci-heal`):
    /// Pulls the latest failing GitHub Actions workflow run (or specified `run_id`),
    /// sanitizes external job failure metadata through `Untrusted<String>`, and returns an
    /// executable `LoopContract` ready to self-heal locally until the Oracle passes.
    pub async fn pull_ci_failure_to_contract(
        repo_root: &Path,
        run_id: Option<u64>,
        target_file: &str,
        default_oracle: &str,
        sovereign: bool,
    ) -> Result<LoopContract> {
        let remote = Self::detect_forge(repo_root)
            .await
            .ok_or_else(|| anyhow::anyhow!("No Git origin remote detected for `takt ci-heal`"))?;
        if remote.kind != ForgeKind::GitHub {
            bail!(
                "CI failure auto-pull currently supports GitHub Actions remotes (detected {:?})",
                remote.kind
            );
        }

        let runs_url = if let Some(id) = run_id {
            format!(
                "https://api.github.com/repos/{}/{}/actions/runs/{}/jobs",
                remote.owner, remote.repo, id
            )
        } else {
            format!(
                "https://api.github.com/repos/{}/{}/actions/runs?status=failure&per_page=1",
                remote.owner, remote.repo
            )
        };
        SovereignGuard::check_endpoint(&runs_url, sovereign)?;

        let client = Client::builder()
            .user_agent("takt-forge/0.2")
            .timeout(std::time::Duration::from_secs(15))
            .build()?;

        let token = resolve_forge_token(remote.kind).await;
        let mut req = client.get(&runs_url);
        if let Some(ref tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            bail!("GitHub Actions API returned HTTP {}", resp.status());
        }
        let val: serde_json::Value = resp.json().await?;

        let (resolved_id, summary_raw) = if let Some(id) = run_id {
            let failed_steps: Vec<String> = val["jobs"]
                .as_array()
                .map(|jobs| {
                    jobs.iter()
                        .filter(|j| j["conclusion"].as_str() == Some("failure"))
                        .map(|j| {
                            let jname = j["name"].as_str().unwrap_or("job");
                            let steps: Vec<&str> = j["steps"]
                                .as_array()
                                .map(|st| {
                                    st.iter()
                                        .filter(|s| s["conclusion"].as_str() == Some("failure"))
                                        .filter_map(|s| s["name"].as_str())
                                        .collect()
                                })
                                .unwrap_or_default();
                            format!("Job `{}` failed steps: [{}]", jname, steps.join(", "))
                        })
                        .collect()
                })
                .unwrap_or_default();
            (id, failed_steps.join("; "))
        } else {
            let run = val["workflow_runs"]
                .as_array()
                .and_then(|arr| arr.first())
                .ok_or_else(|| anyhow::anyhow!("No recent failed GitHub Actions runs found"))?;
            let id = run["id"].as_u64().unwrap_or(0);
            let name = run["name"].as_str().unwrap_or("CI workflow");
            let title = run["display_title"].as_str().unwrap_or("");
            (id, format!("Workflow `{}` failed on `{}`", name, title))
        };

        let clean_diag = Untrusted::new(summary_raw)
            .sanitize_for_distillation(format!("ci-run-{}", resolved_id), 500)
            .content;

        let goal = format!(
            "Self-heal CI run #{}: {} — make local Oracle `{}` pass with zero regressions",
            resolved_id, clean_diag, default_oracle
        );
        Ok(LoopContract::new(
            format!("ci-heal-{}", resolved_id),
            target_file,
            goal,
            default_oracle,
        ))
    }

    /// Creates a Verified Pull Request with attached Oracle Proof, strictly enforcing
    /// the `forge_pr_create` Capability Approval Gate.
    pub async fn create_verified_pr(
        repo_root: &Path,
        req: &VerifiedPrRequest,
        policy: &PolicyConfig,
        sovereign: bool,
    ) -> Result<String> {
        if let GateDecision::RequireHumanApproval(msg) | GateDecision::Deny(msg) =
            PolicyGate::evaluate(&CapabilityAction::ForgePrCreate, policy)
            && !req.human_approved
        {
            bail!("APPROVAL GATE BLOCKED: {} (pass --approve to confirm)", msg);
        }

        let remote = Self::detect_forge(repo_root)
            .await
            .ok_or_else(|| anyhow::anyhow!("No Git origin remote configured"))?;
        let token = resolve_forge_token(remote.kind).await.ok_or_else(|| {
            anyhow::anyhow!("No forge token found (set GITHUB_TOKEN or login via `gh auth login`)")
        })?;

        let api_url = match remote.kind {
            ForgeKind::GitHub => format!(
                "https://api.github.com/repos/{}/{}/pulls",
                remote.owner, remote.repo
            ),
            ForgeKind::GitLab => format!(
                "https://{}/api/v4/projects/{}%2F{}/merge_requests",
                remote.host, remote.owner, remote.repo
            ),
            _ => bail!("Unsupported forge for PR creation: {}", remote.host),
        };

        SovereignGuard::check_endpoint(&api_url, sovereign)?;

        let body_md = format!(
            "## TAKT Verified Pull Request\n\n### Oracle Proof\n```\n{}\n```\n",
            req.oracle_proof
        );

        let payload = match remote.kind {
            ForgeKind::GitHub => json!({
                "title": req.title,
                "head": req.branch,
                "base": req.base,
                "body": body_md
            }),
            _ => json!({
                "title": req.title,
                "source_branch": req.branch,
                "target_branch": req.base,
                "description": body_md
            }),
        };

        let client = Client::builder().user_agent("takt-forge/0.2").build()?;
        let mut http = client.post(&api_url).json(&payload);
        http = match remote.kind {
            ForgeKind::GitLab => http.header("PRIVATE-TOKEN", token),
            _ => http.bearer_auth(token),
        };

        let resp = http.send().await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let err = resp.text().await.unwrap_or_default();
            bail!(
                "PR creation failed (HTTP {}): {}",
                st,
                err.chars().take(200).collect::<String>()
            );
        }
        let val: serde_json::Value = resp.json().await?;
        Ok(val["html_url"]
            .as_str()
            .or_else(|| val["web_url"].as_str())
            .unwrap_or("PR created")
            .to_string())
    }
}

async fn is_git_repo(repo_root: &Path) -> bool {
    Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn resolve_forge_token(kind: ForgeKind) -> Option<String> {
    let vars: &[&str] = match kind {
        ForgeKind::GitHub => &["GITHUB_TOKEN", "GH_TOKEN"],
        ForgeKind::GitLab => &["GITLAB_TOKEN", "GL_TOKEN"],
        _ => &["GITEA_TOKEN", "FORGE_TOKEN"],
    };
    for v in vars {
        if let Ok(val) = std::env::var(v)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
    }
    if kind == ForgeKind::GitHub
        && let Ok(out) = Command::new("gh").args(["auth", "token"]).output().await
        && out.status.success()
    {
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

pub fn parse_remote_url(raw: &str) -> Option<ForgeRemote> {
    let cleaned = raw.trim().trim_end_matches(".git");
    let (host, path) = if let Some(rest) = cleaned.strip_prefix("git@") {
        rest.split_once(':')?
    } else {
        let rest = cleaned
            .strip_prefix("https://")
            .or_else(|| cleaned.strip_prefix("http://"))?;
        rest.split_once('/')?
    };

    let mut segs = path.split('/').filter(|s| !s.is_empty());
    let owner = segs.next()?.to_string();
    let repo = segs.next()?.to_string();
    let host_lower = host.to_ascii_lowercase();
    let kind = if host_lower == "github.com" || host_lower == "www.github.com" {
        ForgeKind::GitHub
    } else if host_lower.contains("gitlab") {
        ForgeKind::GitLab
    } else if host_lower.contains("gitea") || host_lower.contains("codeberg") {
        ForgeKind::Gitea
    } else {
        ForgeKind::Unknown
    };

    Some(ForgeRemote {
        kind,
        host: host_lower,
        owner,
        repo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_and_https_forge_remotes() {
        let gh = parse_remote_url("git@github.com:takt-dev/takt.git").unwrap();
        assert_eq!(gh.kind, ForgeKind::GitHub);
        assert_eq!(gh.owner, "takt-dev");
        assert_eq!(gh.repo, "takt");

        let gl = parse_remote_url("https://gitlab.internal.corp/core/engine.git").unwrap();
        assert_eq!(gl.kind, ForgeKind::GitLab);
        assert_eq!(gl.owner, "core");
        assert_eq!(gl.repo, "engine");
    }

    #[tokio::test]
    async fn shadow_checkpoint_and_rewind_keep_git_log_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            std::process::Command::new("git")
                .current_dir(tmp.path())
                .args(args)
                .output()
                .unwrap()
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.email", "takt@example.com"]);
        run(&["config", "user.name", "TAKT"]);
        std::fs::write(tmp.path().join("app.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "fix: prevent divide by zero in app"]);

        // Save shadow checkpoint of clean state v1
        let cp = GitConnector::save_shadow_checkpoint(tmp.path(), "tick-0")
            .await
            .unwrap()
            .expect("checkpoint created");

        // Mutate file
        std::fs::write(tmp.path().join("app.rs"), "pub fn v() -> i32 { 999 }\n").unwrap();
        assert!(
            std::fs::read_to_string(tmp.path().join("app.rs"))
                .unwrap()
                .contains("999")
        );

        // Rewind to shadow ref!
        GitConnector::rewind_to_checkpoint(tmp.path(), &cp.ref_name)
            .await
            .unwrap();
        assert!(
            std::fs::read_to_string(tmp.path().join("app.rs"))
                .unwrap()
                .contains("{ 1 }")
        );

        // Historical scar mining picks up the `fix:` commit!
        let scars = ScarStore::open(tmp.path()).unwrap();
        let mined = GitConnector::mine_historical_scars(tmp.path(), &scars, 20)
            .await
            .unwrap();
        assert!(mined >= 1);
    }
}
