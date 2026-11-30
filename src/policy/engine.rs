use crate::auth::AgentIdentity;
use crate::config::{
    ExecutableRuleConfig, NetworkModePolicy, PolicyConfig, ProfileTier, ResourceLimitsConfig,
    ResourceProfileSpec, WorkspaceRuleConfig,
};
use crate::domain::ValidatedExecutionRequest;
use crate::policy::path_guard::{is_path_within, normalize_abs_posix, resolve_workspace_mount};
use crate::policy::{
    ApprovedExecutionPlan, ApprovedMount, PolicyCheckRecord, PolicyDecision, PolicyExplanation,
    PolicyVerdict,
};
use regex::Regex;
use std::collections::BTreeSet;

struct CompiledExecutableRule {
    config: ExecutableRuleConfig,
    allowed_args: Vec<Regex>,
    denied_args: Vec<Regex>,
}

/// Deterministic, default-deny policy engine shared across HTTP and MCP interfaces.
pub struct PolicyEngine {
    policy: PolicyConfig,
    limits: ResourceLimitsConfig,
    rules: Vec<CompiledExecutableRule>,
}

impl PolicyEngine {
    pub fn from_config(
        policy: PolicyConfig,
        limits: ResourceLimitsConfig,
    ) -> Result<Self, regex::Error> {
        let mut rules = Vec::with_capacity(policy.rules.len());
        for rule in &policy.rules {
            let allowed_args = rule
                .allowed_arg_patterns
                .iter()
                .map(|p| Regex::new(p))
                .collect::<Result<Vec<_>, _>>()?;
            let denied_args = rule
                .denied_arg_patterns
                .iter()
                .map(|p| Regex::new(p))
                .collect::<Result<Vec<_>, _>>()?;
            rules.push(CompiledExecutableRule {
                config: rule.clone(),
                allowed_args,
                denied_args,
            });
        }
        Ok(Self {
            policy,
            limits,
            rules,
        })
    }

    /// Evaluate an authenticated, structurally validated execution request.
    /// Defaults to `DENY` whenever explicit authorization cannot be established.
    pub fn evaluate(
        &self,
        agent: &AgentIdentity,
        req: &ValidatedExecutionRequest,
    ) -> PolicyDecision {
        let mut checks = Vec::new();

        // 1. Global executable denylist (evaluated before any allowlist).
        if self.policy.denied_executables.contains(&req.executable) {
            checks.push(PolicyCheckRecord {
                check: "executable_denylist",
                passed: false,
                detail: format!("executable '{}' is globally denied", req.executable),
            });
            return deny(
                "global-executable-denylist",
                "executable_denied",
                format!("executable '{}' is explicitly prohibited", req.executable),
                checks,
            );
        }
        checks.push(PolicyCheckRecord {
            check: "executable_denylist",
            passed: true,
            detail: "executable not in global denylist".to_string(),
        });

        // 2. Container image allowlist.
        let image = req
            .image
            .as_deref()
            .unwrap_or(&self.policy.default_image)
            .to_string();
        if !self.policy.allowed_images.contains(&image) {
            checks.push(PolicyCheckRecord {
                check: "image_allowlist",
                passed: false,
                detail: format!("image '{image}' is not in policy.allowed_images"),
            });
            return deny(
                "image-allowlist",
                "image_not_allowed",
                format!("container image '{image}' is not authorized"),
                checks,
            );
        }
        checks.push(PolicyCheckRecord {
            check: "image_allowlist",
            passed: true,
            detail: format!("image '{image}' approved"),
        });

        // 3. Matching rule for executable + agent identity (default-deny).
        let Some(matched_rule) = self.rules.iter().find(|r| {
            r.config.executable == req.executable
                && r.config
                    .allowed_agents
                    .iter()
                    .any(|a| a == agent.id.as_str())
        }) else {
            checks.push(PolicyCheckRecord {
                check: "executable_rule_match",
                passed: false,
                detail: format!(
                    "no policy rule authorizes agent '{}' to run '{}'",
                    agent.id, req.executable
                ),
            });
            return deny(
                "default-deny",
                "no_matching_rule",
                format!(
                    "default deny: agent '{}' has no rule permitting '{}'",
                    agent.id, req.executable
                ),
                checks,
            );
        };
        let rule_id = matched_rule.config.id.clone();
        checks.push(PolicyCheckRecord {
            check: "executable_rule_match",
            passed: true,
            detail: format!("matched rule '{rule_id}'"),
        });

        // 4. Agent-specific permissions (rule requirements + requested permissions).
        for required in &matched_rule.config.required_permissions {
            if !agent.allowed_permissions.contains(required) {
                checks.push(PolicyCheckRecord {
                    check: "agent_permissions",
                    passed: false,
                    detail: format!(
                        "agent '{}' lacks required permission '{required}'",
                        agent.id
                    ),
                });
                return deny(
                    &rule_id,
                    "missing_permission",
                    format!("agent '{}' lacks permission '{required}'", agent.id),
                    checks,
                );
            }
        }
        for requested_perm in &req.requested_permissions {
            if !agent.allowed_permissions.contains(requested_perm) {
                checks.push(PolicyCheckRecord {
                    check: "agent_permissions",
                    passed: false,
                    detail: format!(
                        "agent '{}' requested ungranted permission '{requested_perm}'",
                        agent.id
                    ),
                });
                return deny(
                    &rule_id,
                    "unauthorized_permission_request",
                    format!(
                        "agent '{}' is not granted permission '{requested_perm}'",
                        agent.id
                    ),
                    checks,
                );
            }
        }
        checks.push(PolicyCheckRecord {
            check: "agent_permissions",
            passed: true,
            detail: "all required and requested permissions verified".to_string(),
        });

        // 5. Human approval gate if required by rule.
        if matched_rule.config.require_approval {
            let approved = req
                .approval_id
                .as_deref()
                .is_some_and(|id| self.policy.approved_approval_ids.iter().any(|a| a == id));
            if !approved {
                checks.push(PolicyCheckRecord {
                    check: "approval_requirement",
                    passed: false,
                    detail: "rule requires explicit pre-approved approval_id".to_string(),
                });
                return deny(
                    &rule_id,
                    "approval_required",
                    format!("rule '{rule_id}' requires explicit approval"),
                    checks,
                );
            }
        }
        checks.push(PolicyCheckRecord {
            check: "approval_requirement",
            passed: true,
            detail: "approval check satisfied".to_string(),
        });

        // 6. Argument validation (denylist first, then explicit allowlist).
        if req.args.is_empty() {
            if !matched_rule.config.allow_no_args {
                checks.push(PolicyCheckRecord {
                    check: "argument_validation",
                    passed: false,
                    detail: "rule requires explicit arguments (allow_no_args = false)".to_string(),
                });
                return deny(
                    &rule_id,
                    "arguments_required",
                    format!("rule '{rule_id}' requires validated arguments"),
                    checks,
                );
            }
        } else {
            for arg in &req.args {
                if let Some(denied) = matched_rule.denied_args.iter().find(|re| re.is_match(arg)) {
                    checks.push(PolicyCheckRecord {
                        check: "argument_validation",
                        passed: false,
                        detail: format!(
                            "argument '{arg}' matched denied pattern '{}'",
                            denied.as_str()
                        ),
                    });
                    return deny(
                        &rule_id,
                        "argument_denied",
                        format!("argument rejected by rule '{rule_id}' denylist"),
                        checks,
                    );
                }
                if matched_rule.allowed_args.is_empty()
                    || !matched_rule.allowed_args.iter().any(|re| re.is_match(arg))
                {
                    checks.push(PolicyCheckRecord {
                        check: "argument_validation",
                        passed: false,
                        detail: format!(
                            "argument '{arg}' is not permitted by allowed_arg_patterns"
                        ),
                    });
                    return deny(
                        &rule_id,
                        "argument_not_allowed",
                        format!("argument '{arg}' is not authorized by rule '{rule_id}'"),
                        checks,
                    );
                }
            }
        }
        checks.push(PolicyCheckRecord {
            check: "argument_validation",
            passed: true,
            detail: format!("{} argument(s) verified", req.args.len()),
        });

        // 7. Environment variable allowlist per rule.
        let allowed_env: BTreeSet<&str> = matched_rule
            .config
            .allowed_env_keys
            .iter()
            .map(String::as_str)
            .collect();
        for key in req.env.keys() {
            if !allowed_env.contains(key.as_str()) {
                checks.push(PolicyCheckRecord {
                    check: "environment_allowlist",
                    passed: false,
                    detail: format!("environment key '{key}' is not in rule allowed_env_keys"),
                });
                return deny(
                    &rule_id,
                    "env_var_not_allowed",
                    format!("environment variable '{key}' is not authorized by rule '{rule_id}'"),
                    checks,
                );
            }
        }
        checks.push(PolicyCheckRecord {
            check: "environment_allowlist",
            passed: true,
            detail: format!("{} environment variable(s) authorized", req.env.len()),
        });

        // 8. Network policy enforcement (default-deny).
        if req.network_requested {
            let network_permitted = self.policy.default_network == NetworkModePolicy::Restricted
                && matched_rule.config.allow_network;
            if !network_permitted {
                checks.push(PolicyCheckRecord {
                    check: "network_policy",
                    passed: false,
                    detail: "network access requested but disabled by policy".to_string(),
                });
                return deny(
                    &rule_id,
                    "network_denied",
                    "network access is denied by control-plane policy",
                    checks,
                );
            }
        }
        let network_enabled = req.network_requested
            && self.policy.default_network == NetworkModePolicy::Restricted
            && matched_rule.config.allow_network;
        checks.push(PolicyCheckRecord {
            check: "network_policy",
            passed: true,
            detail: if network_enabled {
                "restricted network permitted by rule".to_string()
            } else {
                "network isolated (none)".to_string()
            },
        });

        // 9. Filesystem & workspace mount validation (path traversal & symlink protection).
        let mut approved_mounts = Vec::with_capacity(req.requested_mounts.len());
        let mut seen_container_targets = BTreeSet::new();
        for mount in &req.requested_mounts {
            let container_norm = match normalize_abs_posix(&mount.container_path) {
                Ok(p) => p,
                Err(msg) => {
                    checks.push(PolicyCheckRecord {
                        check: "filesystem_policy",
                        passed: false,
                        detail: msg.clone(),
                    });
                    return deny(&rule_id, "invalid_mount_path", msg, checks);
                }
            };
            if !seen_container_targets.insert(container_norm.clone()) {
                checks.push(PolicyCheckRecord {
                    check: "filesystem_policy",
                    passed: false,
                    detail: format!("duplicate container mount target '{container_norm}'"),
                });
                return deny(
                    &rule_id,
                    "duplicate_mount_target",
                    format!("duplicate mount path '{container_norm}'"),
                    checks,
                );
            }

            let Some(ws_rule) = self.find_workspace_for_container_path(agent, &container_norm)
            else {
                checks.push(PolicyCheckRecord {
                    check: "filesystem_policy",
                    passed: false,
                    detail: format!(
                        "no workspace rule authorizes agent '{}' to mount '{container_norm}'",
                        agent.id
                    ),
                });
                return deny(
                    &rule_id,
                    "workspace_not_authorized",
                    format!(
                        "agent '{}' is not authorized to mount '{container_norm}'",
                        agent.id
                    ),
                    checks,
                );
            };

            match resolve_workspace_mount(
                &ws_rule.id,
                &ws_rule.host_root,
                &ws_rule.container_mount,
                ws_rule.read_only,
                mount.host_path.as_deref(),
                &container_norm,
                mount.read_write,
            ) {
                Ok(resolved) => approved_mounts.push(ApprovedMount {
                    workspace_id: resolved.workspace_id,
                    host_path: resolved.host_path,
                    container_path: resolved.container_path,
                    read_only: resolved.read_only,
                }),
                Err(violation) => {
                    checks.push(PolicyCheckRecord {
                        check: "filesystem_policy",
                        passed: false,
                        detail: violation.reason.clone(),
                    });
                    return deny(&rule_id, violation.code, violation.reason, checks);
                }
            }
        }

        // Validate working_dir falls under an approved workspace mount if mounts exist,
        // or under `/workspace` / `/tmp` when running mountless.
        if !approved_mounts.is_empty()
            && !approved_mounts
                .iter()
                .any(|m| is_path_within(&req.working_dir, &m.container_path))
        {
            checks.push(PolicyCheckRecord {
                check: "filesystem_policy",
                passed: false,
                detail: format!(
                    "working_dir '{}' is outside approved mount paths",
                    req.working_dir
                ),
            });
            return deny(
                &rule_id,
                "working_dir_outside_mount",
                format!(
                    "working_dir '{}' must reside within an approved mount",
                    req.working_dir
                ),
                checks,
            );
        } else if approved_mounts.is_empty()
            && !is_path_within(&req.working_dir, "/workspace")
            && !is_path_within(&req.working_dir, "/tmp")
        {
            checks.push(PolicyCheckRecord {
                check: "filesystem_policy",
                passed: false,
                detail: format!(
                    "working_dir '{}' is outside default safe paths (/workspace, /tmp)",
                    req.working_dir
                ),
            });
            return deny(
                &rule_id,
                "working_dir_not_allowed",
                format!(
                    "working_dir '{}' is outside authorized paths",
                    req.working_dir
                ),
                checks,
            );
        }
        checks.push(PolicyCheckRecord {
            check: "filesystem_policy",
            passed: true,
            detail: format!(
                "{} mount(s) and working_dir verified",
                approved_mounts.len()
            ),
        });

        // 10. Independent resource ceiling clamping across system, agent, and rule tiers.
        let rule_tier = matched_rule.config.max_profile.unwrap_or(ProfileTier::Max);
        let effective_tier = agent.max_profile.min(rule_tier);
        let tier_ceiling = match effective_tier {
            ProfileTier::Default => self.limits.default_profile,
            ProfileTier::Max => self.limits.max_profile,
        };
        if !req.effective_limits.fits_within(&tier_ceiling) {
            checks.push(PolicyCheckRecord {
                check: "resource_profile",
                passed: false,
                detail: format!(
                    "requested resources exceed rule/agent ceiling '{effective_tier:?}'"
                ),
            });
            return deny(
                &rule_id,
                "resource_ceiling_exceeded",
                format!("requested resources exceed permitted ceiling for rule '{rule_id}'"),
                checks,
            );
        }
        let clamped_limits = ResourceProfileSpec {
            cpu_millicores: req
                .effective_limits
                .cpu_millicores
                .min(tier_ceiling.cpu_millicores)
                .min(self.limits.max_profile.cpu_millicores),
            memory_mb: req
                .effective_limits
                .memory_mb
                .min(tier_ceiling.memory_mb)
                .min(self.limits.max_profile.memory_mb),
            pids_limit: req
                .effective_limits
                .pids_limit
                .min(tier_ceiling.pids_limit)
                .min(self.limits.max_profile.pids_limit),
            tmpfs_mb: req
                .effective_limits
                .tmpfs_mb
                .min(tier_ceiling.tmpfs_mb)
                .min(self.limits.max_profile.tmpfs_mb),
        };
        let clamped_timeout_ms = req.effective_timeout_ms.min(self.limits.max_timeout_ms);
        checks.push(PolicyCheckRecord {
            check: "resource_profile",
            passed: true,
            detail: format!(
                "limits clamped to {}m CPU, {}MiB RAM, {} PIDs, {}ms timeout",
                clamped_limits.cpu_millicores,
                clamped_limits.memory_mb,
                clamped_limits.pids_limit,
                clamped_timeout_ms
            ),
        });

        let env_keys = req.env.keys().cloned().collect();
        let plan = ApprovedExecutionPlan {
            agent_id: agent.id.clone(),
            rule_id: rule_id.clone(),
            image,
            executable: req.executable.clone(),
            args: req.args.clone(),
            working_dir: req.working_dir.clone(),
            env: req.env.clone(),
            env_keys,
            mounts: approved_mounts,
            network_enabled,
            limits: clamped_limits,
            timeout_ms: clamped_timeout_ms,
        };

        PolicyDecision {
            verdict: PolicyVerdict::Allow,
            explanation: PolicyExplanation {
                verdict: PolicyVerdict::Allow,
                rule_id,
                code: "policy_allowed",
                reason: "all policy checks satisfied".to_string(),
                checks,
            },
            plan: Some(plan),
        }
    }

    fn find_workspace_for_container_path(
        &self,
        agent: &AgentIdentity,
        container_path: &str,
    ) -> Option<&WorkspaceRuleConfig> {
        self.policy.workspaces.iter().find(|ws| {
            ws.allowed_agents.iter().any(|a| a == agent.id.as_str())
                && normalize_abs_posix(&ws.container_mount)
                    .is_ok_and(|root| is_path_within(container_path, &root))
        })
    }
}

fn deny(
    rule_id: impl Into<String>,
    code: &'static str,
    reason: impl Into<String>,
    checks: Vec<PolicyCheckRecord>,
) -> PolicyDecision {
    let reason = reason.into();
    let rule_id = rule_id.into();
    PolicyDecision {
        verdict: PolicyVerdict::Deny,
        explanation: PolicyExplanation {
            verdict: PolicyVerdict::Deny,
            rule_id,
            code,
            reason,
            checks,
        },
        plan: None,
    }
}
