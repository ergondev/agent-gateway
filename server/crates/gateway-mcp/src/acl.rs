use gateway_core::{McpAclEffect, McpAclRule, McpPrincipal};

/// Decision produced by the 7-layer default-deny ACL evaluator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclDecision {
    pub allowed: bool,
    pub matched_rule: Option<String>,
    pub reason: &'static str,
}

/// Evaluates 7-layer ACL rules:
/// `trust_zone` -> `org` -> `workspace` -> `pod` -> `agent` -> `tool` -> `target`.
///
/// Semantics:
/// 1. Explicit `Deny` overrides `Allow` at any layer.
/// 2. Default deny when no `Allow` rule matches.
#[derive(Debug, Clone)]
pub struct AclEvaluator {
    rules: Vec<McpAclRule>,
}

impl AclEvaluator {
    pub fn new(rules: Vec<McpAclRule>) -> Self {
        Self { rules }
    }

    /// Evaluates whether `principal` may invoke `tool` against `target`.
    pub fn evaluate(&self, principal: &McpPrincipal, tool: &str, target: &str) -> AclDecision {
        let mut first_allow: Option<&str> = None;
        for rule in &self.rules {
            if !rule_matches_principal_and_tool(rule, principal, tool) {
                continue;
            }
            if !matches_any(&rule.targets, target) {
                continue;
            }
            match rule.effect {
                McpAclEffect::Deny => {
                    return AclDecision {
                        allowed: false,
                        matched_rule: Some(rule.id.clone()),
                        reason: "explicit_deny",
                    };
                }
                McpAclEffect::Allow => {
                    if first_allow.is_none() {
                        first_allow = Some(rule.id.as_str());
                    }
                }
            }
        }

        if let Some(rule_id) = first_allow {
            AclDecision {
                allowed: true,
                matched_rule: Some(rule_id.to_string()),
                reason: "allow",
            }
        } else {
            AclDecision {
                allowed: false,
                matched_rule: None,
                reason: "default_deny",
            }
        }
    }

    /// Returns an `AclDecision` describing whether `principal` may see/invoke `tool` at all:
    /// at least one `Allow` rule matches `(principal, tool)` across layers 1..=6, and no blanket
    /// `Deny` rule (`"*"` or the tool's full target namespace, e.g. `"gateway:*"` or
    /// `"gateway:global"` for `gateway_status`) blocks `(principal, tool)`.
    pub fn check_tool_visibility(&self, principal: &McpPrincipal, tool: &str) -> AclDecision {
        let mut first_allow: Option<&str> = None;
        for rule in &self.rules {
            if !rule_matches_principal_and_tool(rule, principal, tool) {
                continue;
            }
            match rule.effect {
                McpAclEffect::Deny => {
                    if rule
                        .targets
                        .iter()
                        .any(|t| is_blanket_target_for_tool(t, tool))
                    {
                        return AclDecision {
                            allowed: false,
                            matched_rule: Some(rule.id.clone()),
                            reason: "explicit_deny",
                        };
                    }
                }
                McpAclEffect::Allow => {
                    if first_allow.is_none() {
                        first_allow = Some(rule.id.as_str());
                    }
                }
            }
        }
        if let Some(rule_id) = first_allow {
            AclDecision {
                allowed: true,
                matched_rule: Some(rule_id.to_string()),
                reason: "allow",
            }
        } else {
            AclDecision {
                allowed: false,
                matched_rule: None,
                reason: "default_deny",
            }
        }
    }

    /// Returns `true` if `principal` should see `tool` in `tools/list`.
    pub fn can_see_tool(&self, principal: &McpPrincipal, tool: &str) -> bool {
        self.check_tool_visibility(principal, tool).allowed
    }
}

fn is_blanket_target_for_tool(target: &str, tool: &str) -> bool {
    if target == "*" {
        return true;
    }
    match tool {
        "gateway_status" => target == "gateway:*" || target == "gateway:global",
        "gateway_list_providers" => target == "provider:*",
        "gateway_list_pools" => target == "pool:*",
        "gateway_get_app_policy" | "gateway_get_usage" | "gateway_dry_run" => target == "app:*",
        _ => false,
    }
}

fn rule_matches_principal_and_tool(
    rule: &McpAclRule,
    principal: &McpPrincipal,
    tool: &str,
) -> bool {
    matches_any(&rule.trust_zones, principal.trust_zone.as_str())
        && matches_any(&rule.orgs, &principal.org)
        && matches_any(&rule.workspaces, &principal.workspace)
        && matches_pod(&rule.pods, principal.pod.as_deref())
        && matches_any(&rule.agents, &principal.agent)
        && matches_any(&rule.tools, tool)
}

fn matches_any(patterns: &[String], value: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| matches_pattern(pattern, value))
}

/// Exact match, wildcard `"*"`, or prefix wildcard `"prefix*"`.
pub fn matches_pattern(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

/// Matches pod patterns against an optional pod identifier.
///
/// When `pod` is `None`, only rules containing `"*"` or `"none"` match.
pub fn matches_pod(patterns: &[String], pod: Option<&str>) -> bool {
    match pod {
        None => patterns.iter().any(|p| p == "*" || p == "none"),
        Some(pod_name) => matches_any(patterns, pod_name),
    }
}
