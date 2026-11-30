use crate::config::{AgentConfig, ProfileTier, decode_sha256_hex};
use crate::domain::{AgentId, ControlPlaneError};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Authenticated agent identity attached to validated requests.
#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub id: AgentId,
    pub display_name: String,
    pub max_profile: ProfileTier,
    pub allowed_permissions: Vec<String>,
}

#[derive(Clone)]
struct RegisteredAgent {
    identity: AgentIdentity,
    token_sha256: [u8; 32],
    enabled: bool,
}

/// Registry verifying agent bearer credentials using constant-time SHA-256 digest comparisons.
#[derive(Clone)]
pub struct AgentRegistry {
    agents: Vec<RegisteredAgent>,
}

impl AgentRegistry {
    pub fn from_config(configs: &[AgentConfig]) -> Result<Self, ControlPlaneError> {
        let mut agents = Vec::with_capacity(configs.len());
        for cfg in configs {
            let id = AgentId::new(cfg.id.clone()).map_err(|_| {
                ControlPlaneError::Internal("invalid agent identifier in validated config")
            })?;
            let token_sha256 = decode_sha256_hex(&cfg.token_sha256).map_err(|_| {
                ControlPlaneError::Internal("invalid token digest in validated config")
            })?;
            agents.push(RegisteredAgent {
                identity: AgentIdentity {
                    id,
                    display_name: cfg.display_name.clone(),
                    max_profile: cfg.max_profile,
                    allowed_permissions: cfg.allowed_permissions.clone(),
                },
                token_sha256,
                enabled: cfg.enabled,
            });
        }
        Ok(Self { agents })
    }

    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    /// Authenticate an agent from `Authorization: Bearer <token>` and optional `X-Agent-Id`.
    /// Never logs or exposes raw bearer tokens.
    pub fn authenticate(
        &self,
        authorization_header: Option<&str>,
        claimed_agent_id: Option<&str>,
    ) -> Result<AgentIdentity, ControlPlaneError> {
        let raw_header = authorization_header.ok_or(ControlPlaneError::Unauthorized(
            "missing Authorization header",
        ))?;

        let token = extract_bearer_token(raw_header)
            .ok_or(ControlPlaneError::Unauthorized("expected Bearer token"))?;

        let presented_digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();

        // Scan every configured agent in constant time per entry so timing does not leak
        // whether a particular agent slot matched early.
        let mut matched: Option<&RegisteredAgent> = None;
        for candidate in &self.agents {
            let matches = bool::from(candidate.token_sha256.ct_eq(&presented_digest));
            if matches {
                matched = Some(candidate);
            }
        }

        let agent = matched.ok_or(ControlPlaneError::Unauthorized("invalid agent credentials"))?;

        if !agent.enabled {
            return Err(ControlPlaneError::Forbidden(format!(
                "agent '{}' is disabled",
                agent.identity.id
            )));
        }

        if let Some(claimed) = claimed_agent_id
            && claimed.trim() != agent.identity.id.as_str()
        {
            return Err(ControlPlaneError::Forbidden(
                "X-Agent-Id header does not match authenticated token".to_string(),
            ));
        }

        Ok(agent.identity.clone())
    }
}

fn extract_bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim();
    let (scheme, token) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> AgentRegistry {
        // sha256("secret-token-alpha")
        let alpha_hash: [u8; 32] = Sha256::digest(b"secret-token-alpha").into();
        let alpha_hex = alpha_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        // sha256("secret-token-disabled")
        let disabled_hash: [u8; 32] = Sha256::digest(b"secret-token-disabled").into();
        let disabled_hex = disabled_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        AgentRegistry::from_config(&[
            AgentConfig {
                id: "alpha".to_string(),
                display_name: "Alpha".to_string(),
                token_sha256: alpha_hex,
                enabled: true,
                max_profile: ProfileTier::Default,
                allowed_permissions: vec!["read_workspace".to_string()],
            },
            AgentConfig {
                id: "disabled-bot".to_string(),
                display_name: "Disabled".to_string(),
                token_sha256: disabled_hex,
                enabled: false,
                max_profile: ProfileTier::Default,
                allowed_permissions: vec![],
            },
        ])
        .unwrap()
    }

    #[test]
    fn authenticates_valid_bearer_token() {
        let reg = registry();
        let id = reg
            .authenticate(Some("Bearer secret-token-alpha"), Some("alpha"))
            .expect("valid auth");
        assert_eq!(id.id.as_str(), "alpha");
    }

    #[test]
    fn rejects_invalid_or_missing_tokens() {
        let reg = registry();
        assert!(matches!(
            reg.authenticate(None, None),
            Err(ControlPlaneError::Unauthorized(_))
        ));
        assert!(matches!(
            reg.authenticate(Some("Basic abc"), None),
            Err(ControlPlaneError::Unauthorized(_))
        ));
        assert!(matches!(
            reg.authenticate(Some("Bearer wrong-token"), None),
            Err(ControlPlaneError::Unauthorized(_))
        ));
    }

    #[test]
    fn rejects_disabled_agent_and_mismatched_claimed_id() {
        let reg = registry();
        assert!(matches!(
            reg.authenticate(Some("Bearer secret-token-disabled"), None),
            Err(ControlPlaneError::Forbidden(_))
        ));
        assert!(matches!(
            reg.authenticate(Some("Bearer secret-token-alpha"), Some("other-agent")),
            Err(ControlPlaneError::Forbidden(_))
        ));
    }
}
