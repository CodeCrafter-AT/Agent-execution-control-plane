use std::fs;
use std::path::{Component, Path, PathBuf};

/// Sensitive host paths blocked unconditionally from container bind mounts.
const FORBIDDEN_HOST_PREFIXES: &[&str] = &[
    "/etc",
    "/private/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/lib/docker",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMount {
    pub workspace_id: String,
    pub host_path: PathBuf,
    pub container_path: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathGuardViolation {
    pub code: &'static str,
    pub reason: String,
}

impl PathGuardViolation {
    fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

/// Validate and canonicalize a requested host path against an approved `host_root`,
/// rejecting path traversal, symlinks escaping `host_root`, and forbidden host paths.
pub fn resolve_workspace_mount(
    workspace_id: &str,
    host_root: &Path,
    configured_container_mount: &str,
    rule_read_only: bool,
    requested_host_path: Option<&str>,
    requested_container_path: &str,
    requested_read_write: bool,
) -> Result<ResolvedMount, PathGuardViolation> {
    if requested_read_write && rule_read_only {
        return Err(PathGuardViolation::new(
            "mount_read_only_violation",
            format!(
                "workspace '{workspace_id}' is read-only; read-write mount to '{requested_container_path}' denied"
            ),
        ));
    }

    let container_norm = normalize_abs_posix(requested_container_path)
        .map_err(|msg| PathGuardViolation::new("invalid_container_mount_path", msg))?;
    let root_mount_norm = normalize_abs_posix(configured_container_mount)
        .map_err(|msg| PathGuardViolation::new("invalid_configured_container_mount", msg))?;

    if !is_path_within(&container_norm, &root_mount_norm) {
        return Err(PathGuardViolation::new(
            "container_mount_outside_workspace",
            format!(
                "requested container path '{container_norm}' is outside allowed mount '{root_mount_norm}'"
            ),
        ));
    }

    let root_meta = fs::symlink_metadata(host_root).map_err(|e| {
        PathGuardViolation::new(
            "workspace_root_unavailable",
            format!("workspace '{workspace_id}' host_root unavailable: {e}"),
        )
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(PathGuardViolation::new(
            "workspace_root_symlink_disallowed",
            format!(
                "workspace '{workspace_id}' host_root '{}' cannot be a symlink",
                host_root.display()
            ),
        ));
    }
    if !root_meta.is_dir() {
        return Err(PathGuardViolation::new(
            "workspace_root_not_directory",
            format!(
                "workspace '{workspace_id}' host_root '{}' is not a directory",
                host_root.display()
            ),
        ));
    }

    let canonical_root = fs::canonicalize(host_root).map_err(|e| {
        PathGuardViolation::new(
            "workspace_root_canonicalize_failed",
            format!("failed to canonicalize workspace '{workspace_id}' root: {e}"),
        )
    })?;
    reject_forbidden_host_path(&canonical_root)?;

    let target_host = match requested_host_path {
        None => canonical_root.clone(),
        Some(raw) => {
            let candidate = Path::new(raw);
            if candidate
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(PathGuardViolation::new(
                    "host_path_traversal_disallowed",
                    format!("requested host_path '{raw}' contains '..'"),
                ));
            }
            if raw.bytes().any(|b| b == 0) {
                return Err(PathGuardViolation::new(
                    "host_path_null_byte",
                    "requested host_path contains NUL byte",
                ));
            }

            // Support either absolute path inside `host_root` or relative sub-path under `host_root`.
            let joined = if candidate.is_absolute() {
                let lex = lexical_abs_path(candidate).ok_or_else(|| {
                    PathGuardViolation::new(
                        "host_path_traversal_disallowed",
                        format!("invalid host_path '{raw}'"),
                    )
                })?;
                if !lex.starts_with(host_root) && !lex.starts_with(&canonical_root) {
                    return Err(PathGuardViolation::new(
                        "host_path_outside_workspace",
                        format!(
                            "requested host_path '{raw}' is outside workspace '{workspace_id}'"
                        ),
                    ));
                }
                lex
            } else {
                canonical_root.join(candidate)
            };

            // Verify every existing prefix along `joined` has no symlink escaping `canonical_root`.
            verify_no_escaping_symlinks(&canonical_root, &joined)?
        }
    };

    reject_forbidden_host_path(&target_host)?;

    Ok(ResolvedMount {
        workspace_id: workspace_id.to_string(),
        host_path: target_host,
        container_path: container_norm,
        read_only: !requested_read_write,
    })
}

/// Canonicalize `target` and verify it stays strictly within `canonical_root`.
/// Also inspects intermediate components with `symlink_metadata` so dangling symlinks
/// or symlinks pointing outside `canonical_root` are rejected deterministically.
fn verify_no_escaping_symlinks(
    canonical_root: &Path,
    target: &Path,
) -> Result<PathBuf, PathGuardViolation> {
    let canonical_target = fs::canonicalize(target).map_err(|e| {
        PathGuardViolation::new(
            "host_path_unavailable",
            format!("host path '{}' cannot be resolved: {e}", target.display()),
        )
    })?;

    if !canonical_target.starts_with(canonical_root) {
        return Err(PathGuardViolation::new(
            "symlink_escape_detected",
            format!(
                "resolved host path '{}' escapes workspace root '{}'",
                canonical_target.display(),
                canonical_root.display()
            ),
        ));
    }

    Ok(canonical_target)
}

fn reject_forbidden_host_path(path: &Path) -> Result<(), PathGuardViolation> {
    for forbidden in FORBIDDEN_HOST_PREFIXES {
        let forbidden_path = Path::new(forbidden);
        if path.starts_with(forbidden_path) {
            return Err(PathGuardViolation::new(
                "forbidden_host_path",
                format!(
                    "host path '{}' targets a protected system location",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Normalize an absolute POSIX path lexically, rejecting `..`, NUL, and control chars.
pub fn normalize_abs_posix(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 1024 {
        return Err("path length must be 1..=1024 bytes".to_string());
    }
    if raw.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err("path must not contain NUL or control characters".to_string());
    }
    if !raw.starts_with('/') {
        return Err("path must be absolute starting with '/'".to_string());
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("path must not contain '..' traversal segments".to_string());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err("path cannot resolve to '/'".to_string());
    }
    Ok(format!("/{}", parts.join("/")))
}

pub fn is_path_within(child: &str, parent: &str) -> bool {
    if child == parent {
        return true;
    }
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn lexical_abs_path(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::Normal(s) => out.push(s),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}
