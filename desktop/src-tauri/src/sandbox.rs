use std::collections::HashMap;
use std::sync::RwLock;
use url::Url;

#[derive(Debug, Clone)]
pub struct SandboxViewEntry {
    pub html: String,
    pub node_endpoint: String,
    pub identified: bool,
    pub allowed_external_origins: Vec<String>,
}

/// Manages active sandboxed iframe views served via the `myu-sandbox://` custom URI scheme
/// with real HTTP Content-Security-Policy headers and authenticated `/assets/:id` media proxying.
#[derive(Default)]
pub struct SandboxRegistry {
    views: RwLock<HashMap<String, SandboxViewEntry>>,
}

impl SandboxRegistry {
    pub fn register(&self, view_id: String, entry: SandboxViewEntry) {
        if let Ok(mut guard) = self.views.write() {
            guard.insert(view_id, entry);
        }
    }

    pub fn get(&self, view_id: &str) -> Option<SandboxViewEntry> {
        self.views.read().ok()?.get(view_id).cloned()
    }

    /// Builds a strict real HTTP Content-Security-Policy header for a sandboxed iframe.
    /// Defaults to `connect-src 'none'` and same-sandbox proxied assets only; selectively appends
    /// validated HTTPS origins ONLY when the user explicitly opted in via trusted browser chrome.
    pub fn build_csp(allowed_external_origins: &[String]) -> String {
        let mut extras: Vec<String> = Vec::new();
        for raw in allowed_external_origins {
            if let Ok(u) = Url::parse(raw) {
                if u.scheme() == "https" {
                    if let Some(host) = u.host_str() {
                        let origin = match u.port() {
                            Some(p) if p != 443 => format!("https://{}:{}", host, p),
                            _ => format!("https://{}", host),
                        };
                        if !extras.contains(&origin) {
                            extras.push(origin);
                        }
                    }
                }
            }
        }

        if extras.is_empty() {
            return "default-src 'none'; connect-src 'none'; img-src 'self' blob: data:; media-src 'self' blob: data:; font-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'".into();
        }
        let extra_str = extras.join(" ");
        format!(
            "default-src 'none'; connect-src 'none'; img-src 'self' blob: data: {0}; media-src 'self' blob: data: {0}; font-src 'self' data: {0}; style-src 'unsafe-inline' {0}; script-src 'unsafe-inline' {0}; frame-src {0}",
            extra_str
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_csp_blocks_external_network() {
        let csp = SandboxRegistry::build_csp(&[]);
        assert!(csp.contains("connect-src 'none'"));
        assert!(csp.contains("default-src 'none'"));
        assert!(!csp.contains("https://"));
    }

    #[test]
    fn test_opt_in_csp_only_allows_validated_https_origins() {
        let csp = SandboxRegistry::build_csp(&[
            "https://fonts.googleapis.com/css2?family=Inter".into(),
            "http://insecure.example.com".into(),
            "javascript:alert(1)".into(),
        ]);
        assert!(csp.contains("https://fonts.googleapis.com"));
        assert!(!csp.contains("insecure.example.com"));
        assert!(!csp.contains("javascript:"));
        assert!(csp.contains("connect-src 'none'"));
    }
}
