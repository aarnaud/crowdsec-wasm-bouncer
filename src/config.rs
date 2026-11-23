use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub crowdsec: CrowdSecConfig,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CrowdSecConfig {
    pub lapi: LAPIConfig,
    #[serde(default)]
    pub appsec: AppSecConfig,
    // IPs/CIDRs (IPv4 or IPv6 exact) of trusted reverse proxies.
    // When the connecting address matches, the leftmost IP in X-Forwarded-For is used
    // as the real client IP. Leave empty to always use the direct connection address.
    #[serde(default)]
    pub trusted_ips: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct LAPIConfig {
    #[serde(default)]
    pub fail_open: bool,
    pub cluster: String,
    #[serde(default)]
    pub key: String,
    #[serde(default = "default_sync_freq")]
    pub sync_freq: u32, // seconds, default 10
    #[serde(default = "default_true")]
    pub enabled: bool,
    // Cap on the decisions-stream body read per sync. Bounds VM memory against a huge
    // blocklist: the raw body and the parsed decisions are both live at once, so peak
    // usage is roughly twice this. Raising it needs headroom in the WASM VM.
    #[serde(default = "default_max_lapi_body_size_kb")]
    pub max_body_size_kb: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct AppSecConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub async_mode: bool,
    #[serde(default)]
    pub cluster: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub fail_open: bool,
    #[serde(default)]
    pub forward_body: bool,
    /// Hold `/crowdsec-internal/` requests until AppSec answers. Needs
    /// `allow_on_headers_stop_iteration` in the Envoy plugin config
    #[serde(default)]
    pub hold_challenge_requests: bool,
    #[serde(default = "default_max_body_size_kb")]
    pub max_body_size_kb: u32,
    // Cap on the AppSec 403-response body (challenge/ban envelope) read per call.
    // Bot-detection challenge pages embed a PoW/fingerprint script and can run to
    // several hundred KiB; too low a value falls back to a classic flat block.
    #[serde(default = "default_max_response_body_size_kb")]
    pub max_response_body_size_kb: u32,
}

fn default_sync_freq() -> u32 {
    10
}

fn default_true() -> bool {
    true
}

fn default_max_body_size_kb() -> u32 {
    8
}

fn default_max_lapi_body_size_kb() -> u32 {
    32 * 1024
}

fn default_max_response_body_size_kb() -> u32 {
    1024
}

impl Default for AppSecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            async_mode: false,
            cluster: String::new(),
            key: String::new(),
            fail_open: false,
            forward_body: false,
            hold_challenge_requests: false,
            max_body_size_kb: default_max_body_size_kb(),
            max_response_body_size_kb: default_max_response_body_size_kb(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_config_needs_no_appsec_section_or_mode() {
        let config: Config =
            serde_json::from_str(r#"{"crowdsec":{"lapi":{"cluster":"lapi"}}}"#).unwrap();
        assert!(config.crowdsec.lapi.enabled);
        assert!(!config.crowdsec.lapi.fail_open);
        assert!(!config.crowdsec.appsec.enabled);
        let explicit: AppSecConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(
            explicit.max_body_size_kb,
            config.crowdsec.appsec.max_body_size_kb
        );
        assert_eq!(
            explicit.max_response_body_size_kb,
            config.crowdsec.appsec.max_response_body_size_kb
        );
    }

    #[test]
    fn failure_policies_are_independent() {
        for lapi_open in [false, true] {
            let config: Config = serde_json::from_value(serde_json::json!({
                "crowdsec": {"lapi": {"cluster": "lapi", "fail_open": lapi_open},
                    "appsec": {"fail_open": !lapi_open}}
            }))
            .unwrap();
            assert_eq!(config.crowdsec.lapi.fail_open, lapi_open);
            assert_eq!(config.crowdsec.appsec.fail_open, !lapi_open);
        }
    }
}
