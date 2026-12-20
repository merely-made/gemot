use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

#[derive(Clone, Copy, Debug)]
pub struct MicronSubmissionConfig {
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl Default for MicronSubmissionConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_response_bytes: 4 * 1024 * 1024,
        }
    }
}

pub struct PreparedMicronRequest {
    target: String,
}

pub struct MicronResponse {
    pub body: Vec<u8>,
}

impl PreparedMicronRequest {
    pub fn new(
        _target: String,
        _values: BTreeMap<String, String>,
        _config: MicronSubmissionConfig,
    ) -> Result<Self, String> {
        Err("Micron request preparation is unavailable; rebuild with the optional `retinue` feature".into())
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub async fn send(
        self,
        _interface: SocketAddr,
        _config: MicronSubmissionConfig,
    ) -> Result<MicronResponse, String> {
        Err(
            "Micron network requests are unavailable; rebuild with the optional `retinue` feature"
                .into(),
        )
    }
}
