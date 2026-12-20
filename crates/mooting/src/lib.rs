#![doc(html_root_url = "https://docs.rs/mooting/0.1.0")]

pub mod recognition;

pub use recognition::{
    ElectorateSnapshot, MemberKey, RecognitionContext, RecognitionDecision, RecognitionPolicy,
    RecognitionPolicyError,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const STAGE: &str = "pre-alpha";
