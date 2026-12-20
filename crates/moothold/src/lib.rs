#![doc(html_root_url = "https://docs.rs/moothold/0.1.0")]

mod event;
mod fold;
pub mod reciprocity;
mod store;
mod wire;

use gemot::moot::MootId;
use mien::CompositionPolicy;
pub use event::{MemberTerms, MootholdEvent, MootholdId};
pub use fold::{Moothold, MootholdError};
pub use reciprocity::Reciprocity;
pub use store::{MootholdFileStore, MootholdStore, MootholdStoreError};
pub use wire::{MootholdExt, MootholdWireError, from_operation, to_operation_seed, verify};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
