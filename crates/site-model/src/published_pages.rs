use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{MAX_ENCODED_SNAPSHOT_BYTES, plain_line};

pub const PUBLISHED_PAGES_ROUTE: &str = "published-pages-v1";
pub const PUBLISHED_PAGES_SESSION: &str = "djinn.published-pages/v1";
pub const PUBLISHED_PAGES_PREPARE_INTENT: &str = "djinn.published-pages.prepare";
pub const PUBLISHED_PAGES_CHUNK_INTENT: &str = "djinn.published-pages.chunk";
pub const PUBLISHED_PAGES_COMMIT_INTENT: &str = "djinn.published-pages.commit";
pub const PUBLISHED_PAGES_STOP_INTENT: &str = "djinn.published-pages.stop";
pub const PUBLISHED_PAGES_START_INTENT: &str = "djinn.published-pages.start";
pub const PUBLISHED_PAGES_REMOVE_INTENT: &str = "djinn.published-pages.remove";
pub const PUBLISHED_PAGES_VERSION: u8 = 1;

pub const MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_PUBLISHED_PAGE_ID_BYTES: usize = 64;
pub const MAX_PUBLISHED_PAGE_TITLE_BYTES: usize = 256;
pub const MAX_PUBLISHED_PAGE_ROUTES: usize = 16;
pub const MAX_PUBLISHED_PAGE_ROUTE_NAME_BYTES: usize = 32;
pub const MAX_PUBLISHED_PAGE_KEEPER_LABEL_BYTES: usize = 128;

pub const ROUTE_TOR: &str = "tor";
pub const ROUTE_I2P: &str = "i2p";
pub const KNOWN_ROUTES: &[&str] = &[ROUTE_TOR, ROUTE_I2P];

pub fn valid_page_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PUBLISHED_PAGE_ID_BYTES
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

pub fn valid_route_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PUBLISHED_PAGE_ROUTE_NAME_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

pub fn valid_hex32(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_page_title(title: &str) -> Result<(), String> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Err("Page title must not be empty".into());
    }
    if title.len() > MAX_PUBLISHED_PAGE_TITLE_BYTES || !plain_line(title) {
        return Err(format!(
            "Page title must be one line within {MAX_PUBLISHED_PAGE_TITLE_BYTES} bytes"
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PageRouteName(pub String);

impl PageRouteName {
    pub fn tor() -> Self {
        Self(ROUTE_TOR.into())
    }

    pub fn i2p() -> Self {
        Self(ROUTE_I2P.into())
    }

    pub fn new(name: impl Into<String>) -> Result<Self, String> {
        let route = Self(name.into());
        route.validate()?;
        Ok(route)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_known(&self) -> bool {
        KNOWN_ROUTES.contains(&self.as_str())
    }

    pub fn label(&self) -> &str {
        match self.as_str() {
            ROUTE_TOR => "Tor",
            ROUTE_I2P => "I2P",
            other => other,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !valid_route_name(&self.0) {
            return Err(format!(
                "Route name '{}' must be 1-{MAX_PUBLISHED_PAGE_ROUTE_NAME_BYTES} lowercase ASCII characters",
                self.0
            ));
        }
        Ok(())
    }
}

impl From<&str> for PageRouteName {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedRouteV1 {
    pub route: PageRouteName,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

impl OfferedRouteV1 {
    pub fn available(route: PageRouteName) -> Self {
        Self {
            route,
            available: true,
            unavailable_reason: None,
        }
    }

    pub fn unavailable(route: PageRouteName, reason: impl Into<String>) -> Self {
        Self {
            route,
            available: false,
            unavailable_reason: Some(reason.into()),
        }
    }

    pub fn normalized_for_known(&self, known: &[&str]) -> Self {
        if known.contains(&self.route.as_str()) {
            return self.clone();
        }
        Self {
            route: self.route.clone(),
            available: false,
            unavailable_reason: Some(self.unavailable_reason.clone().unwrap_or_else(|| {
                format!(
                    "route '{}' is not available in this build",
                    self.route.as_str()
                )
            })),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.route.validate()?;
        if !self.available && self.unavailable_reason.as_deref().is_none_or(str::is_empty) {
            return Err(format!(
                "Unavailable route '{}' requires a reason",
                self.route.as_str()
            ));
        }
        if let Some(reason) = &self.unavailable_reason
            && !plain_line(reason)
        {
            return Err("Route unavailability reason must be a bounded single line".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PageKeeperV1 {
    #[default]
    ThisComputer,
    PairedDevice {
        node_id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        label: String,
    },
}

impl PageKeeperV1 {
    pub fn display_label<'a>(&'a self, this_computer: &'a str) -> &'a str {
        match self {
            Self::ThisComputer => {
                if this_computer.trim().is_empty() {
                    "this computer"
                } else {
                    this_computer
                }
            }
            Self::PairedDevice { label, .. } => {
                if label.trim().is_empty() {
                    "paired computer"
                } else {
                    label.as_str()
                }
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::ThisComputer => Ok(()),
            Self::PairedDevice { node_id, label } => {
                if !valid_hex32(node_id) {
                    return Err("Paired keeper node_id must be 64 hex characters".into());
                }
                if label.len() > MAX_PUBLISHED_PAGE_KEEPER_LABEL_BYTES || !plain_line(label) {
                    return Err("Paired keeper label must be a bounded single line".into());
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedKeeperV1 {
    pub node_id: String,
    pub label: String,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreachable_since_ms: Option<u64>,
}

impl OfferedKeeperV1 {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_hex32(&self.node_id) {
            return Err("Offered keeper node_id must be 64 hex characters".into());
        }
        if self.label.len() > MAX_PUBLISHED_PAGE_KEEPER_LABEL_BYTES || !plain_line(&self.label) {
            return Err("Offered keeper label must be a bounded single line".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingKeeperOpV1 {
    Publish,
    Update,
    Stop,
    Remove,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPageAddressV1 {
    pub route: PageRouteName,
    pub host: String,
    pub url: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl PublishedPageAddressV1 {
    pub fn validate(&self) -> Result<(), String> {
        self.route.validate()?;
        if self.host.is_empty() || !plain_line(&self.host) {
            return Err("Published page host must be a non-empty bounded line".into());
        }
        if self.url.is_empty() || !plain_line(&self.url) {
            return Err("Published page URL must be a non-empty bounded line".into());
        }
        if let Some(problem) = &self.problem
            && !plain_line(problem)
        {
            return Err("Published page address problem must be a bounded line".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PublishedPageStateV1 {
    Saving,
    GettingAddress,
    Reachable,
    NotReachable {
        reason: String,
    },
    Stopped,
    KeeperNotAnswering {
        computer: String,
        since_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending: Option<PendingKeeperOpV1>,
    },
}

impl PublishedPageStateV1 {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Saving | Self::GettingAddress | Self::Reachable | Self::Stopped => Ok(()),
            Self::NotReachable { reason } => {
                if reason.trim().is_empty() || !plain_line(reason) {
                    return Err("NotReachable state requires a bounded single-line reason".into());
                }
                Ok(())
            }
            Self::KeeperNotAnswering { computer, .. } => {
                if computer.trim().is_empty()
                    || computer.len() > MAX_PUBLISHED_PAGE_KEEPER_LABEL_BYTES
                    || !plain_line(computer)
                {
                    return Err(
                        "KeeperNotAnswering state requires a bounded computer label".into(),
                    );
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPageSummaryV1 {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<u32>,
    pub snapshot_digest: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_ms: Option<u64>,
    pub keeper: PageKeeperV1,
    pub routes: Vec<PageRouteName>,
    pub addresses: Vec<PublishedPageAddressV1>,
    pub state: PublishedPageStateV1,
    pub resume_on_restart: bool,
}

impl PublishedPageSummaryV1 {
    pub fn is_checking_reachability(&self) -> bool {
        matches!(self.state, PublishedPageStateV1::GettingAddress)
            && !self.addresses.is_empty()
            && self.addresses.iter().all(|addr| !addr.reachable)
    }

    pub fn reachable_urls(&self) -> Vec<&str> {
        self.addresses
            .iter()
            .filter(|addr| addr.reachable)
            .map(|addr| addr.url.as_str())
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !valid_page_id(&self.id) {
            return Err("Invalid published page id".into());
        }
        validate_page_title(&self.title)?;
        self.keeper.validate()?;
        validate_route_list(&self.routes)?;
        if self.addresses.len() > MAX_PUBLISHED_PAGE_ROUTES {
            return Err("Too many published page addresses".into());
        }
        for address in &self.addresses {
            address.validate()?;
        }
        self.state.validate()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPagesStatusV1 {
    pub version: u8,
    pub this_computer: String,
    pub vault_locked: bool,
    pub shared_address: bool,
    pub offered_routes: Vec<OfferedRouteV1>,
    pub paired_keepers: Vec<OfferedKeeperV1>,
    pub pages: Vec<PublishedPageSummaryV1>,
}

impl PublishedPagesStatusV1 {
    pub fn route_offer(&self, route: &PageRouteName) -> OfferedRouteV1 {
        self.route_offer_for_known(route, KNOWN_ROUTES)
    }

    pub fn route_offer_for_known(&self, route: &PageRouteName, known: &[&str]) -> OfferedRouteV1 {
        match self.offered_routes.iter().find(|offer| &offer.route == route) {
            Some(offer) => offer.normalized_for_known(known),
            None => OfferedRouteV1::unavailable(
                route.clone(),
                format!("route '{}' is not available in this build", route.as_str()),
            ),
        }
    }

    pub fn client_offers(&self) -> Vec<OfferedRouteV1> {
        self.client_offers_for_known(KNOWN_ROUTES)
    }

    pub fn client_offers_for_known(&self, known: &[&str]) -> Vec<OfferedRouteV1> {
        let mut offers: Vec<OfferedRouteV1> = self
            .offered_routes
            .iter()
            .map(|offer| offer.normalized_for_known(known))
            .collect();
        for page in &self.pages {
            for route in &page.routes {
                if !offers.iter().any(|offer| &offer.route == route) {
                    offers.push(OfferedRouteV1::unavailable(
                        route.clone(),
                        format!("route '{}' is not available in this build", route.as_str()),
                    ));
                }
            }
        }
        offers
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != PUBLISHED_PAGES_VERSION {
            return Err(format!(
                "Unsupported published-pages status version {}",
                self.version
            ));
        }
        if self.this_computer.len() > MAX_PUBLISHED_PAGE_KEEPER_LABEL_BYTES
            || !plain_line(&self.this_computer)
        {
            return Err("this_computer label must be a bounded single line".into());
        }
        if self.offered_routes.len() > MAX_PUBLISHED_PAGE_ROUTES {
            return Err("Too many offered routes".into());
        }
        let mut seen_routes = BTreeSet::new();
        for offer in &self.offered_routes {
            offer.validate()?;
            if !seen_routes.insert(offer.route.as_str()) {
                return Err(format!("Duplicate offered route '{}'", offer.route.as_str()));
            }
        }
        for keeper in &self.paired_keepers {
            keeper.validate()?;
        }
        let mut seen_pages = BTreeSet::new();
        for page in &self.pages {
            page.validate()?;
            if !seen_pages.insert(page.id.as_str()) {
                return Err(format!("Duplicate published page id '{}'", page.id));
            }
        }
        Ok(())
    }

    pub fn encode_json(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|error| error.to_string())
    }

    pub fn decode_json(bytes: &[u8]) -> Result<Self, String> {
        let status: Self = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        status.validate()?;
        Ok(status)
    }
}

pub fn validate_route_list(routes: &[PageRouteName]) -> Result<(), String> {
    if routes.is_empty() || routes.len() > MAX_PUBLISHED_PAGE_ROUTES {
        return Err(format!(
            "Choose between 1 and {MAX_PUBLISHED_PAGE_ROUTES} routes"
        ));
    }
    let mut seen = BTreeSet::new();
    for route in routes {
        route.validate()?;
        if !seen.insert(route.as_str()) {
            return Err(format!("Route '{}' is listed twice", route.as_str()));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedPagePrepareV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_id: Option<String>,
    pub title: String,
    pub keeper: PageKeeperV1,
    pub routes: Vec<PageRouteName>,
    pub resume_on_restart: bool,
    pub snapshot_digest: [u8; 32],
    pub total_bytes: u64,
    pub chunks: u32,
}

impl PublishedPagePrepareV1 {
    pub fn for_snapshot(
        page_id: Option<String>,
        title: impl Into<String>,
        keeper: PageKeeperV1,
        routes: Vec<PageRouteName>,
        resume_on_restart: bool,
        snapshot: &[u8],
    ) -> Self {
        Self {
            page_id,
            title: title.into(),
            keeper,
            routes,
            resume_on_restart,
            snapshot_digest: *blake3::hash(snapshot).as_bytes(),
            total_bytes: snapshot.len() as u64,
            chunks: snapshot
                .len()
                .div_ceil(MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES) as u32,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(id) = &self.page_id
            && !valid_page_id(id)
        {
            return Err("Invalid published page id".into());
        }
        validate_page_title(&self.title)?;
        self.keeper.validate()?;
        validate_route_list(&self.routes)?;
        if self.total_bytes == 0 || self.total_bytes > MAX_ENCODED_SNAPSHOT_BYTES as u64 {
            return Err("Published page upload must be 1 B to 24 MiB".into());
        }
        let expected_chunks = self
            .total_bytes
            .div_ceil(MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES as u64)
            as u32;
        if self.chunks != expected_chunks {
            return Err("Published page chunk count does not match bounded upload size".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedPageChunkV1 {
    pub index: u32,
    pub bytes: Vec<u8>,
}

impl PublishedPageChunkV1 {
    pub fn validate(&self) -> Result<(), String> {
        if self.bytes.is_empty() || self.bytes.len() > MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES {
            return Err("Published page chunk size is out of bounds".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedPageActionV1 {
    pub page_id: String,
}

impl PublishedPageActionV1 {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_page_id(&self.page_id) {
            return Err("Invalid published page id".into());
        }
        Ok(())
    }
}

pub fn upload_page_chunks(snapshot: &[u8]) -> impl Iterator<Item = PublishedPageChunkV1> + '_ {
    snapshot
        .chunks(MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES)
        .enumerate()
        .map(|(index, bytes)| PublishedPageChunkV1 {
            index: index as u32,
            bytes: bytes.to_vec(),
        })
}
