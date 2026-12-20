use std::fmt;
use std::str::FromStr;

const SCHEME: &str = "knot://";
const MOOT_SUFFIX: &str = ".moot";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressHost {
    LogKey([u8; 32]),
    MootId([u8; 32]),
}

impl AddressHost {
    pub fn bytes(&self) -> &[u8; 32] {
        match self {
            Self::LogKey(bytes) | Self::MootId(bytes) => bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MootCollection<'a> {
    pub moot_id: [u8; 32],
    pub collection_id: [u8; 32],
    pub page: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KnotAddress {
    pub host: AddressHost,
    pub path: String,
    pub pin: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    Scheme,
    Host,
    Path,
    Collection,
    Pin,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => "not a knot:// address",
            Self::Host => "the host is not a 64-hex key or anchor",
            Self::Path => "the path is missing or malformed",
            Self::Collection => "the first path segment is not a 64-hex collection id",
            Self::Pin => "the pin is not a 64-hex edition id",
        })
    }
}
impl std::error::Error for AddressError {}

fn hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8; 32]) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

fn valid_path(path: &str) -> bool {
    if path.is_empty() || path.chars().any(|c| c.is_control() || c == '\\') {
        return false;
    }
    let body = path.strip_suffix('/').unwrap_or(path);
    !body.is_empty()
        && body
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

impl KnotAddress {
    pub fn parse(address: &str) -> Result<Self, AddressError> {
        let rest = address
            .get(..SCHEME.len())
            .filter(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
            .and_then(|_| address.get(SCHEME.len()..))
            .ok_or(AddressError::Scheme)?;
        let (host, tail) = rest.split_once('/').ok_or(AddressError::Path)?;
        let host = Self::parse_host(host)?;
        let (path, pin) = match tail.rsplit_once('@') {
            Some((path, pin)) if pin.bytes().all(|b| b.is_ascii_hexdigit()) => {
                (path, Some(hex32(pin).ok_or(AddressError::Pin)?))
            }
            _ => (tail, None),
        };
        if !valid_path(path) {
            return Err(AddressError::Path);
        }
        let address = Self {
            host,
            path: path.to_string(),
            pin,
        };
        if matches!(address.host, AddressHost::MootId(_)) && address.collection().is_none() {
            return Err(AddressError::Collection);
        }
        Ok(address)
    }

    fn parse_host(host: &str) -> Result<AddressHost, AddressError> {
        let moot = host.len() == 64 + MOOT_SUFFIX.len()
            && host.is_char_boundary(64)
            && host[64..].eq_ignore_ascii_case(MOOT_SUFFIX);
        let key = hex32(if moot { &host[..64] } else { host }).ok_or(AddressError::Host)?;
        Ok(if moot {
            AddressHost::MootId(key)
        } else {
            AddressHost::LogKey(key)
        })
    }

    pub fn log_key(&self) -> Option<&[u8; 32]> {
        match &self.host {
            AddressHost::LogKey(key) => Some(key),
            AddressHost::MootId(_) => None,
        }
    }

    pub fn collection(&self) -> Option<MootCollection<'_>> {
        let AddressHost::MootId(moot_id) = self.host else {
            return None;
        };
        let (first, page) = self.path.split_once('/').unwrap_or((&self.path, ""));
        Some(MootCollection {
            moot_id,
            collection_id: hex32(first)?,
            page,
        })
    }

    #[must_use]
    pub fn pinned(mut self, edition: [u8; 32]) -> Self {
        self.pin = Some(edition);
        self
    }
}

impl FromStr for KnotAddress {
    type Err = AddressError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl fmt::Display for KnotAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SCHEME)?;
        write_hex(f, self.host.bytes())?;
        if matches!(self.host, AddressHost::MootId(_)) {
            f.write_str(MOOT_SUFFIX)?;
        }
        write!(f, "/{}", self.path)?;
        if let Some(pin) = &self.pin {
            f.write_str("@")?;
            write_hex(f, pin)?;
        }
        Ok(())
    }
}
