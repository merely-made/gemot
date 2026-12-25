#![forbid(unsafe_code)]

mod merge;
#[cfg(test)]
mod tests;

use mere::session::SessionGraph;
use mere_records::changes::check_all;
use mere_records::keyed::{Records, Vocabulary};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use merge::Communities;

pub const DOMAIN: &str = "communities";
pub const VOCABULARY: Vocabulary = Vocabulary {
    prefix: "mere://communities/",
    class: "https://mere.computer/ns/communities#CommunityRecord",
    body: "https://mere.computer/ns/communities#record",
};

const MAX_NAME: usize = 256;
const MAX_CHANNEL: usize = 128;
const MAX_ROLES: usize = 64;

/// A Moot's id.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Moot(#[serde(with = "hex::serde")] pub [u8; 32]);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Chosen {
    Joined,
    Left,
}

/// What the person decided about a community, and when.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Community {
    /// The founder's key, once an application that knows it has listed the
    /// community.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "founder")]
    pub founder: Option<[u8; 32]>,
    pub chosen: Chosen,
    pub at_ms: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Pull,
    Read,
    Write,
    Manage,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "is", deny_unknown_fields)]
pub enum Standing {
    /// The access is absent where only the community's list of members was read.
    Member {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<Access>,
    },
    MembershipRevoked,
    GrantRevoked,
    GrantExpired {
        at_ms: u64,
    },
}

/// What a device last read of the person in the community's own signed records.
/// It is for showing, and nothing is allowed because of it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub name: String,
    pub standing: Standing,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    pub at_ms: u64,
}

/// Where a place's shared graph and conversation are, without any key to them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    #[serde(with = "hex::serde")]
    pub root: [u8; 32],
    #[serde(with = "hex::serde")]
    pub chat: [u8; 32],
    pub default_channel: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Belonging {
    pub moot: Moot,
    pub community: Community,
    pub seen: Option<Seen>,
    pub place: Option<Place>,
}

pub fn read<G: SessionGraph>(graph: &G) -> Result<Records, String> {
    VOCABULARY.read(graph)
}

pub fn write<G: SessionGraph>(graph: &mut G, wanted: &Records) -> Result<(), String> {
    validate(wanted)?;
    VOCABULARY.write(graph, wanted)
}

pub fn validate(records: &Records) -> Result<(), String> {
    check_all(&Communities, records)
}

pub fn listed(records: &Records) -> Result<Vec<Belonging>, String> {
    let communities = records
        .0
        .range("community/".to_owned().."community0".to_owned());
    communities
        .map(|(key, body)| {
            let id = key.trim_start_matches("community/");
            Ok(Belonging {
                moot: moot(id)?,
                community: from(key, body)?,
                seen: held(records, &format!("seen/{id}"))?,
                place: held(records, &format!("place/{id}"))?,
            })
        })
        .collect()
}

impl Belonging {
    /// Puts this community in the records in place of what they held of it.
    pub fn put(&self, records: &mut Records) -> Result<(), String> {
        forget(self.moot, records);
        let id = hex::encode(self.moot.0);
        let mut put = |kind: &str, body: Value| records.0.insert(format!("{kind}/{id}"), body);
        put("community", value(&self.community)?);
        if let Some(seen) = &self.seen {
            put("seen", value(seen)?);
        }
        if let Some(place) = &self.place {
            put("place", value(place)?);
        }
        Ok(())
    }
}

/// Takes a community off the list. Leaving one keeps it there, as left.
pub fn forget(moot: Moot, records: &mut Records) {
    let id = hex::encode(moot.0);
    for kind in ["community", "seen", "place"] {
        records.0.remove(&format!("{kind}/{id}"));
    }
}

fn moot(id: &str) -> Result<Moot, String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(id, &mut bytes).map_err(|_| format!("{id} is not a community's id"))?;
    if hex::encode(bytes) != id {
        return Err(format!("{id} is not written in lower case"));
    }
    Ok(Moot(bytes))
}

fn held<T: DeserializeOwned>(records: &Records, key: &str) -> Result<Option<T>, String> {
    records.0.get(key).map(|body| from(key, body)).transpose()
}

fn from<T: DeserializeOwned>(key: &str, body: &Value) -> Result<T, String> {
    T::deserialize(body).map_err(|error| format!("{key}: {error}"))
}

fn value(body: &impl Serialize) -> Result<Value, String> {
    serde_json::to_value(body).map_err(|error| error.to_string())
}

fn line(what: &str, text: &str, most: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.len() > most || text.chars().any(char::is_control) {
        return Err(format!("{what} is empty, too long, or not one line"));
    }
    Ok(())
}

impl Seen {
    fn check(&self) -> Result<(), String> {
        line("a community's name", &self.name, MAX_NAME)?;
        if self.roles.len() > MAX_ROLES || !self.roles.is_sorted_by(|a, b| a < b) {
            return Err("roles are too many, repeated, or out of order".into());
        }
        self.roles
            .iter()
            .try_for_each(|role| line("a role", role, MAX_NAME))
    }
}

impl Place {
    fn check(&self, moot: Moot) -> Result<(), String> {
        line("a default channel", &self.default_channel, MAX_CHANNEL)?;
        if self.root == moot.0 || self.chat == moot.0 || self.root == self.chat {
            return Err("a place's graph, conversation and community share an id".into());
        }
        Ok(())
    }
}

mod founder {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(key: &Option<[u8; 32]>, to: S) -> Result<S::Ok, S::Error> {
        match key {
            Some(key) => hex::serde::serialize(key, to),
            None => to.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Option<[u8; 32]>, D::Error> {
        hex::serde::deserialize(from).map(Some)
    }
}
