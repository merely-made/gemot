use mere_records::changes::{ByRecord, Fault, Look};
use mere_records::keyed::{Merging, Records, Sides};
use serde_json::Value;

use crate::{Community, Place, Seen, from, moot, validate};

#[derive(Clone, Copy, Debug, Default)]
pub struct Communities;

fn at(body: &Value) -> Option<u64> {
    body.get("at_ms").and_then(Value::as_u64)
}

impl Merging for Communities {
    fn validate(&self, records: &Records) -> Result<(), String> {
        validate(records)
    }

    fn by_record(&self) -> Option<&dyn ByRecord> {
        Some(self)
    }

    /// The later of two decisions stands, and the later of two readings. The
    /// founder's key is kept if either side has it.
    fn both_changed(&self, key: &str, sides: Sides<'_>) -> Option<Option<Value>> {
        match key.split('/').next()? {
            "community" => {
                let mut later = sides.latest(at)?;
                let known =
                    |side: Option<&Value>| side.and_then(|side| side.get("founder")).cloned();
                let founder =
                    known(Some(&later)).or_else(|| known(sides.ours).or(known(sides.theirs)));
                if let (Some(body), Some(founder)) = (later.as_object_mut(), founder) {
                    body.insert("founder".into(), founder);
                }
                Some(Some(later))
            }
            "seen" => Some(sides.latest(at)),
            "place" => Some(sides.latest(|_| None)),
            _ => None,
        }
    }

    /// A community taken off the list on one device takes what the other read
    /// of it along.
    fn complete(&self, merged: &mut Records) {
        let known = |id: &str| merged.0.contains_key(&format!("community/{id}"));
        let left: Vec<String> = merged
            .0
            .keys()
            .filter(|key| match key.split_once('/') {
                Some(("seen" | "place", id)) => !known(id),
                _ => false,
            })
            .cloned()
            .collect();
        for key in left {
            merged.0.remove(&key);
        }
    }
}

impl ByRecord for Communities {
    fn together<'k>(&self, key: &'k str) -> &'k str {
        match key.split_once('/') {
            Some(("community" | "seen" | "place", id)) => id,
            _ => key,
        }
    }

    fn check(
        &self,
        key: &str,
        _was: Option<&Value>,
        is: Option<&Value>,
        look: &Look<'_>,
    ) -> Result<(), Fault> {
        let Some(("community" | "seen" | "place", id)) = key.split_once('/') else {
            return match is {
                None => Ok(()),
                Some(_) => Err(format!("{key} is not a record of a community").into()),
            };
        };
        let of = moot(id)?;
        let keys = ["community", "seen", "place"].map(|kind| format!("{kind}/{id}"));
        let [community, seen, place] = look.each(keys.each_ref().map(String::as_str))?;
        if let Some(body) = community {
            from::<Community>(&keys[0], body)?;
        } else if seen.is_some() || place.is_some() {
            return Err(format!("{id} is described but not listed").into());
        }
        if let Some(body) = seen {
            from::<Seen>(&keys[1], body)?.check()?;
        }
        if let Some(body) = place {
            from::<Place>(&keys[2], body)?.check(of)?;
        }
        Ok(())
    }
}
