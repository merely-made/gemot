//! The signed machine directory shared by every lane of one place (machine joining D33).
//! Presentation is not membership: the membership log still decides what a person can do.
use std::{collections::{BTreeMap, BTreeSet}, path::Path, sync::{Arc, Mutex}};

use insigne::document::{Role, device::DeviceDocument, directory::Directory, persona::PersonaDocument};
use muniment::{Backend, MemoryBackend, RedbBackend, StoreError};
use p2panda_core::{Body, Header, Operation, Topic, VerifyingKey};
use p2panda_core::cbor::{decode_cbor_strict, encode_cbor};
use p2panda_store::topics::TopicStore;
use serde::{Deserialize, Serialize};
use stickleback::{
    Admission, MunimentStore, OperationPolicy, OperationProcessor, ProcessError, Reject,
    SigningRefusal, StoreTarget, Writer, WriterUnlisted, listed_writer, presents,
};

const LOG: u64 = 0;
const MAX_DOCUMENT: usize = 64 * 1024;
pub(crate) mod waiting;
mod offer;
pub use offer::private::{open_delivery, prepare_with_delivery, private_delivery};
pub use offer::{offered_prekey, prepare_seat};

pub fn writer_label(moot: [u8; 32]) -> String {
    insigne::delegation::PlaceLink::label(moot)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationExt {
    pub moot: [u8; 32],
    pub persona: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Presentation {
    list: String,
    device: String,
}

impl Presentation {
    /// A portable workflow fact can outlive its operation after pruning.
    /// This proves attribution, never current authority to append to a log.
    pub(super) fn binds(&self, moot: [u8; 32], named: [u8; 32], signer: [u8; 32]) -> bool {
        scoped(self, moot).is_ok()
            && presents(signer, Some(named), &self.list, &self.device)
                .is_ok_and(|listed| listed.label == writer_label(moot))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DirectoryError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Process(#[from] ProcessError),
    #[error(transparent)]
    Sign(#[from] SigningRefusal),
    #[error("place machine directory: {0}")]
    Invalid(String),
}

fn invalid(error: impl std::fmt::Display) -> DirectoryError {
    DirectoryError::Invalid(error.to_string())
}

fn read(op: &Operation<PresentationExt>) -> Result<Presentation, DirectoryError> {
    let body = op.body.as_ref().ok_or_else(|| invalid("a presentation needs both documents"))?;
    let bytes = body.to_bytes();
    if bytes.len() > 2 * MAX_DOCUMENT + 64 {
        return Err(invalid("oversize presentation"));
    }
    let value: Presentation = decode_cbor_strict(bytes.as_slice()).map_err(invalid)?;
    if value.list.len().max(value.device.len()) > MAX_DOCUMENT {
        return Err(invalid("oversize document"));
    }
    Ok(value)
}

/// Reject an old publisher's accumulated device document before it is sent to
/// the place, as well as checking the corresponding rule on receipt (D39).
fn scoped(value: &Presentation, moot: [u8; 32]) -> Result<DeviceDocument, DirectoryError> {
    let persona = PersonaDocument::parse_signed(&value.list).map_err(invalid)?;
    let device = DeviceDocument::parse_signed(persona.document(), &value.device)
        .map_err(invalid)?.into_document();
    let label = writer_label(moot);
    let only_here = |role| device.keys(role).len() == 1 && device.keys(role).contains_key(&label);
    if !only_here(Role::Author) || !only_here(Role::Carrier)
        || !device.keys(Role::Agree).is_empty() || !device.services().is_empty()
    {
        return Err(invalid("this place needs a separate document with only its writer and carrier"));
    }
    Ok(device)
}

struct Policy([u8; 32]);

impl OperationPolicy<PresentationExt> for Policy {
    type LogId = u64;

    fn admit(&self, op: &Operation<PresentationExt>) -> Result<Admission<u64>, Reject> {
        let signed = Header::<PresentationExt>::decode(&op.header.encode())
            .map_err(|e| Reject::new("directory-header", e.to_string()))?;
        if signed.extensions != op.header.extensions || signed.extensions.moot != self.0 {
            return Err(Reject::new("directory-place", "presentation for another place"));
        }
        let body = read(op).map_err(|e| Reject::new("directory-body", e.to_string()))?;
        scoped(&body, self.0).map_err(|e| Reject::new("directory-scope", e.to_string()))?;
        let listed = presents(
            *signed.verifying_key.as_bytes(), Some(signed.extensions.persona), &body.list, &body.device,
        ).map_err(|e| Reject::new(e.code(), e.to_string()))?;
        if listed.label != writer_label(self.0) {
            return Err(Reject::new("directory-label", "not this place's author key"));
        }
        Ok(Admission::keep(StoreTarget::new(Topic::from(self.0), LOG)))
    }
}

#[derive(Default)]
struct LiveDirectory {
    revision: u64,
    current: Option<Arc<PlaceWriters>>,
}

#[derive(Clone)]
pub struct PlaceDirectory<B> {
    moot: [u8; 32],
    store: MunimentStore<B, PresentationExt>,
    live: Arc<Mutex<LiveDirectory>>,
}

impl PlaceDirectory<MemoryBackend> {
    pub fn in_memory(moot: [u8; 32]) -> Self {
        Self { moot, store: MunimentStore::new(MemoryBackend::new()), live: Default::default() }
    }
}

impl PlaceDirectory<RedbBackend> {
    pub fn open(root: &Path, moot: [u8; 32]) -> Result<Self, DirectoryError> {
        let backend = RedbBackend::open(root.join("directory.redb"))?;
        Ok(Self { moot, store: MunimentStore::new(backend), live: Default::default() })
    }
}

impl<B: Backend + Clone> PlaceDirectory<B> {
    // For this module's sync/export readers only. All insertions go through accept.
    pub(super) fn sync_store(&self) -> MunimentStore<B, PresentationExt> {
        self.store.clone()
    }

    pub async fn accept(&self, op: &Operation<PresentationExt>) -> Result<bool, DirectoryError> {
        let processor = OperationProcessor::new(self.store.clone(), Policy(self.moot));
        let added = processor.process(op).await?.inserted();
        if added {
            let mut live = self.live.lock().map_err(invalid)?;
            live.revision = live.revision.wrapping_add(1);
            live.current = None;
        }
        Ok(added)
    }

    /// Live sessions poll even when idle. Reuse checked documents only until
    /// the next directory entry. Never publish a read raced by an insertion.
    pub async fn live_snapshot(&self) -> Result<Arc<PlaceWriters>, DirectoryError> {
        loop {
            let revision = {
                let live = self.live.lock().map_err(invalid)?;
                if let Some(current) = &live.current {
                    return Ok(Arc::clone(current));
                }
                live.revision
            };
            let checked = Arc::new(self.snapshot().await?);
            let mut live = self.live.lock().map_err(invalid)?;
            if live.revision == revision {
                live.current = Some(Arc::clone(&checked));
                return Ok(checked);
            }
        }
    }

    /// Add one signed entry only if this machine has something new to present.
    pub async fn present(
        &self, writer: &Writer, list: String, device: String,
    ) -> Result<Option<Operation<PresentationExt>>, DirectoryError> {
        let author = VerifyingKey::from_bytes(&writer.public_key()).map_err(invalid)?;
        let persona = writer.persona().ok_or_else(|| invalid("missing persona"))?;
        let value = Presentation { list, device };
        let current = scoped(&value, self.moot)?;
        let previous = self.store.get_latest_entry(&author, &LOG).await?;
        let (seq, backlink) = if let Some(old) = previous {
            let before = read(&old)?;
            if old.header.extensions.persona == persona && before.list == value.list
                && scoped(&before, self.moot)? == current
            {
                // The same keys signed again with today's date add nothing.
                return Ok(None);
            }
            (old.header.seq_num.checked_add(1).ok_or_else(|| invalid("log exhausted"))?, Some(old.hash))
        } else {
            (0, None)
        };
        let bytes = encode_cbor(&value).map_err(invalid)?;
        let builder = Header::builder().body(&bytes).seq_num(seq).backlink(backlink);
        let header = writer.header(builder, PresentationExt { moot: self.moot, persona })?;
        let op = Operation { hash: header.hash(), header, body: Some(Body::from_bytes(&bytes)) };
        Ok(self.accept(&op).await?.then_some(op))
    }

    pub async fn snapshot(&self) -> Result<PlaceWriters, DirectoryError> {
        let topic = Topic::from(self.moot);
        let logs: BTreeMap<VerifyingKey, Vec<u64>> = self.store.resolve(&topic).await?;
        let mut known = BTreeMap::new();
        let mut directory = Directory::new();
        let mut documents = Vec::new();
        let mut conflicts = BTreeSet::new();
        // Lists are ordered by signed generation and date, not the order peers happened to connect.
        for (author, _) in logs {
            let entries = self.store.get_log_entries(&author, &LOG, None, None).await?;
            for (op, _) in entries.into_iter().flatten() {
                let body = read(&op)?;
                let named = op.header.extensions.persona;
                if directory.take_persona(&body.list).is_err() {
                    // A contradictory signed list must not disable unrelated members.
                    conflicts.insert(named);
                }
                known.entry((named, *author.as_bytes())).or_insert_with(|| body.clone());
                documents.push((named, body.device));
            }
        }
        for (named, device) in documents {
            // Every presentation checked against its own list on admission. The newest
            // list may since have removed that machine, in which case it must stay out.
            if let Err(insigne::document::PersonaError::SameTimeDifferentContent) =
                directory.take_device(&device)
            {
                conflicts.insert(named);
            }
        }
        Ok(PlaceWriters { label: writer_label(self.moot), directory, known, conflicts })
    }
}

pub struct PlaceWriters {
    label: String,
    directory: Directory,
    known: BTreeMap<([u8; 32], [u8; 32]), Presentation>,
    conflicts: BTreeSet<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unlisted {
    #[error("waiting for the place writer's documents")]
    Pending,
    #[error("this machine is no longer listed")]
    Removed,
    #[error("the machine does not speak for this member here")]
    WrongWriter,
}

impl PlaceWriters {
    pub fn for_place(&self, moot: [u8; 32]) -> bool {
        self.label == writer_label(moot)
    }

    /// Resolve a live connection from this place's current directory. A writer
    /// and a carrier from two different devices of the same person do not pair.
    /// This identifies the endpoint; it does not grant access to a document.
    pub fn endpoint(
        &self,
        moot: [u8; 32],
        carrier: [u8; 32],
    ) -> Result<insigne::document::directory::Listed<'_>, Unlisted> {
        if !self.for_place(moot) {
            return Err(Unlisted::WrongWriter);
        }
        let peer = self.directory.carrier(&carrier).map_err(|_| Unlisted::WrongWriter)?;
        if peer.label() != self.label || self.conflicts.contains(peer.master()) {
            return Err(Unlisted::WrongWriter);
        }
        let writer = peer.key(Role::Author).ok_or(Unlisted::WrongWriter)?;
        let signer = self.directory.author(writer).map_err(|_| Unlisted::WrongWriter)?;
        if signer.persona() != peer.persona() || signer.tag() != peer.tag()
            || signer.label() != self.label || signer.key(Role::Carrier) != Some(&carrier)
        {
            return Err(Unlisted::WrongWriter);
        }
        Ok(signer)
    }

    pub(super) fn proof(&self, persona: [u8; 32], signer: [u8; 32]) -> Option<&Presentation> {
        self.known.get(&(persona, signer))
    }

    pub fn author(&self, persona: [u8; 32], signer: [u8; 32]) -> Result<[u8; 32], Unlisted> {
        if self.conflicts.contains(&persona) {
            return Err(Unlisted::WrongWriter);
        }
        match listed_writer(&self.directory, &persona, &signer) {
            Ok(listed) if listed.label == self.label => Ok(persona),
            Err(WriterUnlisted::NotYet) if self.known.contains_key(&(persona, signer)) => Err(Unlisted::Removed),
            Err(WriterUnlisted::NotYet) => Err(Unlisted::Pending),
            _ => Err(Unlisted::WrongWriter),
        }
    }
}

#[cfg(test)]
mod tests;
