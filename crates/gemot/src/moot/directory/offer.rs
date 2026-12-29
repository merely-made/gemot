//! A new member must give the inviter its seat and its signed presentation
//! before it has a connection on the place's directory lane. Send the same
//! presentation the inviter can put in the directory, not a second key list.
use super::*;
pub(super) mod private;
use stickleback::{
    DropRecord, GroupPrekeyBundle, GroupSession, GroupSessionId, decode_operation_record,
    operation_record,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    version: u16,
    prekey: GroupPrekeyBundle,
    presentation: DropRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delivery: Option<GroupPrekeyBundle>,
}

/// The session stays on this machine. Only the second value leaves it.
pub async fn prepare_seat(
    moot: [u8; 32],
    writer: &Writer,
    list: String,
    device: String,
) -> Result<(GroupSession, Vec<u8>), DirectoryError> {
    let directory = PlaceDirectory::in_memory(moot);
    let presentation = directory
        .present(writer, list, device)
        .await?
        .ok_or_else(|| invalid("missing initial seat presentation"))?;
    let (session, prekey) =
        GroupSession::new_listed(GroupSessionId(moot), writer).map_err(invalid)?;
    let bytes = encode_cbor(&Offer {
        version: 1,
        prekey,
        presentation: operation_record(&presentation, true),
        delivery: None,
    })
    .map_err(invalid)?;
    Ok((session, bytes))
}

fn unpack(bytes: &[u8]) -> Result<Offer, DirectoryError> {
    if bytes.len() > MAX_DOCUMENT * 4 {
        return Err(invalid("oversize place key offer"));
    }
    let offer: Offer = decode_cbor_strict(bytes).map_err(invalid)?;
    if !matches!((offer.version, &offer.delivery), (1, None) | (2, Some(_))) {
        return Err(invalid("unknown place key offer"));
    }
    Ok(offer)
}

/// For the inviter's own pre-key the governing directory already came with
/// the invitation. Never install an older copy over it.
pub fn offered_prekey(bytes: &[u8]) -> Result<GroupPrekeyBundle, DirectoryError> {
    if let Ok(bundle) = GroupPrekeyBundle::from_bytes(bytes) {
        return Ok(bundle);
    }
    let offer = unpack(bytes)?;
    offer
        .prekey
        .listed_seat()
        .map_err(invalid)?
        .ok_or_else(|| invalid("missing seat signature"))?;
    Ok(offer.prekey)
}

impl<B: Backend + Clone> PlaceDirectory<B> {
    /// Verify the joining writer before membership is changed. A legacy
    /// bundle has its own attestation; a bare listed bundle isn't proof.
    pub async fn take_offer(
        &self,
        bytes: &[u8],
    ) -> Result<(GroupPrekeyBundle, [u8; 32]), DirectoryError> {
        if let Ok(bundle) = GroupPrekeyBundle::from_bytes(bytes) {
            let owner = self.snapshot().await?.seat(&bundle)?;
            return Ok((bundle, owner));
        }
        let offer = unpack(bytes)?;
        let seat = offer
            .prekey
            .listed_seat()
            .map_err(invalid)?
            .ok_or_else(|| invalid("a seat needs a machine"))?;
        let op: Operation<PresentationExt> = decode_operation_record(&offer.presentation)
            .map_err(invalid)?
            .ok_or_else(|| invalid("missing seat presentation"))?;
        if offer.prekey.group.0 != self.moot
            || op.header.seq_num != 0
            || op.header.verifying_key.as_bytes() != &seat.author
            || op.header.extensions.persona != seat.persona
        {
            return Err(invalid("seat and presentation disagree"));
        }
        self.accept(&op).await?;
        let owner = self.snapshot().await?.seat(&offer.prekey)?;
        Ok((offer.prekey, owner))
    }
}

impl PlaceWriters {
    pub fn seat(&self, bundle: &GroupPrekeyBundle) -> Result<[u8; 32], DirectoryError> {
        if !self.for_place(bundle.group.0) {
            return Err(invalid("pre-key belongs to another group"));
        }
        match bundle.listed_seat().map_err(invalid)? {
            Some(seat) => self.author(seat.persona, seat.author).map_err(invalid),
            None => bundle.personae_root().map_err(invalid),
        }
    }

    pub fn register_seat(
        &self,
        session: &mut GroupSession,
        bundle: &GroupPrekeyBundle,
    ) -> Result<(), DirectoryError> {
        let person = self.seat(bundle)?;
        if bundle.listed_seat().map_err(invalid)?.is_some() {
            session
                .register_listed_prekey(bundle, person)
                .map_err(invalid)
        } else {
            session.register_prekey(bundle).map_err(invalid)
        }
    }
}
