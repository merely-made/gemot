//! A separate two-seat delivery for another machine of the same member.
//! Reuse Stickleback's authenticated welcome and ciphertext, never the place
//! epoch (visible to every member) or the private state of the original seat.
use super::*;
use stickleback::{GroupCiphertext, GroupSessionDispatch};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    version: u16,
    sender: GroupPrekeyBundle,
    welcome: GroupSessionDispatch,
    sealed: GroupCiphertext,
}

fn channel(recipient: &GroupPrekeyBundle) -> GroupSessionId {
    let bytes = [
        b"gemot/private-seat/v1/".as_slice(),
        &recipient.group.0,
        &recipient.recipient.0,
    ]
    .concat();
    GroupSessionId(
        proofs::Digest::blake3(&bytes)
            .bytes
            .try_into()
            .expect("BLAKE3 digest"),
    )
}

/// Only the offer (last value) leaves this machine. Keep both sessions sealed
/// locally. Ordinary invitations still use only the place seat.
pub async fn prepare_with_delivery(
    moot: [u8; 32],
    writer: &Writer,
    list: String,
    device: String,
) -> Result<(GroupSession, GroupSession, Vec<u8>), DirectoryError> {
    let (place, bytes) = prepare_seat(moot, writer, list, device).await?;
    let mut offer = unpack(&bytes)?;
    let (private, bundle) =
        GroupSession::new_listed(channel(&offer.prekey), writer).map_err(invalid)?;
    offer.version = 2;
    offer.delivery = Some(bundle);
    Ok((place, private, encode_cbor(&offer).map_err(invalid)?))
}

fn listed(
    writers: &PlaceWriters,
    seat: &GroupPrekeyBundle,
) -> Result<([u8; 32], [u8; 32]), DirectoryError> {
    let owner = writers.seat(seat)?;
    let machine = seat
        .listed_seat()
        .map_err(invalid)?
        .ok_or_else(|| invalid("a private delivery needs a listed machine"))?;
    Ok((owner, machine.author))
}

/// Verify the extra pre-key against the exact place seat, not just its owner.
pub fn private_delivery(
    writers: &PlaceWriters,
    from: &Writer,
    to_offer: &[u8],
    content: &[u8],
) -> Result<Vec<u8>, DirectoryError> {
    let offer = unpack(to_offer)?;
    let (owner, recipient) = listed(writers, &offer.prekey)?;
    let to = offer
        .delivery
        .ok_or_else(|| invalid("prepare a new private seat offer"))?;
    let group = channel(&offer.prekey);
    if from.persona() != Some(owner)
        || from.public_key() == recipient
        || to.group != group
        || to.listed_seat().map_err(invalid)? != offer.prekey.listed_seat().map_err(invalid)?
    {
        return Err(invalid(
            "private delivery must be to another listed machine of this member",
        ));
    }
    writers.author(owner, from.public_key()).map_err(invalid)?;
    let (mut send, sender) = GroupSession::new_listed(group, from).map_err(invalid)?;
    send.register_listed_prekey(&to, owner).map_err(invalid)?;
    let welcome = send.create(&[to.recipient]).map_err(invalid)?;
    let sealed = send.seal_random(content).map_err(invalid)?;
    encode_cbor(&Delivery {
        version: 1,
        sender,
        welcome,
        sealed,
    })
    .map_err(invalid)
}

pub fn open_delivery(
    writers: &PlaceWriters,
    inviter: &GroupPrekeyBundle,
    local_offer: &[u8],
    mut inbox: GroupSession,
    bytes: &[u8],
) -> Result<Vec<u8>, DirectoryError> {
    let offer = unpack(local_offer)?;
    let (owner, recipient) = listed(writers, &offer.prekey)?;
    let (person, author) = listed(writers, inviter)?;
    let delivery: Delivery = decode_cbor_strict(bytes).map_err(invalid)?;
    let group = channel(&offer.prekey);
    if delivery.version != 1
        || person != owner
        || author == recipient
        || inbox.group() != group
        || inbox.personae_root() != owner
        || !offer
            .delivery
            .is_some_and(|to| to.recipient == inbox.member())
        || delivery.sender.group != group
        || delivery.sender.listed_seat().map_err(invalid)?
            != inviter.listed_seat().map_err(invalid)?
    {
        return Err(invalid("private delivery does not match the listed seats"));
    }
    inbox
        .register_listed_prekey(&delivery.sender, owner)
        .map_err(invalid)?;
    let frame = &delivery.welcome;
    inbox
        .process(owner, &frame.control, frame.direct_for(inbox.member()))
        .map_err(invalid)?;
    let members = inbox.members().map_err(invalid)?;
    if members.len() != 2
        || !members.contains(&inbox.member())
        || !members.contains(&delivery.sender.recipient)
    {
        return Err(invalid("not a two-machine delivery"));
    }
    inbox.open(&delivery.sealed).map_err(invalid)
}
