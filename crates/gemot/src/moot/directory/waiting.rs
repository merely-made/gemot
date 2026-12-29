//! Separate from the readable and replicated logs. Replaying an operation
//! must not reset its thirty-day deadline. Recheck through normal admission.
use super::*;
use p2panda_core::traits::Extensions;
use std::time::{SystemTime, UNIX_EPOCH};
use stickleback::{DropRecord, decode_operation_record, operation_record};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) async fn hold<B: Backend, E: Extensions>(
    backend: &B,
    prefix: &str,
    op: &Operation<E>,
) -> Result<(), DirectoryError> {
    let key = format!("{prefix}{:010}/{}", op.header.seq_num, op.hash);
    if backend.get(&key).await?.is_none() {
        let record = (now(), operation_record(op, true));
        let bytes = encode_cbor(&record).map_err(invalid)?;
        backend.put(&key, &bytes).await?;
    }
    Ok(())
}

pub(crate) async fn pending<B: Backend>(
    backend: &B,
    prefix: &str,
) -> Result<Vec<String>, DirectoryError> {
    let mut keys = backend.list(prefix).await?;
    // Existing membership queues used a ten-digit minimum width.
    keys.sort_by_key(|key| {
        key.strip_prefix(prefix)
            .and_then(|s| s.split_once('/'))
            .and_then(|(seq, _)| seq.parse::<u64>().ok())
    });
    Ok(keys)
}

/// Keep at most one held body in memory while checking the waiting room.
pub(crate) async fn load<B: Backend, E: Extensions>(
    backend: &B,
    key: &str,
) -> Result<Option<Operation<E>>, DirectoryError> {
    let Some(bytes) = backend.get(key).await? else {
        return Ok(None);
    };
    let (then, record): (u64, DropRecord) =
        decode_cbor_strict(bytes.as_slice()).map_err(invalid)?;
    if now().saturating_sub(then) >= 30 * 24 * 60 * 60 {
        backend.delete(key).await?;
        return Ok(None);
    }
    decode_operation_record(&record).map_err(invalid)
}
