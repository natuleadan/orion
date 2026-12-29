//! Read-through cached [`DriverPort`] over a byte [`CacheStore`].

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{BoxFuture, CacheStore, CallContext, DomainError, ErrorKind, UnitOfWork};

use crate::driver::{DataValue, DialectMarker, DriverKind, DriverPort, DriverRow};
use crate::query::{QuerySpec, TableContract};
use crate::table::MutationPort;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// [`DriverPort`] decorator caching query results in a byte store with a TTL.
///
/// Writes through [`MutationPort`] delegate to the inner driver and advance a
/// table-agnostic generation embedded in every cache key, so reads after a
/// write miss stale entries immediately. Direct writes that bypass this
/// decorator remain able to serve stale rows until the TTL expires.
pub struct CachedDriver<D: DriverPort> {
    inner: D,
    cache: Arc<dyn CacheStore>,
    ttl_ms: u64,
    generation: AtomicUsize,
    corrupt_reads: AtomicUsize,
    write_failures: AtomicUsize,
}

impl<D: DriverPort> core::fmt::Debug for CachedDriver<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CachedDriver")
            .field("driver", &self.inner.driver_name())
            .field("ttl_ms", &self.ttl_ms)
            .finish_non_exhaustive()
    }
}

impl<D: DriverPort> CachedDriver<D> {
    /// Wraps `inner`, caching query results in `cache` for `ttl_ms` milliseconds.
    #[must_use]
    pub fn new(inner: D, cache: Arc<dyn CacheStore>, ttl_ms: u64) -> Self {
        Self {
            inner,
            cache,
            ttl_ms: ttl_ms.max(1),
            generation: AtomicUsize::new(0),
            corrupt_reads: AtomicUsize::new(0),
            write_failures: AtomicUsize::new(0),
        }
    }

    /// Count of cached entries rejected as corrupt and fallen through to `inner`.
    #[must_use]
    pub fn corrupt_reads(&self) -> usize {
        self.corrupt_reads.load(Ordering::Relaxed)
    }

    /// Count of failed cache store writes observed by this driver.
    #[must_use]
    pub fn write_failures(&self) -> usize {
        self.write_failures.load(Ordering::Relaxed)
    }

    fn cache_key(&self, ctx: &CallContext, table: &TableContract, spec: &QuerySpec) -> String {
        // Length-prefixed components keep the canonical form injective, and
        // the projection role is part of the key so rows visible only to a
        // privileged role are never served to a lower one from cache.
        let components: [String; 15] = [
            String::from(self.inner.driver_name()),
            alloc::format!("{}", self.generation.load(Ordering::Acquire)),
            table.table_name.clone(),
            alloc::format!("{:?}", spec.filters),
            alloc::format!("{:?}", spec.sorts),
            alloc::format!("{:?}", spec.projection),
            alloc::format!("{}", spec.limit),
            alloc::format!("{}", spec.offset),
            alloc::format!("{}", spec.include_deleted),
            alloc::format!("{}", spec.timeout_ms),
            alloc::format!("{:?}", ctx.tenant()),
            alloc::format!("{:?}", ctx.role()),
            alloc::format!("{:?}", ctx.consistency()),
            ctx.authenticated_subject().unwrap_or("").to_string(),
            alloc::format!("{:?}", spec.keyset_after),
        ];
        let mut canonical = String::new();
        {
            use core::fmt::Write as _;
            for component in &components {
                let _ignored = write!(canonical, "{}:{}", component.len(), component);
                canonical.push('|');
            }
        }
        format!("cached-driver:{:016x}", fnv1a(canonical.as_bytes()))
    }
}

impl<D: DriverPort> DriverPort for CachedDriver<D> {
    fn driver_name(&self) -> &'static str {
        self.inner.driver_name()
    }

    fn dialect_marker(&self) -> DialectMarker {
        self.inner.dialect_marker()
    }

    fn driver_kind(&self) -> DriverKind {
        self.inner.driver_kind()
    }

    fn execute_query<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        spec: &'a QuerySpec,
    ) -> BoxFuture<'a, Result<Vec<DriverRow>, DomainError>> {
        Box::pin(async move {
            let key = self.cache_key(ctx, table, spec);
            if let Ok(Some(bytes)) = self.cache.get(&key).await {
                match decode_rows(&bytes) {
                    Ok(rows) => return Ok(rows),
                    Err(_) => {
                        self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            let rows = self.inner.execute_query(ctx, table, spec).await?;
            if self.cache.set(&key, &encode_rows(&rows), self.ttl_ms).await.is_err() {
                self.write_failures.fetch_add(1, Ordering::Relaxed);
            }
            Ok(rows)
        })
    }

    fn begin_uow<'a>(
        &'a self,
        ctx: &'a CallContext,
    ) -> BoxFuture<'a, Result<Box<dyn UnitOfWork>, DomainError>> {
        self.inner.begin_uow(ctx)
    }
}

impl<D: DriverPort + MutationPort> MutationPort for CachedDriver<D> {
    fn insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.inner.insert(ctx, table, row).await?;
            self.generation.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }

    fn update_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.inner.update_by_id(ctx, table, id_column, id, row).await?;
            self.generation.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }

    fn delete_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        deleted_at_ms: i64,
    ) -> BoxFuture<'a, Result<usize, DomainError>> {
        Box::pin(async move {
            let affected = self.inner.delete_by_id(ctx, table, id_column, id, deleted_at_ms).await?;
            self.generation.fetch_add(1, Ordering::AcqRel);
            Ok(affected)
        })
    }

    fn batch_insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        rows: Vec<DriverRow>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.inner.batch_insert(ctx, table, rows).await?;
            self.generation.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }
}

fn decode_error() -> DomainError {
    DomainError::new(ErrorKind::Internal, "CACHE_DECODE_FAILED", "cached driver payload is corrupt")
}

fn encode_value(out: &mut Vec<u8>, value: &DataValue) {
    match value {
        DataValue::Null => out.push(0),
        DataValue::Bool(flag) => {
            out.push(1);
            out.push(u8::from(*flag));
        }
        DataValue::I64(number) => {
            out.push(2);
            out.extend_from_slice(&number.to_le_bytes());
        }
        DataValue::Decimal(number, scale) => {
            out.push(3);
            out.extend_from_slice(&number.to_le_bytes());
            out.push(*scale);
        }
        DataValue::Text(text) => {
            out.push(4);
            out.extend_from_slice(&u32::try_from(text.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        DataValue::Bytes(bytes) => {
            out.push(5);
            out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        DataValue::Uuid(uuid) => {
            out.push(6);
            out.extend_from_slice(uuid);
        }
        DataValue::Timestamp(millis) => {
            out.push(7);
            out.extend_from_slice(&millis.to_le_bytes());
        }
    }
}

const ROW_FRAME_MAGIC: [u8; 4] = *b"ORDR";
const ROW_FRAME_VERSION: u8 = 1;
const ROW_FRAME_HEADER_LEN: usize = 13;

fn frame_checksum(version: u8, payload: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    hash ^= u64::from(version);
    hash = hash.wrapping_mul(0x0100_0000_01b3);
    for &b in payload {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn encode_rows(rows: &[DriverRow]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&u32::try_from(rows.len()).unwrap_or(u32::MAX).to_le_bytes());
    for row in rows {
        payload.extend_from_slice(&u32::try_from(row.len()).unwrap_or(u32::MAX).to_le_bytes());
        for (name, value) in row {
            payload.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
            payload.extend_from_slice(name.as_bytes());
            encode_value(&mut payload, value);
        }
    }
    let checksum = frame_checksum(ROW_FRAME_VERSION, &payload);
    let mut out = Vec::with_capacity(ROW_FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&ROW_FRAME_MAGIC);
    out.push(ROW_FRAME_VERSION);
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(count)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    fn u16_le(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32_le(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn i64_le(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn i128_le(&mut self) -> Option<i128> {
        Some(i128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }
}

fn decode_value(cursor: &mut Cursor<'_>) -> Option<DataValue> {
    match cursor.byte()? {
        0 => Some(DataValue::Null),
        1 => Some(DataValue::Bool(cursor.byte()? != 0)),
        2 => Some(DataValue::I64(cursor.i64_le()?)),
        3 => {
            let number = cursor.i128_le()?;
            let scale = cursor.byte()?;
            Some(DataValue::Decimal(number, scale))
        }
        4 => {
            let len = usize::try_from(cursor.u32_le()?).ok()?;
            let bytes = cursor.take(len)?;
            Some(DataValue::Text(String::from_utf8(bytes.to_vec()).ok()?))
        }
        5 => {
            let len = usize::try_from(cursor.u32_le()?).ok()?;
            Some(DataValue::Bytes(cursor.take(len)?.to_vec()))
        }
        6 => {
            let mut uuid = [0_u8; 16];
            uuid.copy_from_slice(cursor.take(16)?);
            Some(DataValue::Uuid(uuid))
        }
        7 => Some(DataValue::Timestamp(cursor.i64_le()?)),
        _ => None,
    }
}

fn decode_rows(bytes: &[u8]) -> Result<Vec<DriverRow>, DomainError> {
    if bytes.len() < ROW_FRAME_HEADER_LEN
        || bytes[0..4] != ROW_FRAME_MAGIC
        || bytes[4] != ROW_FRAME_VERSION
    {
        return Err(decode_error());
    }
    let stored_checksum = u64::from_le_bytes([
        bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
    ]);
    let payload = &bytes[ROW_FRAME_HEADER_LEN..];
    if frame_checksum(ROW_FRAME_VERSION, payload) != stored_checksum {
        return Err(decode_error());
    }
    let mut cursor = Cursor { bytes: payload, pos: 0 };
    let row_count = usize::try_from(cursor.u32_le().ok_or_else(decode_error)?).map_err(|_error| decode_error())?;
    // Every row encodes at least a 4-byte column count; reject counts the
    // payload cannot hold before allocating for them.
    if row_count > payload.len() / 4 {
        return Err(decode_error());
    }
    let mut rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        let col_count = usize::try_from(cursor.u32_le().ok_or_else(decode_error)?).map_err(|_error| decode_error())?;
        if col_count > (payload.len() - cursor.pos) / 3 {
            return Err(decode_error());
        }
        let mut row: DriverRow = BTreeMap::new();
        for _ in 0..col_count {
            let name_len = cursor.u16_le().map(usize::from).ok_or_else(decode_error)?;
            let name_bytes = cursor.take(name_len).ok_or_else(decode_error)?;
            let name = String::from_utf8(name_bytes.to_vec()).map_err(|_error| decode_error())?;
            let value = decode_value(&mut cursor).ok_or_else(decode_error)?;
            row.insert(name, value);
        }
        rows.push(row);
    }
    if cursor.pos != payload.len() {
        return Err(decode_error());
    }
    Ok(rows)
}

#[cfg(test)]
mod frame_integrity_tests {
    use super::{DataValue, DriverRow, decode_rows, encode_rows};
    use alloc::collections::BTreeMap;
    use alloc::string::String;

    #[test]
    fn row_frame_detects_single_bit_flips_in_header_and_payload() {
        let mut row: DriverRow = BTreeMap::new();
        row.insert(String::from("id"), DataValue::I64(42));
        row.insert(String::from("name"), DataValue::Text(String::from("alice")));
        let encoded = encode_rows(&[row.clone()]);
        assert_eq!(decode_rows(&encoded).expect("valid frame"), alloc::vec![row]);
        assert!(decode_rows(&encoded[..12]).is_err(), "truncated header rejected");
        for bit_pos in [0, 4, 5, encoded.len() - 1] {
            let mut tampered = encoded.clone();
            tampered[bit_pos] ^= 0x01;
            assert!(decode_rows(&tampered).is_err(), "bit flip at {bit_pos} rejected");
        }
    }
}
