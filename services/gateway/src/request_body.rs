//! Bounded memory for request bodies.
//!
//! The gateway reads a whole request body, parses it as JSON, and can write
//! it again before it sends it to the router. Without a bound, the number of
//! requests in progress times `maximum_body_bytes` sets the memory: 256
//! requests of 32 MiB each would need more than 16 GiB. One budget
//! (`body_memory_bytes`) bounds the memory of all bodies together instead.
//!
//! A request reserves its share of the budget before the gateway reads its
//! body, and keeps part of it until the router sends the response headers:
//!
//! 1. Before the read: `read_cost`, 4 x the `Content-Length`. A body with no
//!    declared length starts with a small reservation, which grows to 4 x the
//!    read buffer before the buffer grows (`first_cost`).
//! 2. After the read: `parse_cost`, the body, the parser's scratch buffer,
//!    and the parsed JSON value. It returns the excess, or takes the
//!    difference at once or gets 429 `body_memory_capacity`: the value of a
//!    body with many small JSON items is larger than the body. A body whose cost is more than the whole budget
//!    gets 413 `request_too_large`.
//! 3. After the gateway drops the parsed value: the size of the body it sends.
//!    For a non-streaming request the router sends its headers only at the
//!    end, so this part stays for the whole request.
//!
//! The bodies of one API key together hold at most a share of the budget
//! (`KeyShare`). Only the first reservation of a request waits, and it holds
//! nothing of the budget then; a growth succeeds at once or fails.
//!
//! `docs/request-body-limit.md` has the measured memory of each body shape
//! against `parse_cost`, and the sizing rules.

use std::{sync::Arc, time::Duration};

use axum::body::{Body, Bytes};
use futures_util::StreamExt as _;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

/// The budget counts in units of this many bytes, so that a `u32` permit
/// count covers every allowed budget.
const UNIT: usize = 1_024;

/// The smallest `body_memory_bytes`, in multiples of the body limit: one
/// request of the largest size must fit, also with the structure of an agent
/// transcript (about 4.5 x its body in `parse_cost`).
pub const MINIMUM_BUDGET_BODIES: usize = 5;

/// The read buffer of a body with no declared length starts at this size. Its
/// `read_cost` also covers the first item (hyper reads at most 128 KiB).
const FIRST_BUFFER_BYTES: usize = 32 * 1_024;

/// A fixed part of each reservation for small allocations.
const MARGIN: usize = 64 * 1_024;

/// The largest `body_memory_bytes` a deployment can configure: 1 TiB.
pub const MAXIMUM_BODY_MEMORY_BYTES: usize = 1 << 40;

/// The bytes one JSON item (a key or a value) can add to the parsed value,
/// more than its text: the 32-byte `Value` in its parent's vector (at most
/// twice that after vector growth), or a map entry, and the allocator's
/// overhead for its own allocation. Measured: 32 bytes for each array item,
/// about 53 for each key of a large object.
const ITEM_BYTES: usize = 96;

/// The bytes one JSON object can add: a `BTreeMap` leaf node holds 11 entries
/// of a `String` key and a `Value` (about 640 bytes), allocated even for one
/// entry.
const OBJECT_BYTES: usize = 768;

/// The counts that set the size of the parsed value of a JSON text.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Shape {
    /// Keys and values: each starts after `[`, `{`, `,`, or `:`, or is the
    /// root value. This counts an empty array or object as one item too.
    pub items: usize,
    /// Objects (`{`).
    pub objects: usize,
    /// The most decoded bytes of one string with an escape. The parser
    /// decodes such a string into a scratch buffer first, which can grow to
    /// twice that.
    pub longest_escaped: usize,
}

/// Count the items and objects of a JSON text outside its strings, and find
/// its longest string with an escape. The text does not need to be valid
/// JSON; the count is then an estimate only, and the parser rejects the text.
#[must_use]
pub fn shape(body: &[u8]) -> Shape {
    let mut shape = Shape {
        items: 1,
        ..Shape::default()
    };
    let mut rest = body;
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        match byte {
            b'"' => {
                let start = rest.len();
                let mut saved = 0;
                // Skip ordinary text in bulk. Consume escape pairs together
                // so an escaped quote never ends a string.
                loop {
                    let Some(i) = memchr::memchr2(b'"', b'\\', rest) else {
                        return shape;
                    };
                    let marker = rest[i];
                    rest = &rest[i + 1..];
                    if marker == b'"' {
                        if saved > 0 {
                            let decoded = (start - rest.len()).saturating_sub(saved);
                            shape.longest_escaped = shape.longest_escaped.max(decoded);
                        }
                        break;
                    }
                    let Some((&escape, tail)) = rest.split_first() else {
                        return shape;
                    };
                    // A Unicode escape saves at least three bytes, all others one.
                    saved += if escape == b'u' { 3 } else { 1 };
                    rest = tail;
                }
            }
            b'{' => {
                shape.objects += 1;
                shape.items += 1;
            }
            b'[' | b',' | b':' => shape.items += 1,
            _ => {}
        }
    }
    shape
}

/// The most memory a request of `length` body bytes with this shape uses
/// while the gateway parses and rewrites it.
#[must_use]
pub fn parse_cost(length: usize, shape: Shape) -> usize {
    // The parsed strings are at most the text, and the gateway drops the
    // read body before it writes the new one: body + value, or value + new
    // body, at most 2 x the text plus the item overhead. During the parse
    // the scratch buffer of escaped strings comes on top.
    length
        .saturating_mul(2)
        .saturating_add(shape.longest_escaped.saturating_mul(2))
        .saturating_add(shape.items.saturating_mul(ITEM_BYTES))
        .saturating_add(shape.objects.saturating_mul(OBJECT_BYTES))
        .saturating_add(MARGIN)
}

/// The reservation before the read: `parse_cost` of a body of one long
/// escaped string (source code: about 3.8 x the body; plain text 2 x; JSON
/// escapes of non-ASCII text 3 x). A body that needs more takes the
/// difference after the read, without a wait.
#[must_use]
pub fn read_cost(length: usize) -> usize {
    length.saturating_mul(4).saturating_add(MARGIN)
}

/// The reservation a request takes before `read`: `read_cost` of the declared
/// length, or of the first buffer when the length is not known.
#[must_use]
pub fn first_cost(declared: Option<usize>, limit: usize) -> usize {
    read_cost(declared.unwrap_or(FIRST_BUFFER_BYTES.min(limit)))
}

/// The smallest budget for a body limit (`MINIMUM_BUDGET_BODIES`).
#[must_use]
pub fn minimum_budget(maximum_body_bytes: usize) -> usize {
    maximum_body_bytes
        .saturating_mul(MINIMUM_BUDGET_BODIES)
        .saturating_add(MARGIN)
}

fn units(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(UNIT)).unwrap_or(u32::MAX)
}

/// The shared memory budget of request bodies.
#[derive(Clone)]
pub struct BodyMemory {
    budget: usize,
    units: Arc<Semaphore>,
    key_units: u32,
}

/// What the bodies of one API key can hold of the budget together: half of
/// it, or more where one body of the largest size needs more
/// (`minimum_budget`). One request that costs more than the share still
/// parses, but only while its key holds nothing else.
#[derive(Clone, Debug)]
pub struct KeyShare(Arc<Semaphore>);

/// Why a reservation failed.
#[derive(Debug, Eq, PartialEq)]
pub enum ReserveError {
    /// The request alone is larger than the whole budget.
    TooLarge,
    /// Other requests hold the budget, or the key's share of it, now.
    Busy,
}

/// One request's share of the body budget. Dropping it returns the share.
#[derive(Debug)]
pub struct Reservation {
    permit: OwnedSemaphorePermit,
    key_permit: OwnedSemaphorePermit,
}

impl BodyMemory {
    #[must_use]
    pub fn new(budget: usize, maximum_body_bytes: usize) -> Self {
        let budget = budget.min(MAXIMUM_BODY_MEMORY_BYTES);
        let key_share = (budget / 2)
            .max(minimum_budget(maximum_body_bytes))
            .min(budget);
        Self {
            budget,
            units: Arc::new(Semaphore::new(units(budget) as usize)),
            key_units: units(key_share),
        }
    }

    /// An unused share for one API key.
    #[must_use]
    pub fn key_share(&self) -> KeyShare {
        KeyShare(Arc::new(Semaphore::new(self.key_units as usize)))
    }

    /// The configured budget in bytes.
    #[must_use]
    pub fn budget(&self) -> usize {
        self.budget
    }

    /// The bytes no request holds now.
    #[must_use]
    pub fn available(&self) -> usize {
        self.units.available_permits().saturating_mul(UNIT)
    }

    /// Reserve `bytes` for a request of the key that has `share`, and wait up
    /// to `wait` for other requests to return theirs. The key's share comes
    /// first, so a key over its share does not queue for the budget.
    ///
    /// # Errors
    ///
    /// Returns `TooLarge` when `bytes` is more than the whole budget, and
    /// `Busy` when the wait ends first.
    pub async fn reserve(
        &self,
        share: &KeyShare,
        bytes: usize,
        wait: Duration,
    ) -> Result<Reservation, ReserveError> {
        if bytes > self.budget {
            return Err(ReserveError::TooLarge);
        }
        let wanted = units(bytes);
        tokio::time::timeout(wait, async {
            let key_permit = share
                .0
                .clone()
                .acquire_many_owned(wanted.min(self.key_units))
                .await?;
            let permit = self.units.clone().acquire_many_owned(wanted).await?;
            Ok::<_, AcquireError>(Reservation { permit, key_permit })
        })
        .await
        .map_err(|_| ReserveError::Busy)?
        .map_err(|_| ReserveError::Busy)
    }
}

impl Reservation {
    /// The bytes this reservation holds.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.permit.num_permits().saturating_mul(UNIT)
    }

    /// Hold exactly `bytes` (rounded up to the unit): return the excess at
    /// once, or take the difference without a wait.
    ///
    /// # Errors
    ///
    /// Returns `Busy` when the budget or the key's share does not have the
    /// difference now, and `TooLarge` when `bytes` is more than the whole
    /// budget. The reservation does not change then.
    pub fn resize(&mut self, bytes: usize, budget: &BodyMemory) -> Result<(), ReserveError> {
        if bytes > budget.budget {
            return Err(ReserveError::TooLarge);
        }
        let wanted = units(bytes);
        let key_held = self.key_permit.num_permits();
        resize_permit(&mut self.key_permit, wanted.min(budget.key_units) as usize)?;
        let resized = resize_permit(&mut self.permit, wanted as usize);
        if resized.is_err() {
            // A shrink cannot fail.
            let _ = resize_permit(&mut self.key_permit, key_held);
        }
        resized
    }
}

fn resize_permit(permit: &mut OwnedSemaphorePermit, wanted: usize) -> Result<(), ReserveError> {
    let held = permit.num_permits();
    if wanted < held {
        drop(permit.split(held - wanted));
    } else if wanted > held {
        let extra = u32::try_from(wanted - held).map_err(|_| ReserveError::TooLarge)?;
        let more = permit
            .semaphore()
            .clone()
            .try_acquire_many_owned(extra)
            .map_err(|_| ReserveError::Busy)?;
        permit.merge(more);
    }
    Ok(())
}

/// Why a body read failed.
#[derive(Debug, Eq, PartialEq)]
pub enum ReadError {
    /// The body is larger than the limit, or than the gateway's ceiling.
    TooLarge,
    /// The client stopped, or the connection failed.
    Failed,
    /// The reservation could not grow with the body.
    Memory(ReserveError),
}

fn stream_error(error: &axum::Error) -> ReadError {
    // The ceiling layer (`MAXIMUM_BODY_BYTES_CEILING`) ends a longer body
    // with this error.
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if current.is::<http_body_util::LengthLimitError>() {
            return ReadError::TooLarge;
        }
        source = current.source();
    }
    ReadError::Failed
}

/// Read a whole body of at most `limit` bytes. With a declared length the
/// buffer has that size from the start, so the read never holds two copies.
///
/// Without one, each stream item is copied into one buffer and dropped. The
/// buffer doubles, capped at `limit`, and `reservation` (`first_cost` before
/// the read) grows to the `read_cost` of the new buffer first. A growth or the
/// final shrink holds the old and the new buffer plus the current item, inside
/// that cost. The returned `Bytes` has no spare capacity.
///
/// # Errors
///
/// Returns `TooLarge` above the limit, `Failed` when the body stream fails,
/// and `Memory` when `reservation` cannot grow.
pub async fn read(
    body: Body,
    declared: Option<usize>,
    limit: usize,
    reservation: &mut Reservation,
    memory: &BodyMemory,
) -> Result<Bytes, ReadError> {
    if declared.is_some_and(|length| length > limit) {
        return Err(ReadError::TooLarge);
    }
    let mut stream = body.into_data_stream();
    let Some(declared) = declared else {
        let mut buffer = Vec::with_capacity(FIRST_BUFFER_BYTES.min(limit));
        while let Some(item) = stream.next().await {
            let item = item.map_err(|error| stream_error(&error))?;
            append(&mut buffer, &item, limit, |capacity| {
                reservation.resize(read_cost(capacity), memory)
            })?;
        }
        buffer.shrink_to_fit();
        return Ok(Bytes::from(buffer));
    };
    let Some(first) = stream.next().await else {
        return Ok(Bytes::new());
    };
    let first = first.map_err(|error| stream_error(&error))?;
    if first.len() > declared {
        return Err(if first.len() > limit {
            ReadError::TooLarge
        } else {
            ReadError::Failed
        });
    }
    let Some(second) = stream.next().await else {
        return Ok(first);
    };
    let second = second.map_err(|error| stream_error(&error))?;
    if first.len().saturating_add(second.len()) > declared {
        return Err(if first.len().saturating_add(second.len()) > limit {
            ReadError::TooLarge
        } else {
            ReadError::Failed
        });
    }
    let mut buffer = Vec::with_capacity(declared);
    buffer.extend_from_slice(&first);
    buffer.extend_from_slice(&second);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| stream_error(&error))?;
        // HTTP framing makes the body exactly its declared length; the check
        // still bounds the buffer if a sender lies.
        if buffer.len().saturating_add(chunk.len()) > declared {
            return Err(if buffer.len().saturating_add(chunk.len()) > limit {
                ReadError::TooLarge
            } else {
                ReadError::Failed
            });
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buffer))
}

/// Copy `item` to the end of `buffer`, whose capacity never exceeds `limit`.
/// An item that would cross the limit is refused before the copy. A growth
/// calls `reserve` with the new capacity before it allocates.
fn append(
    buffer: &mut Vec<u8>,
    item: &[u8],
    limit: usize,
    reserve: impl FnOnce(usize) -> Result<(), ReserveError>,
) -> Result<(), ReadError> {
    let length = buffer.len().saturating_add(item.len());
    if length > limit {
        return Err(ReadError::TooLarge);
    }
    if length > buffer.capacity() {
        let capacity = buffer.capacity().saturating_mul(2).clamp(length, limit);
        reserve(capacity).map_err(ReadError::Memory)?;
        buffer.reserve_exact(capacity - buffer.len());
    }
    buffer.extend_from_slice(item);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_counts_items_outside_strings_only() {
        assert_eq!(
            shape(br#"{"a":[1,2,{"b":"x,y:{["}],"c\"":"\\"}"#),
            Shape {
                items: 10,
                objects: 2,
                // `c\"` and its closing quote, less the 1 byte its escape
                // saves.
                longest_escaped: 3,
            }
        );
        assert_eq!(
            shape(b"\"a long, string: with [ and {\""),
            Shape {
                items: 1,
                objects: 0,
                longest_escaped: 0,
            }
        );
    }

    #[test]
    fn escaped_delimiters_after_long_text_stay_inside_the_string() {
        for length in [15, 16, 31, 32, 63, 64, 4096] {
            let text = format!("{}\\\"{{[:,😀\\", "x".repeat(length));
            let body = serde_json::json!([text, {"a": 1}]).to_string();
            assert_eq!(
                shape(body.as_bytes()),
                Shape {
                    items: 5,
                    objects: 1,
                    longest_escaped: text.len() + 1,
                }
            );
        }
    }

    #[test]
    fn escaped_strings_pay_for_the_scratch_buffer() {
        let code = "fn main() {\n\tprintln!(\"hi\");\n}\n".repeat(1_000);
        let body = serde_json::to_vec(&serde_json::json!({"content": code}))
            .unwrap_or_else(|_| unreachable!());
        let found = shape(&body);
        // The decoded string, not the escaped text.
        assert!(found.longest_escaped <= code.len() + 1, "{found:?}");
        assert!(found.longest_escaped >= code.len());
        assert!(parse_cost(body.len(), found) <= read_cost(body.len()));
        let cjk = "\\u4e2d".repeat(1_000);
        let found = shape(format!(r#"{{"content":"{cjk}"}}"#).as_bytes());
        assert_eq!(found.longest_escaped, 3_001);
    }

    #[test]
    fn the_cost_of_text_is_two_bodies() {
        let body = format!(
            r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}]}}"#,
            "x".repeat(1 << 20)
        );
        let cost = parse_cost(body.len(), shape(body.as_bytes()));
        assert!(cost < body.len() * 2 + 2 * MARGIN, "{cost}");
        assert!(cost <= read_cost(body.len()) + MARGIN);
        assert!(minimum_budget(body.len()) >= cost);
    }

    #[tokio::test]
    async fn reservations_share_one_budget() {
        let memory = BodyMemory::new(4 * UNIT, 0);
        let (key, other) = (memory.key_share(), memory.key_share());
        let mut first = memory
            .reserve(&key, 3 * UNIT, Duration::from_millis(10))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            memory
                .reserve(&other, 2 * UNIT, Duration::from_millis(10))
                .await
                .err(),
            Some(ReserveError::Busy)
        );
        assert_eq!(
            memory
                .reserve(&other, 5 * UNIT, Duration::from_millis(10))
                .await
                .err(),
            Some(ReserveError::TooLarge)
        );
        assert_eq!(first.resize(5 * UNIT, &memory), Err(ReserveError::TooLarge));
        first
            .resize(4 * UNIT, &memory)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(memory.available(), 0);
        first
            .resize(UNIT + 1, &memory)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(first.bytes(), 2 * UNIT);
        assert_eq!(memory.available(), 2 * UNIT);
        drop(first);
        assert_eq!(memory.available(), 4 * UNIT);
    }

    #[tokio::test]
    async fn a_waiting_reservation_gets_the_returned_share() {
        let memory = BodyMemory::new(2 * UNIT, 0);
        let held = memory
            .reserve(&memory.key_share(), 2 * UNIT, Duration::from_millis(10))
            .await
            .unwrap_or_else(|_| unreachable!());
        let waiting = {
            let memory = memory.clone();
            tokio::spawn(async move {
                memory
                    .reserve(&memory.key_share(), UNIT, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(held);
        assert!(waiting.await.unwrap_or_else(|_| unreachable!()).is_ok());
    }

    /// `read` with a budget that never refuses a growth.
    async fn read_body(
        body: Body,
        declared: Option<usize>,
        limit: usize,
    ) -> Result<Bytes, ReadError> {
        let memory = BodyMemory::new(1 << 30, limit);
        let mut reservation = reserve(&memory, &memory.key_share(), first_cost(declared, limit))
            .await
            .map_err(ReadError::Memory)?;
        read(body, declared, limit, &mut reservation, &memory).await
    }

    async fn reserve(
        memory: &BodyMemory,
        share: &KeyShare,
        bytes: usize,
    ) -> Result<Reservation, ReserveError> {
        memory
            .reserve(share, bytes, Duration::from_millis(10))
            .await
    }

    #[tokio::test]
    async fn one_key_holds_at_most_its_share() {
        let limit = 1 << 20;
        let budget = 40 * limit;
        let memory = BodyMemory::new(budget, limit);
        let (key, other) = (memory.key_share(), memory.key_share());
        let mut held = Vec::new();
        while let Ok(reservation) = reserve(&memory, &key, read_cost(limit)).await {
            held.push(reservation);
        }
        assert_eq!(held.len(), 4, "the key holds half of the budget");
        assert_eq!(
            held[0].resize(minimum_budget(4 * limit), &memory),
            Err(ReserveError::Busy)
        );
        assert_eq!(
            held[0].bytes(),
            read_cost(limit),
            "a refusal changes nothing"
        );
        assert!(memory.available() >= budget / 2);
        assert!(reserve(&memory, &other, read_cost(limit)).await.is_ok());
        held.pop();
        assert!(reserve(&memory, &key, read_cost(limit)).await.is_ok());
    }

    #[tokio::test]
    async fn a_refused_growth_returns_what_it_took_of_the_key_share() {
        let memory = BodyMemory::new(8 * UNIT, 0);
        let memory = BodyMemory {
            key_units: 4,
            ..memory
        };
        let (key, other) = (memory.key_share(), memory.key_share());
        let mut growing = reserve(&memory, &key, UNIT)
            .await
            .unwrap_or_else(|_| unreachable!());
        let _held = memory
            .units
            .clone()
            .try_acquire_many_owned(6)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            growing.resize(4 * UNIT, &memory),
            Err(ReserveError::Busy),
            "the budget has one unit left"
        );
        assert_eq!(key.0.available_permits(), 3);
        assert!(reserve(&memory, &other, UNIT).await.is_ok());
    }

    #[tokio::test]
    async fn a_share_always_holds_one_body_of_the_largest_size() {
        let limit = 1 << 20;
        for budget in [minimum_budget(limit), 8 * limit, 64 * limit] {
            let memory = BodyMemory::new(budget, limit);
            let key = memory.key_share();
            let mut only = reserve(&memory, &key, read_cost(limit))
                .await
                .unwrap_or_else(|_| unreachable!());
            // A parse can cost more than the share, up to the whole budget,
            // while the key holds nothing else.
            assert_eq!(only.resize(minimum_budget(limit), &memory), Ok(()));
            assert_eq!(only.resize(budget, &memory), Ok(()));
            assert_eq!(key.0.available_permits(), 0);
            assert_eq!(only.resize(limit, &memory), Ok(()));
            assert_eq!(only.bytes(), limit);
        }
    }

    #[tokio::test]
    async fn an_undeclared_body_reserves_as_its_bytes_arrive() {
        let limit = 8 << 20;
        let memory = BodyMemory::new(64 * limit, limit);
        let key = memory.key_share();
        let mut reservation = reserve(&memory, &key, first_cost(None, limit))
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(reservation.bytes() <= 256 * 1_024);
        let small = Body::from(vec![b'x'; 1_024]);
        let read_small = read(small, None, limit, &mut reservation, &memory).await;
        assert_eq!(read_small.map(|body| body.len()), Ok(1_024));
        assert!(reservation.bytes() <= 256 * 1_024, "no growth was needed");

        let chunks = futures_util::stream::iter(vec![Bytes::from(vec![b'x'; 65_536]); 16])
            .map(Ok::<_, std::io::Error>);
        let body = read(
            Body::from_stream(chunks),
            None,
            limit,
            &mut reservation,
            &memory,
        )
        .await;
        assert_eq!(body.map(|body| body.len()), Ok(1 << 20));
        assert_eq!(reservation.bytes(), read_cost(1 << 20));
    }

    #[tokio::test]
    async fn two_growing_bodies_never_wait_for_each_other() {
        // Neither body can grow to the limit while the other one is held.
        let limit = 1 << 20;
        let memory = BodyMemory::new(minimum_budget(limit), limit);
        let mut reservations = Vec::new();
        for _ in 0..2 {
            let share = memory.key_share();
            let mut reservation = reserve(&memory, &share, first_cost(None, limit))
                .await
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(reservation.resize(2 * limit, &memory), Ok(()));
            reservations.push(reservation);
        }
        for reservation in &mut reservations {
            let grown = tokio::time::timeout(
                Duration::from_secs(60),
                read(
                    Body::from(vec![b'x'; limit]),
                    None,
                    limit,
                    reservation,
                    &memory,
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("the growth waited"));
            assert_eq!(grown, Err(ReadError::Memory(ReserveError::Busy)));
        }
        reservations.pop();
        let body = Body::from(vec![b'x'; limit]);
        let read = read(body, None, limit, &mut reservations[0], &memory).await;
        assert_eq!(read.map(|body| body.len()), Ok(limit));
    }

    #[tokio::test]
    async fn read_bounds_the_body_with_and_without_a_declared_length() {
        let body = || Body::from(vec![b'x'; 2_048]);
        assert_eq!(
            read_body(body(), Some(2_048), 2_048).await.map(|b| b.len()),
            Ok(2_048)
        );
        assert_eq!(
            read_body(body(), None, 2_048).await.map(|b| b.len()),
            Ok(2_048)
        );
        assert_eq!(
            read_body(body(), Some(2_048), 2_047).await,
            Err(ReadError::TooLarge)
        );
        assert_eq!(
            read_body(body(), None, 2_047).await,
            Err(ReadError::TooLarge)
        );
        // A sender that sends more than it declared.
        assert_eq!(
            read_body(body(), Some(1_024), 4_096).await,
            Err(ReadError::Failed)
        );
        // Empty and multi-chunk bodies with declared length.
        assert_eq!(
            read_body(Body::empty(), Some(0), 1_024).await,
            Ok(Bytes::new())
        );
        let chunks = futures_util::stream::iter([
            Ok::<_, std::io::Error>(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ]);
        assert_eq!(
            read_body(Body::from_stream(chunks), Some(11), 1_024).await,
            Ok(Bytes::from_static(b"hello world"))
        );
    }

    /// An item that holds a clone of `live` while it exists.
    struct Tracked {
        _live: Arc<()>,
        bytes: &'static [u8],
    }

    impl AsRef<[u8]> for Tracked {
        fn as_ref(&self) -> &[u8] {
            self.bytes
        }
    }

    /// A body of `items`, and the most items alive when the reader asked for
    /// the next one.
    fn tracked_body(items: Vec<&'static [u8]>) -> (Body, Arc<std::sync::atomic::AtomicUsize>) {
        let live = Arc::new(());
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let recorded = most.clone();
        let stream = futures_util::stream::iter(items).map(move |item| {
            recorded.fetch_max(
                Arc::strong_count(&live) - 1,
                std::sync::atomic::Ordering::Relaxed,
            );
            Ok::<_, std::io::Error>(Bytes::from_owner(Tracked {
                _live: live.clone(),
                bytes: item,
            }))
        });
        (Body::from_stream(stream), most)
    }

    static BYTES: [u8; 256] = {
        let mut bytes = [0u8; 256];
        let mut index = 0;
        while index < 256 {
            #[allow(clippy::cast_possible_truncation)]
            {
                bytes[index] = index as u8;
            }
            index += 1;
        }
        bytes
    };

    #[tokio::test]
    async fn read_copies_one_byte_items_without_keeping_them() {
        let items: Vec<&'static [u8]> = (0..4_096)
            .map(|index| &BYTES[index % 256..=index % 256])
            .collect();
        let expected: Vec<u8> = items.concat();
        let (body, most) = tracked_body(items);
        let read = read_body(body, None, expected.len()).await;
        assert_eq!(read.as_deref(), Ok(&expected[..]));
        let most = most.load(std::sync::atomic::Ordering::Relaxed);
        assert!(most <= 1, "{most} items alive at once");
    }

    #[test]
    fn append_refuses_the_item_that_crosses_the_limit_before_the_copy() {
        let mut buffer = Vec::new();
        for _ in 0..5 {
            assert_eq!(append(&mut buffer, b"ab", 11, |_| Ok(())), Ok(()));
            assert!(buffer.capacity() <= 11, "{}", buffer.capacity());
        }
        assert_eq!(
            append(&mut buffer, b"ab", 11, |_| Ok(())),
            Err(ReadError::TooLarge)
        );
        assert_eq!(buffer, b"ababababab");
        assert_eq!(append(&mut buffer, b"", 11, |_| Ok(())), Ok(()));
        assert_eq!(append(&mut buffer, b"a", 11, |_| Ok(())), Ok(()));
        assert_eq!(buffer.capacity(), 11);
    }

    #[test]
    fn append_reserves_before_the_buffer_grows() {
        let mut buffer = Vec::with_capacity(4);
        let unused = |_| unreachable!("no growth");
        assert_eq!(append(&mut buffer, b"abcd", 64, unused), Ok(()));
        let refuse = |capacity| {
            assert_eq!(capacity, 8);
            Err(ReserveError::Busy)
        };
        assert_eq!(
            append(&mut buffer, b"e", 64, refuse),
            Err(ReadError::Memory(ReserveError::Busy))
        );
        assert_eq!((buffer.len(), buffer.capacity()), (4, 4));
    }

    #[tokio::test]
    async fn read_returns_no_spare_capacity() {
        let (body, _) = tracked_body(vec![b"a", b"b", b"c"]);
        let read = read_body(body, None, 1_024)
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(Vec::from(read).capacity(), 3);
    }

    #[tokio::test]
    async fn read_stops_at_the_item_that_crosses_the_limit() {
        let pulled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = pulled.clone();
        let items: [&'static [u8]; 4] = [b"ab", b"ab", b"abc", b"a"];
        let stream = futures_util::stream::iter(items).map(move |item| {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok::<_, std::io::Error>(Bytes::from_static(item))
        });
        assert_eq!(
            read_body(Body::from_stream(stream), None, 6).await,
            Err(ReadError::TooLarge)
        );
        assert_eq!(pulled.load(std::sync::atomic::Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn read_ignores_empty_items() {
        let (body, _) = tracked_body(vec![b"", b"ab", b"", b"", b"c", b""]);
        assert_eq!(read_body(body, None, 3).await.as_deref(), Ok(&b"abc"[..]));
        let (body, _) = tracked_body(vec![b"", b""]);
        assert_eq!(read_body(body, None, 3).await.as_deref(), Ok(&b""[..]));
    }
}
