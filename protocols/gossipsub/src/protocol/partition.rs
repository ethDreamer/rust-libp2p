//! A bounded walk of original MeshSub protobuf fields, independent of routing and filtering.

use std::{
    hash::{BuildHasher, RandomState},
    ops::Range,
    time::Duration,
};

use hashlink::LinkedHashMap;
use web_time::Instant;

use crate::{MessageId, TopicHash};

use libp2p_core::protocol_io::{
    Framing, Observer, Owner, PartitionFrame, PartitionLabel, ReceivedFrame,
};
use prost::encoding::WireType::{LengthDelimited, Varint};
use prost_codec::WireField;

const MAX_ACTIONS: usize = 8_192;
const MAX_EVIDENCE_BYTES: usize = 32_768;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Span {
    Topic(Range<usize>),
    Remainder(PartitionLabel),
    Reference(Range<usize>),
}

#[derive(Debug)]
enum Action {
    Open(usize),
    Close,
    Unit(Span, usize),
    Bytes(Span, usize),
}

impl Action {
    fn evidence(&mut self) -> Option<&mut Range<usize>> {
        match self {
            Self::Unit(Span::Topic(range) | Span::Reference(range), _)
            | Self::Bytes(Span::Topic(range), _) => Some(range),
            _ => None,
        }
    }
}

/// Uses only copied topic and ID bytes and exact lengths, never the receive buffer or payload.
#[derive(Debug)]
pub struct PendingPartition {
    receipt: Option<ReceivedFrame>,
    observer: Observer,
    length: usize,
    observed_at: Instant,
    actions: Vec<Action>,
    evidence: Vec<u8>,
}

impl PendingPartition {
    fn capture(
        receipt: ReceivedFrame,
        observer: &Observer,
        frame: &[u8],
        mut actions: Vec<Action>,
    ) -> Option<Self> {
        let mut compact = || -> Option<Vec<u8>> {
            let mut evidence = Vec::new();
            let mut last: Option<(Range<usize>, Range<usize>)> = None;
            for range in actions.iter_mut().filter_map(Action::evidence) {
                if let Some((source, compact)) = &last
                    && *range == *source
                {
                    *range = compact.clone();
                    continue;
                }
                let bytes = frame.get(range.clone())?;
                let start = evidence.len();
                let end = start.checked_add(bytes.len())?;
                if end > MAX_EVIDENCE_BYTES {
                    return None;
                }
                evidence.extend_from_slice(bytes);
                let compact = start..end;
                last = Some((range.clone(), compact.clone()));
                *range = compact;
            }
            Some(evidence)
        };
        let Some(evidence) = compact() else {
            receipt.fallback(PartitionLabel::CaptureLoss);
            return None;
        };
        Some(Self {
            receipt: Some(receipt),
            observer: observer.clone(),
            length: frame.len(),
            observed_at: Instant::now(),
            actions,
            evidence,
        })
    }

    pub(crate) fn settle<'a>(mut self, lookup: impl FnMut(&[u8], Instant) -> Owner<'a>) {
        self.settle_with(lookup);
    }

    fn settle_with<'a>(&mut self, mut lookup: impl FnMut(&[u8], Instant) -> Owner<'a>) {
        let Some(receipt) = self.receipt.take() else {
            return;
        };
        let mut frame = PartitionFrame::default();
        let classified = classify(
            &self.observer,
            &self.evidence,
            &self.actions,
            &mut frame,
            |id| lookup(id, self.observed_at),
        );
        frame.finish(self.length, classified.is_some());
        receipt.settle(&mut frame);
    }
}

impl Drop for PendingPartition {
    fn drop(&mut self) {
        // Prost accepted the frame. Keep established ownership and expose the reference
        // evidence lost before behavior dispatch, including any header that depends on it.
        self.settle_with(|_, _| Owner::Remainder(PartitionLabel::CaptureLoss));
    }
}

#[derive(Debug, Default)]
pub(super) struct Layout {
    actions: Vec<Action>,
    references: bool,
    walk_steps: usize,
}

impl Layout {
    pub(super) fn parse(&mut self, frame: &[u8], prefix: usize) -> Option<()> {
        self.actions.clear();
        self.references = false;
        self.walk_steps = 0;
        let mut body = frame.get(prefix..)?;
        self.append(Action::Open(prefix))?;
        while !body.is_empty() {
            let field = WireField::read(&mut body)?;
            match (field.tag, field.value) {
                (1, Some(value)) => {
                    self.topic_entry(frame, field.header_len(), value, Entry::Sub)?
                }
                (2, Some(value)) => {
                    self.topic_entry(frame, field.header_len(), value, Entry::Publish)?
                }
                (3, Some(value)) => self.control(frame, field.header_len(), value)?,
                (10, Some(value)) if cfg!(feature = "partial-messages") => {
                    self.topic_entry(frame, field.header_len(), value, Entry::Partial)?
                }
                _ => self.unknown(field, true)?,
            }
        }
        self.append(Action::Close)
    }

    pub(super) fn pending_or_settle(
        &mut self,
        receipt: ReceivedFrame,
        observer: &Observer,
        frame: &[u8],
        prefix: usize,
        scratch: &mut PartitionFrame,
    ) -> Option<PendingPartition> {
        let parsed = self.parse(frame, prefix).is_some();
        if parsed && self.references {
            return PendingPartition::capture(
                receipt,
                observer,
                frame,
                std::mem::take(&mut self.actions),
            );
        }
        let classified =
            parsed && classify(observer, frame, &self.actions, scratch, |_| unresolved()).is_some();
        scratch.finish(frame.len(), classified);
        receipt.settle(scratch);
        None
    }

    pub(super) fn transmit<'a>(
        &mut self,
        observer: &Observer,
        frame: &[u8],
        scratch: &mut PartitionFrame,
        lookup: impl FnMut(&[u8]) -> Owner<'a>,
    ) {
        let classified = prost_codec::wire_frame(frame).is_some_and(|(prefix, _)| {
            self.parse(frame, prefix).is_some()
                && classify(observer, frame, &self.actions, scratch, lookup).is_some()
        });
        scratch.finish(frame.len(), classified);
    }

    fn append(&mut self, action: Action) -> Option<()> {
        self.walk_steps += 1;
        if self.walk_steps > MAX_ACTIONS {
            return None;
        }
        if let Action::Bytes(span, bytes) = &action
            && let Some(Action::Unit(previous, length) | Action::Bytes(previous, length)) =
                self.actions.last_mut()
            && span == previous
        {
            *length = length.saturating_add(*bytes);
            return Some(());
        }
        self.actions.push(action);
        Some(())
    }

    fn unknown(&mut self, field: WireField<'_>, unit: bool) -> Option<()> {
        let span = Span::Remainder(PartitionLabel::UnknownField);
        let length = field.bytes.len();
        self.append(if unit {
            Action::Unit(span, length)
        } else {
            Action::Bytes(span, length)
        })
    }

    fn control(&mut self, frame: &[u8], header: usize, mut body: &[u8]) -> Option<()> {
        self.append(Action::Open(header))?;
        while !body.is_empty() {
            let field = WireField::read(&mut body)?;
            let Some(value) = field.value else {
                self.unknown(field, true)?;
                continue;
            };
            let header = field.header_len();
            match field.tag {
                1 => self.topic_entry(frame, header, value, Entry::IHave)?,
                2 | 5 => self.reference_entry(frame, header, value)?,
                3 => self.topic_entry(frame, header, value, Entry::Graft)?,
                4 => self.topic_entry(frame, header, value, Entry::Prune)?,
                6 => self.extensions(header, value)?,
                _ => self.unknown(field, true)?,
            }
        }
        self.append(Action::Close)
    }

    fn reference_entry(&mut self, frame: &[u8], header: usize, mut body: &[u8]) -> Option<()> {
        self.append(Action::Open(header))?;
        while !body.is_empty() {
            let field = WireField::read(&mut body)?;
            match (field.tag, field.value) {
                (1, Some(id)) => {
                    self.references = true;
                    self.append(Action::Unit(
                        Span::Reference(relative(frame, id)?),
                        field.bytes.len(),
                    ))?;
                }
                _ => self.unknown(field, true)?,
            }
        }
        self.append(Action::Close)
    }

    fn topic_entry(
        &mut self,
        frame: &[u8],
        header: usize,
        mut body: &[u8],
        entry: Entry,
    ) -> Option<()> {
        let topic = topic(body, entry.topic_tag())?;
        let span = match topic {
            Some(topic) => Span::Topic(relative(frame, topic)?),
            None => Span::Remainder(PartitionLabel::UnresolvedTopic),
        };
        self.append(Action::Unit(span.clone(), header))?;
        while !body.is_empty() {
            let field = WireField::read(&mut body)?;
            if !entry.supports(field) {
                self.unknown(field, false)?;
                continue;
            }
            if matches!(entry, Entry::Prune) && field.tag == 2 {
                let peers = field.value?;
                self.append(Action::Bytes(span.clone(), field.header_len()))?;
                self.owned_fields(peers, &span, |nested| {
                    matches!(nested.tag, 1 | 2) && nested.wire_type == LengthDelimited
                })?;
            } else {
                self.append(Action::Bytes(span.clone(), field.bytes.len()))?;
            }
        }
        Some(())
    }

    fn extensions(&mut self, header: usize, body: &[u8]) -> Option<()> {
        let span = Span::Remainder(PartitionLabel::ProtocolControl);
        self.append(Action::Unit(span.clone(), header))?;
        self.owned_fields(body, &span, |field| {
            cfg!(feature = "partial-messages") && field.tag == 10 && field.wire_type == Varint
        })
    }

    fn owned_fields(
        &mut self,
        mut body: &[u8],
        span: &Span,
        supports: impl Fn(WireField<'_>) -> bool,
    ) -> Option<()> {
        while !body.is_empty() {
            let field = WireField::read(&mut body)?;
            if supports(field) {
                self.append(Action::Bytes(span.clone(), field.bytes.len()))?;
            } else {
                self.unknown(field, false)?;
            }
        }
        Some(())
    }
}

#[derive(Clone, Copy)]
enum Entry {
    Sub,
    Publish,
    Partial,
    IHave,
    Graft,
    Prune,
}

impl Entry {
    fn topic_tag(self) -> u32 {
        match self {
            Self::Sub => 2,
            Self::Publish => 4,
            _ => 1,
        }
    }

    fn supports(self, field: WireField<'_>) -> bool {
        match self {
            Self::Sub => {
                matches!(
                    (field.tag, field.wire_type),
                    (1, Varint) | (2, LengthDelimited)
                ) || (cfg!(feature = "partial-messages")
                    && matches!((field.tag, field.wire_type), (3 | 4, Varint)))
            }
            Self::Publish => (1..=6).contains(&field.tag) && field.wire_type == LengthDelimited,
            Self::Partial => (1..=4).contains(&field.tag) && field.wire_type == LengthDelimited,
            Self::IHave => matches!(field.tag, 1 | 2) && field.wire_type == LengthDelimited,
            Self::Graft => field.tag == 1 && field.wire_type == LengthDelimited,
            Self::Prune => matches!(
                (field.tag, field.wire_type),
                (1 | 2, LengthDelimited) | (3, Varint)
            ),
        }
    }
}

fn relative(frame: &[u8], value: &[u8]) -> Option<Range<usize>> {
    let start = (value.as_ptr() as usize).checked_sub(frame.as_ptr() as usize)?;
    let end = start.checked_add(value.len())?;
    (end <= frame.len()).then_some(start..end)
}

fn topic(mut body: &[u8], topic_tag: u32) -> Option<Option<&[u8]>> {
    let mut topic = None;
    let mut conflicting = false;
    for _ in 0..MAX_ACTIONS {
        if body.is_empty() {
            return Some(topic.filter(|value: &&[u8]| !value.is_empty() && !conflicting));
        }
        let field = WireField::read(&mut body)?;
        if field.tag == topic_tag
            && let Some(value) = field.value
        {
            conflicting |= topic.is_some_and(|current| current != value);
            topic = Some(value);
        }
    }
    None
}

fn classify<'wire, 'lookup: 'wire>(
    observer: &Observer,
    evidence: &'wire [u8],
    actions: &[Action],
    scratch: &mut PartitionFrame,
    mut lookup: impl FnMut(&[u8]) -> Owner<'lookup>,
) -> Option<()> {
    scratch.clear();
    // RPC, control and an IWANT/IDONTWANT entry are the deepest supported path.
    let mut scopes: [Option<(usize, Framing<'_>)>; 3] = [None, None, None];
    let mut depth = 0usize;
    for action in actions {
        match action {
            Action::Open(bytes) => {
                *scopes.get_mut(depth)? = Some((scratch.header(*bytes)?, Framing::default()));
                depth += 1;
            }
            Action::Close => {
                depth = depth.checked_sub(1)?;
                let (header, scope) = scopes.get_mut(depth)?.take()?;
                scratch.set_header(header, scope.resolved_owner().label(observer))?;
                if let Some(parent) = depth.checked_sub(1) {
                    scopes.get_mut(parent)?.as_mut()?.1.merge(scope);
                }
            }
            Action::Unit(span, bytes) | Action::Bytes(span, bytes) => {
                let owner = match span {
                    Span::Topic(range) => Owner::Topic(evidence.get(range.clone())?),
                    Span::Remainder(label) => Owner::Remainder(*label),
                    Span::Reference(range) => lookup(evidence.get(range.clone())?),
                };
                if matches!(action, Action::Unit(..)) {
                    scopes
                        .get_mut(depth.checked_sub(1)?)?
                        .as_mut()?
                        .1
                        .add(owner);
                }
                scratch.push(*bytes, owner.label(observer)).then_some(())?;
            }
        }
    }
    (depth == 0).then_some(())
}

/// Agreement of the original topic fields in one native IHAVE entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IHaveTopic {
    Known,
    Unresolved,
    CaptureLoss,
}

/// Keep only the flags in the same order as prost joins repeated IHAVE entries,
/// including entries from repeated singular ControlMessage containers.
pub(super) fn ihave_topics(frame: &[u8], prefix: usize, kept: usize) -> Option<Box<[IHaveTopic]>> {
    if kept > MAX_REQUEST_IDS {
        return None;
    }
    let mut body = frame.get(prefix..)?;
    let mut topics = Vec::with_capacity(kept);
    let mut budget = MAX_ACTIONS;
    while topics.len() < kept {
        budget = budget.checked_sub(1)?;
        let field = WireField::read(&mut body)?;
        if field.tag != 3 {
            continue;
        }
        let mut control = field.value?;
        while !control.is_empty() && topics.len() < kept {
            budget = budget.checked_sub(1)?;
            let field = WireField::read(&mut control)?;
            if field.tag == 1 {
                topics.push(match topic(field.value?, 1) {
                    Some(Some(_)) => IHaveTopic::Known,
                    Some(None) => IHaveTopic::Unresolved,
                    None => IHaveTopic::CaptureLoss,
                });
            }
        }
    }
    Some(topics.into_boxed_slice())
}

/// Maximum number of local native IDs retained for receive-side reference evidence.
pub const MAX_CACHED_IDS: usize = 4_096;
/// Maximum number of distinct peer advertisements considered by one outbound request.
pub const MAX_REQUEST_IDS: usize = 1_024;
/// Maximum age of local topic evidence.
pub const MAX_REFERENCE_AGE: Duration = Duration::from_secs(60);

fn unresolved<'a>() -> Owner<'a> {
    Owner::Remainder(PartitionLabel::UnresolvedTopic)
}

fn live(seen: Instant, now: Instant) -> bool {
    now.checked_duration_since(seen)
        .is_some_and(|age| age < MAX_REFERENCE_AGE)
}

// Loss buckets are independent of exact ID retention. A collision can only defer attribution.
const LOSS_BUCKETS: usize = 4_096;
const EXPIRE_PER_INSERT: usize = 64;

#[derive(Default)]
struct LossIndex {
    hasher: RandomState,
    buckets: Vec<Option<(Instant, Instant)>>,
}

impl LossIndex {
    fn index(&self, id: &[u8]) -> usize {
        (self.hasher.hash_one(id) % LOSS_BUCKETS as u64) as usize
    }

    fn mark(&mut self, id: &[u8], now: Instant) {
        if self.buckets.is_empty() {
            self.buckets.resize(LOSS_BUCKETS, None);
        }
        let index = self.index(id);
        if let Some(bucket) = self.buckets.get_mut(index) {
            let first = bucket
                .filter(|(_, last)| live(*last, now))
                .map_or(now, |(first, _)| first);
            *bucket = Some((first, now));
        }
    }

    fn recent(&self, id: &[u8], at: Instant) -> Option<Instant> {
        let (first, last) = self.buckets.get(self.index(id)).copied().flatten()?;
        let until = last.checked_add(MAX_REFERENCE_AGE)?;
        (first <= at && at < until).then_some(until)
    }
}

struct ReceiveTopic {
    seen: Instant,
    topic: Option<TopicHash>,
    lost_until: Option<Instant>,
}

/// Native local ID plus topic from the client's existing ID computation, never from peer claims.
#[derive(Default)]
pub(crate) struct ReceiveTopics {
    entries: LinkedHashMap<MessageId, ReceiveTopic>,
    loss: LossIndex,
}

impl ReceiveTopics {
    pub(crate) fn record(&mut self, id: &MessageId, topic: &TopicHash, now: Instant) {
        if id.0.is_empty() || id.0.len() > 48 {
            return;
        }
        for _ in 0..EXPIRE_PER_INSERT {
            if !self
                .entries
                .front()
                .is_some_and(|(_, entry)| !live(entry.seen, now))
            {
                break;
            }
            self.entries.pop_front();
        }
        let supported_topic = !topic.as_str().is_empty() && topic.as_str().len() <= 96;
        if let Some(entry) = self.entries.to_back(id) {
            if !live(entry.seen, now) {
                // A recently seen entry in a busy index can outlast a bounded sweep.
                entry.topic = supported_topic.then(|| topic.clone());
                if !supported_topic {
                    self.loss.mark(&id.0, now);
                }
                entry.lost_until = self.loss.recent(&id.0, now);
            } else if entry.topic.as_ref() != Some(topic) {
                entry.topic = None;
            }
            entry.seen = now;
            return;
        }
        if !supported_topic || self.entries.len() == MAX_CACHED_IDS {
            self.loss.mark(&id.0, now);
            return;
        }
        self.entries.insert(
            id.clone(),
            ReceiveTopic {
                seen: now,
                topic: Some(topic.clone()),
                lost_until: self.loss.recent(&id.0, now),
            },
        );
    }

    pub(crate) fn resolve(&self, id: &[u8], now: Instant) -> Owner<'_> {
        let lost = Owner::Remainder(PartitionLabel::CaptureLoss);
        if let Some(entry) = self.entries.get(id)
            && live(entry.seen, now)
        {
            if entry.lost_until.is_some_and(|until| now < until) {
                return lost;
            }
            return entry
                .topic
                .as_ref()
                .map_or_else(unresolved, |topic| Owner::Topic(topic.as_str().as_bytes()));
        }
        if self.loss.recent(id, now).is_some() {
            lost
        } else {
            unresolved()
        }
    }
}

#[derive(Debug)]
pub(crate) enum ReferenceTopic {
    Known(TopicHash),
    Unresolved,
    CaptureLoss,
}

impl ReferenceTopic {
    pub(crate) fn observe(&mut self, source: IHaveTopic, topic: &TopicHash) {
        if source == IHaveTopic::CaptureLoss {
            *self = Self::CaptureLoss;
        } else if !matches!(self, Self::CaptureLoss)
            && (source != IHaveTopic::Known
                || matches!(self, Self::Known(previous) if previous != topic))
        {
            *self = Self::Unresolved;
        }
    }

    fn owner(&self) -> Owner<'_> {
        match self {
            Self::Known(topic) => Owner::Topic(topic.as_str().as_bytes()),
            Self::Unresolved => unresolved(),
            Self::CaptureLoss => Owner::Remainder(PartitionLabel::CaptureLoss),
        }
    }
}

/// Provenance travels through native admission with the exact final ID order at generation.
#[derive(Debug, Default)]
pub(crate) enum ReferenceTopics {
    #[default]
    None,
    Single(Instant, TopicHash),
    Request(Instant, Box<[ReferenceTopic]>),
    Lost,
}

impl ReferenceTopics {
    pub(crate) fn lookup<'a>(&'a self) -> impl FnMut(&[u8]) -> Owner<'a> + 'a {
        let mut index = 0usize;
        let mut now = None;
        move |_| {
            let now = *now.get_or_insert_with(Instant::now);
            let result = match self {
                Self::None => unresolved(),
                Self::Single(seen, topic) if index == 0 && live(*seen, now) => {
                    Owner::Topic(topic.as_str().as_bytes())
                }
                Self::Request(seen, topics) if live(*seen, now) => topics.get(index).map_or(
                    Owner::Remainder(PartitionLabel::CaptureLoss),
                    ReferenceTopic::owner,
                ),
                Self::Lost => Owner::Remainder(PartitionLabel::CaptureLoss),
                _ => unresolved(),
            };
            index += 1;
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ValidationMode,
        handler::HandlerEvent,
        protocol::{GOSSIPSUB_1_3_0_PROTOCOL, ProtocolConfig},
    };
    use PartitionLabel::{
        CaptureLoss, ProtocolControl, SharedFraming, Topic, UnclassifiedIo, UnknownField,
        UnresolvedTopic,
    };
    use futures::{
        StreamExt,
        io::{AsyncWriteExt, Cursor},
    };
    use libp2p_core::protocol_io::{
        Direction, ObjectBytes, ObjectKey, ObjectPath, Observe, ProtocolStream,
    };
    use std::{
        io::IoSlice,
        sync::{Arc, Mutex},
    };

    type Points = (usize, usize, Vec<(Direction, PartitionLabel, usize)>);

    #[derive(Default)]
    struct Counts(Mutex<Points>);

    impl Observe for Counts {
        fn received(&self, bytes: usize) {
            self.0.lock().unwrap().0 += bytes;
        }
        fn transmitted(&self, bytes: usize) {
            self.0.lock().unwrap().1 += bytes;
        }
        fn observes_object(&self, _: ObjectPath, _: &[u8]) -> bool {
            false
        }
        fn transmitted_object(&self, _: &ObjectKey, _: ObjectBytes) {}
        fn unresolved_object(&self, _: usize) {}
        fn observes_partition(&self, _: Direction) -> bool {
            true
        }
        fn topic_category(&self, topic: &[u8]) -> PartitionLabel {
            match topic {
                b"agg" | b"two" => Topic(0),
                b"ptc" => Topic(1),
                _ => PartitionLabel::UncoveredTopic,
            }
        }
        fn partitioned(&self, direction: Direction, label: PartitionLabel, bytes: usize) {
            self.0.lock().unwrap().2.push((direction, label, bytes));
        }
    }

    impl Counts {
        fn bytes(&self, label: PartitionLabel) -> usize {
            self.0
                .lock()
                .unwrap()
                .2
                .iter()
                .filter_map(|(_, found, count)| (*found == label).then_some(*count))
                .sum()
        }

        fn settled(&self) -> usize {
            self.0
                .lock()
                .unwrap()
                .2
                .iter()
                .map(|(_, _, count)| count)
                .sum()
        }
    }

    // Original mixed-topic and topic-plus-protocol-control frames in registry 0.13.0
    // tests/fixtures/bandwidth/protocol.json, including the unsupported top-level field.
    const MIXED: &[u8] = b"\x27\x12\x08\x12\x01A\x22\x03agg\x12\x08\x12\x01P\x22\x03ptc\x0a\x07\x08\x01\x12\x03ptc\x1a\x05\x12\x03\x0a\x01X\x72\x01Q";
    #[cfg(feature = "partial-messages")]
    const PROTOCOL_MIX: &[u8] = b"\x10\x12\x08\x12\x01A\x22\x03agg\x1a\x04\x32\x02\x50\x01";

    fn setup() -> (Arc<Counts>, Observer) {
        let counts = Arc::new(Counts::default());
        let observer = Observer(counts.clone());
        (counts, observer)
    }

    #[test]
    fn published_mixed_frame_matches_every_scalar_and_vectored_prefix() {
        futures::executor::block_on(async {
            let mut expected = vec![SharedFraming];
            expected.extend([Topic(0); 10]);
            expected.extend([Topic(1); 19]);
            expected.extend([UnresolvedTopic; 7]);
            expected.extend([UnknownField; 3]);
            for cut in 0..=MIXED.len() {
                let (counts, observer) = setup();
                let mut stream =
                    ProtocolStream::new(Cursor::new(Vec::new()), Some(observer.clone()));
                let mut frame = PartitionFrame::default();
                Layout::default().transmit(&observer, MIXED, &mut frame, |_| unresolved());
                stream.arm_partition(Some(frame));
                let scalar = cut.min(1);
                stream.write_all(&MIXED[..scalar]).await.unwrap();
                let written = stream
                    .write_vectored(&[IoSlice::new(&MIXED[scalar..cut])])
                    .await
                    .unwrap();
                assert_eq!(written + scalar, cut);
                let data = counts.0.lock().unwrap();
                assert_eq!(data.1, cut);
                let observed: Vec<_> = data
                    .2
                    .iter()
                    .flat_map(|(_, label, bytes)| std::iter::repeat_n(*label, *bytes))
                    .collect();
                assert_eq!(observed, expected[..cut]);
            }
        });
    }

    #[test]
    #[cfg(feature = "partial-messages")]
    fn published_topic_plus_protocol_control_preserves_both_shared_headers() {
        futures::executor::block_on(async {
            let (counts, observer) = setup();
            let mut stream = ProtocolStream::new(Cursor::new(Vec::new()), Some(observer.clone()));
            let mut frame = PartitionFrame::default();
            Layout::default().transmit(&observer, PROTOCOL_MIX, &mut frame, |_| unresolved());
            stream.arm_partition(Some(frame));
            stream.write_all(PROTOCOL_MIX).await.unwrap();
            assert_eq!(counts.bytes(SharedFraming), 3);
            assert_eq!(counts.bytes(Topic(0)), 10);
            assert_eq!(counts.bytes(ProtocolControl), 4);
        });
    }

    #[test]
    fn same_category_still_uses_full_topic_identity_and_keeps_duplicate_fields() {
        futures::executor::block_on(async {
            let (counts, observer) = setup();
            // Distinct full topics in one category, followed by two duplicate singular topic
            // fields with a non-minimal length width and an unsupported inner field.
            let mixed = b"\x0e\x0a\x05\x12\x03agg\x0a\x05\x12\x03two";
            let duplicate = b"\x10\x0a\x0e\x12\x83\x00agg\x12\x03agg\x38\x81\x00";
            let mut stream = ProtocolStream::new(Cursor::new(Vec::new()), Some(observer.clone()));
            for bytes in [mixed.as_slice(), duplicate.as_slice()] {
                let mut frame = stream.reclaim_partition().unwrap_or_default();
                Layout::default().transmit(&observer, bytes, &mut frame, |_| unresolved());
                stream.arm_partition(Some(frame));
                stream.write_all(bytes).await.unwrap();
            }
            assert_eq!(counts.bytes(SharedFraming), 1);
            assert_eq!(counts.bytes(Topic(0)), 14 + duplicate.len() - 3);
            assert_eq!(counts.bytes(UnknownField), 3);
        });
    }

    #[test]
    fn read_ahead_reference_and_terminal_abandonment_settle_once() {
        futures::executor::block_on(async {
            let (counts, observer) = setup();
            let config = ProtocolConfig {
                io_observer: Some(observer),
                validation_mode: ValidationMode::Anonymous,
                ..Default::default()
            };
            let mut wire = MIXED.to_vec();
            wire.extend_from_slice(&[0x81]); // Incomplete next frame varint.
            let (mut stream, _) =
                config.selected_stream(Cursor::new(wire), GOSSIPSUB_1_3_0_PROTOCOL);
            let Some(Ok(HandlerEvent::Message {
                partition: Some(partition),
                ..
            })) = stream.next().await
            else {
                panic!("mixed RPC must defer its ID-only reference");
            };
            assert_eq!(counts.0.lock().unwrap().0, MIXED.len() + 1);
            assert_eq!(counts.settled(), 0);
            partition.settle(|id, _| {
                assert_eq!(id, b"X");
                Owner::Topic(b"agg")
            });
            assert_eq!(counts.bytes(Topic(0)), 17);
            assert_eq!(counts.bytes(Topic(1)), 19);
            assert_eq!(counts.settled(), MIXED.len());
            drop(stream);
            assert_eq!(counts.bytes(UnclassifiedIo), 1);
            assert_eq!(counts.settled(), MIXED.len() + 1);
        });
    }

    #[test]
    fn malformed_oversize_and_dropped_receipts_keep_only_actual_reads() {
        futures::executor::block_on(async {
            for wire in [
                vec![3, 0x12, 1, 0x12], // Malformed inner publish.
                vec![0x81, 0x80, 8, 0], // Over the maximum, with one read-ahead byte.
            ] {
                let (counts, observer) = setup();
                let config = ProtocolConfig {
                    io_observer: Some(observer),
                    ..Default::default()
                };
                let actual = wire.len();
                let (mut stream, _) =
                    config.selected_stream(Cursor::new(wire), GOSSIPSUB_1_3_0_PROTOCOL);
                assert!(stream.next().await.unwrap().is_err());
                assert_eq!(counts.settled(), 0);
                drop(stream);
                assert_eq!(counts.bytes(UnclassifiedIo), actual);
            }
            let (counts, observer) = setup();
            let config = ProtocolConfig {
                io_observer: Some(observer),
                validation_mode: ValidationMode::Anonymous,
                ..Default::default()
            };
            let mut wire = MIXED.to_vec();
            wire.push(0x81);
            let (mut stream, _) =
                config.selected_stream(Cursor::new(wire), GOSSIPSUB_1_3_0_PROTOCOL);
            let rpc = stream.next().await.unwrap().unwrap();
            assert_eq!(counts.0.lock().unwrap().0, MIXED.len() + 1);
            drop(rpc);
            assert_eq!(counts.bytes(Topic(0)), 10);
            assert_eq!(counts.bytes(Topic(1)), 19);
            assert_eq!(counts.bytes(UnknownField), 3);
            assert_eq!(counts.bytes(SharedFraming), 1);
            assert_eq!(counts.bytes(CaptureLoss), 7);
            assert_eq!(counts.bytes(UnclassifiedIo), 0);
            assert_eq!(counts.settled(), MIXED.len());
            drop(stream);
            assert_eq!(counts.bytes(UnclassifiedIo), 1);
            assert_eq!(counts.settled(), MIXED.len() + 1);
        });
    }

    #[test]
    fn multibyte_fields_and_a_capped_frame_settle_accepted_prefixes() {
        futures::executor::block_on(async {
            let (counts, observer) = setup();
            // A multi-byte frame length followed by a multi-byte unsupported key and
            // length. The single unsupported field owns the outer prefix as well.
            let mut unknown = vec![0x84, 0x01, 0xfa, 0x01, 0x80, 0x01];
            unknown.extend([9; 128]);
            let mut frame = PartitionFrame::default();
            let mut layout = Layout::default();
            for prefix in 0..=unknown.len() {
                layout.transmit(&observer, &unknown, &mut frame, |_| unresolved());
                let mut stream =
                    ProtocolStream::new(Cursor::new(Vec::new()), Some(observer.clone()));
                stream.arm_partition(Some(frame));
                // A cut can occur inside the frame length, field key, field length or value.
                stream.write_all(&unknown[..prefix]).await.unwrap();
                frame = stream.reclaim_partition().unwrap();
            }
            assert_eq!(counts.bytes(UnknownField), (0..=unknown.len()).sum());

            let mut rpc = Vec::new();
            for i in 0..1100 {
                rpc.extend_from_slice(if i % 2 == 0 {
                    b"\x0a\x05\x12\x03agg"
                } else {
                    b"\x0a\x05\x12\x03ptc"
                });
            }
            let mut mixed = Vec::new();
            prost::encoding::encode_varint(rpc.len() as u64, &mut mixed);
            mixed.extend_from_slice(&rpc);
            let config = ProtocolConfig {
                io_observer: Some(observer),
                ..Default::default()
            };
            let length = mixed.len();
            let (mut stream, _) =
                config.selected_stream(Cursor::new(mixed), GOSSIPSUB_1_3_0_PROTOCOL);
            let event = stream.next().await.unwrap().unwrap();
            assert!(matches!(event, HandlerEvent::Message { .. }));
            assert_eq!(counts.bytes(CaptureLoss), length);
        });
    }

    #[test]
    fn local_native_evidence_recovers_during_traffic_after_scoped_overflow() {
        let mut topics = ReceiveTopics::default();
        let start = Instant::now();
        let conflict = MessageId::new(b"conflict");
        let lost = MessageId::new(b"lost");
        let agg = TopicHash::from_raw("agg");
        let ptc = TopicHash::from_raw("ptc");
        let unrelated = (0u64..)
            .map(|i| MessageId::new(&i.to_le_bytes()))
            .find(|id| topics.loss.index(&id.0) != topics.loss.index(&lost.0))
            .unwrap();
        topics.record(&conflict, &agg, start);
        topics.record(&conflict, &ptc, start);
        for i in 0..MAX_CACHED_IDS - 1 {
            let id = MessageId::new(format!("initial-{i}").as_bytes());
            topics.record(&id, &agg, start);
        }
        assert_eq!(topics.entries.len(), MAX_CACHED_IDS);
        let time = |s| start + Duration::from_secs(s);
        topics.record(&lost, &agg, time(1));
        assert_eq!(
            topics.resolve(&lost.0, time(1)),
            Owner::Remainder(CaptureLoss)
        );
        assert_eq!(topics.resolve(&unrelated.0, time(1)), unresolved());
        assert_eq!(topics.resolve(&conflict.0, time(1)), unresolved());
        topics.record(&lost, &agg, time(45));
        // Capacity is available now, even though this particular ID had older lost evidence.
        topics.record(&lost, &ptc, time(60));
        topics.record(&unrelated, &agg, time(60));
        assert_eq!(
            topics.resolve(&lost.0, time(60)),
            Owner::Remainder(CaptureLoss)
        );
        assert_eq!(topics.resolve(&unrelated.0, time(60)), Owner::Topic(b"agg"));
        for second in [70, 90, 104, 105, 145, 190, 235] {
            topics.record(&lost, &ptc, time(second));
            let neighboring = MessageId::new(format!("ongoing-{second}").as_bytes());
            topics.record(&neighboring, &agg, time(second));
            let expected = if second < 105 {
                Owner::Remainder(CaptureLoss)
            } else {
                Owner::Topic(b"ptc")
            };
            assert_eq!(topics.resolve(&lost.0, time(second)), expected);
        }
        assert_eq!(topics.resolve(&unrelated.0, time(235)), unresolved());
    }
}
