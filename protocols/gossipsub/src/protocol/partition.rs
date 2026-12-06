//! A bounded walk of original MeshSub protobuf fields, independent of routing and filtering.

use std::{ops::Range, time::Duration};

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

#[derive(Clone, Debug)]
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
    receipt: ReceivedFrame,
    observer: Observer,
    length: usize,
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
            for range in actions.iter_mut().filter_map(Action::evidence) {
                let bytes = frame.get(range.clone())?;
                let start = evidence.len();
                let end = start.checked_add(bytes.len())?;
                if end > MAX_EVIDENCE_BYTES {
                    return None;
                }
                evidence.extend_from_slice(bytes);
                *range = start..end;
            }
            Some(evidence)
        };
        let Some(evidence) = compact() else {
            receipt.fallback(PartitionLabel::CaptureLoss);
            return None;
        };
        Some(Self {
            receipt,
            observer: observer.clone(),
            length: frame.len(),
            actions,
            evidence,
        })
    }

    pub(crate) fn settle<'a>(self, lookup: impl FnMut(&[u8]) -> Owner<'a>) {
        let mut frame = PartitionFrame::default();
        let classified = classify(
            &self.observer,
            &self.evidence,
            &self.actions,
            &mut frame,
            lookup,
        );
        frame.finish(self.length, classified.is_some());
        self.receipt.settle(&mut frame);
    }
}

#[derive(Debug, Default)]
pub(super) struct Layout {
    actions: Vec<Action>,
    references: bool,
}

impl Layout {
    pub(super) fn parse(&mut self, frame: &[u8], prefix: usize) -> Option<()> {
        self.actions.clear();
        self.references = false;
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
        if self.actions.len() == MAX_ACTIONS {
            return None;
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
            Self::Sub => match (field.tag, field.wire_type) {
                (1, Varint) | (2, LengthDelimited) => true,
                (3 | 4, Varint) => cfg!(feature = "partial-messages"),
                _ => false,
            },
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
    while !body.is_empty() {
        let field = WireField::read(&mut body)?;
        if field.tag == topic_tag
            && let Some(value) = field.value
        {
            conflicting |= topic.is_some_and(|current| current != value);
            topic = Some(value);
        }
    }
    Some(topic.filter(|value| !value.is_empty() && !conflicting))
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
    now.saturating_duration_since(seen) < MAX_REFERENCE_AGE
}

/// Native local ID plus topic from the client's existing ID computation, never from peer claims.
#[derive(Default)]
pub(crate) struct ReceiveTopics {
    entries: LinkedHashMap<MessageId, (Instant, Option<TopicHash>)>,
    overflow: Option<Instant>,
}

impl ReceiveTopics {
    pub(crate) fn record(&mut self, id: &MessageId, topic: &TopicHash, now: Instant) {
        if id.0.is_empty() || id.0.len() > 48 {
            return;
        }
        while self
            .entries
            .front()
            .is_some_and(|(_, (seen, _))| !live(*seen, now))
        {
            self.entries.pop_front();
        }
        if let Some((seen, evidence)) = self.entries.to_back(id) {
            *seen = now;
            if evidence.as_ref() != Some(topic) {
                *evidence = None;
            }
            return;
        }
        if topic.as_str().is_empty()
            || topic.as_str().len() > 96
            || self.entries.len() == MAX_CACHED_IDS
        {
            self.overflow = Some(now);
            return;
        }
        // Refused evidence can conflict with a later observation of an ID we could not retain.
        if self.overflow.is_some_and(|seen| live(seen, now)) {
            self.overflow = Some(now);
            return;
        }
        self.entries.insert(id.clone(), (now, Some(topic.clone())));
    }

    pub(crate) fn resolve(&self, id: &[u8], now: Instant) -> Owner<'_> {
        if let Some((seen, evidence)) = self.entries.get(id)
            && live(*seen, now)
        {
            return evidence
                .as_ref()
                .map_or_else(unresolved, |topic| Owner::Topic(topic.as_str().as_bytes()));
        }
        if self.overflow.is_some_and(|seen| live(seen, now)) {
            Owner::Remainder(PartitionLabel::CaptureLoss)
        } else {
            unresolved()
        }
    }
}

/// Provenance travels through native admission with the exact final ID order at generation.
#[derive(Debug, Default)]
pub(crate) enum ReferenceTopics {
    #[default]
    None,
    Single(Instant, TopicHash),
    Request(Instant, Box<[Option<TopicHash>]>),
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
                    |evidence| {
                        evidence.as_ref().map_or_else(unresolved, |topic| {
                            Owner::Topic(topic.as_str().as_bytes())
                        })
                    },
                ),
                Self::Lost => Owner::Remainder(PartitionLabel::CaptureLoss),
                _ => unresolved(),
            };
            index += 1;
            result
        }
    }
}
