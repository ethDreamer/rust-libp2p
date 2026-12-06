//! Bounded partition state shared by selected plaintext stream codecs.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::Relaxed},
};

use super::Observer;

/// Local I/O direction, independent of stream initiator.
#[derive(Clone, Copy, Debug)]
pub enum Direction {
    /// Plaintext bytes returned by the selected substream.
    Receive,
    /// Plaintext bytes accepted by the selected substream.
    Transmit,
}

/// A disjoint disposition for a settled protocol byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PartitionLabel {
    /// Consumer-defined, fixed topic category ID.
    Topic(u8),
    /// Framing shared by multiple topics or protocol-wide units.
    SharedFraming,
    /// A supported entry or reference without established topic evidence.
    UnresolvedTopic,
    /// An established topic outside the configured category coverage.
    UncoveredTopic,
    /// Known control covering the protocol rather than a specific topic.
    ProtocolControl,
    /// A complete unsupported protobuf field, including its own framing.
    UnknownField,
    /// Terminal abandonment or an unsupported stream direction.
    UnclassifiedIo,
    /// Exhaustion or failure of the optional instrumentation.
    CaptureLoss,
}

/// A full topic owner or an explicit remainder, before grouping topic categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner<'a> {
    /// Full on-wire topic bytes.
    Topic(&'a [u8]),
    /// A fixed remainder disposition.
    Remainder(PartitionLabel),
}

impl Owner<'_> {
    /// Map a settled owner through the consumer's closed category table.
    pub fn label(self, observer: &Observer) -> PartitionLabel {
        match self {
            Self::Topic(topic) => observer.0.topic_category(topic),
            Self::Remainder(label) => label,
        }
    }
}

/// Scope evidence for a frame prefix or length-delimited container header.
#[derive(Debug, Default)]
pub struct Framing<'a> {
    topic: Option<&'a [u8]>,
    mixed: bool,
    protocol_control: bool,
    uncertain: Option<(u8, PartitionLabel)>,
}

impl<'a> Framing<'a> {
    /// Consider an enclosed unit's established owner.
    pub fn add(&mut self, owner: Owner<'a>) {
        match owner {
            Owner::Topic(topic) => {
                if let Some(previous) = self.topic {
                    self.mixed |= previous != topic;
                } else {
                    self.topic = Some(topic);
                }
            }
            Owner::Remainder(PartitionLabel::ProtocolControl) => self.protocol_control = true,
            Owner::Remainder(PartitionLabel::SharedFraming) => self.mixed = true,
            Owner::Remainder(label) => {
                let priority = match label {
                    PartitionLabel::CaptureLoss => 4,
                    PartitionLabel::UnclassifiedIo => 3,
                    PartitionLabel::UnknownField => 2,
                    PartitionLabel::UnresolvedTopic => 1,
                    _ => return,
                };
                if self.uncertain.is_none_or(|(current, _)| current < priority) {
                    self.uncertain = Some((priority, label));
                }
            }
        }
    }

    /// Merge scope evidence without treating an empty child header as an owned unit.
    pub fn merge(&mut self, other: Self) {
        self.mixed |= other.mixed;
        self.protocol_control |= other.protocol_control;
        if let Some(topic) = other.topic {
            self.add(Owner::Topic(topic));
        }
        if let Some((_, label)) = other.uncertain {
            self.add(Owner::Remainder(label));
        }
    }

    /// Settle the enclosing header from its enclosed scope evidence.
    pub fn resolved_owner(&self) -> Owner<'a> {
        if self.mixed || (self.topic.is_some() && self.protocol_control) {
            Owner::Remainder(PartitionLabel::SharedFraming)
        } else if let Some((_, label)) = self.uncertain {
            Owner::Remainder(label)
        } else if let Some(topic) = self.topic {
            Owner::Topic(topic)
        } else {
            Owner::Remainder(PartitionLabel::SharedFraming)
        }
    }
}

const MAX_RUNS: usize = 1024;

/// Ordered, coalesced encoded byte runs; no payload bytes are retained.
#[derive(Debug, Default)]
pub struct PartitionFrame {
    runs: Vec<(usize, PartitionLabel)>,
    length: usize,
    run: usize,
    spent: usize,
}

impl PartitionFrame {
    /// Reset a reusable descriptor.
    pub fn clear(&mut self) {
        self.runs.clear();
        self.length = 0;
        self.run = 0;
        self.spent = 0;
    }

    /// Append a run. Return false if its classification exceeded the run budget.
    pub fn push(&mut self, bytes: usize, label: PartitionLabel) -> bool {
        if bytes == 0 {
            return true;
        }
        if let Some((previous, prior_label)) = self.runs.last_mut()
            && *prior_label == label
            && label != PartitionLabel::CaptureLoss
        {
            *previous = previous.saturating_add(bytes);
        } else if self.runs.len() < MAX_RUNS {
            self.runs.push((bytes, label));
        } else {
            return false;
        }
        self.length = self.length.saturating_add(bytes);
        true
    }

    /// Reserve space for a header before its enclosed runs have been seen.
    pub fn header(&mut self, bytes: usize) -> Option<usize> {
        let index = self.runs.len();
        if index == MAX_RUNS || bytes == 0 {
            return None;
        }
        self.length = self.length.checked_add(bytes)?;
        self.runs.push((bytes, PartitionLabel::CaptureLoss));
        Some(index)
    }

    /// Fill the disposition of a previously reserved header.
    pub fn set_header(&mut self, index: usize, label: PartitionLabel) -> Option<()> {
        self.runs.get_mut(index)?.1 = label;
        Some(())
    }

    /// Replace any partial descriptor with one truthful whole-frame disposition.
    pub fn fallback(&mut self, length: usize, label: PartitionLabel) {
        self.clear();
        self.push(length, label);
    }

    /// Settle the encoded descriptor, or replace an incomplete descriptor with capture loss.
    pub fn finish(&mut self, length: usize, walk_succeeded: bool) {
        if !walk_succeeded || self.length != length {
            self.fallback(length, PartitionLabel::CaptureLoss);
        }
    }

    pub(super) fn runs_for_prefix(
        &mut self,
        mut bytes: usize,
    ) -> impl Iterator<Item = (PartitionLabel, usize)> + '_ {
        std::iter::from_fn(move || {
            if bytes == 0 {
                return None;
            }
            let Some(&(length, label)) = self.runs.get(self.run) else {
                return Some((PartitionLabel::CaptureLoss, std::mem::take(&mut bytes)));
            };
            let accepted = bytes.min(length.saturating_sub(self.spent));
            bytes -= accepted;
            self.spent += accepted;
            if self.spent == length {
                self.run += 1;
                self.spent = 0;
            }
            Some((label, accepted))
        })
    }
}

/// Per-stream receive ledger shared with its decoder across codec transitions.
#[derive(Clone, Debug)]
pub struct ReceiveCapture(Arc<ReceiveState>);

#[derive(Debug)]
struct ReceiveState {
    observer: Observer,
    pending: AtomicUsize,
}

impl ReceiveCapture {
    pub(super) fn new(observer: Observer) -> Self {
        Self(Arc::new(ReceiveState {
            observer,
            pending: AtomicUsize::new(0),
        }))
    }

    pub(super) fn read(&self, bytes: usize) {
        self.0.pending.fetch_add(bytes, Relaxed);
    }

    /// Claim parsed frame bytes from the stream's read-ahead ledger.
    pub fn claim(&self, length: usize) -> ReceivedFrame {
        let pending = self.0.pending.load(Relaxed);
        let claimed = length.min(pending);
        // Reads and claims are serialized by the framer that owns this stream.
        self.0.pending.store(pending - claimed, Relaxed);
        let frame = ReceivedFrame {
            observer: self.0.observer.clone(),
            length: claimed,
        };
        if length != claimed {
            frame.fallback(PartitionLabel::CaptureLoss);
            return ReceivedFrame {
                observer: self.0.observer.clone(),
                length: 0,
            };
        }
        frame
    }

    pub(super) fn abandon(&self) {
        let bytes = self.0.pending.swap(0, Relaxed);
        if bytes != 0 {
            self.0.observer.0.partitioned_io(
                Direction::Receive,
                0,
                &mut std::iter::once((PartitionLabel::UnclassifiedIo, bytes)),
            );
        }
    }
}

/// A decoded frame claimed from read-ahead. Abandonment settles it exactly once.
#[derive(Debug)]
pub struct ReceivedFrame {
    observer: Observer,
    length: usize,
}

impl ReceivedFrame {
    /// Settle the classified frame.
    pub fn settle(mut self, frame: &mut PartitionFrame) {
        self.observer.0.partitioned_io(
            Direction::Receive,
            0,
            &mut frame.runs_for_prefix(self.length),
        );
        self.length = 0;
    }

    /// Settle a frame with a single disposition.
    pub fn fallback(mut self, label: PartitionLabel) {
        self.record(label);
    }

    fn record(&mut self, label: PartitionLabel) {
        if self.length != 0 {
            self.observer.0.partitioned_io(
                Direction::Receive,
                0,
                &mut std::iter::once((label, self.length)),
            );
            self.length = 0;
        }
    }
}

impl Drop for ReceivedFrame {
    fn drop(&mut self) {
        self.record(PartitionLabel::UnclassifiedIo);
    }
}
