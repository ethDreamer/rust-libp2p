//! Optional accounting at the plaintext I/O boundary of a selected protocol.

use std::{
    fmt,
    io::{self, IoSlice, IoSliceMut},
    ops::Range,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use futures::{AsyncRead, AsyncWrite};

mod partition;
pub use partition::{
    Direction, Framing, Owner, PartitionFrame, PartitionLabel, ReceiveCapture, ReceivedFrame,
};

/// The native identity domain of an object-bearing frame.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ObjectPath {
    /// An ordinary GossipSub publish with a native message ID.
    GossipPublish,
    /// A GossipSub partial entry with a native group ID.
    GossipPartial,
    /// A Waggle piece entry with a native object ID.
    WagglePiece,
}

/// Native key copied only for selected object paths, with no payload or heap allocation.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ObjectKey {
    path: ObjectPath,
    topic: [u8; 96],
    topic_len: u8,
    id: [u8; 48],
    id_len: u8,
}

impl ObjectKey {
    fn new(path: ObjectPath, topic: &[u8], id: &[u8]) -> Option<Self> {
        if topic.is_empty() || id.is_empty() {
            return None;
        }
        let mut key = Self {
            path,
            topic: [0; 96],
            topic_len: u8::try_from(topic.len()).ok()?,
            id: [0; 48],
            id_len: u8::try_from(id.len()).ok()?,
        };
        key.topic.get_mut(..topic.len())?.copy_from_slice(topic);
        key.id.get_mut(..id.len())?.copy_from_slice(id);
        Some(key)
    }

    /// Native identity domain.
    pub fn path(&self) -> ObjectPath {
        self.path
    }

    /// Original topic bytes.
    pub fn topic(&self) -> &[u8] {
        self.topic
            .get(..usize::from(self.topic_len))
            .unwrap_or_default()
    }

    /// Original native identifier bytes.
    pub fn id(&self) -> &[u8] {
        self.id.get(..usize::from(self.id_len)).unwrap_or_default()
    }
}

/// Positive accepted bytes from an object-bearing frame.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ObjectBytes {
    /// Encoded payload or pieces.
    pub data: usize,
    /// Intrinsic native ID and metadata values.
    pub control: usize,
    /// Framing and other recognized fields with the same sole owner.
    pub framing: usize,
}

/// Callbacks must never block or alter protocol state.
pub trait Observe: Send + Sync + 'static {
    /// Positive read result at the selected protocol boundary.
    fn received(&self, bytes: usize);
    /// Positive write result at the selected protocol boundary.
    fn transmitted(&self, bytes: usize);
    /// Whether the native path and exact topic have object accounting enabled.
    fn observes_object(&self, path: ObjectPath, topic: &[u8]) -> bool;
    /// Attribute one accepted prefix. Repeated writes generate additive deltas.
    fn transmitted_object(&self, key: &ObjectKey, bytes: ObjectBytes);
    /// Count accepted candidate bytes whose owner or frame layout could not be established.
    fn unresolved_object(&self, bytes: usize);

    /// Whether this direction requires raw byte classification.
    fn observes_partition(&self, _direction: Direction) -> bool {
        false
    }

    /// Map established on-wire topic bytes to a fixed category or uncovered topic.
    fn topic_category(&self, _topic: &[u8]) -> PartitionLabel {
        PartitionLabel::UncoveredTopic
    }

    /// Measure a classified accepted write or a receive settlement as one update.
    /// A receive settlement has an accepted count of zero because its read was already reported.
    /// Consumers should exhaust these runs during this call.
    fn partitioned_io(
        &self,
        direction: Direction,
        accepted: usize,
        runs: &mut dyn Iterator<Item = (PartitionLabel, usize)>,
    ) {
        if accepted != 0 {
            self.transmitted(accepted);
        }
        for (label, bytes) in runs {
            self.partitioned(direction, label, bytes);
        }
    }

    /// Add settled bytes to one disjoint topic category or remainder.
    fn partitioned(&self, _direction: Direction, _label: PartitionLabel, _bytes: usize) {}
}

/// Shared observer registered once on a protocol.
#[derive(Clone)]
pub struct Observer(pub Arc<dyn Observe>);

impl fmt::Debug for Observer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("protocol_io::Observer")
    }
}

/// Scratch space for the codec's next frame. The handler must arm the stream between
/// encoding and the first writing poll, with no previous frame pending.
#[derive(Debug, Default)]
pub struct FrameCapture {
    owner: Option<FrameOwner>,
    frame: Option<ObjectFrame>,
}

impl FrameCapture {
    /// Prepare to describe the frame about to be encoded.
    pub fn prepare(&mut self, owner: Option<FrameOwner>) {
        self.owner = owner;
        self.frame = None;
    }

    /// Complete the descriptor from the actual appended frame. The closure returns the data
    /// range followed by up to two intrinsic control value ranges, relative to the frame.
    pub fn encoded(
        &mut self,
        frame: &[u8],
        ranges: impl FnOnce(&[u8]) -> Option<[Range<usize>; 3]>,
    ) {
        let Some(FrameOwner(key)) = self.owner.take() else {
            return;
        };
        let owner = key.and_then(|key| ranges(frame).map(|ranges| (key, ranges)));
        self.frame = Some(ObjectFrame {
            owner,
            length: frame.len(),
            written: 0,
        });
    }

    /// Move the descriptor to the I/O boundary after a successful encode.
    pub fn take_frame(&mut self) -> Option<ObjectFrame> {
        self.frame.take()
    }
}

/// Selected frame, with a bounded native key if its identity can be represented.
#[derive(Debug)]
pub struct FrameOwner(Option<ObjectKey>);

/// Descriptor for one actually encoded outbound frame.
#[derive(Debug)]
pub struct ObjectFrame {
    owner: Option<(ObjectKey, [Range<usize>; 3])>,
    length: usize,
    written: usize,
}

impl ObjectFrame {
    fn accept(&mut self, observer: &dyn Observe, bytes: usize) {
        let end = self.written.saturating_add(bytes).min(self.length);
        let accepted = end.saturating_sub(self.written);
        if accepted == 0 {
            return;
        }
        if let Some((key, [data, control_one, control_two])) = &self.owner {
            let overlap = |range: &Range<usize>| {
                end.min(range.end)
                    .saturating_sub(self.written.max(range.start))
            };
            let data = overlap(data);
            let control = overlap(control_one).saturating_add(overlap(control_two));
            let framing = accepted.saturating_sub(data.saturating_add(control));
            observer.transmitted_object(
                key,
                ObjectBytes {
                    data,
                    control,
                    framing,
                },
            );
        } else {
            observer.unresolved_object(accepted);
        }
        self.written = end;
    }
}

/// Transparent selected-stream adapter. Disabled streams allocate no capture state.
#[derive(Debug)]
pub struct ProtocolStream<T> {
    inner: T,
    capture: Option<Box<StreamCapture>>,
}

#[derive(Debug)]
struct StreamCapture {
    observer: Observer,
    frame: Option<ObjectFrame>,
    receive: Option<ReceiveCapture>,
    transmit_partition: bool,
    partition_frame: Option<PartitionFrame>,
}

impl Drop for StreamCapture {
    fn drop(&mut self) {
        if let Some(receive) = &self.receive {
            receive.abandon();
        }
    }
}

impl<T> ProtocolStream<T> {
    /// Wrap a stream after negotiation and before its first protocol read or write.
    pub fn new(inner: T, observer: Option<Observer>) -> Self {
        Self {
            inner,
            capture: observer.map(|observer| {
                Box::new(StreamCapture {
                    receive: observer
                        .0
                        .observes_partition(Direction::Receive)
                        .then(|| ReceiveCapture::new(observer.clone())),
                    transmit_partition: observer.0.observes_partition(Direction::Transmit),
                    observer,
                    frame: None,
                    partition_frame: None,
                })
            }),
        }
    }

    /// Check the path before copying native key bytes into bounded storage.
    pub fn frame_owner(&self, path: ObjectPath, topic: &[u8], id: &[u8]) -> Option<FrameOwner> {
        let state = self.capture.as_ref()?;
        state
            .observer
            .0
            .observes_object(path, topic)
            .then(|| FrameOwner(ObjectKey::new(path, topic, id)))
    }

    /// Arm the descriptor before polling a serialized, one-frame-at-a-time writer.
    pub fn arm(&mut self, frame: Option<ObjectFrame>) {
        if let Some(capture) = &mut self.capture {
            capture.frame = frame;
        }
    }

    /// Decoder handle for settling original framed bytes.
    pub fn receive_capture(&self) -> Option<ReceiveCapture> {
        self.capture.as_ref()?.receive.clone()
    }

    /// Arm the partition descriptor before the first write of a serialized frame.
    pub fn arm_partition(&mut self, frame: Option<PartitionFrame>) {
        if let Some(capture) = &mut self.capture {
            capture.partition_frame = frame;
        }
    }

    /// Reclaim the previous frame's scratch space after its writer has flushed.
    pub fn reclaim_partition(&mut self) -> Option<PartitionFrame> {
        self.capture.as_mut()?.partition_frame.take()
    }

    fn received(&self, bytes: usize) {
        if bytes != 0
            && let Some(state) = &self.capture
        {
            state.observer.0.received(bytes);
            if let Some(receive) = &state.receive {
                receive.read(bytes);
            }
        }
    }

    fn transmitted(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if let Some(state) = &mut self.capture {
            if state.transmit_partition {
                if let Some(frame) = &mut state.partition_frame {
                    state.observer.0.partitioned_io(
                        Direction::Transmit,
                        bytes,
                        &mut frame.runs_for_prefix(bytes),
                    );
                } else {
                    state.observer.0.partitioned_io(
                        Direction::Transmit,
                        bytes,
                        &mut std::iter::once((PartitionLabel::CaptureLoss, bytes)),
                    );
                }
            } else {
                state.observer.0.transmitted(bytes);
            }
            if let Some(frame) = &mut state.frame {
                frame.accept(state.observer.0.as_ref(), bytes);
                if frame.written == frame.length {
                    state.frame = None;
                }
            }
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ProtocolStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.received(bytes);
        Poll::Ready(Ok(bytes))
    }

    fn poll_read_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_read_vectored(cx, bufs))?;
        self.received(bytes);
        Poll::Ready(Ok(bytes))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ProtocolStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.transmitted(bytes);
        Poll::Ready(Ok(bytes))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let bytes = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        self.transmitted(bytes);
        Poll::Ready(Ok(bytes))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    };

    use super::*;

    #[derive(Default)]
    struct Counts {
        rx: AtomicUsize,
        tx: AtomicUsize,
        unresolved: AtomicUsize,
        objects: Mutex<Vec<(ObjectKey, ObjectBytes)>>,
    }

    impl Observe for Counts {
        fn received(&self, bytes: usize) {
            self.rx.fetch_add(bytes, Relaxed);
        }

        fn transmitted(&self, bytes: usize) {
            self.tx.fetch_add(bytes, Relaxed);
        }

        fn observes_object(&self, _: ObjectPath, _: &[u8]) -> bool {
            true
        }

        fn transmitted_object(&self, key: &ObjectKey, bytes: ObjectBytes) {
            self.objects.lock().unwrap().push((key.clone(), bytes));
        }

        fn unresolved_object(&self, bytes: usize) {
            self.unresolved.fetch_add(bytes, Relaxed);
        }
    }

    #[derive(Default)]
    struct Script {
        read_step: usize,
        write_step: usize,
    }

    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.read_step += 1;
            match self.read_step {
                1 => Poll::Ready(Ok(buf.len().min(2))),
                2 => Poll::Pending,
                3 => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                _ => Poll::Ready(Ok(0)),
            }
        }
    }

    impl AsyncWrite for Script {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_step += 1;
            match self.write_step {
                1 => Poll::Ready(Ok(2)),
                2 => Poll::Ready(Ok(4)),
                3 => Poll::Pending,
                4 => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                _ => Poll::Ready(Ok(0)),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn only_positive_scalar_and_vectored_prefixes_survive_pending_error_and_drop() {
        let counts = Arc::new(Counts::default());
        let mut stream = ProtocolStream::new(Script::default(), Some(Observer(counts.clone())));
        let mut capture = FrameCapture::default();
        capture.prepare(stream.frame_owner(ObjectPath::GossipPartial, b"topic", &[1, 2]));
        capture.encoded(&[0; 12], |_| Some([5..9, 2..4, 10..11]));
        stream.arm(capture.take_frame());

        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let mut io = Pin::new(&mut stream);
        let mut first = [0; 8];
        assert!(matches!(
            io.as_mut()
                .poll_read_vectored(&mut cx, &mut [IoSliceMut::new(&mut first)]),
            Poll::Ready(Ok(2))
        ));
        assert!(io.as_mut().poll_read(&mut cx, &mut first).is_pending());
        assert!(matches!(
            io.as_mut().poll_read(&mut cx, &mut first),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            io.as_mut().poll_read(&mut cx, &mut first),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(
            io.as_mut().poll_write(&mut cx, &[0; 12]),
            Poll::Ready(Ok(2))
        ));
        assert!(matches!(
            io.as_mut()
                .poll_write_vectored(&mut cx, &[IoSlice::new(&[0; 8])]),
            Poll::Ready(Ok(4))
        ));
        assert!(io.as_mut().poll_write(&mut cx, &[0; 6]).is_pending());
        assert!(matches!(
            io.as_mut().poll_write(&mut cx, &[0; 6]),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            io.as_mut().poll_write(&mut cx, &[0; 6]),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(
            io.as_mut().poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            io.as_mut().poll_close(&mut cx),
            Poll::Ready(Ok(()))
        ));
        drop(stream);

        assert_eq!(counts.rx.load(Relaxed), 2);
        assert_eq!(counts.tx.load(Relaxed), 6);
        let objects = counts.objects.lock().unwrap();
        assert_eq!(objects.len(), 2);
        assert_eq!(objects[0].0.id(), &[1, 2]);
        assert_eq!(
            objects[0].1,
            ObjectBytes {
                framing: 2,
                ..ObjectBytes::default()
            }
        );
        assert_eq!(
            objects[1].1,
            ObjectBytes {
                data: 1,
                control: 2,
                framing: 1
            }
        );
    }

    #[test]
    fn unaccepted_frame_and_unknown_ownership_are_distinct() {
        let counts = Arc::new(Counts::default());
        let mut capture = FrameCapture::default();
        for accept in [false, true] {
            let mut stream = ProtocolStream::new(Script::default(), Some(Observer(counts.clone())));
            capture.prepare(stream.frame_owner(ObjectPath::WagglePiece, b"topic", &[0; 49]));
            capture.encoded(&[0; 6], |_| {
                panic!("out-of-bounds identity has no layout to parse")
            });
            stream.arm(capture.take_frame());
            if accept {
                let mut cx = Context::from_waker(futures::task::noop_waker_ref());
                assert!(matches!(
                    Pin::new(&mut stream).poll_write(&mut cx, &[0; 6]),
                    Poll::Ready(Ok(2))
                ));
            }
        }
        assert_eq!(counts.unresolved.load(Relaxed), 2);
        assert_eq!(counts.tx.load(Relaxed), 2);
        assert!(counts.objects.lock().unwrap().is_empty());
    }
}
