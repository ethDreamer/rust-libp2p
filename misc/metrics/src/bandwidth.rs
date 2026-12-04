use std::{
    collections::HashMap,
    convert::TryFrom as _,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use futures::{
    future::{MapOk, TryFutureExt},
    io::{IoSlice, IoSliceMut},
    prelude::*,
    ready,
};
use libp2p_core::{
    Multiaddr,
    muxing::{StreamMuxer, StreamMuxerEvent},
    transport::{DialOpts, ListenerId, TransportError, TransportEvent},
};
use libp2p_identity::PeerId;
use prometheus_client::{
    encoding::{EncodeLabelSet, EncodeLabelValue},
    metrics::{counter::Counter, family::Family},
    registry::{Registry, Unit},
};

use crate::protocol_stack;

#[derive(Debug, Clone)]
#[pin_project::pin_project]
pub struct Transport<T> {
    #[pin]
    transport: T,
    metrics: Family<Labels, Counter>,
    stream_bytes: Option<StreamByteCounters>,
}

impl<T> Transport<T> {
    pub fn new(transport: T, registry: &mut Registry) -> Self {
        let metrics = Family::<Labels, Counter>::default();
        register_family(registry, &metrics);
        Self {
            transport,
            metrics,
            stream_bytes: None,
        }
    }

    /// Instrument this transport with shared, readable stream byte counters.
    /// A registry can optionally expose the same counters in the standard Prometheus family.
    pub fn with_stream_byte_counters(
        transport: T,
        stream_bytes: StreamByteCounters,
        registry: Option<&mut Registry>,
    ) -> Self {
        let metrics = stream_bytes.metrics.clone();
        if let Some(registry) = registry {
            register_family(registry, &metrics);
        }
        Self {
            transport,
            metrics,
            stream_bytes: Some(stream_bytes),
        }
    }
}

fn register_family(registry: &mut Registry, metrics: &Family<Labels, Counter>) {
    registry
        .sub_registry_with_prefix("libp2p")
        .register_with_unit(
            "bandwidth",
            "Bandwidth usage by direction and transport protocols",
            Unit::Bytes,
            metrics.clone(),
        );
}

/// Read cumulative plaintext stream bytes from the same counters used for Prometheus.
///
/// The first use of each address protocol stack retains its existing counter handles.
/// Synchronization occurs at connection setup and while taking a snapshot. Stream I/O
/// uses the counter handles directly.
#[derive(Clone, Debug, Default)]
pub struct StreamByteCounters {
    metrics: Family<Labels, Counter>,
    stacks: Arc<Mutex<HashMap<String, ConnectionMetrics>>>,
}

/// A snapshot of the cumulative byte counts across all instrumented address stacks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamByteTotals {
    /// Bytes returned by local reads.
    pub received: u64,
    /// Bytes accepted by local writes.
    pub transmitted: u64,
}

impl StreamByteCounters {
    /// Read local RX and TX totals. The two directions are sampled independently.
    pub fn totals(&self) -> StreamByteTotals {
        let stacks = self.stacks.lock().unwrap_or_else(|err| err.into_inner());
        stacks
            .values()
            .fold(StreamByteTotals::default(), |totals, stack| {
                StreamByteTotals {
                    received: totals.received.saturating_add(stack.inbound.get()),
                    transmitted: totals.transmitted.saturating_add(stack.outbound.get()),
                }
            })
    }

    fn connection_metrics(&self, protocols: String) -> ConnectionMetrics {
        let mut stacks = self.stacks.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(metrics) = stacks.get(&protocols) {
            return metrics.clone();
        }
        let metrics = ConnectionMetrics::from_family(&self.metrics, protocols.clone());
        stacks.insert(protocols, metrics.clone());
        metrics
    }
}

#[derive(EncodeLabelSet, Hash, Clone, Eq, PartialEq, Debug)]
struct Labels {
    protocols: String,
    direction: Direction,
}

#[derive(Clone, Hash, PartialEq, Eq, EncodeLabelValue, Debug)]
enum Direction {
    Inbound,
    Outbound,
}

impl<T, M> libp2p_core::Transport for Transport<T>
where
    T: libp2p_core::Transport<Output = (PeerId, M)>,
    M: StreamMuxer + Send + 'static,
    M::Substream: Send + 'static,
    M::Error: Send + Sync + 'static,
{
    type Output = (PeerId, Muxer<M>);
    type Error = T::Error;
    type ListenerUpgrade =
        MapOk<T::ListenerUpgrade, Box<dyn FnOnce((PeerId, M)) -> (PeerId, Muxer<M>) + Send>>;
    type Dial = MapOk<T::Dial, Box<dyn FnOnce((PeerId, M)) -> (PeerId, Muxer<M>) + Send>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.transport.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.transport.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        dial_opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        let metrics =
            ConnectionMetrics::for_address(&self.metrics, self.stream_bytes.as_ref(), &addr);
        Ok(self
            .transport
            .dial(addr.clone(), dial_opts)?
            .map_ok(Box::new(|(peer_id, stream_muxer)| {
                (peer_id, Muxer::new(stream_muxer, metrics))
            })))
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.project();
        match this.transport.poll(cx) {
            Poll::Ready(TransportEvent::Incoming {
                listener_id,
                upgrade,
                local_addr,
                send_back_addr,
            }) => {
                let metrics = ConnectionMetrics::for_address(
                    this.metrics,
                    this.stream_bytes.as_ref(),
                    &send_back_addr,
                );
                Poll::Ready(TransportEvent::Incoming {
                    listener_id,
                    upgrade: upgrade.map_ok(Box::new(|(peer_id, stream_muxer)| {
                        (peer_id, Muxer::new(stream_muxer, metrics))
                    })),
                    local_addr,
                    send_back_addr,
                })
            }
            Poll::Ready(other) => {
                let mapped = other.map_upgrade(|_upgrade| unreachable!("case already matched"));
                Poll::Ready(mapped)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Clone, Debug)]
struct ConnectionMetrics {
    outbound: Counter,
    inbound: Counter,
}

impl ConnectionMetrics {
    fn for_address(
        family: &Family<Labels, Counter>,
        stream_bytes: Option<&StreamByteCounters>,
        address: &Multiaddr,
    ) -> Self {
        let protocols = protocol_stack::as_string(address);
        match stream_bytes {
            Some(stream_bytes) => stream_bytes.connection_metrics(protocols),
            None => Self::from_family(family, protocols),
        }
    }

    fn from_family(family: &Family<Labels, Counter>, protocols: String) -> Self {
        let outbound = family.get_or_create_owned(&Labels {
            protocols: protocols.clone(),
            direction: Direction::Outbound,
        });
        let inbound = family.get_or_create_owned(&Labels {
            protocols,
            direction: Direction::Inbound,
        });
        ConnectionMetrics { outbound, inbound }
    }
}

/// Wraps around a [`StreamMuxer`] and counts the number of bytes that go through all the opened
/// streams.
#[derive(Clone)]
#[pin_project::pin_project]
pub struct Muxer<SMInner> {
    #[pin]
    inner: SMInner,
    metrics: ConnectionMetrics,
}

impl<SMInner> Muxer<SMInner> {
    /// Creates a new [`Muxer`] wrapping around the provided stream muxer.
    fn new(inner: SMInner, metrics: ConnectionMetrics) -> Self {
        Self { inner, metrics }
    }
}

impl<SMInner> StreamMuxer for Muxer<SMInner>
where
    SMInner: StreamMuxer,
{
    type Substream = InstrumentedStream<SMInner::Substream>;
    type Error = SMInner::Error;

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        let this = self.project();
        this.inner.poll(cx)
    }

    fn poll_inbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.project();
        let inner = ready!(this.inner.poll_inbound(cx)?);
        let logged = InstrumentedStream {
            inner,
            metrics: this.metrics.clone(),
        };
        Poll::Ready(Ok(logged))
    }

    fn poll_outbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.project();
        let inner = ready!(this.inner.poll_outbound(cx)?);
        let logged = InstrumentedStream {
            inner,
            metrics: this.metrics.clone(),
        };
        Poll::Ready(Ok(logged))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let this = self.project();
        this.inner.poll_close(cx)
    }
}

/// Wraps around an [`AsyncRead`] + [`AsyncWrite`] and logs the bandwidth that goes through it.
#[pin_project::pin_project]
pub struct InstrumentedStream<SMInner> {
    #[pin]
    inner: SMInner,
    metrics: ConnectionMetrics,
}

impl<SMInner: AsyncRead> AsyncRead for InstrumentedStream<SMInner> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let num_bytes = ready!(this.inner.poll_read(cx, buf))?;
        this.metrics
            .inbound
            .inc_by(u64::try_from(num_bytes).unwrap_or(u64::MAX));
        Poll::Ready(Ok(num_bytes))
    }

    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let num_bytes = ready!(this.inner.poll_read_vectored(cx, bufs))?;
        this.metrics
            .inbound
            .inc_by(u64::try_from(num_bytes).unwrap_or(u64::MAX));
        Poll::Ready(Ok(num_bytes))
    }
}

impl<SMInner: AsyncWrite> AsyncWrite for InstrumentedStream<SMInner> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let num_bytes = ready!(this.inner.poll_write(cx, buf))?;
        this.metrics
            .outbound
            .inc_by(u64::try_from(num_bytes).unwrap_or(u64::MAX));
        Poll::Ready(Ok(num_bytes))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let num_bytes = ready!(this.inner.poll_write_vectored(cx, bufs))?;
        this.metrics
            .outbound
            .inc_by(u64::try_from(num_bytes).unwrap_or(u64::MAX));
        Poll::Ready(Ok(num_bytes))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.project();
        this.inner.poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.project();
        this.inner.poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus_client::encoding::text::encode;

    #[test]
    fn stream_byte_totals_share_the_prometheus_counters() {
        let counters = StreamByteCounters::default();
        let mut registry = Registry::default();
        let _transport =
            Transport::with_stream_byte_counters((), counters.clone(), Some(&mut registry));
        assert_eq!(counters.totals(), StreamByteTotals::default());

        let tcp = counters.connection_metrics("ip4-tcp".into());
        let same_stack = counters.connection_metrics("ip4-tcp".into());
        let quic = counters.connection_metrics("ip4-udp-quic-v1".into());
        tcp.inbound.inc_by(3);
        same_stack.inbound.inc_by(5);
        quic.outbound.inc_by(7);
        drop((tcp, same_stack, quic));

        assert_eq!(
            counters.totals(),
            StreamByteTotals {
                received: 8,
                transmitted: 7
            }
        );
        let mut exposition = String::new();
        encode(&mut exposition, &registry).unwrap();
        assert!(exposition.contains(
            "libp2p_bandwidth_bytes_total{protocols=\"ip4-tcp\",direction=\"Inbound\"} 8"
        ));
        assert!(exposition.contains(
            "libp2p_bandwidth_bytes_total{protocols=\"ip4-udp-quic-v1\",direction=\"Outbound\"} 7"
        ));
    }
}
