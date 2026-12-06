#![cfg(all(
    feature = "tokio",
    feature = "tcp",
    feature = "quic",
    feature = "noise",
    feature = "yamux",
    feature = "gossipsub",
    feature = "ed25519",
))]

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use futures::StreamExt;
use libp2p::{
    Multiaddr, Swarm, SwarmBuilder,
    core::protocol_io::{
        Direction, ObjectBytes, ObjectKey, ObjectPath, Observe, Observer, PartitionLabel,
    },
    gossipsub, noise,
    swarm::SwarmEvent,
    tcp, yamux,
};

#[derive(Default)]
struct Counts {
    rx: AtomicUsize,
    tx: AtomicUsize,
    owned: AtomicUsize,
    rx_settled: AtomicUsize,
    tx_settled: AtomicUsize,
    topic: AtomicUsize,
}

impl Observe for Counts {
    fn received(&self, bytes: usize) {
        self.rx.fetch_add(bytes, Relaxed);
    }
    fn transmitted(&self, bytes: usize) {
        self.tx.fetch_add(bytes, Relaxed);
    }
    fn observes_object(&self, path: ObjectPath, topic: &[u8]) -> bool {
        path == ObjectPath::GossipPublish && topic == b"wire-smoke"
    }
    fn transmitted_object(&self, _: &ObjectKey, bytes: ObjectBytes) {
        self.owned
            .fetch_add(bytes.data + bytes.control + bytes.framing, Relaxed);
    }
    fn observes_partition(&self, _: Direction) -> bool {
        true
    }
    fn topic_category(&self, topic: &[u8]) -> PartitionLabel {
        if topic == b"wire-smoke" {
            PartitionLabel::Topic(0)
        } else {
            PartitionLabel::UncoveredTopic
        }
    }
    fn partitioned(&self, direction: Direction, label: PartitionLabel, bytes: usize) {
        let counter = match direction {
            Direction::Receive => &self.rx_settled,
            Direction::Transmit => &self.tx_settled,
        };
        counter.fetch_add(bytes, Relaxed);
        assert_ne!(label, PartitionLabel::CaptureLoss);
        if label == PartitionLabel::Topic(0) {
            self.topic.fetch_add(bytes, Relaxed);
        }
    }
    fn unresolved_object(&self, _: usize) {
        panic!("single publish has one established owner");
    }
}

fn swarm(counts: Arc<Counts>) -> Swarm<gossipsub::Behaviour> {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_quic()
        .with_behaviour(|_| {
            let mut cfg = gossipsub::ConfigBuilder::default()
                .heartbeat_initial_delay(Duration::from_secs(60))
                .validation_mode(gossipsub::ValidationMode::Anonymous)
                .message_id_fn(|m| gossipsub::MessageId::from(m.data.get(..20).unwrap_or(&m.data)))
                .build()
                .unwrap();
            cfg.set_protocol_io_observer(Observer(counts));
            gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, cfg).unwrap()
        })
        .unwrap()
        .build()
}

#[tokio::test]
async fn selected_meshsub_prefixes_match_on_tcp_and_quic() {
    for address in ["/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"] {
        let source_counts = Arc::new(Counts::default());
        let sink_counts = Arc::new(Counts::default());
        let mut source = swarm(source_counts.clone());
        let mut sink = swarm(sink_counts.clone());
        let topic = gossipsub::IdentTopic::new("wire-smoke");
        sink.behaviour_mut().subscribe(&topic).unwrap();
        sink.listen_on(address.parse::<Multiaddr>().unwrap())
            .unwrap();
        let listen_addr = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = sink.select_next_some().await {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        source
            .dial(listen_addr.with_p2p(*sink.local_peer_id()).unwrap())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                tokio::select! {
                    event = source.select_next_some() => {
                        if matches!(event, SwarmEvent::Behaviour(gossipsub::Event::Subscribed { .. })) {
                            break;
                        }
                    }
                    _ = sink.select_next_some() => {}
                }
            }
        }).await.unwrap();

        let data = vec![7; 4096];
        let id = source.behaviour_mut().publish(topic, data.clone()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                tokio::select! {
                    _ = source.select_next_some() => {}
                    event = sink.select_next_some() => {
                        if let SwarmEvent::Behaviour(gossipsub::Event::Message { message_id, message, .. }) = event {
                            assert_eq!(message_id, id);
                            assert_eq!(message.data, data);
                            break;
                        }
                    }
                }
            }
        }).await.unwrap();

        let totals = (source_counts.tx.load(Relaxed), sink_counts.rx.load(Relaxed));
        assert_eq!(totals.0, totals.1, "{address}");
        assert_eq!(source_counts.tx_settled.load(Relaxed), totals.0);
        assert_eq!(sink_counts.rx_settled.load(Relaxed), totals.1);
        assert!(source_counts.topic.load(Relaxed) > data.len());
        assert!(source_counts.owned.load(Relaxed) > data.len());
        assert!(source_counts.owned.load(Relaxed) <= totals.0);
    }
}
