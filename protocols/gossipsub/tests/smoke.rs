// Copyright 2019 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

use std::{task::Poll, time::Duration};

use futures::{
    StreamExt,
    stream::{FuturesUnordered, SelectAll},
};
use libp2p_gossipsub as gossipsub;
use libp2p_gossipsub::{MessageAuthenticity, ValidationMode};
use libp2p_swarm::Swarm;
use libp2p_swarm_test::SwarmExt as _;
use quickcheck::{QuickCheck, TestResult};
use rand::{SeedableRng, seq::IndexedMutRandom};
use tokio::{runtime::Runtime, time};
use tracing_subscriber::EnvFilter;

struct Graph {
    nodes: SelectAll<Swarm<gossipsub::Behaviour>>,
}

impl Graph {
    async fn new_connected(num_nodes: usize, seed: u64) -> Graph {
        if num_nodes == 0 {
            panic!("expecting at least one node");
        }

        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);

        let mut not_connected_nodes = (0..num_nodes)
            .map(|_| build_node())
            .collect::<FuturesUnordered<_>>()
            .collect::<Vec<_>>()
            .await;

        let mut connected_nodes = vec![not_connected_nodes.pop().unwrap()];

        for mut next in not_connected_nodes {
            let connected = connected_nodes
                .choose_mut(&mut rng)
                .expect("at least one connected node");

            next.connect(connected).await;

            connected_nodes.push(next);
        }

        Graph {
            nodes: SelectAll::from_iter(connected_nodes),
        }
    }

    /// Polls the graph and passes each event into the provided FnMut until the closure returns
    /// `true`.
    ///
    /// Returns [`true`] on success and [`false`] on timeout.
    async fn wait_for<F: FnMut(&gossipsub::Event) -> bool>(&mut self, mut f: F) -> bool {
        let condition = async {
            loop {
                if let Ok(ev) = self
                    .nodes
                    .select_next_some()
                    .await
                    .try_into_behaviour_event()
                    && f(&ev)
                {
                    break;
                }
            }
        };

        match time::timeout(Duration::from_secs(10), condition).await {
            Ok(()) => true,
            Err(_) => false,
        }
    }

    /// Polls the graph until Poll::Pending is obtained, completing the underlying polls.
    async fn drain_events(&mut self) {
        let fut = futures::future::poll_fn(|cx| {
            loop {
                match self.nodes.poll_next_unpin(cx) {
                    Poll::Ready(_) => {}
                    Poll::Pending => return Poll::Ready(()),
                }
            }
        });
        time::timeout(Duration::from_secs(10), fut).await.unwrap();
    }
}

async fn build_node() -> Swarm<gossipsub::Behaviour> {
    // NOTE: The graph of created nodes can be disconnected from the mesh point of view as nodes
    // can reach their d_lo value and not add other nodes to their mesh. To speed up this test, we
    // reduce the default values of the heartbeat, so that all nodes will receive gossip in a
    // timely fashion.

    let mut swarm = Swarm::new_ephemeral_tokio(|identity| {
        let peer_id = identity.public().to_peer_id();

        let config = gossipsub::ConfigBuilder::default()
            .heartbeat_initial_delay(Duration::from_millis(100))
            .heartbeat_interval(Duration::from_millis(200))
            .history_length(10)
            .history_gossip(10)
            .validation_mode(ValidationMode::Permissive)
            .build()
            .unwrap();
        gossipsub::Behaviour::new(MessageAuthenticity::Author(peer_id), config).unwrap()
    });
    swarm.listen().with_memory_addr_external().await;

    swarm
}

#[test]
fn multi_hop_propagation() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    fn prop(num_nodes: u8, seed: u64) -> TestResult {
        if !(2..=50).contains(&num_nodes) {
            return TestResult::discard();
        }

        tracing::debug!(number_of_nodes=%num_nodes, seed=%seed);

        let rt = Runtime::new().unwrap();

        rt.block_on(async move {
            let mut graph = Graph::new_connected(num_nodes as usize, seed).await;
            let number_nodes = graph.nodes.len();

            // Subscribe each node to the same topic.
            let topic = gossipsub::IdentTopic::new("test-net");
            for node in &mut graph.nodes {
                node.behaviour_mut().subscribe(&topic).unwrap();
            }

            // Wait for all nodes to be subscribed.
            let mut subscribed = 0;

            let all_subscribed = graph
                .wait_for(move |ev| {
                    if let gossipsub::Event::Subscribed { .. } = ev {
                        subscribed += 1;
                        if subscribed == (number_nodes - 1) * 2 {
                            return true;
                        }
                    }

                    false
                })
                .await;

            if !all_subscribed {
                return TestResult::error(format!(
                    "Timed out waiting for all nodes to subscribe but only have {subscribed:?}/{num_nodes:?}.",
                ));
            }

            // It can happen that the publish occurs before all grafts have completed causing this test
            // to fail. We drain all the poll messages before publishing.
            graph.drain_events().await;

            // Publish a single message.
            graph
                .nodes
                .iter_mut()
                .next()
                .unwrap()
                .behaviour_mut()
                .publish(topic, vec![1, 2, 3])
                .unwrap();

            // Wait for all nodes to receive the published message.
            let mut received_msgs = 0;
            let all_received = graph
                .wait_for(move |ev| {
                    if let gossipsub::Event::Message { .. } = ev {
                        received_msgs += 1;
                        if received_msgs == number_nodes - 1 {
                            return true;
                        }
                    }

                    false
                })
                .await;

            if !all_received {
                return TestResult::error(format!(
                    "Timed out waiting for all nodes to receive the msg but only have {received_msgs:?}/{num_nodes:?}.",
                ));
            }

            TestResult::passed()
        })
    }

    QuickCheck::new()
        .max_tests(5)
        .quickcheck(prop as fn(u8, u64) -> TestResult)
}

#[derive(Default)]
struct WireCounts {
    received: std::sync::atomic::AtomicUsize,
    transmitted: std::sync::atomic::AtomicUsize,
    receive_partition: std::sync::atomic::AtomicUsize,
    transmit_partition: std::sync::atomic::AtomicUsize,
    owned: std::sync::Mutex<Vec<(Vec<u8>, libp2p_core::protocol_io::ObjectBytes)>>,
}

impl libp2p_core::protocol_io::Observe for WireCounts {
    fn received(&self, bytes: usize) {
        self.received
            .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    fn transmitted(&self, bytes: usize) {
        self.transmitted
            .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    fn observes_object(&self, path: libp2p_core::protocol_io::ObjectPath, topic: &[u8]) -> bool {
        path == libp2p_core::protocol_io::ObjectPath::GossipPublish && topic == b"accepted-prefix"
    }

    fn transmitted_object(
        &self,
        key: &libp2p_core::protocol_io::ObjectKey,
        bytes: libp2p_core::protocol_io::ObjectBytes,
    ) {
        assert_eq!(key.topic(), b"accepted-prefix");
        self.owned.lock().unwrap().push((key.id().to_vec(), bytes));
    }

    fn observes_partition(&self, _: libp2p_core::protocol_io::Direction) -> bool {
        true
    }

    fn partitioned(
        &self,
        direction: libp2p_core::protocol_io::Direction,
        _: libp2p_core::protocol_io::PartitionLabel,
        bytes: usize,
    ) {
        match direction {
            libp2p_core::protocol_io::Direction::Receive => &self.receive_partition,
            libp2p_core::protocol_io::Direction::Transmit => &self.transmit_partition,
        }
        .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    fn unresolved_object(&self, _: usize) {
        panic!("single publish has one established owner");
    }
}

#[tokio::test]
async fn selected_wire_accounting_preserves_fanout_and_native_message_id() {
    use libp2p_core::protocol_io::Observer;
    use std::sync::{Arc, atomic::Ordering::Relaxed};

    let make_node = |observe: bool, counter: Arc<WireCounts>| -> Swarm<gossipsub::Behaviour> {
        Swarm::new_ephemeral_tokio(|_| {
            let mut config = gossipsub::ConfigBuilder::default()
                .heartbeat_initial_delay(Duration::from_secs(60))
                .heartbeat_interval(Duration::from_secs(60))
                .validation_mode(ValidationMode::Anonymous)
                .message_id_fn(|message| {
                    gossipsub::MessageId::from(message.data.get(..20).unwrap_or(&message.data))
                })
                .flood_publish(false)
                .build()
                .unwrap();
            if observe {
                config.set_protocol_io_observer(Observer(counter));
            }
            gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, config).unwrap()
        })
    };
    let mut results = Vec::new();
    for observe in [false, true] {
        let counters = [(); 3].map(|_| Arc::new(WireCounts::default()));
        let mut origin = make_node(observe, counters[0].clone());
        let mut one = make_node(observe, counters[1].clone());
        let mut two = make_node(observe, counters[2].clone());
        let topic = gossipsub::IdentTopic::new("accepted-prefix");
        for node in [&mut one, &mut two] {
            node.behaviour_mut().subscribe(&topic).unwrap();
            node.listen().with_memory_addr_external().await;
            origin.connect(node).await;
        }

        time::timeout(Duration::from_secs(5), async {
            let topic_hash = topic.hash();
            while origin
                .behaviour()
                .all_peers()
                .filter(|(_, topics)| topics.contains(&&topic_hash))
                .count()
                < 2
            {
                tokio::select! {
                    _ = origin.select_next_some() => {}
                    _ = one.select_next_some() => {}
                    _ = two.select_next_some() => {}
                }
            }
        })
        .await
        .unwrap();

        let bytes = vec![3; 257]; // Multi-byte protobuf and frame lengths.
        let id = origin
            .behaviour_mut()
            .publish(topic.clone(), bytes.clone())
            .unwrap();
        assert!(
            origin
                .behaviour_mut()
                .publish(topic.clone(), bytes.clone())
                .is_err()
        );
        let (mut from_one, mut from_two) = (false, false);
        time::timeout(Duration::from_secs(5), async {
            while !(from_one && from_two) {
                tokio::select! {
                    _ = origin.select_next_some() => {}
                    event = one.select_next_some() => {
                        if let Ok(gossipsub::Event::Message { message_id, message, .. }) = event.try_into_behaviour_event() {
                            assert_eq!(message_id, id);
                            assert_eq!(message.data, bytes);
                            from_one = true;
                        }
                    }
                    event = two.select_next_some() => {
                        if let Ok(gossipsub::Event::Message { message_id, message, .. }) = event.try_into_behaviour_event() {
                            assert_eq!(message_id, id);
                            assert_eq!(message.data, bytes);
                            from_two = true;
                        }
                    }
                }
            }
        }).await.unwrap();
        results.push(id.clone());

        let owned = counters[0].owned.lock().unwrap();
        if observe {
            assert_eq!(owned.len(), 2, "one owned native frame per recipient");
            assert!(
                owned
                    .iter()
                    .all(|(key, bytes)| key == &id.0 && bytes.data == 257 && bytes.control == 0)
            );
            let total_owned: usize = owned
                .iter()
                .map(|(_, bytes)| bytes.data + bytes.control + bytes.framing)
                .sum();
            assert_eq!(
                counters[0].transmitted.load(Relaxed),
                counters[1].received.load(Relaxed) + counters[2].received.load(Relaxed)
            );
            assert!(counters[0].transmitted.load(Relaxed) >= total_owned);
            assert_eq!(
                counters[0].transmit_partition.load(Relaxed),
                counters[0].transmitted.load(Relaxed)
            );
            for counter in &counters[1..] {
                assert_eq!(
                    counter.receive_partition.load(Relaxed),
                    counter.received.load(Relaxed)
                );
            }
        } else {
            assert!(owned.is_empty());
            assert_eq!(counters[0].transmitted.load(Relaxed), 0);
            assert_eq!(counters[0].transmit_partition.load(Relaxed), 0);
        }
    }
    assert_eq!(results[0], results[1]);
}
