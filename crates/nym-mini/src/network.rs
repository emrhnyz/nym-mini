//! Node lists: reads the Nym API's JSON piece by piece and keeps only what we need.
//!
//! The gateway list is about 260 KB and does not fit in the ESP32's memory. Nodes are read
//! one at a time and dropped right away if they are no use. The caller makes the HTTP
//! request; this module only gets the response body (`Read`).

use crate::address::decode_key;
use crate::packet::Routes;
use crate::{Error, Result};
use rand::{CryptoRng, RngExt};
use serde::de::{
    DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde::Deserialize;
use std::fmt;
use std::io::{BufReader, Read};
use std::net::{IpAddr, SocketAddr};

/// Mix nodes (3 layers).
pub const MIXNODES_URL: &str =
    "https://validator.nymtech.net/api/v2/unstable/nym-nodes/skimmed/mixnodes/active";
/// Gateways that accept clients.
pub const GATEWAYS_URL: &str =
    "https://validator.nymtech.net/api/v2/unstable/nym-nodes/skimmed/entry-gateways";

/// How many gateways to pick at random as entry candidates.
/// If one is down we try the next without downloading the list again.
pub const ENTRY_CANDIDATES: usize = 3;

/// The official client's lower limit for mix nodes (50%).
const MIN_MIXNODE_PERFORMANCE: f32 = 0.5;
/// We are pickier about our own gateway: if it is down we can't send anything.
const MIN_ENTRY_PERFORMANCE: f32 = 0.9;

/// One stop on a packet's route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    pub address: SocketAddr,
    /// x25519: this stop's layer of the Sphinx packet is encrypted to this key.
    pub sphinx_key: [u8; 32],
}

/// A gateway we can connect to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gateway {
    pub identity: [u8; 32],
    pub node: Node,
    /// WebSocket address (IPv4, `ws://` without TLS).
    pub ws_address: SocketAddr,
}

/// The mix nodes active right now, by layer.
#[derive(Debug)]
pub struct MixLayers {
    /// The key rotation that the sphinx keys in the list belong to.
    pub rotation_id: u32,
    layers: [Vec<Node>; 3],
}

impl MixLayers {
    pub fn from_json(body: impl Read) -> Result<Self> {
        let mut layers = [const { Vec::new() }; 3];
        let rotation_id = for_each_node(body, |raw| {
            let Role::Mixnode {
                layer: layer @ 1..=3,
            } = raw.role
            else {
                return;
            };
            if raw.performance() < MIN_MIXNODE_PERFORMANCE {
                return;
            }
            if let Some(node) = raw.node() {
                layers[usize::from(layer) - 1].push(node);
            }
        })?;
        if layers.iter().any(Vec::is_empty) {
            return Err(Error::NodeList("a layer has no nodes".into()));
        }
        Ok(MixLayers {
            rotation_id,
            layers,
        })
    }

    /// Picks a random node from each layer and adds `gateway` at the end.
    pub fn random_path<R: CryptoRng>(&self, rng: &mut R, gateway: Node) -> [Node; 4] {
        // from_json rejects empty layers, so the range is never empty.
        let mut pick = |layer: usize| {
            let nodes = &self.layers[layer];
            nodes[rng.random_range(0..nodes.len())]
        };
        [pick(0), pick(1), pick(2), gateway]
    }
}

/// The two things we need from the gateway list.
#[derive(Debug)]
pub struct GatewayChoice {
    pub rotation_id: u32,
    /// The recipient's gateway: the packet's last stop.
    pub recipient: Node,
    /// Randomly chosen entry candidates for us (at most [`ENTRY_CANDIDATES`]).
    pub entries: Vec<Gateway>,
}

impl GatewayChoice {
    pub fn from_json<R: CryptoRng>(
        body: impl Read,
        recipient_gateway: &[u8; 32],
        rng: &mut R,
    ) -> Result<Self> {
        let mut recipient = None;
        let mut entries = Vec::with_capacity(ENTRY_CANDIDATES);
        let mut suitable: usize = 0;
        let rotation_id = for_each_node(body, |raw| {
            // Never enter through the recipient's gateway: it would see both ends.
            if raw.identity() == Some(*recipient_gateway) {
                recipient = raw.node();
                return;
            }
            let Some(entry) = raw.entry_point() else {
                return;
            };
            // Pick with equal probability without knowing the list's length (reservoir sampling):
            // the n-th suitable gateway replaces one of the current picks with probability 3/n.
            suitable += 1;
            if entries.len() < ENTRY_CANDIDATES {
                entries.push(entry);
            } else {
                let slot = rng.random_range(0..suitable);
                if slot < ENTRY_CANDIDATES {
                    entries[slot] = entry;
                }
            }
        })?;
        let recipient = recipient
            .ok_or_else(|| Error::NodeList("the recipient's gateway is not in the list".into()))?;
        Ok(GatewayChoice {
            rotation_id,
            recipient,
            entries,
        })
    }
}

/// Everything we need to know about the network to send messages.
#[derive(Debug)]
pub struct Topology {
    mixes: MixLayers,
    gateways: GatewayChoice,
}

impl Topology {
    /// Both lists must belong to the same key rotation. If they don't, they were downloaded
    /// while the rotation changed, and downloading both again is enough.
    pub fn new(mixes: MixLayers, gateways: GatewayChoice) -> Result<Self> {
        if mixes.rotation_id != gateways.rotation_id {
            return Err(Error::NodeList(
                "the two lists are from different key rotations, download them again".into(),
            ));
        }
        Ok(Topology { mixes, gateways })
    }

    /// Gateways to try connecting to, in order.
    pub fn entries(&self) -> &[Gateway] {
        &self.gateways.entries
    }

    /// Picks random routes for one message. Call it again for every message.
    pub fn routes<R: CryptoRng>(&self, rng: &mut R, entry: &Gateway) -> Routes {
        Routes {
            message: self.mixes.random_path(rng, self.gateways.recipient),
            ack: self.mixes.random_path(rng, entry.node),
            rotation_id: self.mixes.rotation_id,
        }
    }
}

// ---- The part of the JSON we need ----

/// One node in the API. Fields not listed here are skipped while reading.
#[derive(Deserialize)]
struct RawNode {
    ed25519_identity_pubkey: String,
    ip_addresses: Vec<IpAddr>,
    mix_port: u16,
    x25519_sphinx_pubkey: String,
    role: Role,
    entry: Option<RawEntry>,
    /// Sent as text, such as "0.98".
    performance: String,
}

#[derive(Deserialize)]
struct RawEntry {
    ws_port: u16,
}

#[derive(Deserialize)]
enum Role {
    Mixnode { layer: u8 },
    EntryGateway,
    ExitGateway,
    Standby,
    Inactive,
}

impl RawNode {
    fn performance(&self) -> f32 {
        self.performance.parse().unwrap_or(0.0)
    }

    fn identity(&self) -> Option<[u8; 32]> {
        decode_key(&self.ed25519_identity_pubkey)
    }

    fn node(&self) -> Option<Node> {
        Some(Node {
            address: SocketAddr::new(*self.ip_addresses.first()?, self.mix_port),
            sphinx_key: decode_key(&self.x25519_sphinx_pubkey)?,
        })
    }

    /// How to connect if we can enter the network through this node, otherwise `None`.
    fn entry_point(&self) -> Option<Gateway> {
        if matches!(self.role, Role::Mixnode { .. }) || self.performance() < MIN_ENTRY_PERFORMANCE {
            return None;
        }
        let ip = self.ip_addresses.iter().find(|ip| ip.is_ipv4())?;
        Some(Gateway {
            identity: self.identity()?,
            node: self.node()?,
            ws_address: SocketAddr::new(*ip, self.entry.as_ref()?.ws_port),
        })
    }
}

/// Passes the nodes in the response to `visit` one by one and returns the key rotation.
/// At most one node is in memory at a time.
fn for_each_node(body: impl Read, visit: impl FnMut(RawNode)) -> Result<u32> {
    let mut json = serde_json::Deserializer::from_reader(BufReader::with_capacity(1024, body));
    ResponseSeed(visit)
        .deserialize(&mut json)
        .map_err(|err| Error::NodeList(err.to_string()))
}

/// `{"metadata": {"rotation_id": ..}, "nodes": {"data": [..]}}`
struct ResponseSeed<F>(F);

#[derive(Deserialize)]
struct Metadata {
    rotation_id: u32,
}

impl<'de, F: FnMut(RawNode)> DeserializeSeed<'de> for ResponseSeed<F> {
    type Value = u32;

    fn deserialize<D: Deserializer<'de>>(
        self,
        json: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        json.deserialize_map(self)
    }
}

impl<'de, F: FnMut(RawNode)> Visitor<'de> for ResponseSeed<F> {
    type Value = u32;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a node list response")
    }

    fn visit_map<A: MapAccess<'de>>(
        mut self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut rotation_id = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "metadata" => rotation_id = Some(map.next_value::<Metadata>()?.rotation_id),
                "nodes" => map.next_value_seed(NodesSeed(&mut self.0))?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        rotation_id.ok_or_else(|| A::Error::missing_field("metadata"))
    }
}

/// `{"pagination": .., "data": [..]}` and the array inside it.
struct NodesSeed<'a, F>(&'a mut F);

impl<'de, F: FnMut(RawNode)> DeserializeSeed<'de> for NodesSeed<'_, F> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> std::result::Result<(), D::Error> {
        json.deserialize_any(self)
    }
}

impl<'de, F: FnMut(RawNode)> Visitor<'de> for NodesSeed<'_, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("nodes")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "data" {
                map.next_value_seed(NodesSeed(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
        while let Some(node) = seq.next_element()? {
            (self.0)(node);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn key(n: u8) -> String {
        bs58::encode([n; 32]).into_string()
    }

    /// Same shape as the real response (26 December 2026), with made-up keys.
    fn node(n: u8, ips: &str, role: &str, performance: &str) -> String {
        format!(
            r#"{{"node_id":{n},"ed25519_identity_pubkey":"{}","ip_addresses":[{ips}],
            "mix_port":1789,"x25519_sphinx_pubkey":"{}","role":{role},
            "supported_roles":{{"mixnode":false,"entry":true,"exit_nr":true,"exit_ipr":true}},
            "entry":{{"hostname":"example.xyz","ws_port":9000,"wss_port":9001}},
            "performance":"{performance}"}}"#,
            key(n),
            key(n + 100)
        )
    }

    fn list(nodes: &[String]) -> String {
        format!(
            r#"{{"metadata":{{"status":{{"fresh":{{"id":50}}}},"absolute_epoch_id":36049,
            "rotation_id":535,"refreshed_at":"2026-12-26 18:43:15.5 +00:00:00"}},
            "nodes":{{"pagination":{{"total":1,"page":0,"size":1}},"data":[{}]}}}}"#,
            nodes.join(",")
        )
    }

    fn mix(n: u8, layer: u8, performance: &str) -> String {
        node(
            n,
            &format!(r#""10.0.0.{n}""#),
            &format!(r#"{{"Mixnode":{{"layer":{layer}}}}}"#),
            performance,
        )
    }

    fn gateway(n: u8, role: &str, performance: &str) -> String {
        node(n, &format!(r#""10.0.0.{n}""#), role, performance)
    }

    fn sphinx_node(n: u8) -> Node {
        Node {
            address: format!("10.0.0.{n}:1789").parse().unwrap(),
            sphinx_key: [n + 100; 32],
        }
    }

    #[test]
    fn path_visits_layers_in_order_and_ends_at_the_gateway() {
        let json = list(&[mix(3, 3, "1"), mix(1, 1, "1"), mix(2, 2, "0.98")]);
        let layers = MixLayers::from_json(json.as_bytes()).unwrap();

        assert_eq!(layers.rotation_id, 535);
        assert_eq!(
            layers.random_path(&mut rand::rng(), sphinx_node(9)),
            [1, 2, 3, 9].map(sphinx_node)
        );
    }

    #[test]
    fn unreliable_mixnodes_are_not_used() {
        let json = list(&[
            mix(1, 1, "1"),
            mix(2, 2, "1"),
            mix(3, 3, "1"),
            mix(4, 1, "0.49"),
        ]);
        let layers = MixLayers::from_json(json.as_bytes()).unwrap();
        for _ in 0..50 {
            let path = layers.random_path(&mut rand::rng(), sphinx_node(9));
            assert_eq!(path[0], sphinx_node(1));
        }
    }

    #[test]
    fn list_with_an_empty_layer_is_an_error() {
        let json = list(&[mix(1, 1, "1"), mix(2, 2, "1")]);
        assert!(matches!(
            MixLayers::from_json(json.as_bytes()),
            Err(Error::NodeList(_))
        ));
    }

    #[test]
    fn truncated_response_is_an_error() {
        let json = list(&[mix(1, 1, "1"), mix(2, 2, "1"), mix(3, 3, "1")]);
        assert!(matches!(
            MixLayers::from_json(&json.as_bytes()[..json.len() - 30]),
            Err(Error::NodeList(_))
        ));
    }

    #[test]
    fn recipient_gateway_is_found_even_if_it_performs_badly() {
        let json = list(&[
            gateway(1, r#""Inactive""#, "1"),
            gateway(2, r#""ExitGateway""#, "0.1"),
        ]);
        let choice = GatewayChoice::from_json(json.as_bytes(), &[2; 32], &mut rand::rng()).unwrap();
        assert_eq!(choice.rotation_id, 535);
        assert_eq!(choice.recipient, sphinx_node(2));
    }

    #[test]
    fn unknown_recipient_gateway_is_an_error() {
        let json = list(&[gateway(1, r#""Inactive""#, "1")]);
        assert!(matches!(
            GatewayChoice::from_json(json.as_bytes(), &[7; 32], &mut rand::rng()),
            Err(Error::NodeList(_))
        ));
    }

    #[test]
    fn entry_candidates_exclude_unsuitable_gateways() {
        let json = list(&[
            gateway(1, r#""Inactive""#, "1"),  // the recipient's gateway
            gateway(2, r#""Standby""#, "0.5"), // unreliable
            gateway(3, r#"{"Mixnode":{"layer":1}}"#, "1"), // mixing this epoch
            node(4, r#""2a11::a""#, r#""EntryGateway""#, "1"), // no IPv4
            node(5, r#""2a11::b","10.0.0.5""#, r#""EntryGateway""#, "0.99"),
        ]);
        let choice = GatewayChoice::from_json(json.as_bytes(), &[1; 32], &mut rand::rng()).unwrap();

        assert_eq!(choice.entries.len(), 1);
        let entry = choice.entries[0];
        assert_eq!(entry.identity, [5; 32]);
        assert_eq!(entry.ws_address, "10.0.0.5:9000".parse().unwrap());
        // On the Sphinx route we use the first listed address, like the official client.
        assert_eq!(entry.node.address, "[2a11::b]:1789".parse().unwrap());
    }

    #[test]
    fn entry_candidates_are_distinct_and_every_gateway_can_be_chosen() {
        let gateways: Vec<_> = (1..=10).map(|n| gateway(n, r#""Inactive""#, "1")).collect();
        let json = list(&gateways);
        let mut seen = HashSet::new();
        for _ in 0..200 {
            let choice =
                GatewayChoice::from_json(json.as_bytes(), &[1; 32], &mut rand::rng()).unwrap();
            let ids: HashSet<_> = choice.entries.iter().map(|e| e.identity[0]).collect();
            assert_eq!(ids.len(), ENTRY_CANDIDATES);
            seen.extend(ids);
        }
        assert_eq!(seen, (2..=10).collect());
    }

    fn topology(mix_rotation: u32, gateway_rotation: u32) -> Result<Topology> {
        let with_rotation = |nodes: &[String], id: u32| {
            list(nodes).replace(r#""rotation_id":535"#, &format!(r#""rotation_id":{id}"#))
        };
        let mixes = with_rotation(
            &[mix(1, 1, "1"), mix(2, 2, "1"), mix(3, 3, "1")],
            mix_rotation,
        );
        let gateways = with_rotation(
            &[
                gateway(8, r#""Inactive""#, "1"),
                gateway(9, r#""Inactive""#, "1"),
            ],
            gateway_rotation,
        );
        Topology::new(
            MixLayers::from_json(mixes.as_bytes())?,
            GatewayChoice::from_json(gateways.as_bytes(), &[9; 32], &mut rand::rng())?,
        )
    }

    #[test]
    fn message_goes_to_the_recipient_and_the_ack_comes_back_to_our_gateway() {
        let topology = topology(535, 535).unwrap();
        let entry = topology.entries()[0];
        let routes = topology.routes(&mut rand::rng(), &entry);
        assert_eq!(routes.message, [1, 2, 3, 9].map(sphinx_node));
        assert_eq!(routes.ack, [1, 2, 3, 8].map(sphinx_node));
        assert_eq!(routes.rotation_id, 535);
    }

    #[test]
    fn lists_from_different_key_rotations_are_rejected() {
        assert!(matches!(topology(535, 536), Err(Error::NodeList(_))));
    }
}
