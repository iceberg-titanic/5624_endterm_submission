//! Sepolia discovery seeds and regression tests for the pinned network schedule.
use reth_chainspec::{ChainSpec, SEPOLIA};
use reth_discv4::NodeRecord;
use std::sync::Arc;

// Current EF NodeOps discovery records from go-ethereum/params/bootnodes.go.
// These are discovery services, not necessarily full execution peers.
const SEPOLIA_DISCOVERY_ENRS: [&str; 3] = [
    "enr:-KG4QHn1Os72NN5Z44Ehf9CHPmN490GBphTFirfk33pFuWnkY9UNrQMfHkuCw6a-ykeRhGKrPL5ppMXiZQchgPrCDJQBgmlkgnY0gmlwhNRj2kKDaXA2kCoAHKALAA0CAAAAAAAAAF6Jc2VjcDI1NmsxoQJK_ye9jx9mela-ME_Kt5e017Ywv3hYH_5rwNhIUrtzNoN1ZHCCTriEdWRwNoJOuA",
    "enr:-KG4QCpiRltiyX7LgozCkQ8XBrcDzejBXbE7YRUQFmIEgv46SC8B4CJLcOO3O2bH-_u-B242GTzO_hQPhv3rpyvAHXMBgmlkgnY0gmlwhIHUpj2DaXA2kCYEqIAABAHQAAAAA2GdUACJc2VjcDI1NmsxoQNmVWXve5c0uvsn_agjTKQ8pR6gl9DynZyTQNruBDfJ4YN1ZHCCdsOEdWRwNoJ2ww",
    "enr:-KG4QJUWvc8qvCUr7x-qCFWee6HPLgmRUfVn-M_yqXD-sjSoAalKCV3NgUhmlqozjTJIj_nPr7J_uT8WJwbWiIx3Cv4BgmlkgnY0gmlwhJB-_BiDaXA2kCQAYYABAADQAAAAAYEgYAGJc2VjcDI1NmsxoQKOQetrA-97TELUzuGegVD1_cHKKNnjOmJ9CYdeSTor7YN1ZHCCdsOEdWRwNoJ2ww",
];

pub fn sepolia_bootnodes() -> anyhow::Result<Vec<NodeRecord>> {
    use alloy_primitives::B512;
    use anyhow::Context;
    let mut nodes = SEPOLIA.bootnodes().unwrap_or_default();
    for record in SEPOLIA_DISCOVERY_ENRS {
        let enr: enr::Enr<secp256k1::SecretKey> = record
            .parse()
            .map_err(|error| anyhow::anyhow!("Invalid bundled Sepolia ENR: {error}"))?;
        let public_key = enr.public_key().serialize_uncompressed();
        nodes.push(NodeRecord {
            address: enr.ip4().context("Sepolia seed missing IPv4")?.into(),
            udp_port: enr.udp4().context("Sepolia seed missing UDP port")?,
            tcp_port: enr.tcp4().unwrap_or(0),
            id: B512::from_slice(&public_key[1..]),
        });
    }
    Ok(nodes)
}

pub fn sepolia_spec() -> Arc<ChainSpec> {
    SEPOLIA.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_chainspec::Head;

    #[test]
    fn current_discovery_seeds_have_valid_signatures_and_udp_ports() {
        let nodes = sepolia_bootnodes().unwrap();
        assert!(nodes.len() >= 3);
        assert!(nodes.iter().all(|node| node.udp_port != 0));
        assert!(
            nodes
                .iter()
                .any(|node| node.address.to_string() == "212.99.218.66")
        );
        assert!(
            nodes
                .iter()
                .any(|node| node.address.to_string() == "129.212.166.61")
        );
    }

    #[test]
    fn sepolia_fork_ids_match_independent_crc_vectors() {
        let spec = sepolia_spec();
        // Independently calculated CRC32(genesis || merge block || fork timestamps).
        let vectors = [
            (1_741_159_776, [0xed, 0x88, 0xb5, 0xfd], 1_760_427_360),
            (1_760_427_360, [0xe2, 0xae, 0x49, 0x99], 1_761_017_184),
            (1_761_017_184, [0x56, 0x07, 0x8a, 0x1e], 1_761_607_008),
            (1_761_607_008, [0x26, 0x89, 0x56, 0xb6], 1_791_294_816),
            (1_791_294_816, [0x6c, 0x1d, 0x94, 0x23], 0),
        ];
        for (timestamp, hash, next) in vectors {
            let id = spec.fork_id(&Head {
                number: 23_290_350,
                timestamp,
                ..Default::default()
            });
            assert_eq!(id.next, next);
            assert_eq!(id.hash.0, hash);
            let before_activation = spec.fork_id(&Head {
                number: 23_290_350,
                timestamp: timestamp - 1,
                ..Default::default()
            });
            assert_eq!(before_activation.next, timestamp);
            assert_ne!(before_activation.hash, id.hash);
        }
        let before = spec.fork_id(&Head {
            number: 23_290_350,
            timestamp: 1_741_159_776,
            ..Default::default()
        });
        let after = spec.fork_id(&Head {
            number: 23_290_350,
            timestamp: 1_791_294_816,
            ..Default::default()
        });
        assert_ne!(before.hash, after.hash);
        assert_eq!(after.next, 0);
        let head = Head {
            number: 23_290_350,
            timestamp: 1_791_294_816,
            ..Default::default()
        };
        assert!(spec.fork_filter(head).validate(after).is_ok());
        assert!(SEPOLIA.fork_filter(head).validate(after).is_ok());
    }
}
