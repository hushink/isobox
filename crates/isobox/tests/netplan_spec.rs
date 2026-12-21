use isobox::netplan::{RemoteAddr, plan_network_filters};
use isobox::{NetworkMode, NetworkPolicy};

fn policy(mode: NetworkMode, cidrs: &[&str]) -> NetworkPolicy {
    NetworkPolicy {
        mode,
        cidrs: cidrs.iter().map(|s| s.parse().unwrap()).collect(),
    }
}

#[test]
fn allow_all_produces_no_rules() {
    assert!(plan_network_filters(&policy(NetworkMode::AllowAll, &[])).is_empty());
}

#[test]
fn deny_all_blocks_both_families_without_remote_filter() {
    let rules = plan_network_filters(&policy(NetworkMode::DenyAll, &[]));
    assert_eq!(rules.len(), 2);
    assert!(!rules[0].ipv6 && !rules[0].permit && rules[0].remote.is_none());
    assert!(rules[1].ipv6 && !rules[1].permit && rules[1].remote.is_none());
    assert!(rules[0].weight < 10 && rules[1].weight < 10);
}

#[test]
fn allow_list_adds_block_base_and_permit_rules_per_cidr() {
    let rules = plan_network_filters(&policy(
        NetworkMode::AllowList,
        &["10.0.0.0/8", "2001:db8::/32"],
    ));
    assert_eq!(rules.len(), 4);
    assert!(!rules[0].ipv6 && !rules[0].permit && rules[0].remote.is_none());
    assert!(rules[1].ipv6 && !rules[1].permit && rules[1].remote.is_none());

    assert!(!rules[2].ipv6 && rules[2].permit && rules[2].weight > rules[0].weight);
    assert_eq!(
        rules[2].remote,
        Some(RemoteAddr::V4 {
            addr: u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0)),
            mask: u32::from(std::net::Ipv4Addr::new(255, 0, 0, 0)),
        })
    );

    assert!(rules[3].ipv6 && rules[3].permit && rules[3].weight > rules[1].weight);
    let mut expected = [0u8; 16];
    expected[0] = 0x20;
    expected[1] = 0x01;
    expected[2] = 0x0d;
    expected[3] = 0xb8;
    assert_eq!(
        rules[3].remote,
        Some(RemoteAddr::V6 {
            addr: expected,
            prefix: 32,
        })
    );
}

#[test]
fn cidr_host_bits_are_masked() {
    let rules = plan_network_filters(&policy(
        NetworkMode::AllowList,
        &[
            "10.1.2.3/8",
            "192.168.1.1/0",
            "2001:db8:abcd::1/32",
            "::1/128",
            "::/0",
        ],
    ));
    let permits: Vec<_> = rules.iter().skip(2).collect();
    assert_eq!(
        permits[0].remote,
        Some(RemoteAddr::V4 {
            addr: u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0)),
            mask: u32::from(std::net::Ipv4Addr::new(255, 0, 0, 0)),
        })
    );
    assert_eq!(permits[1].remote, Some(RemoteAddr::V4 { addr: 0, mask: 0 }));
    let mut expected = [0u8; 16];
    expected[0] = 0x20;
    expected[1] = 0x01;
    expected[2] = 0x0d;
    expected[3] = 0xb8;
    assert_eq!(
        permits[2].remote,
        Some(RemoteAddr::V6 {
            addr: expected,
            prefix: 32
        })
    );
    let mut loopback = [0u8; 16];
    loopback[15] = 1;
    assert_eq!(
        permits[3].remote,
        Some(RemoteAddr::V6 {
            addr: loopback,
            prefix: 128
        })
    );
    assert_eq!(
        permits[4].remote,
        Some(RemoteAddr::V6 {
            addr: [0u8; 16],
            prefix: 0
        })
    );
}
