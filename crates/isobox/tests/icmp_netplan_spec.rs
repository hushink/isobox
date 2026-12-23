use isobox::netplan::{IcmpCidr, IcmpPlan, plan_icmp_policy};
use isobox::policy::{NetworkMode, NetworkPolicy};
use std::net::IpAddr;

fn policy(mode: NetworkMode, cidrs: &[&str]) -> NetworkPolicy {
    NetworkPolicy {
        mode,
        cidrs: cidrs.iter().map(|c| c.parse().unwrap()).collect(),
        domains: Vec::new(),
        inbound: Default::default(),
    }
}

#[test]
fn icmp_plan_mirrors_mode_and_cidrs() {
    assert_eq!(
        plan_icmp_policy(&policy(NetworkMode::AllowAll, &[]), &[]),
        IcmpPlan::AllowAll
    );
    assert_eq!(
        plan_icmp_policy(&policy(NetworkMode::DenyAll, &[]), &[]),
        IcmpPlan::DenyAll
    );

    let resolved: Vec<IpAddr> = vec![
        "8.8.8.8".parse().unwrap(),
        "2001:4860::8888".parse().unwrap(),
    ];
    let plan = plan_icmp_policy(
        &policy(NetworkMode::AllowList, &["10.0.0.0/8", "2001:db8::/32"]),
        &resolved,
    );
    let IcmpPlan::AllowList(cidrs) = plan else {
        panic!("expected allow-list plan");
    };
    assert_eq!(cidrs.len(), 4);

    let mut v4 = [0u8; 16];
    v4[..4].copy_from_slice(&[10, 0, 0, 0]);
    assert_eq!(
        cidrs[0],
        IcmpCidr {
            addr: v4,
            prefix: 8,
            is_v6: false
        }
    );

    let mut v6 = [0u8; 16];
    v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    assert_eq!(
        cidrs[1],
        IcmpCidr {
            addr: v6,
            prefix: 32,
            is_v6: true
        }
    );

    let mut dns4 = [0u8; 16];
    dns4[..4].copy_from_slice(&[8, 8, 8, 8]);
    assert_eq!(
        cidrs[2],
        IcmpCidr {
            addr: dns4,
            prefix: 32,
            is_v6: false
        }
    );
    assert!(cidrs[3].is_v6);
    assert_eq!(cidrs[3].prefix, 128);
    assert_eq!(&cidrs[3].addr[..2], &[0x20, 0x01]);

    let empty = plan_icmp_policy(&policy(NetworkMode::AllowList, &[]), &[]);
    assert_eq!(empty, IcmpPlan::AllowList(Vec::new()));
}
