use isobox::{
    Cidr, InboundPolicy, Mapping, MappingAccess, NetworkMode, NetworkPolicy, Policy, PolicyError,
    RegistryMapping, ResourceLimits, UiRestrictions, VirtualizationPolicy,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

#[test]
fn default_policy_values() {
    let p = Policy::default();
    assert!(p.mappings.is_empty());
    assert!(p.auto_read_only_exe_dir);
    assert_eq!(p.network.mode, NetworkMode::AllowAll);
    assert!(p.network.cidrs.is_empty());
    assert_eq!(p.limits, ResourceLimits::default());
    assert!(p.env.is_empty());
    assert_eq!(
        p.ui_restrictions,
        UiRestrictions {
            block_clipboard_read: true,
            block_clipboard_write: true,
            block_handles: true,
        }
    );
    assert!(p.validate().is_ok());
}

#[test]
fn default_policy_toml_roundtrip() {
    let text = toml::to_string(&Policy::default()).unwrap();
    let back: Policy = toml::from_str(&text).unwrap();
    assert_eq!(back, Policy::default());
}

#[test]
fn full_policy_parses_from_toml() {
    let text = r#"
auto_read_only_exe_dir = false

[[mappings]]
host_path = 'C:\Data\Input'
access = "read-only"

[[mappings]]
host_path = 'D:\Work\Out'
access = "read-write"

[network]
mode = "allow-list"
cidrs = ["10.0.0.0/8", "2001:db8::/32"]

[limits]
memory_bytes = 536870912
cpu_rate_percent = 25
max_processes = 8

[env]
FOO = "bar"

[ui_restrictions]
block_clipboard_read = false
block_clipboard_write = true
block_handles = false
"#;
    let p: Policy = toml::from_str(text).unwrap();
    assert!(!p.auto_read_only_exe_dir);
    assert_eq!(
        p.mappings,
        vec![
            Mapping {
                host_path: PathBuf::from(r"C:\Data\Input"),
                access: MappingAccess::ReadOnly,
            },
            Mapping {
                host_path: PathBuf::from(r"D:\Work\Out"),
                access: MappingAccess::ReadWrite,
            },
        ]
    );
    assert_eq!(p.network.mode, NetworkMode::AllowList);
    assert_eq!(p.network.cidrs[0].prefix(), 8);
    assert_eq!(
        p.network.cidrs[0].addr(),
        "10.0.0.0".parse::<IpAddr>().unwrap()
    );
    assert_eq!(p.network.cidrs[1].prefix(), 32);
    assert_eq!(
        p.limits,
        ResourceLimits {
            memory_bytes: Some(536_870_912),
            cpu_rate_percent: Some(25),
            max_processes: Some(8),
        }
    );
    let mut env = BTreeMap::new();
    env.insert("FOO".to_string(), "bar".to_string());
    assert_eq!(p.env, env);
    assert!(!p.ui_restrictions.block_clipboard_read);
    assert!(p.ui_restrictions.block_clipboard_write);
    assert!(!p.ui_restrictions.block_handles);
    assert!(p.validate().is_ok());
}

#[test]
fn full_policy_toml_roundtrip() {
    let p = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"C:\Data\Input"),
            access: MappingAccess::ReadOnly,
        }],
        registry_mappings: Vec::new(),
        auto_read_only_exe_dir: false,
        network: isobox::NetworkPolicy {
            mode: NetworkMode::AllowList,
            cidrs: vec!["192.168.0.0/16".parse::<Cidr>().unwrap()],
            domains: Vec::new(),
            inbound: Default::default(),
        },
        limits: ResourceLimits {
            memory_bytes: Some(1024),
            cpu_rate_percent: Some(50),
            max_processes: Some(4),
        },
        env: BTreeMap::from([("A".to_string(), "B".to_string())]),
        ui_restrictions: UiRestrictions {
            block_clipboard_read: false,
            block_clipboard_write: false,
            block_handles: true,
        },
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: isobox::WriteStrategy::Deny,
        },
    };
    let text = toml::to_string(&p).unwrap();
    let back: Policy = toml::from_str(&text).unwrap();
    assert_eq!(back, p);
}

#[test]
fn unknown_policy_field_is_rejected() {
    let text = "auto_read_only_exe_dir = true\nbogus = 1\n";
    assert!(toml::from_str::<Policy>(text).is_err());
}

#[test]
fn unknown_nested_field_is_rejected() {
    let text = "[limits]\nbogus = 1\n";
    assert!(toml::from_str::<Policy>(text).is_err());
}

#[test]
fn allow_list_requires_at_least_one_cidr() {
    let p = Policy {
        network: isobox::NetworkPolicy {
            mode: NetworkMode::AllowList,
            cidrs: vec![],
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    assert!(matches!(p.validate(), Err(PolicyError::Network(_))));
}

#[test]
fn allow_all_and_deny_all_reject_cidrs() {
    for mode in [NetworkMode::AllowAll, NetworkMode::DenyAll] {
        let p = Policy {
            network: isobox::NetworkPolicy {
                mode,
                cidrs: vec!["10.0.0.0/8".parse().unwrap()],
                domains: Vec::new(),
                inbound: Default::default(),
            },
            ..Policy::default()
        };
        assert!(matches!(p.validate(), Err(PolicyError::Network(_))));
    }
}

#[test]
fn deny_all_without_cidrs_is_valid() {
    let p = Policy {
        network: isobox::NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: vec![],
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    assert!(p.validate().is_ok());
}

#[test]
fn limits_are_validated() {
    type LimitCase = (Option<u64>, Option<u8>, Option<u32>, bool);
    let cases: &[LimitCase] = &[
        (Some(0), None, None, false),
        (Some(1), None, None, true),
        (None, Some(0), None, false),
        (None, Some(100), None, true),
        (None, Some(101), None, false),
        (None, None, Some(0), false),
        (None, None, Some(1), true),
    ];
    for &(memory_bytes, cpu_rate_percent, max_processes, ok) in cases {
        let p = Policy {
            limits: ResourceLimits {
                memory_bytes,
                cpu_rate_percent,
                max_processes,
            },
            ..Policy::default()
        };
        assert_eq!(
            p.validate().is_ok(),
            ok,
            "limits {:?}",
            (memory_bytes, cpu_rate_percent, max_processes)
        );
    }
}

#[test]
fn policy_validate_rejects_bad_mapping() {
    let p = Policy {
        mappings: vec![Mapping {
            host_path: PathBuf::from(r"relative\dir"),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    assert!(matches!(p.validate(), Err(PolicyError::Mapping(_))));
}

#[test]
fn cidr_parses_v4_and_v6() {
    let v4: Cidr = "10.0.0.0/8".parse().unwrap();
    assert_eq!(v4.addr(), "10.0.0.0".parse::<IpAddr>().unwrap());
    assert_eq!(v4.prefix(), 8);
    assert_eq!(v4.to_string(), "10.0.0.0/8");

    let v6: Cidr = "2001:db8::/32".parse().unwrap();
    assert_eq!(v6.addr(), "2001:db8::".parse::<IpAddr>().unwrap());
    assert_eq!(v6.prefix(), 32);
    assert_eq!(v6.to_string(), "2001:db8::/32");

    assert!("0.0.0.0/0".parse::<Cidr>().is_ok());
    assert!("::/0".parse::<Cidr>().is_ok());
    assert!("10.0.0.1/32".parse::<Cidr>().is_ok());
    assert!("::1/128".parse::<Cidr>().is_ok());
}

#[test]
fn cidr_rejects_malformed_input() {
    for bad in [
        "10.0.0.0",
        "10.0.0.0/33",
        "::/129",
        "10.0.0.0/x",
        "10.0.0.0/8/8",
        "10.0.0.0/-1",
        "/8",
        "abc/8",
        "10.0.0.0/",
    ] {
        assert!(bad.parse::<Cidr>().is_err(), "should reject {bad:?}");
    }
}

#[test]
fn allow_list_accepts_valid_domains_and_rejects_invalid_ones() {
    let p = Policy {
        network: isobox::NetworkPolicy {
            mode: NetworkMode::AllowList,
            cidrs: vec![],
            domains: vec!["localhost".to_string(), "api.example.com".to_string()],
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    assert!(p.validate().is_ok(), "{:?}", p.validate());

    for mode in [NetworkMode::AllowAll, NetworkMode::DenyAll] {
        let p = Policy {
            network: isobox::NetworkPolicy {
                mode,
                cidrs: vec![],
                domains: vec!["example.com".to_string()],
                inbound: Default::default(),
            },
            ..Policy::default()
        };
        assert!(matches!(p.validate(), Err(PolicyError::Network(_))));
    }

    let long_label = "a".repeat(64);
    let long_total = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62),
    ]
    .join(".");
    let bad = [
        "",
        " bad.com",
        "bad..com",
        ".example.com",
        "example.com.",
        "-bad.com",
        "bad-.com",
        "*.example.com",
        "http://x",
        "127.0.0.1",
        "exa mple.com",
        long_label.as_str(),
        long_total.as_str(),
    ];
    for domain in bad {
        let p = Policy {
            network: isobox::NetworkPolicy {
                mode: NetworkMode::AllowList,
                cidrs: vec![],
                domains: vec![domain.to_string()],
                inbound: Default::default(),
            },
            ..Policy::default()
        };
        assert!(
            matches!(p.validate(), Err(PolicyError::Network(_))),
            "should reject domain {domain:?}"
        );
    }
}

#[test]
fn domains_roundtrip_through_toml() {
    let p = Policy {
        network: isobox::NetworkPolicy {
            mode: NetworkMode::AllowList,
            cidrs: vec!["10.0.0.0/8".parse().unwrap()],
            domains: vec!["localhost".to_string(), "api.example.com".to_string()],
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    let text = toml::to_string(&p).unwrap();
    assert!(text.contains("domains"));
    let back: Policy = toml::from_str(&text).unwrap();
    assert_eq!(back, p);
}

#[test]
fn inbound_policy_defaults_validates_and_roundtrips() {
    assert_eq!(Policy::default().network.inbound, InboundPolicy::default());
    assert_eq!(InboundPolicy::default().mode, NetworkMode::AllowAll);

    let p = Policy {
        network: NetworkPolicy {
            inbound: InboundPolicy {
                mode: NetworkMode::DenyAll,
                cidrs: vec![],
            },
            ..NetworkPolicy::default()
        },
        ..Policy::default()
    };
    assert!(p.validate().is_ok());

    for mode in [NetworkMode::AllowAll, NetworkMode::DenyAll] {
        let p = Policy {
            network: NetworkPolicy {
                inbound: InboundPolicy {
                    mode,
                    cidrs: vec!["10.0.0.0/8".parse().unwrap()],
                },
                ..NetworkPolicy::default()
            },
            ..Policy::default()
        };
        assert!(matches!(p.validate(), Err(PolicyError::Network(_))));
    }
    let empty_list = Policy {
        network: NetworkPolicy {
            inbound: InboundPolicy {
                mode: NetworkMode::AllowList,
                cidrs: vec![],
            },
            ..NetworkPolicy::default()
        },
        ..Policy::default()
    };
    assert!(matches!(
        empty_list.validate(),
        Err(PolicyError::Network(_))
    ));

    let text = r#"
[network]
mode = "allow-all"

[network.inbound]
mode = "allow-list"
cidrs = ["192.168.0.0/16"]
"#;
    let p: Policy = toml::from_str(text).unwrap();
    assert_eq!(p.network.inbound.mode, NetworkMode::AllowList);
    assert_eq!(p.network.inbound.cidrs.len(), 1);
    assert!(p.validate().is_ok());
    let roundtrip: Policy = toml::from_str(&toml::to_string(&p).unwrap()).unwrap();
    assert_eq!(roundtrip, p);
}

#[test]
fn registry_mappings_validate_and_roundtrip() {
    assert!(Policy::default().registry_mappings.is_empty());

    let valid = Policy {
        registry_mappings: vec![
            RegistryMapping {
                key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
                access: MappingAccess::ReadOnly,
            },
            RegistryMapping {
                key: r"HKEY_LOCAL_MACHINE\SOFTWARE\IsBoxTest\Two".to_string(),
                access: MappingAccess::ReadWrite,
            },
            RegistryMapping {
                key: r"HKLM\SOFTWARE\My Key\.NETFramework".to_string(),
                access: MappingAccess::ReadOnly,
            },
        ],
        ..Policy::default()
    };
    assert!(valid.validate().is_ok(), "{:?}", valid.validate());

    let text = r#"
[[registry_mappings]]
key = 'HKLM\SOFTWARE\IsBoxTest\One'
access = "read-only"

[[registry_mappings]]
key = 'HKLM\SOFTWARE\IsBoxTest\Two'
access = "read-write"
"#;
    let p: Policy = toml::from_str(text).unwrap();
    assert_eq!(
        p.registry_mappings,
        vec![
            RegistryMapping {
                key: r"HKLM\SOFTWARE\IsBoxTest\One".to_string(),
                access: MappingAccess::ReadOnly,
            },
            RegistryMapping {
                key: r"HKLM\SOFTWARE\IsBoxTest\Two".to_string(),
                access: MappingAccess::ReadWrite,
            },
        ]
    );
    assert!(p.validate().is_ok());
    let roundtrip: Policy = toml::from_str(&toml::to_string(&p).unwrap()).unwrap();
    assert_eq!(roundtrip, p);

    for bad in [
        "",
        "HKLM",
        r"HKLM\",
        r"HKLM\\SOFTWARE",
        r"HKLM\SOFTWARE\",
        r"HKLM\\SOFTWARE\\A",
        r"HKCU\Software\A",
        r"HKCR\Software\A",
        "HKLM\\SOFTWARE\\bad\nkey",
        "HKLM\\SOFTWARE\\bad\0key",
        r"\HKLM\SOFTWARE\A",
        r"SOFTWARE\A",
    ] {
        let p = Policy {
            registry_mappings: vec![RegistryMapping {
                key: bad.to_string(),
                access: MappingAccess::ReadOnly,
            }],
            ..Policy::default()
        };
        assert!(
            matches!(p.validate(), Err(PolicyError::Registry(_))),
            "should reject registry key {bad:?}"
        );
    }

    let dup = Policy {
        registry_mappings: vec![
            RegistryMapping {
                key: r"HKLM\SOFTWARE\IsBoxTest\Dup".to_string(),
                access: MappingAccess::ReadOnly,
            },
            RegistryMapping {
                key: r"HKEY_LOCAL_MACHINE\software\isboxtest\dup".to_string(),
                access: MappingAccess::ReadWrite,
            },
        ],
        ..Policy::default()
    };
    assert!(matches!(dup.validate(), Err(PolicyError::Registry(_))));
}

#[test]
fn virtualization_policy_defaults_and_roundtrips() {
    assert!(!Policy::default().virtualization.files);
    assert_eq!(
        Policy::default().virtualization.strategy,
        isobox::WriteStrategy::Virtualize
    );
    assert!(!VirtualizationPolicy::default().files);

    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: isobox::WriteStrategy::Deny,
        },
        ..Policy::default()
    };
    let text = toml::to_string(&policy).unwrap();
    let back: Policy = toml::from_str(&text).unwrap();
    assert_eq!(back, policy);

    let parsed: Policy =
        toml::from_str("[virtualization]\nfiles = true\nstrategy = \"deny\"\n").unwrap();
    assert!(parsed.virtualization.files);
    assert_eq!(parsed.virtualization.strategy, isobox::WriteStrategy::Deny);
    assert!(parsed.validate().is_ok());
    let default_strategy: Policy = toml::from_str("[virtualization]\nfiles = true\n").unwrap();
    assert_eq!(
        default_strategy.virtualization.strategy,
        isobox::WriteStrategy::Virtualize
    );
    assert!(toml::from_str::<Policy>("[virtualization]\nbogus = true\n").is_err());
    assert!(toml::from_str::<Policy>("[virtualization]\nfiles = \"yes\"\n").is_err());
    assert!(toml::from_str::<Policy>("[virtualization]\nstrategy = \"bogus\"\n").is_err());
}
