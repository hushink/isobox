use isobox::driver::DriverError;
use isobox::helper_ops::classify_icmp_driver_result;
use isobox::netplan::{IcmpCidr, IcmpPlan};

#[test]
fn icmp_driver_ok_and_allow_all_unavailable_are_clean() {
    assert_eq!(
        classify_icmp_driver_result(&IcmpPlan::DenyAll, Ok(())).unwrap(),
        None
    );
    assert_eq!(
        classify_icmp_driver_result(
            &IcmpPlan::AllowAll,
            Err(DriverError::Unavailable("no device".to_string()))
        )
        .unwrap(),
        None
    );
}

#[test]
fn icmp_driver_unavailable_reports_degradation_for_restrictive_policies() {
    let unavailable = || Err(DriverError::Unavailable("no device".to_string()));
    for plan in [
        IcmpPlan::DenyAll,
        IcmpPlan::AllowList(vec![IcmpCidr {
            addr: [8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefix: 32,
            is_v6: false,
        }]),
    ] {
        let warning = classify_icmp_driver_result(&plan, unavailable())
            .unwrap()
            .expect("restrictive ICMP policy must report degradation");
        assert!(warning.contains("ICMP"), "{warning}");
        assert!(warning.contains("not enforced"), "{warning}");
        assert!(warning.contains("no device"), "{warning}");
        assert!(warning.contains("TCP/UDP"), "{warning}");
    }
}

#[test]
fn icmp_driver_rejection_is_an_error() {
    let err = classify_icmp_driver_result(
        &IcmpPlan::DenyAll,
        Err(DriverError::Rejected("bad request".to_string())),
    )
    .unwrap_err();
    assert!(err.contains("bad request"), "{err}");
    let err = classify_icmp_driver_result(
        &IcmpPlan::AllowAll,
        Err(DriverError::Rejected("bad request".to_string())),
    )
    .unwrap_err();
    assert!(err.contains("bad request"), "{err}");
}
