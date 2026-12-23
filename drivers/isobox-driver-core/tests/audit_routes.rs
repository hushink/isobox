use isobox_driver_core::{audit, reg_virt, virt};

#[test]
fn file_routes_map_to_default_audit_results() {
    for route in [virt::Route::VirtualWrite, virt::Route::VirtualDelete] {
        assert_eq!(
            audit::file_route_audit_result(route),
            Some(audit::AUDIT_RESULT_ISOLATED),
            "{route:?}"
        );
    }
    for route in [
        virt::Route::DenyReadOnly,
        virt::Route::DenyBoxInternal,
        virt::Route::DenySystemCritical,
        virt::Route::DenyUnmapped,
        virt::Route::Invalid,
    ] {
        assert_eq!(
            audit::file_route_audit_result(route),
            Some(audit::AUDIT_RESULT_BLOCKED),
            "{route:?}"
        );
    }
    for route in [
        virt::Route::Host,
        virt::Route::Box,
        virt::Route::VirtualRead,
        virt::Route::VirtualEnum,
    ] {
        assert_eq!(audit::file_route_audit_result(route), None, "{route:?}");
    }
}

#[test]
fn registry_routes_map_to_default_audit_results() {
    for route in [
        reg_virt::RegRoute::VirtualWrite,
        reg_virt::RegRoute::VirtualDelete,
    ] {
        assert_eq!(
            audit::registry_route_audit_result(route),
            Some(audit::AUDIT_RESULT_ISOLATED),
            "{route:?}"
        );
    }
    for route in [
        reg_virt::RegRoute::DenyReadOnly,
        reg_virt::RegRoute::DenySystem,
        reg_virt::RegRoute::DenyUnmapped,
        reg_virt::RegRoute::Invalid,
    ] {
        assert_eq!(
            audit::registry_route_audit_result(route),
            Some(audit::AUDIT_RESULT_BLOCKED),
            "{route:?}"
        );
    }
    for route in [
        reg_virt::RegRoute::OwnHive,
        reg_virt::RegRoute::Host,
        reg_virt::RegRoute::VirtualRead,
        reg_virt::RegRoute::VirtualEnum,
    ] {
        assert_eq!(audit::registry_route_audit_result(route), None, "{route:?}");
    }
}
