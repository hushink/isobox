use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};

/// Resolve exact hostnames to IP addresses using the host resolver.
/// Returns a sorted, de-duplicated list; any failed lookup fails the whole
/// operation so a malformed policy cannot silently weaken filtering.
pub fn resolve_domains(domains: &[String]) -> Result<Vec<IpAddr>, String> {
    let mut out = BTreeSet::new();
    for domain in domains {
        if domain.is_empty() || domain.chars().any(char::is_whitespace) {
            return Err(format!("invalid domain {domain:?}"));
        }
        let addrs = (domain.as_str(), 0u16)
            .to_socket_addrs()
            .map_err(|e| format!("resolve domain {domain:?}: {e}"))?;
        let mut found = false;
        for addr in addrs {
            found = true;
            out.insert(addr.ip());
        }
        if !found {
            return Err(format!("domain {domain:?} resolved to no addresses"));
        }
    }
    Ok(out.into_iter().collect())
}
