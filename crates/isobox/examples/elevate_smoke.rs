//! Manual smoke check for interactive UAC elevation.
//!
//! Copy `isobox-helper.exe` into an administrator-only directory (e.g.
//! `C:\Program Files\isobox-smoke\isobox-helper.exe`), then from a normal
//! (non-elevated) terminal run:
//!
//! ```powershell
//! $env:ISOBOX_HELPER = 'C:\Program Files\isobox-smoke\isobox-helper.exe'
//! cargo run -p isobox --example elevate_smoke
//! ```
//!
//! One UAC prompt should appear; after accepting, the elevated helper connects
//! back over the pipe and this prints `elevated helper round-trip OK`.

use isobox::elevated_helper::{ElevatedHelper, LaunchMode};
use isobox::helper::{HelperClient, HelperCommand};
use isobox::{BoxId, NetworkPolicy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host_exe = std::env::current_exe()?;
    let helper = ElevatedHelper::from_host_exe(&host_exe, LaunchMode::Elevate)?;
    println!("helper: {}", helper.helper_path().display());
    let box_id = BoxId::parse("ibx_000000000000")?;
    helper.execute(HelperCommand::ApplyNetworkPolicy {
        box_id,
        policy: NetworkPolicy::default(),
    })?;
    println!("elevated helper round-trip OK");
    Ok(())
}
