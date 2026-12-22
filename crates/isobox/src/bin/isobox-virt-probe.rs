//! Sandbox-side probe for the file-virtualization os-test. Built as a GUI
//! subsystem binary so it can be launched via `CreateProcessWithLogonW` in
//! headless test sessions without a console.
#![windows_subsystem = "windows"]

use std::fs;
use std::io::{Read, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}

fn run(args: &[String]) -> std::io::Result<()> {
    match args {
        [mode, target, value] if mode == "write" => {
            let mut file = fs::File::create(target)?;
            file.write_all(value.as_bytes())?;
            file.sync_all()
        }
        [mode, target, out] if mode == "read-to" => {
            let mut data = Vec::new();
            fs::File::open(target)?.read_to_end(&mut data)?;
            fs::write(out, data)
        }
        [mode, target, out] if mode == "delete-probe" => {
            let deleted = fs::remove_file(target).is_ok();
            let exists = fs::metadata(target).is_ok();
            let result = if deleted && !exists { "GONE" } else { "STILL" };
            fs::write(out, result)
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: write <path> <text> | read-to <path> <out> | delete-probe <path> <out>",
        )),
    }
}
