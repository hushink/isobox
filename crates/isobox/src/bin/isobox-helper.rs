//! Elevated helper: connects to the host pipe, executes exactly one fixed
//! command and exits.

use std::process::ExitCode;
use std::time::Duration;

use isobox::helper::{HelperRequest, HelperResponse};
use isobox::helper_ops;
use isobox::platform::pipe::connect;

const MAX_LINE: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PIPE_PREFIX: &str = r"\\.\pipe\isobox-";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pipe_name = match parse_pipe_arg(&args) {
        Ok(name) => name,
        Err(msg) => {
            eprintln!("isobox-helper: {msg}");
            return ExitCode::from(2);
        }
    };
    match run(&pipe_name) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("isobox-helper: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn parse_pipe_arg(args: &[String]) -> Result<String, String> {
    match args {
        [flag, name] if flag == "--pipe" => Ok(name.clone()),
        _ => Err("usage: isobox-helper --pipe <\\\\.\\pipe\\isobox-...>".to_string()),
    }
}

fn run(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request = HelperRequest::from_line(&line).map_err(|e| format!("bad request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response = match helper_ops::execute_with_warning(&request.command) {
        Ok(None) => HelperResponse::ok(&request.nonce),
        Ok(Some(warning)) => HelperResponse::ok_with_warning(&request.nonce, warning),
        Err(message) => HelperResponse::err(&request.nonce, message),
    };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}
