//! Elevated helper: connects to the host pipe, executes exactly one fixed
//! command and exits.

use std::process::ExitCode;
use std::time::Duration;

use isobox::helper::{
    DnsPolicyRequest, HelperRequest, HelperResponse, InboundRulesRequest, NetworkRulesRequest,
    ProcessControlRequest, ProcessListControlRequest, ProxyPolicyRequest, VerifyProcessRequest,
};
use isobox::helper_ops;
use isobox::platform::pipe::connect;

const MAX_LINE: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PIPE_PREFIX: &str = r"\\.\pipe\isobox-";

enum Mode {
    Pipe(String),
    InstallDriver(String),
    UninstallDriver(String),
    ControlProcess(String),
    ControlProcesses(String),
    NetworkRules(String),
    InboundRules(String),
    DnsPolicy(String),
    ProxyPolicy(String),
    VerifyProcess(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match parse_args(&args) {
        Ok(Mode::Pipe(pipe_name)) => run(&pipe_name),
        Ok(Mode::InstallDriver(pipe_name)) => {
            run_driver_command(&pipe_name, helper_ops::ensure_driver)
        }
        Ok(Mode::UninstallDriver(pipe_name)) => {
            run_driver_command(&pipe_name, helper_ops::uninstall_driver)
        }
        Ok(Mode::ControlProcess(pipe_name)) => run_process_control(&pipe_name),
        Ok(Mode::ControlProcesses(pipe_name)) => run_process_list_control(&pipe_name),
        Ok(Mode::NetworkRules(pipe_name)) => run_network_rules(&pipe_name),
        Ok(Mode::InboundRules(pipe_name)) => run_inbound_rules(&pipe_name),
        Ok(Mode::DnsPolicy(pipe_name)) => run_dns_policy(&pipe_name),
        Ok(Mode::ProxyPolicy(pipe_name)) => run_proxy_policy(&pipe_name),
        Ok(Mode::VerifyProcess(pipe_name)) => run_verify_process(&pipe_name),
        Err(msg) => {
            eprintln!("isobox-helper: {msg}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("isobox-helper: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn parse_args(args: &[String]) -> Result<Mode, String> {
    match args {
        [flag, name] if flag == "--pipe" => Ok(Mode::Pipe(name.clone())),
        [flag, name, extra] if flag == "--pipe" && extra == "--install-driver" => {
            Ok(Mode::InstallDriver(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--uninstall-driver" => {
            Ok(Mode::UninstallDriver(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--control-process" => {
            Ok(Mode::ControlProcess(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--control-processes" => {
            Ok(Mode::ControlProcesses(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--network-rules" => {
            Ok(Mode::NetworkRules(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--inbound-rules" => {
            Ok(Mode::InboundRules(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--dns-policy" => {
            Ok(Mode::DnsPolicy(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--proxy-policy" => {
            Ok(Mode::ProxyPolicy(name.clone()))
        }
        [flag, name, extra] if flag == "--pipe" && extra == "--verify-process" => {
            Ok(Mode::VerifyProcess(name.clone()))
        }
        _ => Err(
            "usage: isobox-helper --pipe <\\\\.\\pipe\\isobox-...> [--install-driver|--uninstall-driver|--control-process|--control-processes|--network-rules|--inbound-rules|--dns-policy|--proxy-policy|--verify-process]"
                .to_string(),
        ),
    }
}

fn run_driver_command(pipe_name: &str, action: fn() -> Result<(), String>) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let outcome = action();
    let line = match &outcome {
        Ok(()) => "ok".to_string(),
        Err(message) => format!("err:{message}"),
    };
    conn.write_line(&format!("{line}\n"))
        .map_err(|e| format!("write response: {e}"))?;
    outcome
}

fn run_process_control(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request = ProcessControlRequest::from_line(&line)
        .map_err(|e| format!("bad process control request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response = match helper_ops::control_process(&request.box_id, request.pid, request.action) {
        Ok(()) => HelperResponse::ok(&request.nonce),
        Err(message) => HelperResponse::err(&request.nonce, message),
    };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}

fn run_process_list_control(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request = ProcessListControlRequest::from_line(&line)
        .map_err(|e| format!("bad process list control request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response =
        match helper_ops::control_processes(&request.box_id, &request.pids, request.action) {
            Ok(()) => HelperResponse::ok(&request.nonce),
            Err(message) => HelperResponse::err(&request.nonce, message),
        };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}

fn run_network_rules(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request = NetworkRulesRequest::from_line(&line)
        .map_err(|e| format!("bad network rules request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response = match helper_ops::apply_network_rules(&request.box_id, &request.rules) {
        Ok(()) => HelperResponse::ok(&request.nonce),
        Err(message) => HelperResponse::err(&request.nonce, message),
    };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}

fn run_inbound_rules(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request = InboundRulesRequest::from_line(&line)
        .map_err(|e| format!("bad inbound rules request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response = match helper_ops::apply_inbound_rules(&request.box_id, &request.rules) {
        Ok(()) => HelperResponse::ok(&request.nonce),
        Err(message) => HelperResponse::err(&request.nonce, message),
    };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}

fn run_dns_policy(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request =
        DnsPolicyRequest::from_line(&line).map_err(|e| format!("bad DNS policy request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response = match helper_ops::apply_dns_policy(&request.box_id, &request.policy) {
        Ok(()) => HelperResponse::ok(&request.nonce),
        Err(message) => HelperResponse::err(&request.nonce, message),
    };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}

fn run_proxy_policy(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request = ProxyPolicyRequest::from_line(&line)
        .map_err(|e| format!("bad proxy policy request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response = match helper_ops::apply_proxy_policy(&request.box_id, &request.policy) {
        Ok(()) => HelperResponse::ok(&request.nonce),
        Err(message) => HelperResponse::err(&request.nonce, message),
    };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}

fn run_verify_process(pipe_name: &str) -> Result<(), String> {
    let mut conn = connect(pipe_name, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let server_pid = conn.server_pid().map_err(|e| format!("server pid: {e}"))?;
    helper_ops::verify_caller(server_pid)?;

    let line = conn
        .read_line(MAX_LINE)
        .map_err(|e| format!("read request: {e}"))?;
    let request = VerifyProcessRequest::from_line(&line)
        .map_err(|e| format!("bad verify process request: {e}"))?;
    let expected_nonce = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or("");
    if request.nonce != expected_nonce {
        let response = HelperResponse::err(&request.nonce, "nonce does not match pipe name");
        let text = response
            .to_line()
            .map_err(|e| format!("encode response: {e}"))?;
        let _ = conn.write_line(&text);
        return Err("nonce mismatch".to_string());
    }

    let response = match helper_ops::verify_process_signature(request.pid) {
        Ok(signature) => HelperResponse::ok_with_signature(&request.nonce, signature),
        Err(message) => HelperResponse::err(&request.nonce, message),
    };
    let text = response
        .to_line()
        .map_err(|e| format!("encode response: {e}"))?;
    conn.write_line(&text)
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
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
