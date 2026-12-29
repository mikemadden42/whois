//! End-to-end tests against fake whois servers on localhost.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;

/// Starts a one-shot server that records the request line and replies with
/// `reply`. Returns its port and a receiver for the request.
fn serve(reply: &'static str) -> (u16, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        tx.send(request).unwrap();
        reader.get_mut().write_all(reply.as_bytes()).unwrap();
    });
    (port, rx)
}

fn whois(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_whois"))
        .args(args)
        .env_remove("WHOIS_SERVER")
        .env_remove("RA_SERVER")
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn queries_given_host_and_port() {
    let (port, req) = serve("Domain Name: EXAMPLE.COM\r\n");
    let out = whois(&["-h", "127.0.0.1", "-p", &port.to_string(), "example.com"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(req.recv().unwrap(), "example.com\r\n");
    assert_eq!(stdout(&out), "Domain Name: EXAMPLE.COM\r\n");
}

#[test]
fn follows_referrals_with_explicit_port() {
    let (port_b, req_b) = serve("final answer\n");
    let reply_a: &'static str =
        Box::leak(format!("refer: x\nwhois: localhost:{port_b}\nmore\n").into_boxed_str());
    let (port_a, req_a) = serve(reply_a);

    let out = whois(&["-R", "-h127.0.0.1", "-p", &port_a.to_string(), "q"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(req_a.recv().unwrap(), "q\r\n");
    assert_eq!(req_b.recv().unwrap(), "q\r\n");
    assert_eq!(
        stdout(&out),
        format!("{reply_a}# localhost\n\nfinal answer\n")
    );
}

#[test]
fn ignores_referrals_without_recursion() {
    let (port, _req) = serve("whois: elsewhere.invalid\n");
    let out = whois(&["-h", "127.0.0.1", "-p", &port.to_string(), "q"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stdout(&out), "whois: elsewhere.invalid\n");
}

#[test]
fn stops_at_last_update_line() {
    let (port, _req) = serve("a\n>>> Last update of WHOIS database: now <<<\nlegal spam\n");
    let out = whois(&["-h", "127.0.0.1", "-p", &port.to_string(), "q"]);
    assert_eq!(
        stdout(&out),
        "a\n>>> Last update of WHOIS database: now <<<\n\n"
    );

    let (port, _req) = serve("a\n>>> Last update of WHOIS database: now <<<\nlegal spam\n");
    let out = whois(&["-S", "-h", "127.0.0.1", "-p", &port.to_string(), "q"]);
    assert_eq!(
        stdout(&out),
        "a\n>>> Last update of WHOIS database: now <<<\nlegal spam\n"
    );
}

#[test]
fn usage_errors() {
    for args in [
        &[][..],
        &["-c", "de", "-h", "x", "q"],
        &["-x", "q"],
        &["-h"],
    ] {
        let out = whois(args);
        assert_eq!(out.status.code(), Some(64), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage: whois"));
    }
}

#[test]
fn reports_unresolvable_host() {
    let out = whois(&["-h", "nonexistent.invalid", "-p", "43", "q"]);
    assert_eq!(out.status.code(), Some(68), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("whois: nonexistent.invalid: "));
}

#[test]
fn reports_connection_failure() {
    // Grab a free port, then close it so nothing is listening.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let out = whois(&["-h", "127.0.0.1", "-p", &port.to_string(), "q"]);
    assert_eq!(out.status.code(), Some(71), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("whois: connect(): "));
}
