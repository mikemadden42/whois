// SPDX-License-Identifier: BSD-3-Clause
//
// Rust port of whois(1) from FreeBSD as shipped in Apple's adv_cmds.
//
// Copyright (c) 1980, 1993
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. Neither the name of the University nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.

mod net;
mod protocol;

use std::env;
use std::ffi::{CStr, OsString};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process;

use protocol::*;

// sysexits(3)
const EX_USAGE: i32 = 64;
const EX_NOHOST: i32 = 68;
const EX_SOFTWARE: i32 = 70;
const EX_OSERR: i32 = 71;

/// Prints `whois: msg` to stderr and exits, like errx(3).
fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    let _ = io::stdout().flush();
    eprintln!("whois: {msg}");
    process::exit(code);
}

/// Formats an I/O error the way err(3) does: strerror(3) text only.
fn os_err(e: &io::Error) -> String {
    match e.raw_os_error() {
        // SAFETY: strerror returns a NUL-terminated string.
        Some(n) => unsafe { CStr::from_ptr(libc::strerror(n)) }
            .to_string_lossy()
            .into_owned(),
        None => e.to_string(),
    }
}

fn usage() -> ! {
    eprintln!("usage: whois [-aAbfgiIklmPQrRS] [-c country-code | -h hostname] [-p port] name ...");
    process::exit(EX_USAGE);
}

struct Options {
    host: Option<String>,
    country: Option<String>,
    port: String,
    flags: Flags,
    names: Vec<Vec<u8>>,
}

/// Parses arguments the way BSD getopt(3) does with "aAbc:fgh:iIklmp:PQrRS":
/// options may be clustered, an option argument may be attached or the next
/// word, and option parsing stops at "--" or the first non-option.
fn parse_args(args: Vec<OsString>) -> Options {
    let mut opts = Options {
        host: None,
        country: None,
        port: DEFAULT_PORT.to_owned(),
        flags: Flags::default(),
        names: Vec::new(),
    };
    let mut args = args.into_iter().map(OsString::into_vec).peekable();

    while let Some(arg) = args.next_if(|a| a.len() > 1 && a[0] == b'-') {
        if arg == b"--" {
            break;
        }
        let mut i = 1;
        while i < arg.len() {
            let ch = arg[i];
            i += 1;
            let host = |h: &str| Some(h.to_owned());
            match ch {
                b'c' | b'h' | b'p' => {
                    let value = if i < arg.len() {
                        arg[i..].to_vec()
                    } else if let Some(next) = args.next() {
                        next
                    } else {
                        eprintln!("whois: option requires an argument -- {}", ch as char);
                        usage();
                    };
                    i = arg.len();
                    let value = String::from_utf8_lossy(&value).into_owned();
                    match ch {
                        b'c' => opts.country = Some(value),
                        b'h' => opts.host = Some(value),
                        _ => opts.port = value,
                    }
                }
                b'a' => opts.host = host(ANICHOST),
                b'A' => opts.host = host(PNICHOST),
                b'b' => opts.host = host(ABUSEHOST),
                b'f' => opts.host = host(FNICHOST),
                b'g' => opts.host = host(GNICHOST),
                b'i' => opts.host = host(INICHOST),
                b'I' => opts.host = host(IANAHOST),
                b'k' => opts.host = host(KNICHOST),
                b'l' => opts.host = host(LNICHOST),
                b'm' => opts.host = host(MNICHOST),
                b'P' => opts.host = host(PDBHOST),
                b'r' => opts.host = host(RNICHOST),
                b'Q' => opts.flags.quick = true,
                b'R' => opts.flags.recurse = true,
                b'S' => opts.flags.spam_me = true,
                _ => {
                    eprintln!(
                        "whois: illegal option -- {}",
                        String::from_utf8_lossy(&[ch])
                    );
                    usage();
                }
            }
        }
    }
    opts.names = args.collect();
    opts
}

/// Queries `hostname` for `query`, printing the response, and follows
/// referrals if asked to.
fn whois(query: &[u8], hostname: &str, port: &str, opts: &Options, rirs: &mut RirTracker) {
    let mut hostname = hostname.to_owned();
    let mut port = port.to_owned();
    let mut out = io::stdout().lock();

    loop {
        let info = net::resolve(&hostname, &port)
            .unwrap_or_else(|e| die(EX_NOHOST, format!("{hostname}: {e}")));
        let mut stream = net::connect_to_any_host(&info.addrs)
            .unwrap_or_else(|e| die(EX_OSERR, format!("connect(): {}", os_err(&e))));

        let request = format_query(query, &hostname, info.canonname.as_deref(), opts.flags);
        if let Err(e) = stream.write_all(&request) {
            die(EX_OSERR, format!("write: {}", os_err(&e)));
        }

        let mut filter = ResponseFilter::new(&hostname, opts.flags, &opts.port);
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => die(EX_OSERR, format!("read: {}", os_err(&e))),
            }
            match filter.line(&line) {
                Action::Print => write_out(&mut out, &line),
                Action::Skip => continue,
                Action::Stop => break,
                Action::PrintThenStop => {
                    write_out(&mut out, &line);
                    write_out(&mut out, b"\n");
                    break;
                }
            }
        }

        match rirs.next(&hostname, filter.referral, &opts.port) {
            Some(next) => {
                write_out(&mut out, format!("# {}\n\n", next.host).as_bytes());
                hostname = next.host;
                port = next.port;
            }
            None => break,
        }
    }
}

fn write_out(out: &mut impl Write, bytes: &[u8]) {
    if out.write_all(bytes).is_err() {
        process::exit(1);
    }
}

fn main() {
    // Die quietly on a closed pipe (e.g. `whois x | head`), as C programs do.
    // SAFETY: restoring the default disposition of SIGPIPE is always sound.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };

    let mut opts = parse_args(env::args_os().skip(1).collect());
    if opts.names.is_empty() || (opts.country.is_some() && opts.host.is_some()) {
        usage();
    }

    // If no host or country is specified, rely on referrals from IANA.
    if opts.host.is_none() && opts.country.is_none() {
        opts.host = ["WHOIS_SERVER", "RA_SERVER"]
            .iter()
            .find_map(env::var_os)
            .map(|h| String::from_utf8_lossy(h.as_bytes()).into_owned());
        if opts.host.is_none() && !opts.flags.quick {
            opts.flags.recurse = true;
        }
    }

    for name in &opts.names {
        let mut rirs = RirTracker::default();
        let host = match (&opts.country, &opts.host) {
            (Some(country), _) => format!("{country}{QNICHOST_TAIL}"),
            (None, Some(host)) => host.clone(),
            (None, None) => choose_server(name)
                .unwrap_or_else(|| die(EX_SOFTWARE, "no default whois server"))
                .to_owned(),
        };
        whois(name, &host, &opts.port, &opts, &mut rirs);
    }
    let _ = io::stdout().flush();
}
