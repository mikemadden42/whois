# whois

A Rust port of `whois(1)` from FreeBSD, as shipped in Apple's `adv_cmds`
(FreeBSD import of 2020-07-09).

It behaves like the original: it starts at the IANA whois server and follows
referrals, has the same per-registry quirks (DENIC, DK Hostmaster, ARIN, Verisign,
Nominet), handles RIR loop avoidance, and has the same options, environment
variables (`WHOIS_SERVER`, `RA_SERVER`) and exit codes.

## Build

```sh
cargo build --release
./target/release/whois example.com
man ./whois.1
```

## Usage

```
whois [-aAbfgiIklmPQrRS] [-c country-code | -h hostname] [-p port] [--] name ...
```

See [`whois.1`](whois.1) for full documentation.

## Layout

- `src/protocol.rs`: server selection, query formatting, response filtering,
  referral parsing, and RIR loop avoidance. Pure functions, unit tested.
- `src/net.rs`: `getaddrinfo(3)` resolution (service names such as
  `nicname`, plus the canonical name) and staggered connection attempts across
  all resolved addresses.
- `src/main.rs`: getopt-compatible argument parsing and the query loop.
- `tests/cli.rs`: end-to-end tests against fake whois servers on localhost.

## License

New code is MIT (see `LICENSE`). The port is derived from BSD-licensed code
(Copyright (c) 1980, 1993 The Regents of the University of California); that
notice is kept in `src/main.rs` and `whois.1`.
