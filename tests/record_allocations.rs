//! Steady-state allocations, excluding handshake and caller-owned packet storage.

#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]
#![forbid(unsafe_code)]

use std::alloc::System;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::crypto::CryptoProvider;
use dimpl::{Config, Dtls, DtlsCertificate, Output};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc as CountingAlloc};

#[path = "ossl/mod.rs"]
mod ossl;

#[global_allocator]
static ALLOCATOR: &CountingAlloc<System> = &INSTRUMENTED_SYSTEM;

fn transfer(sender: &mut Dtls, receiver: &mut Dtls, expected: Option<&[u8]>) -> (usize, usize) {
    let mut wire = [0; 2048];
    let mut plain = [0; 2048];
    let mut received = 0;
    let mut connected = 0;
    loop {
        match sender.poll_output(&mut wire) {
            Output::Packet(packet) => {
                receiver.handle_packet(packet).expect("receive packet");
                loop {
                    match receiver.poll_output(&mut plain) {
                        Output::ApplicationData(data) => {
                            assert_eq!(Some(data), expected);
                            received += 1;
                        }
                        Output::Packet(packet) => {
                            sender.handle_packet(packet).expect("receive response");
                        }
                        Output::BufferTooSmall { needed } => panic!("need {needed} bytes"),
                        Output::Connected => connected += 1,
                        Output::Timeout(_) => break,
                        _ => {}
                    }
                }
            }
            Output::BufferTooSmall { needed } => panic!("need {needed} bytes"),
            Output::Connected => connected += 1,
            Output::Timeout(_) => break,
            _ => {}
        }
    }
    (received, connected)
}

fn connected_pair(provider: CryptoProvider, dtls13: bool) -> (Dtls, Dtls) {
    let config = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .dangerously_set_rng_seed(42)
            .build()
            .expect("config"),
    );
    let cert = ossl::OsslDtlsCert::new(Default::default());
    let cert = DtlsCertificate {
        certificate: cert.x509.to_der().expect("certificate"),
        private_key: cert.pkey.private_key_to_pkcs8().expect("private key"),
    };
    let mut now = Instant::now();
    let new = if dtls13 { Dtls::new_13 } else { Dtls::new_12 };
    let mut client = new(config.clone(), cert.clone(), now);
    let mut server = new(config, cert, now);
    client.set_active(true);
    server.set_active(false);
    let mut connected = 0;
    for _ in 0..100 {
        server.handle_timeout(now).expect("server timeout");
        connected += transfer(&mut server, &mut client, None).1;
        client.handle_timeout(now).expect("client timeout");
        connected += transfer(&mut client, &mut server, None).1;
        if connected == 2 {
            return (client, server);
        }
        now += Duration::from_millis(10);
    }
    panic!("handshake did not complete");
}

fn exchange(client: &mut Dtls, server: &mut Dtls, payload: &[u8], batch: usize) {
    for _ in 0..batch {
        assert_eq!(
            client.send_application_data(payload).expect("send"),
            payload.len()
        );
    }
    assert_eq!(transfer(client, server, Some(payload)).0, batch);
    for _ in 0..batch {
        assert_eq!(
            server.send_application_data(payload).expect("send"),
            payload.len()
        );
    }
    assert_eq!(transfer(server, client, Some(payload)).0, batch);
}

// Keep all measurements in one test: the global allocator counts the entire binary.
#[test]
fn steady_state_record_allocations() {
    let providers = [
        #[cfg(feature = "aws-lc-rs")]
        ("aws-lc-rs", dimpl::crypto::aws_lc_rs::default_provider()),
        #[cfg(feature = "rust-crypto")]
        (
            "rust-crypto",
            dimpl::crypto::rust_crypto::default_provider(),
        ),
    ];
    let mut allocations = 0;
    let mut reallocations = 0;
    for (name, provider) in providers {
        for dtls13 in [false, true] {
            let (mut client, mut server) = connected_pair(provider.clone(), dtls13);
            for batch in [1, 4] {
                for size in [1200, 200] {
                    let payload = [0xA5; 1200];
                    let payload = &payload[..size];
                    for _ in 0..32 {
                        exchange(&mut client, &mut server, payload, batch);
                    }
                    let region = Region::new(ALLOCATOR);
                    let start = Instant::now();
                    for _ in 0..512 / batch {
                        exchange(&mut client, &mut server, payload, batch);
                    }
                    let elapsed = start.elapsed();
                    let stats = region.change();
                    eprintln!(
                        "{name} DTLS 1.{} {size} B batch={batch}: {:.2} allocs/rec, {:.1} B/rec, {:.1} MB/s",
                        if dtls13 { 3 } else { 2 },
                        (stats.allocations + stats.reallocations) as f64 / 1024.0,
                        (stats.bytes_allocated + stats.bytes_reallocated.max(0) as usize) as f64
                            / 1024.0,
                        size as f64 * 1024.0 / elapsed.as_secs_f64() / 1e6,
                    );
                    allocations += stats.allocations;
                    reallocations += stats.reallocations;
                }
            }
        }
    }
    assert_eq!(allocations, 0);
    assert_eq!(reallocations, 0);
}
