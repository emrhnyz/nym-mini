//! How long does the cryptography take on an ESP32, and how much memory is left?
//!
//! Does not join a network or need a Wi-Fi password. It only turns Wi-Fi on, because in real
//! use Wi-Fi takes a large part of the memory.

use ed25519_dalek::{Signer, SigningKey};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sys;
use esp_idf_svc::wifi::{ClientConfiguration, Configuration, EspWifi};
use firmware::{print_heap, print_stack};
use nym_mini::network::Node;
use nym_mini::packet::{self, Routes};
use nym_mini::ClientKeys;
use std::hint::black_box;
use std::time::{Duration, Instant};
use x25519_dalek::{x25519, PublicKey, StaticSecret};

/// Stack of the measuring thread. How much it really uses is printed too.
const STACK: usize = 40 * 1024;

fn main() {
    sys::link_patches();

    println!("\n=== nym-mini ESP32 benchmark ===");
    print_chip();
    print_heap("at startup");

    run("Wi-Fi off");

    let peripherals = Peripherals::take().unwrap();
    let events = EspSystemEventLoop::take().unwrap();
    let nvs = EspDefaultNvsPartition::take().unwrap();
    let mut wifi = EspWifi::new(peripherals.modem, events, Some(nvs)).unwrap();
    wifi.set_configuration(&Configuration::Client(ClientConfiguration::default()))
        .unwrap();
    wifi.start().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    print_heap("with Wi-Fi on (not connected)");

    run("Wi-Fi on");

    println!("=== done ===");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// Runs the measurements in their own thread, so that stack use can be seen separately.
fn run(label: &'static str) {
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || measure(label))
        .unwrap()
        .join()
        .unwrap();
}

fn measure(label: &str) {
    println!("--- {label}");
    check_x25519();

    let rng = &mut rand::rng();
    let secret = StaticSecret::random_from_rng(rng);
    let public = PublicKey::from(&StaticSecret::random_from_rng(rng));
    time("X25519 (key agreement)", 50, || {
        black_box(secret.diffie_hellman(black_box(&public)));
    });

    let identity = SigningKey::generate(rng);
    let signature = identity.sign(b"test");
    time("Ed25519 sign", 20, || {
        black_box(identity.sign(black_box(b"test")));
    });
    time("Ed25519 verify", 20, || {
        identity
            .verifying_key()
            .verify_strict(black_box(b"test"), &signature)
            .unwrap();
    });

    let keys = ClientKeys::generate(rng);
    let recipient = ClientKeys::generate(rng).address([1; 32]);
    let mut path = || {
        [1, 2, 3, 4].map(|n| Node {
            address: ([10, 0, 0, n], 1789).into(),
            sphinx_key: PublicKey::from(&StaticSecret::random_from_rng(rng)).to_bytes(),
        })
    };
    let routes = Routes {
        message: path(),
        ack: path(),
        rotation_id: 1,
    };
    let rng = &mut rand::rng();
    time("Nym packet (with SURB-ACK)", 20, || {
        let packet = packet::build(
            rng,
            &keys,
            &recipient,
            b"door opened",
            &routes,
            Duration::from_millis(15),
        )
        .unwrap();
        assert_eq!(packet.len(), 2422);
    });

    print_heap("after measuring");
    print_stack(STACK);
}

/// RFC 7748, 5.2: timing a wrong result would be pointless.
fn check_x25519() {
    let mut nine = [0; 32];
    nine[0] = 9;
    let expected = [
        0x42, 0x2c, 0x8e, 0x7a, 0x62, 0x27, 0xd7, 0xbc, 0xa1, 0x35, 0x0b, 0x3e, 0x2b, 0xb7, 0x27,
        0x9f, 0x78, 0x97, 0xb8, 0x7b, 0xb6, 0x85, 0x4b, 0x78, 0x3c, 0x60, 0xe8, 0x03, 0x11, 0xae,
        0x30, 0x79,
    ];
    assert_eq!(x25519(nine, nine), expected, "X25519 gives a wrong result");
    println!("CHECK  X25519 matches the RFC 7748 test vector");
}

fn time(name: &str, count: u32, mut work: impl FnMut()) {
    let (mut min, mut max, mut total) = (Duration::MAX, Duration::ZERO, Duration::ZERO);
    for _ in 0..count {
        let start = Instant::now();
        work();
        let elapsed = start.elapsed();
        min = min.min(elapsed);
        max = max.max(elapsed);
        total += elapsed;
        // A short break outside the measurement, so the system's other tasks get to run.
        std::thread::sleep(Duration::from_millis(10));
    }
    let ms = |d: Duration| d.as_secs_f32() * 1000.0;
    println!(
        "TIME   {name}: average {:.2} ms, min {:.2}, max {:.2} ({count} runs)",
        ms(total / count),
        ms(min),
        ms(max)
    );
}

fn print_chip() {
    let mut flash = 0;
    // SAFETY: the first call fills in the variable we pass, the second only reads.
    let megahertz = unsafe {
        sys::esp_flash_get_size(std::ptr::null_mut(), &mut flash);
        sys::esp_rom_get_cpu_ticks_per_us()
    };
    println!(
        "BOARD  CPU {megahertz} MHz, flash {} MB",
        flash / (1024 * 1024)
    );
}
