# Measurements

Board: ESPDuino-32 (ESP32-WROOM-32, chip revision v3.1, 240 MHz, 4 MB flash, no external RAM). ESP-IDF v5.5.5, Rust 1.100.0.0 (Xtensa). Date: 26 December 2026.

## Delivery over the live network

The board sends 20 messages back to back. The receiver is an official nym-sdk 4.0.0 client on a computer. Time runs from the board's `START` line to the message appearing at the receiver, on the computer's clock, so it includes building the packet. Tool: `tools/measure_delivery.py`.

| Run | Delivered | Average | Min | Max |
|---|---|---|---|---|
| 1 | 20/20 | 1.09 s | 0.74 s | 2.96 s |
| 2 | 20/20 | 0.97 s | 0.72 s | 2.22 s |
| 3 | 20/20 | 1.05 s | 0.71 s | 4.17 s |
| 4 | 20/20 | 1.17 s | 0.89 s | 3.50 s |

The first message of each run includes registering with the gateway (1.1 to 2.4 s). All runs used one Wi-Fi network and one recipient on the same evening.

Before the first message the board needs about 4 s to join Wi-Fi and 8 to 9 s to download the node lists. In run 1 the first Wi-Fi attempt timed out and the board connected on its own second try, 24.7 s after it started. The cause is unknown.

Losing Wi-Fi in the middle of a run has not been tested.

## Cryptography

Program: `firmware/src/bin/benchmark.rs`. Averages of 20 runs, 50 for X25519, with Wi-Fi off. Turning Wi-Fi on changed them by at most 0.5 ms.

| Build | X25519 | Ed25519 sign | Ed25519 verify | Nym packet with SURB-ACK |
|---|---|---|---|---|
| `opt-level = "s"`, flash at 80 MHz (used) | 22.57 ms | 23.10 ms | 28.23 ms | 562.24 ms |
| `opt-level = "s"`, flash at 40 MHz | 22.58 ms | 37.93 ms | 33.49 ms | 588.81 ms |
| `curve25519-dalek` at 3, flash at 40 MHz | 22.88 ms | 42.62 ms | 40.20 ms | 623.30 ms |
| all Rust dependencies at 3, flash at 40 MHz | 22.88 ms | 42.30 ms | 44.95 ms | 624.70 ms |

Optimising for speed made packets slower, most likely because the larger code no longer fits in the flash cache.

## Memory

| When | Free heap |
|---|---|
| Wi-Fi connected | 182 KB |
| Connected to the gateway | 167 KB |
| Lowest point, during HTTPS | 131 KB |

The sending thread used at most 24.8 KB of stack. Building packets alone used 19.3 KB. The `messages` program takes 1.54 MB of flash.
