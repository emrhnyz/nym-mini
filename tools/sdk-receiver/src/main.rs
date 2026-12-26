//! Reference client built on the official nym-sdk.
//!
//!   cargo run --release              sends one message to itself and waits for it
//!   cargo run --release -- listen    stays open and prints every message it receives
//!
//! Set the RUST_LOG=info environment variable for detailed logs.

use std::error::Error;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nym_sdk::mixnet::{MixnetClient, MixnetClientBuilder, MixnetMessageSender, StoragePaths};
use tracing_subscriber::EnvFilter;

/// If the message is not back by then, the attempt has failed.
const WAIT_LIMIT: Duration = Duration::from_secs(120);

/// Folder with the private keys (listed in .gitignore).
const IDENTITY_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/identity");

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let mode = std::env::args().nth(1).unwrap_or_else(|| "self".into());
    if !matches!(mode.as_str(), "self" | "listen") {
        return Err(format!("unknown mode: '{mode}' (self | listen)").into());
    }

    let mut client = connect().await?;
    let result = match mode.as_str() {
        "listen" => listen(&mut client).await,
        _ => send_to_self(&mut client).await,
    };

    // Close the connection properly even after an error, so that state is saved to disk.
    println!("Closing the connection...");
    client.disconnect().await;
    result
}

/// Loads the saved identity (creates it the first time) and connects to an entry gateway.
async fn connect() -> Result<MixnetClient> {
    println!("Connecting to the Nym network...");
    let start = Instant::now();

    let paths = StoragePaths::new_from_dir(Path::new(IDENTITY_DIR))?;
    let client = MixnetClientBuilder::new_with_default_storage(paths)
        .await?
        .build()?
        .connect_to_mixnet()
        .await?;

    println!("Connected ({:.1} s).", start.elapsed().as_secs_f32());
    println!("Our Nym address:\n  {}\n", client.nym_address());
    Ok(client)
}

/// Sends a message to our own address and waits for it to come back from the network.
async fn send_to_self(client: &mut MixnetClient) -> Result<()> {
    // The time in the text keeps this message apart from one left over from an earlier run.
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let text = format!("Hello Nym! [{time}]");
    let address = *client.nym_address();

    println!("Sending    : {text}");
    let start = Instant::now();
    client.send_plain_message(address, &text).await?;

    let wait = async {
        while let Some(messages) = client.wait_for_messages().await {
            if messages.iter().any(|m| m.message == text.as_bytes()) {
                return Ok(());
            }
        }
        Err("the connection closed before the message arrived")
    };
    tokio::time::timeout(WAIT_LIMIT, wait)
        .await
        .map_err(|_| format!("no message after {} seconds", WAIT_LIMIT.as_secs()))??;

    println!("Came back  : {text}");
    println!("Round trip : {:.2} s\n", start.elapsed().as_secs_f32());
    Ok(())
}

/// Prints incoming messages until Ctrl+C.
async fn listen(client: &mut MixnetClient) -> Result<()> {
    println!("Listening, press Ctrl+C to quit.");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            received = client.wait_for_messages() => {
                let messages = received.ok_or("the connection closed")?;
                for m in messages.iter().filter(|m| !m.message.is_empty()) {
                    println!("Received ({} bytes): {}", m.message.len(), String::from_utf8_lossy(&m.message));
                }
            }
        }
    }
}
