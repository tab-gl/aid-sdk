//! Device sign-in CLI example (RFC 8628).
//!
//! Prints the grouped code for the person to type at the verification URI,
//! then polls until approval. The resulting session is stored with
//! FileStorage, so later runs reuse it. See docs/DEVICE-FLOW.md.
//!
//! Run with: `cargo run -p ace-id-device-example` from the workspace root,
//! or `cargo run` inside this directory.

use ace_id::{AidClient, AidConfig, AidError, DevicePollOptions, FileStorage};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = AidConfig::new(
        "https://identity.ace-base.cc",
        "your-public-client-id",
        "http://127.0.0.1:8080/callback",
    );
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    cfg.storage = Some(Arc::new(FileStorage::new(&format!(
        "{home}/.config/myapp/ace-id.json"
    ))));
    let client = AidClient::new(cfg)?;

    if let Some(session) = client.get_session() {
        println!("Signed in as {}", session.user.email.as_deref().unwrap_or(&session.user.sub));
        return Ok(());
    }

    let device = client.request_device_authorization().await?;
    println!(
        "Type this code at {}: {}",
        device.verification_uri, device.formatted_user_code
    );
    println!("Or open: {}", device.verification_uri_complete);

    let options = DevicePollOptions {
        on_poll: Some(Arc::new(|u| println!("[{}] waiting…", u.status.as_str()))),
        ..Default::default()
    };
    match client.poll_device_token(&device, Some(&options)).await {
        Ok(session) => {
            println!(
                "Signed in as {}",
                session.user.email.as_deref().unwrap_or(&session.user.sub)
            );
            Ok(())
        }
        Err(AidError { oauth_error: Some(code), .. }) => {
            // access_denied (person said no) / expired_token (code lapsed):
            // both are typed — offer a fresh code by re-running.
            Err(format!("Device sign-in did not complete: {code}").into())
        }
        Err(err) => Err(Box::new(err)),
    }
}
