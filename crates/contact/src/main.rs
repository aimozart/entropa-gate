//! `entropa-contact`: the contact-form service. Needs `CONTACT_TRUSTED_HOPS` (how many proxies in front of it append to
//! X-Forwarded-For, at least 1: 1 on Cloud Run at its run.app address, 2 behind the site's hosting proxy), `GMAIL_SA_KEY`,
//! `GMAIL_SENDER` and `CONTACT_TO`.
use entropa_contact::{serve, GmailMailer, Guard, Limits};
use std::sync::Arc;

fn main() {
    // no default: a wrong count lets a client choose its own address (too high) or makes every client one (too low)
    let hops = std::env::var("CONTACT_TRUSTED_HOPS")
        .ok()
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<usize>().ok())
        // the service always runs behind at least one proxy that appends to the header; 0 would make that proxy every client
        .filter(|n| *n >= 1);
    let Some(trusted_hops) = hops else {
        eprintln!("error: CONTACT_TRUSTED_HOPS must be set to the number of proxies in front of the service, at least 1 (1 on Cloud Run at its run.app address, 2 behind the site's hosting proxy)");
        std::process::exit(1);
    };
    let Some(mailer) = GmailMailer::from_env() else {
        eprintln!("error: GMAIL_SA_KEY, GMAIL_SENDER and CONTACT_TO must be set");
        std::process::exit(1);
    };
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8080);
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0".to_string());
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        std::process::exit(1);
    };
    let limits = Limits {
        per_ip_per_hour: 5,
        daily_cap: 50,
    };
    let result = rt.block_on(async move {
        let l = tokio::net::TcpListener::bind((bind.as_str(), port)).await?;
        serve(
            l,
            Arc::new(mailer),
            limits,
            Guard {
                trusted_hops,
                ..Guard::default()
            },
        )
        .await
    });
    if result.is_err() {
        std::process::exit(1);
    }
}
