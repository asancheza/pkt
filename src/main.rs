mod capture;
mod flow;
mod packet;
mod store;
mod trace;
mod tui;
mod web;

use anyhow::{Context, Result, bail};
use clap::Parser;
use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Parser, Debug)]
#[command(
    version,
    about = "pkt - native Linux traffic capture, in your terminal and browser"
)]
struct Args {
    /// List available network interfaces
    #[arg(long)]
    interfaces: bool,
    /// Linux network interface, e.g. eth0, wlan0, lo
    #[arg(short, long, conflicts_with = "read")]
    interface: Option<String>,
    /// Open a classic PCAP file instead of live capture (not PCAPNG)
    #[arg(short, long)]
    read: Option<PathBuf>,
    /// Enable the terminal interface
    #[arg(long)]
    tui: bool,
    /// Enable the loopback-only web interface
    #[arg(long)]
    web: bool,
    /// Local web port; 0 selects a free port
    #[arg(long, default_value_t = 8790)]
    port: u16,
    /// Bytes retained per packet (live capture)
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u32).range(64..=65535))]
    snaplen: u32,
    /// Initial display filter; space-separated terms are ANDed, not BPF syntax
    #[arg(short, long, default_value = "")]
    filter: String,
    /// Investigate a public domain (JSON); with --web, prefill the diagnostics UI
    #[arg(long, conflicts_with_all = ["interface", "read", "tui"])]
    trace: Option<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.interfaces {
        for interface in capture::interfaces()? {
            println!("{interface}");
        }
        return Ok(());
    }
    if let Some(domain) = &args.trace {
        trace::domain(domain)?;
        if !args.web {
            capture::drop_privileges()?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let report = runtime.block_on(trace::investigate(domain))?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.request_error.is_some() {
                bail!("HTTPS investigation failed; see report");
            }
            return Ok(());
        }
    }
    let show_tui = args.tui || (!args.web && std::io::stdout().is_terminal());
    let show_web = args.web || !show_tui;
    if show_tui && (!std::io::stdout().is_terminal() || !std::io::stdin().is_terminal()) {
        bail!("--tui requires an interactive terminal. Use --web for non-interactive sessions.");
    }
    let (input, source) = if let Some(path) = &args.read {
        (
            Some(capture::Input::Pcap(capture::Pcap::open(path)?)),
            format!("PCAP: {}", path.display()),
        )
    } else if let Some(interface) = args.interface.as_deref() {
        (
            Some(capture::Input::live(interface, args.snaplen as usize)?),
            interface.to_string(),
        )
    } else if args.web {
        (None, "Diagnostics (no packet capture)".into())
    } else {
        bail!("Choose --interface, --read, --trace, or --web for diagnostics without capture");
    };
    // Open the privileged descriptor first; all parsing and UI work runs without root.
    capture::drop_privileges()?;
    let state = store::Store::shared(source);
    if input.is_none() {
        state.lock().unwrap().status = "diagnostics".into();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let mut web_task = None;
    let mut web_url = None;
    let mut web_endpoint = None;
    if show_web {
        let (url, port, task) = runtime.block_on(web::start(
            state.clone(),
            stop.clone(),
            args.port,
            args.filter.clone(),
            args.trace,
        ))?;
        eprintln!("pkt web: {url}");
        std::io::stderr().flush()?;
        web_url = Some(url);
        web_endpoint = Some(format!("127.0.0.1:{port}"));
        web_task = Some(task);
    }
    let signal_stop = stop.clone();
    let signal_state = state.clone();
    runtime.spawn(async move {
        if let Err(error) = tokio::signal::ctrl_c().await {
            signal_state.lock().unwrap().error =
                Some(format!("Cannot register Ctrl-C handler: {error}"));
        }
        signal_stop.store(true, Ordering::Relaxed);
    });
    let capture_state = state.clone();
    let capture_stop = stop.clone();
    let worker = std::thread::Builder::new()
        .name("pkt-capture".into())
        .spawn(move || {
            if let Some(input) = input
                && let Err(error) =
                    input.run(capture_state.clone(), capture_stop.clone(), web_endpoint)
            {
                let mut store = capture_state.lock().unwrap();
                store.error = Some(format!("{error:#}"));
                store.status = "error".into();
                capture_stop.store(true, Ordering::Relaxed);
            }
        })?;
    let ui_result = if show_tui {
        tui::run(state.clone(), stop.clone(), args.filter, web_url.as_deref())
    } else {
        eprintln!("Local workspace ready. Ctrl-C to exit. Display pause does not stop capture.");
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    };
    stop.store(true, Ordering::Relaxed);
    worker
        .join()
        .map_err(|_| anyhow::anyhow!("Capture worker panicked"))?;
    if let Some(task) = web_task {
        runtime.block_on(task).context("Web task panicked")??;
    }
    ui_result?;
    if let Some(error) = &state.lock().unwrap().error {
        bail!("{error}");
    }
    Ok(())
}
