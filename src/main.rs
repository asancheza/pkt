mod archive;
mod capture;
mod capture_file;
mod flow;
mod packet;
mod pcap;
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
        Arc, Mutex,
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
    /// Open a classic PCAP or PCAPNG file instead of live capture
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
    /// Investigate an HTTPS URL or domain (JSON); with --web, prefill without probing
    #[arg(long, conflicts_with_all = ["interface", "read", "tui"])]
    trace: Option<String>,
    /// HTTPS request method; GET reads only a bounded response body
    #[arg(long, default_value = "HEAD", value_parser = ["HEAD", "GET"])]
    method: String,
    /// Maximum redirects to follow, revalidating and pinning every destination
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=5))]
    redirects: u8,
    /// Maximum response body bytes for GET
    #[arg(long, default_value_t = 65536, value_parser = clap::value_parser!(u32).range(1..=65536))]
    body_limit: u32,
    /// Explicit private CIDR grant, repeatable; immutable after startup
    #[arg(long = "allow-private", action = clap::ArgAction::Append)]
    allow_private: Vec<String>,
    /// Opt-in owner-only report archive directory; never settable by the browser
    #[arg(long)]
    archive_dir: Option<PathBuf>,
    /// Opt in to bounded recording of sensitive raw packet bytes in this directory
    #[arg(long, requires = "interface", conflicts_with = "read")]
    record_dir: Option<PathBuf>,
    /// Maximum bytes per recording file
    #[arg(long, default_value_t = 16777216, value_parser = clap::value_parser!(u64).range(65536..=268435456))]
    record_bytes: u64,
    /// Maximum recording files retained from this process's recording session
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=64))]
    record_files: u16,
    /// Maximum validated destination addresses attempted per redirect leg
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=8))]
    address_limit: u8,
    /// Total investigation deadline, including route probes
    #[arg(long, default_value_t = 25000, value_parser = clap::value_parser!(u64).range(100..=30000))]
    timeout_ms: u64,
    /// Per-address HTTPS connection deadline
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(100..=5000))]
    attempt_timeout_ms: u64,
}

fn open_archive(directory: Option<PathBuf>) -> Result<Option<Arc<Mutex<archive::Archive>>>> {
    directory
        .map(|directory| {
            archive::Archive::open(archive::ArchiveConfig {
                enabled: true,
                directory,
                max_reports: 100,
                max_report_bytes: 2 * 1024 * 1024,
                max_total_bytes: 64 * 1024 * 1024,
            })
            .map(|archive| Arc::new(Mutex::new(archive)))
        })
        .transpose()
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.record_dir.is_some() && args.record_bytes < u64::from(args.snaplen) + 40 {
        bail!("Recording file limit must fit snaplen plus the 40-byte PCAP headers");
    }
    let request_options = trace::RequestOptions {
        method: if args.method == "GET" {
            trace::RequestMethod::Get
        } else {
            trace::RequestMethod::Head
        },
        max_redirects: usize::from(args.redirects),
        max_body_bytes: args.body_limit as usize,
        max_addresses: usize::from(args.address_limit),
        total_timeout_ms: args.timeout_ms,
        attempt_timeout_ms: args.attempt_timeout_ms,
        ..Default::default()
    };
    let policy = Arc::new(trace::InvestigationPolicy::from_cidrs(&args.allow_private)?);
    if args.interfaces {
        for interface in capture::interfaces()? {
            println!("{interface}");
        }
        return Ok(());
    }
    if let Some(domain) = &args.trace {
        let request = trace::InvestigationRequest::new(domain, request_options.clone())?;
        if !args.web {
            capture::drop_privileges()?;
            let archive = open_archive(args.archive_dir.clone())?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let result = runtime.block_on(trace::investigate_request(&request, &policy));
            // OS resolver workers cannot be cancelled by Tokio's request deadline.
            runtime.shutdown_timeout(Duration::from_secs(1));
            let report = result?;
            if let Some(archive) = archive {
                archive
                    .lock()
                    .unwrap()
                    .save(&report.investigation_id, &serde_json::to_value(&report)?)?;
            }
            let exported =
                archive::validate_report(&serde_json::to_value(&report)?, 2 * 1024 * 1024)?;
            println!("{}", serde_json::to_string_pretty(&exported)?);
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
    let (mut input, source) = if let Some(interface) = args.interface.as_deref() {
        (
            Some(capture::Input::live(interface, args.snaplen as usize)?),
            interface.to_string(),
        )
    } else if let Some(path) = &args.read {
        (None, format!("PCAP: {}", path.display()))
    } else if args.web {
        (None, "Diagnostics (no packet capture)".into())
    } else {
        bail!("Choose --interface, --read, --trace, or --web for diagnostics without capture");
    };
    // Open the privileged descriptor first; all parsing and UI work runs without root.
    capture::drop_privileges()?;
    if let Some(path) = &args.read {
        input = Some(capture::Input::File(capture_file::CaptureFile::open(path)?));
    }
    let recorder = args
        .record_dir
        .map(|directory| {
            pcap::Recorder::open(pcap::RecordingConfig {
                enabled: true,
                acknowledge_sensitive_raw_packets: true,
                directory,
                max_files: usize::from(args.record_files),
                max_file_bytes: args.record_bytes,
                max_total_bytes: args.record_bytes * u64::from(args.record_files),
                max_record_bytes: args.snaplen as usize,
            })
        })
        .transpose()?;
    let archive = open_archive(args.archive_dir)?;
    let web_options = web::Options {
        request: request_options,
        policy,
        archive,
        recording: recorder.is_some(),
        policy_description: if args.allow_private.is_empty() {
            "Public-only destination policy. Explicit DNS, verified HTTPS HEAD/bounded GET and Linux IPv4/IPv6 router probes; not a browser page load. Capture interface and probe system route may differ. No TLS decryption.".into()
        } else {
            format!(
                "Public destinations plus startup private CIDRs: {}. Immutable from the browser; redirects and fallback addresses are revalidated and pinned. No browser page load or TLS decryption.",
                args.allow_private.join(", ")
            )
        },
    };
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
            web_options,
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
            let result = if let Some(input) = input {
                if recorder.is_some() {
                    input.run_recorded(
                        capture_state.clone(),
                        capture_stop.clone(),
                        web_endpoint,
                        recorder,
                    )
                } else {
                    input.run(capture_state.clone(), capture_stop.clone(), web_endpoint)
                }
            } else {
                Ok(())
            };
            if let Err(error) = result {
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
    let worker_result = worker
        .join()
        .map_err(|_| anyhow::anyhow!("Capture worker panicked"));
    let web_result = if let Some(task) = web_task {
        runtime
            .block_on(task)
            .context("Web task panicked")
            .and_then(|result| result)
    } else {
        Ok(())
    };
    runtime.shutdown_timeout(Duration::from_secs(1));
    worker_result?;
    web_result?;
    ui_result?;
    if let Some(error) = &state.lock().unwrap().error {
        bail!("{error}");
    }
    Ok(())
}
