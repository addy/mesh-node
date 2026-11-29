mod app;
mod config;
mod ui;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use clap::Parser;
use iroh_tickets::endpoint::EndpointTicket;
use mesh_node::diag::run_doctor;
use mesh_node::netcfg::{self, parse_invite_bundle, parse_seed, DiscoveryChoice, NetArgs};
use mesh_node::MeshConfig;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "mesh-chat-tui",
    version,
    about = "Interactive terminal UI for mesh-node E2EE chat"
)]
pub struct TuiArgs {
    /// Profile name for isolated config, identity, and history
    #[arg(long, default_value = "default", value_name = "NAME")]
    pub profile: String,

    /// Override base config directory completely
    #[arg(long, value_name = "PATH")]
    pub config_dir: Option<PathBuf>,

    /// Override or seed your nickname
    #[arg(long, value_name = "NICK")]
    pub nick: Option<String>,

    /// Seed peer ticket or NodeId (repeatable; merges into seed peers)
    #[arg(long = "seed", value_name = "TICKET")]
    pub seeds: Vec<String>,

    /// Join via a one-step mesh-invite://v1/... bundle
    #[arg(long, value_name = "INVITE_BUNDLE")]
    pub join: Option<String>,

    /// Enable WAN mode defaults
    #[arg(long)]
    pub wan: bool,

    /// Disable invite-only mode (for open LAN/dev networks)
    #[arg(long)]
    pub no_invite_only: bool,

    /// Delete config.toml (NEVER identity.key) and re-run setup wizard
    #[arg(long)]
    pub reset_config: bool,

    /// Run 5-stage network diagnostics and exit without starting TUI
    #[arg(long)]
    pub diagnose: bool,

    /// Export this profile's identity as an MKS1 encrypted backup (reads `MESH_KEY_PASSPHRASE`) and exit
    #[arg(long, value_name = "OUT_PATH")]
    pub export_identity: Option<PathBuf>,

    /// Import an MKS1 encrypted identity backup (reads `MESH_KEY_PASSPHRASE`) into this profile and exit
    #[arg(long, value_name = "IN_PATH")]
    pub import_identity: Option<PathBuf>,

    #[command(flatten)]
    pub net: NetArgs,
}

pub fn apply_net_args_if_set(cfg: &mut config::ChatConfig, net: &NetArgs) {
    if net.no_relay || !net.relay.is_empty() {
        cfg.relay = net.relay_settings();
    } else if let Some(port) = net.relay_quic_port {
        cfg.relay.quic_port = Some(port);
    }
    if net.discovery != DiscoveryChoice::N0
        || net.pkarr_relay.is_some()
        || net.dns_origin.is_some()
        || net.no_mdns
    {
        cfg.discovery = net.discovery_settings();
    }
}

struct LogWriter {
    file: Option<Mutex<std::fs::File>>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = LogFileGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LogFileGuard {
            file: self.file.as_ref(),
        }
    }
}

struct LogFileGuard<'a> {
    file: Option<&'a Mutex<std::fs::File>>,
}

impl Write for LogFileGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(mutex) = self.file {
            if let Ok(mut f) = mutex.lock() {
                let _ = f.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(mutex) = self.file {
            if let Ok(mut f) = mutex.lock() {
                let _ = f.flush();
            }
        }
        Ok(())
    }
}

fn open_log_file(dir: &Path) -> Option<std::fs::File> {
    config::ensure_private_dir(dir).ok()?;
    let path = dir.join("mesh-chat.log");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).ok()
}

async fn run_diagnose_cli(data_dir: &Path, args: &TuiArgs) -> color_eyre::Result<()> {
    let mut cfg = match config::load_config_in(data_dir) {
        Ok(Some(c)) => c,
        Ok(None) => config::ChatConfig::default(),
        Err(e) => {
            eprintln!("Warning: could not load config.toml ({e}); using defaults + CLI flags");
            config::ChatConfig::default()
        }
    };

    if let Some(ref link) = args.join {
        let mut bundle = parse_invite_bundle(link)
            .map_err(|e| color_eyre::eyre::eyre!("Invalid --join invite bundle: {e}"))?;
        let seed_ticket = EndpointTicket::new(bundle.seed.clone()).to_string();
        if !cfg.seed_peers.contains(&seed_ticket) {
            cfg.seed_peers.insert(0, seed_ticket);
        }
        if let Some(ref r) = bundle.relay {
            cfg.relay = r.to_settings();
        }
        if let Some(ref d) = bundle.discovery {
            cfg.discovery = d.clone();
        }
        bundle.zeroize_secrets();
    }

    for seed in &args.seeds {
        if !cfg.seed_peers.contains(seed) {
            cfg.seed_peers.push(seed.clone());
        }
    }
    if args.wan {
        cfg.wan_mode = true;
    }
    if args.no_invite_only {
        cfg.require_invitation = false;
    }
    apply_net_args_if_set(&mut cfg, &args.net);

    let base = if cfg.wan_mode {
        MeshConfig::wan_default()
    } else {
        MeshConfig::default()
    };
    let mut mesh_cfg = MeshConfig {
        require_invitation: cfg.require_invitation,
        ..base
    };
    netcfg::apply_settings(&mut mesh_cfg, &cfg.relay, &cfg.discovery)
        .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;

    let first_seed = cfg.seed_peers.iter().find_map(|s| parse_seed(s));
    let report = run_doctor(mesh_cfg, &cfg.relay, first_seed, Duration::from_secs(5)).await;
    println!("{report}");
    if !report.is_healthy() {
        return Err(color_eyre::eyre::eyre!("diagnostics failed"));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> color_eyre::Result<()> {
    color_eyre::install()?;

    let args = TuiArgs::parse();
    let data_dir = config::resolve_profile_dir(args.config_dir.as_deref(), &args.profile)
        .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;

    if args.reset_config {
        let cfg_path = data_dir.join("config.toml");
        match std::fs::remove_file(&cfg_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(color_eyre::eyre::eyre!(
                    "Failed to delete {}: {e}",
                    cfg_path.display()
                ));
            }
        }
    }

    if args.diagnose {
        return run_diagnose_cli(&data_dir, &args).await;
    }

    if let Some(ref out_path) = args.export_identity {
        let pass = mesh_node::keystore::passphrase_from_env().ok_or_else(|| {
            color_eyre::eyre::eyre!(
                "{} environment variable must be set for --export-identity",
                mesh_node::keystore::KEY_PASSPHRASE_ENV
            )
        })?;
        let id_path = data_dir.join("identity.key");
        let seed = mesh_node::keystore::load_identity_flexible(&id_path, Some(&pass))
            .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;
        mesh_node::keystore::export_identity_backup(&seed, out_path, &pass)
            .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;
        println!(
            "Exported encrypted MKS1 identity backup to {}",
            out_path.display()
        );
        return Ok(());
    }

    if let Some(ref in_path) = args.import_identity {
        let pass = mesh_node::keystore::passphrase_from_env().ok_or_else(|| {
            color_eyre::eyre::eyre!(
                "{} environment variable must be set for --import-identity",
                mesh_node::keystore::KEY_PASSPHRASE_ENV
            )
        })?;
        let seed = mesh_node::keystore::import_identity_backup(in_path, &pass)
            .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;
        config::ensure_private_dir(&data_dir).map_err(|e| color_eyre::eyre::eyre!("{e}"))?;
        let id_path = data_dir.join("identity.key");
        mesh_node::keystore::write_private_atomic(&id_path, &*seed)
            .map_err(|e| color_eyre::eyre::eyre!("{e}"))?;
        println!(
            "Imported identity backup from {} to {}",
            in_path.display(),
            id_path.display()
        );
        return Ok(());
    }

    // Route tracing to <data_dir>/mesh-chat.log (falling back to sink if unavailable)
    let log_file = open_log_file(&data_dir);
    let default_filter = if log_file.is_some() {
        "warn,mesh_node=info"
    } else {
        "off"
    };
    let writer = LogWriter {
        file: log_file.map(Mutex::new),
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter)),
        )
        .with_ansi(false)
        .with_writer(writer)
        .init();

    let launch = app::LaunchOptions {
        nick: args.nick,
        seeds: args.seeds,
        join: args.join,
        wan: args.wan,
        no_invite_only: args.no_invite_only,
        net: args.net,
    };

    let terminal = ratatui::init();
    let _ = crossterm::execute!(
        std::io::stdout(),
        crossterm::event::EnableBracketedPaste
    );
    let result = app::App::with_options(data_dir, launch).run(terminal).await;
    let _ = crossterm::execute!(
        std::io::stdout(),
        crossterm::event::DisableBracketedPaste
    );
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_args_parses_all_cli_flags_and_net_args() {
        let args = TuiArgs::try_parse_from([
            "mesh-chat-tui",
            "--profile",
            "work_01",
            "--config-dir",
            "/tmp/custom-mesh",
            "--nick",
            "alice",
            "--seed",
            "seed1",
            "--seed",
            "seed2",
            "--join",
            "mesh-invite://v1/abc",
            "--wan",
            "--no-invite-only",
            "--reset-config",
            "--diagnose",
            "--relay",
            "https://relay.example.com",
            "--discovery",
            "none",
            "--no-mdns",
        ])
        .unwrap();

        assert_eq!(args.profile, "work_01");
        assert_eq!(args.config_dir, Some(PathBuf::from("/tmp/custom-mesh")));
        assert_eq!(args.nick.as_deref(), Some("alice"));
        assert_eq!(args.seeds, vec!["seed1", "seed2"]);
        assert_eq!(args.join.as_deref(), Some("mesh-invite://v1/abc"));
        assert!(args.wan);
        assert!(args.no_invite_only);
        assert!(args.reset_config);
        assert!(args.diagnose);
        assert_eq!(args.net.relay, vec!["https://relay.example.com"]);
        assert_eq!(args.net.discovery, DiscoveryChoice::None);
        assert!(args.net.no_mdns);
    }

    #[test]
    fn tui_args_defaults_are_clean() {
        let args = TuiArgs::try_parse_from(["mesh-chat-tui"]).unwrap();
        assert_eq!(args.profile, "default");
        assert!(args.config_dir.is_none());
        assert!(args.nick.is_none());
        assert!(args.seeds.is_empty());
        assert!(args.join.is_none());
        assert!(!args.wan);
        assert!(!args.no_invite_only);
        assert!(args.export_identity.is_none());
        assert!(args.import_identity.is_none());
    }

    #[test]
    fn tui_args_supports_export_import_identity_and_forbids_passphrase_flag() {
        let exp = TuiArgs::try_parse_from([
            "mesh-chat-tui",
            "--export-identity",
            "/tmp/backup.mks1",
        ])
        .unwrap();
        assert_eq!(exp.export_identity, Some(PathBuf::from("/tmp/backup.mks1")));

        let imp = TuiArgs::try_parse_from([
            "mesh-chat-tui",
            "--import-identity",
            "/tmp/backup.mks1",
        ])
        .unwrap();
        assert_eq!(imp.import_identity, Some(PathBuf::from("/tmp/backup.mks1")));

        // Security invariant: passphrase must NEVER be accepted via CLI argv.
        assert!(TuiArgs::try_parse_from(["mesh-chat-tui", "--passphrase", "secret"]).is_err());
    }
}
