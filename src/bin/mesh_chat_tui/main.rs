mod app;
mod config;
mod ui;

use std::io::Write;
use std::sync::Mutex;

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

fn open_log_file() -> Option<std::fs::File> {
    let dir = config::config_dir();
    config::ensure_private_dir(&dir).ok()?;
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

#[tokio::main]
async fn main() -> color_eyre::Result<()> {
    color_eyre::install()?;

    // Route tracing to ~/.config/mesh-chat/mesh-chat.log (falling back to sink if unavailable)
    let log_file = open_log_file();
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

    let terminal = ratatui::init();
    let _ = crossterm::execute!(
        std::io::stdout(),
        crossterm::event::EnableBracketedPaste
    );
    let result = app::App::new().run(terminal).await;
    let _ = crossterm::execute!(
        std::io::stdout(),
        crossterm::event::DisableBracketedPaste
    );
    ratatui::restore();
    result
}
