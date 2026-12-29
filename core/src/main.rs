use clap::Parser;

use anyshare_core::client;
use anyshare_core::error::CoreError;
use anyshare_core::state::{RemoteWriteIntents, SyncState, VersionPublishIntents};
use anyshare_core::versioned::format_version_diagnostics;
use anyshare_core::{config, contract, daemon};

#[derive(Parser, Debug)]
#[command(name = "anyshare-core", version, about = "AnyShare sync core")]
struct Args {
    /// User configuration file
    #[arg(long, global = true)]
    config: Option<std::path::PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Subcommand, Debug)]
enum ContractCommands {
    Export,
}

#[derive(clap::Subcommand, Debug)]
enum Commands {
    Daemon {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        data_dir: Option<std::path::PathBuf>,
        #[arg(long)]
        token_file: Option<std::path::PathBuf>,
        #[arg(long, alias = "version-root")]
        local_version_root: Option<std::path::PathBuf>,
        #[arg(long)]
        state_db: Option<std::path::PathBuf>,
    },
    Contract {
        #[command(subcommand)]
        command: ContractCommands,
    },
    Configure {
        #[arg(long)]
        server_url: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        local_root: String,
        #[arg(long, default_value = "eac-user", value_parser = ["eac-user", "web-oauth"])]
        auth_mode: String,
        #[arg(long, default_value = "direct", value_parser = ["direct", "versioned"])]
        sync_mode: String,
        #[arg(long)]
        remote_root_docid: Option<String>,
        #[arg(long)]
        ca_bundle: Option<String>,
        #[arg(long)]
        tls_pinned_leaf_certificate: Option<String>,
        #[arg(long)]
        tls_pinned_leaf_sha256: Option<String>,
        #[arg(long)]
        connect_to_host: Option<String>,
        #[arg(long, default_value_t = 30)]
        poll_interval: i64,
        #[arg(long, default_value_t = 64)]
        max_file_mib: i64,
    },
    ShowConfig,
    CredentialStore,
    CredentialClear,
    Sync {
        #[arg(long)]
        once: bool,
        #[arg(long)]
        interval: Option<u64>,
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    Doctor,
    Login {
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    LoginTest {
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    ListLibraries {
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    ListChildren {
        #[arg(long)]
        docid: String,
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    CreateAcceptanceFolder {
        #[arg(long)]
        parent_docid: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    PendingWrites,
    VersionList {
        #[arg(long)]
        local_version_root: Option<std::path::PathBuf>,
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    VersionFetch {
        #[arg(long, required = true)]
        record_id: String,
        #[arg(long, required = true)]
        output: std::path::PathBuf,
        #[arg(long)]
        local_version_root: Option<std::path::PathBuf>,
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    VersionPublish {
        #[arg(long, required = true)]
        relative_path: String,
        #[arg(long, required = true)]
        input: std::path::PathBuf,
        #[arg(long)]
        parent_record_id: Option<String>,
        #[arg(long)]
        local_version_root: Option<std::path::PathBuf>,
        #[arg(long, default_value = "auto", value_parser = ["auto", "prompt", "environment"])]
        credential_source: String,
        #[arg(long, default_value = "AS_BIDIR_PASSWORD")]
        password_env: String,
    },
    VersionStatus {
        #[arg(long)]
        state_db: std::path::PathBuf,
        #[arg(long)]
        local_root: std::path::PathBuf,
        #[arg(long)]
        local_identity: String,
        #[arg(long)]
        remote_identity: String,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let result = dispatch(args).await;
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!(
                "Operation failed ({}); error details were omitted to protect credentials.",
                e.python_name()
            );
            std::process::exit(1);
        }
    }
}

async fn dispatch(args: Args) -> Result<i32, CoreError> {
    let config_path = args.config.clone();
    match args.command {
        Commands::Daemon {
            host,
            port,
            data_dir,
            token_file,
            local_version_root,
            state_db,
        } => {
            daemon::run_daemon(daemon::DaemonSettings {
                config_path,
                host,
                port,
                data_dir,
                token_file,
                local_version_root,
                state_db,
            })
            .await
        }
        Commands::Contract {
            command: ContractCommands::Export,
        } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&contract::schema_document())
                    .map_err(|e| CoreError::runtime(format!("failed to encode JSON: {e}")))?
            );
            Ok(0)
        }
        Commands::Configure {
            server_url,
            username,
            local_root,
            auth_mode,
            sync_mode,
            remote_root_docid,
            ca_bundle,
            tls_pinned_leaf_certificate,
            tls_pinned_leaf_sha256,
            connect_to_host,
            poll_interval,
            max_file_mib,
        } => {
            client::run_configure(
                config_path.as_deref(),
                client::ConfigureOptions {
                    server_url,
                    username,
                    local_root,
                    auth_mode,
                    sync_mode,
                    remote_root_docid,
                    ca_bundle,
                    tls_pinned_leaf_certificate,
                    tls_pinned_leaf_sha256,
                    connect_to_host,
                    poll_interval,
                    max_file_mib,
                },
            )
            .await
        }
        Commands::ShowConfig => client::run_show_config(config_path.as_deref()).await,
        Commands::CredentialStore => client::run_credential_store(config_path.as_deref()).await,
        Commands::CredentialClear => client::run_credential_clear(config_path.as_deref()).await,
        Commands::Sync {
            once,
            interval,
            credential_source,
            password_env,
        } => {
            client::run_sync(
                config_path.as_deref(),
                Some(credential_source.as_str()),
                Some(password_env.as_str()),
                once,
                interval,
            )
            .await
        }
        Commands::Doctor => client::run_doctor(config_path.as_deref()).await,
        Commands::Login {
            credential_source,
            password_env,
        } => {
            client::run_login(
                config_path.as_deref(),
                Some(credential_source.as_str()),
                Some(password_env.as_str()),
            )
            .await
        }
        Commands::LoginTest {
            credential_source,
            password_env,
        } => {
            client::run_login_test(
                config_path.as_deref(),
                Some(credential_source.as_str()),
                Some(password_env.as_str()),
            )
            .await
        }
        Commands::ListLibraries {
            credential_source,
            password_env,
        } => {
            client::run_list_libraries(
                config_path.as_deref(),
                Some(credential_source.as_str()),
                Some(password_env.as_str()),
            )
            .await
        }
        Commands::ListChildren {
            docid,
            credential_source,
            password_env,
        } => {
            client::run_list_children(
                config_path.as_deref(),
                &docid,
                Some(credential_source.as_str()),
                Some(password_env.as_str()),
            )
            .await
        }
        Commands::CreateAcceptanceFolder {
            parent_docid,
            name,
            credential_source,
            password_env,
        } => {
            client::run_create_acceptance_folder(
                config_path.as_deref(),
                &parent_docid,
                &name,
                Some(credential_source.as_str()),
                Some(password_env.as_str()),
            )
            .await
        }
        Commands::PendingWrites => {
            let cfg = config::load_config(config_path.as_deref())?;
            let root_docid = cfg.remote_root_docid.clone().ok_or_else(|| {
                CoreError::value("remote root is not configured; use configure --remote-root-docid")
            })?;
            let remote_identity = format!("anyshare:{}:{}", cfg.server_url, root_docid);
            let local_identity = filesystem_identity(&cfg.local_root);
            let state = SyncState::new(config::default_state_path(&cfg.sync_mode))?;
            let intents = RemoteWriteIntents::new(&state, &local_identity, &remote_identity)?;
            let pending = intents.pending()?;
            let files: Vec<serde_json::Value> = pending
                .iter()
                .map(|(path, intent)| {
                    serde_json::json!({
                        "path": path,
                        "desired_sha256": intent.desired_sha256,
                        "expected_sha256": intent.expected_sha256,
                        "created_at": intent.created_at,
                    })
                })
                .collect();
            let report = serde_json::json!({
                "count": files.len(),
                "files": files,
            });
            println!(
                "{}",
                serde_json::to_string(&report)
                    .map_err(|e| CoreError::runtime(format!("failed to encode JSON: {e}")))?
            );
            Ok(0)
        }
        Commands::VersionList {
            local_version_root,
            credential_source: _,
            password_env: _,
        } => client::run_version_list(config_path.as_deref(), local_version_root.as_deref()).await,
        Commands::VersionFetch {
            record_id,
            output,
            local_version_root,
            credential_source: _,
            password_env: _,
        } => {
            client::run_version_fetch(
                config_path.as_deref(),
                &record_id,
                &output,
                local_version_root.as_deref(),
            )
            .await
        }
        Commands::VersionPublish {
            relative_path,
            input,
            parent_record_id,
            local_version_root,
            credential_source: _,
            password_env: _,
        } => {
            client::run_version_publish(
                config_path.as_deref(),
                &relative_path,
                &input,
                parent_record_id.as_deref(),
                local_version_root.as_deref(),
            )
            .await
        }
        Commands::VersionStatus {
            state_db,
            local_root,
            local_identity,
            remote_identity,
        } => {
            let state = SyncState::new(&state_db)?;
            let intents = VersionPublishIntents::new(&state, &local_identity, &remote_identity)?;

            let mut copies: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            let conflict_root = local_root.join(".anyshare-sync-conflicts");
            if conflict_root.is_dir() {
                for entry in walkdir_files(&conflict_root) {
                    if let Ok(relative) = entry.strip_prefix(&local_root) {
                        let parts: Vec<String> = relative
                            .components()
                            .filter_map(|component| match component {
                                std::path::Component::Normal(value) => {
                                    Some(value.to_string_lossy().into_owned())
                                }
                                _ => None,
                            })
                            .collect();
                        if !parts.is_empty() {
                            copies.insert(parts.join("/"));
                        }
                    }
                }
            }

            let copies: Vec<String> = copies.into_iter().collect();
            let report = format_version_diagnostics(None, Some(&intents), &copies, None)?;
            println!(
                "{}",
                serde_json::to_string(&report)
                    .map_err(|e| CoreError::runtime(format!("failed to encode JSON: {e}")))?
            );
            Ok(0)
        }
    }
}

fn filesystem_identity(root: &str) -> String {
    let mut path = std::path::PathBuf::from(root);
    if !path.is_absolute() {
        path = std::env::current_dir().unwrap_or_default().join(path);
    }
    let mut normalized = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut value = normalized.to_string_lossy().into_owned();
    if cfg!(windows) {
        value = value.to_lowercase().replace('/', "\\");
    }
    format!("filesystem:{}", value)
}

fn walkdir_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut result = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return result;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if file_type.is_dir() {
            result.extend(walkdir_files(&path));
        } else if file_type.is_file() || (file_type.is_symlink() && path.is_file()) {
            result.push(path);
        }
    }
    result
}
