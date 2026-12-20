//! Main `file-api` server binary (`serve | worker | migrate | seed | export-openapi`).

use anyhow::{Context, Result};
use api::{api_router, build_openapi, download_router, internal_api_router, AppState};
use cache::{FoyerSmallFileCache, SmallFileCache};
use clap::{Parser, Subcommand};
use file_api_core::{seed_defaults, AppConfig};
use prometheus_client::registry::Registry;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use storage::{ObjectStorage, OpenDalStorage};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use worker::{WorkerConfig, WorkerRunner};

#[derive(Debug, Parser)]
#[command(
    name = "file-api-server",
    version,
    about = "Self-hosted object storage gateway and admin console server"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run external API (:8080), isolated download listener (:8081), optional internal API (:8082), and embedded worker.
    Serve,
    /// Run only the background PostgreSQL job worker (V1 split deployment).
    Worker,
    /// Apply pending database migrations and exit.
    Migrate,
    /// Idempotently seed system directories (`/`, `/shared`, `/users`, `/public`, `/internal`), quota row, and admin users.
    Seed,
    /// Export OpenAPI 3.1 YAML specification without requiring Postgres or object storage.
    ExportOpenapi {
        /// Output YAML file path.
        #[arg(long, default_value = "spec/dist/openapi.yaml")]
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    let cli = Cli::parse();

    match cli.command.unwrap_or(Command::Serve) {
        Command::ExportOpenapi { output } => export_openapi(&output),
        Command::Migrate => {
            init_tracing();
            let config = AppConfig::from_env().context("load configuration")?;
            let pool = connect_pool(&config.database_url).await?;
            run_migrations(&pool).await?;
            pool.close().await;
            Ok(())
        }
        Command::Seed => {
            init_tracing();
            let config = AppConfig::from_env().context("load configuration")?;
            let pool = connect_pool(&config.database_url).await?;
            let result = seed_defaults(&pool, &config)
                .await
                .context("seed default records")?;
            tracing::info!(
                admin_user_count = result.admin_user_ids.len(),
                "seed completed"
            );
            pool.close().await;
            Ok(())
        }
        Command::Worker => {
            init_tracing();
            let config = AppConfig::from_env().context("load configuration")?;
            let pool = connect_pool(&config.database_url).await?;
            if env_flag("AUTO_MIGRATE", false) {
                run_migrations(&pool).await?;
            }
            let storage: Arc<dyn ObjectStorage> =
                Arc::new(OpenDalStorage::new(config.storage_config()).context("init storage")?);
            let cache: Arc<dyn SmallFileCache> = Arc::new(
                FoyerSmallFileCache::open(config.cache_config())
                    .await
                    .context("open foyer small-file cache")?,
            );

            let shutdown = CancellationToken::new();
            spawn_signal_watcher(shutdown.clone());

            let worker = WorkerRunner::new(build_worker_config(&config), pool.clone(), storage, Arc::clone(&cache));
            worker.run(shutdown).await.context("worker run failed")?;

            if let Err(err) = cache.close().await {
                tracing::warn!(error = %err, "cache close error during worker shutdown");
            }
            pool.close().await;
            Ok(())
        }
        Command::Serve => serve().await,
    }
}

async fn serve() -> Result<()> {
    init_tracing();
    let config = AppConfig::from_env().context("load configuration")?;
    if config.has_default_dev_secrets() {
        tracing::warn!(
            "running with default development auth/signing secrets; set API_KEY_PEPPER, SESSION_PEPPER, and DOWNLOAD_SIGNING_SECRET in production"
        );
    }
    let pool = connect_pool(&config.database_url).await?;

    if env_flag("AUTO_MIGRATE", true) {
        run_migrations(&pool).await?;
    }

    if should_seed_on_boot() {
        let seeded = seed_defaults(&pool, &config)
            .await
            .context("seed defaults on boot")?;
        tracing::info!(
            admin_user_count = seeded.admin_user_ids.len(),
            "bootstrap seed ensured"
        );
    }

    let mut registry = Registry::default();
    let storage: Arc<dyn ObjectStorage> = Arc::new(
        OpenDalStorage::with_prometheus_registry(config.storage_config(), &mut registry)
            .context("initialize OpenDAL S3 storage")?,
    );
    let cache: Arc<dyn SmallFileCache> = Arc::new(
        FoyerSmallFileCache::open(config.cache_config())
            .await
            .context("open foyer hybrid small-file cache")?,
    );

    let api_addr = config.api_addr.clone();
    let internal_api_addr = config.internal_api_addr.clone();
    let download_addr = config.download_addr.clone();
    let worker_enabled = config.worker_enabled;
    let worker_cfg = build_worker_config(&config);

    let state = AppState::new(
        config,
        pool.clone(),
        Arc::clone(&storage),
        Arc::clone(&cache),
        Some(Arc::new(registry)),
    );

    let shutdown = CancellationToken::new();
    spawn_signal_watcher(shutdown.clone());

    let worker_handle = if worker_enabled {
        let runner = WorkerRunner::new(worker_cfg, pool.clone(), Arc::clone(&storage), Arc::clone(&cache));
        let worker_token = shutdown.child_token();
        Some(tokio::spawn(async move {
            if let Err(err) = runner.run(worker_token).await {
                tracing::error!(error = %err, "embedded worker exited with error");
            }
        }))
    } else {
        tracing::info!("embedded worker disabled via WORKER_ENABLED=false");
        None
    };

    #[cfg(feature = "embed-ui")]
    let api_app = {
        tracing::info!("embedded admin UI assets enabled");
        api_router(state.clone()).fallback(embedded_ui::static_handler)
    };
    #[cfg(not(feature = "embed-ui"))]
    let api_app = api_router(state.clone());

    let internal_app = internal_api_addr.as_ref().map(|_| {
        #[cfg(feature = "embed-ui")]
        {
            internal_api_router(state.clone()).fallback(embedded_ui::static_handler)
        }
        #[cfg(not(feature = "embed-ui"))]
        {
            internal_api_router(state.clone())
        }
    });
    let dl_app = download_router(state);

    let api_listener = TcpListener::bind(&api_addr)
        .await
        .with_context(|| format!("bind external control-plane listener on {api_addr}"))?;
    let internal_listener = match internal_api_addr.as_deref() {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind internal control-plane listener on {addr}"))?,
        ),
        None => None,
    };
    let dl_listener = TcpListener::bind(&download_addr)
        .await
        .with_context(|| format!("bind isolated download listener on {download_addr}"))?;

    let bound_internal_addr = internal_listener
        .as_ref()
        .map(TcpListener::local_addr)
        .transpose()?;
    tracing::info!(
        api_addr = %api_listener.local_addr()?,
        internal_api_addr = ?bound_internal_addr,
        download_addr = %dl_listener.local_addr()?,
        worker_enabled,
        embed_ui = cfg!(feature = "embed-ui"),
        "file-api server listening"
    );

    let mut server_handles = Vec::with_capacity(3);
    let api_token = shutdown.child_token();
    server_handles.push((
        "external control-plane",
        tokio::spawn(async move {
            axum::serve(api_listener, api_app)
                .with_graceful_shutdown(async move { api_token.cancelled().await })
                .await
        }),
    ));
    if let (Some(listener), Some(app)) = (internal_listener, internal_app) {
        let internal_token = shutdown.child_token();
        server_handles.push((
            "internal control-plane",
            tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move { internal_token.cancelled().await })
                    .await
            }),
        ));
    }
    let dl_token = shutdown.child_token();
    server_handles.push((
        "download",
        tokio::spawn(async move {
            axum::serve(dl_listener, dl_app)
                .with_graceful_shutdown(async move { dl_token.cancelled().await })
                .await
        }),
    ));

    let mut first_err: Option<anyhow::Error> = None;
    for (label, handle) in server_handles {
        match handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(
                        anyhow::Error::new(err).context(format!("{label} server failed")),
                    );
                }
                shutdown.cancel();
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(
                        anyhow::Error::new(err).context(format!("{label} server task panicked")),
                    );
                }
                shutdown.cancel();
            }
        }
    }

    tracing::info!("HTTP listeners drained; stopping worker and closing cache");
    shutdown.cancel();

    if let Some(handle) = worker_handle {
        let _ = handle.await;
    }
    if let Err(err) = cache.close().await {
        tracing::warn!(error = %err, "cache close returned error during shutdown");
    }
    pool.close().await;

    if let Some(err) = first_err {
        return Err(err);
    }

    tracing::info!("file-api server shut down cleanly");
    Ok(())
}

fn export_openapi(output: &PathBuf) -> Result<()> {
    let spec = build_openapi();
    let yaml = spec.to_yaml().context("serialize OpenAPI 3.1 spec to YAML")?;
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create directory '{}'", parent.display()))?;
        }
    }
    std::fs::write(output, &yaml)
        .with_context(|| format!("write OpenAPI spec to '{}'", output.display()))?;
    println!(
        "Exported OpenAPI {} spec ({} paths, {} bytes) to {}",
        serde_json::to_value(&spec.openapi)?.as_str().unwrap_or("3.1.0"),
        spec.paths.paths.len(),
        yaml.len(),
        output.display()
    );
    Ok(())
}

async fn connect_pool(database_url: &str) -> Result<PgPool> {
    let max_conns = std::env::var("DB_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(20);
    PgPoolOptions::new()
        .max_connections(max_conns)
        .acquire_timeout(Duration::from_secs(10))
        .connect(database_url)
        .await
        .context("connect to PostgreSQL")
}

async fn run_migrations(pool: &PgPool) -> Result<()> {
    let dir = resolve_migrations_dir()?;
    let migrator = sqlx::migrate::Migrator::new(dir.as_path())
        .await
        .with_context(|| format!("load migrations from '{}'", dir.display()))?;
    migrator.run(pool).await.context("run SQLx migrations")?;
    tracing::info!(dir = %dir.display(), "database migrations applied");
    Ok(())
}

fn resolve_migrations_dir() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("MIGRATIONS_DIR") {
        let path = PathBuf::from(explicit);
        if path.is_dir() {
            return Ok(path);
        }
        anyhow::bail!("MIGRATIONS_DIR '{}' does not exist", path.display());
    }
    let cwd_migrations = Path::new("migrations");
    if cwd_migrations.is_dir() {
        return Ok(cwd_migrations.to_path_buf());
    }
    let repo_migrations = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
    if repo_migrations.is_dir() {
        return Ok(repo_migrations);
    }
    anyhow::bail!("could not locate migrations directory (checked MIGRATIONS_DIR, ./migrations, and repo migrations/)")
}

fn build_worker_config(config: &AppConfig) -> WorkerConfig {
    WorkerConfig {
        concurrency: config.worker_concurrency,
        poll_interval: Duration::from_millis(config.worker_poll_interval_ms),
        ..WorkerConfig::default()
    }
}

fn should_seed_on_boot() -> bool {
    env_flag("SEED_ON_BOOT", true)
}

fn env_flag(name: &str, default: bool) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(default)
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,api=debug,file_api_core=debug,tower_http=info"));
    let json = std::env::var("LOG_FORMAT")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("json"));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

fn spawn_signal_watcher(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };

        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
            }
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            () = ctrl_c => tracing::info!("received SIGINT; initiating graceful shutdown"),
            () = terminate => tracing::info!("received SIGTERM; initiating graceful shutdown"),
        }
        shutdown.cancel();
    });
}

#[cfg(feature = "embed-ui")]
mod embedded_ui {
    use axum::body::Body;
    use axum::http::{header, HeaderValue, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use rust_embed::Embed;

    #[derive(Embed)]
    #[folder = "$CARGO_MANIFEST_DIR/../../admin-ui/dist"]
    struct AdminUiAssets;

    const RESERVED_PREFIXES: &[&str] = &[
        "/v1",
        "/health",
        "/docs",
        "/openapi.json",
        "/openapi.yaml",
        "/metrics",
    ];

    pub async fn static_handler(uri: Uri) -> Response {
        let raw_path = uri.path();
        if RESERVED_PREFIXES
            .iter()
            .any(|pfx| raw_path == *pfx || raw_path.starts_with(&format!("{pfx}/")))
        {
            return api::problem_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Not Found",
                format!("route '{raw_path}' not found"),
                false,
                None,
                Some(raw_path.to_owned()),
            );
        }

        let rel = raw_path.trim_start_matches('/');
        if !rel.is_empty() {
            if let Some(asset) = AdminUiAssets::get(rel) {
                return asset_response(rel, asset.data.into_owned(), false);
            }
            // Missing static file with an extension should return 404 rather than index.html.
            if rel.contains('.') {
                return StatusCode::NOT_FOUND.into_response();
            }
        }

        match AdminUiAssets::get("index.html") {
            Some(index) => asset_response("index.html", index.data.into_owned(), true),
            None => (
                StatusCode::NOT_FOUND,
                "embedded admin UI index.html not found",
            )
                .into_response(),
        }
    }

    fn asset_response(path: &str, bytes: Vec<u8>, is_html: bool) -> Response {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = StatusCode::OK;
        if let Ok(val) = HeaderValue::from_str(mime.as_ref()) {
            resp.headers_mut().insert(header::CONTENT_TYPE, val);
        }
        let cache = if is_html {
            "no-cache"
        } else {
            "public, max-age=31536000, immutable"
        };
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
        resp
    }
}
