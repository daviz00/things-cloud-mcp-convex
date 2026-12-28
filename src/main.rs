use std::sync::Arc;
use std::time::Duration;
use things_cloud_mcp::crypto::Keys;
use things_cloud_mcp::http::{App, http_client, router};
use things_cloud_mcp::store::Store;
use things_cloud_mcp::things::API_ENDPOINT;
use tokio::signal::unix::{SignalKind, signal};

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn required(name: &str) -> Result<String, String> {
    var(name).ok_or_else(|| format!("{name} is not set"))
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let base = required("PUBLIC_URL")?.trim_end_matches('/').to_owned();
    let keys = Arc::new(Keys::new(&required("CREDENTIALS_KEY")?, &required("JWT_SECRET")?)?);
    let http = http_client();
    let store = Arc::new(match (var("BUCKET"), var("STORAGE").as_deref()) {
        (Some(bucket), _) => {
            let endpoint = var("GCS_ENDPOINT").unwrap_or_else(|| "https://storage.googleapis.com".into());
            let metadata = var("METADATA_ENDPOINT").unwrap_or_else(|| "http://metadata.google.internal".into());
            Store::gcs(http.clone(), &bucket, &endpoint, &metadata, keys.clone())
        }
        (None, Some("memory")) => Store::memory(keys.clone()),
        _ => return Err("BUCKET is not set (STORAGE=memory keeps everything in memory, for local runs)".into()),
    });
    let things = var("THINGS_ENDPOINT").unwrap_or_else(|| API_ENDPOINT.into());
    let app = Arc::new(App::new(base, things, keys, store.clone(), http));

    let port = var("PORT").unwrap_or_else(|| "8080".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.map_err(|e| format!("cannot listen on port {port}: {e}"))?;
    tokio::spawn(async move { store.warm_up().await });

    // Cloud Run sends SIGTERM and allows 10 seconds: finish what is running,
    // then save what was learned since the last save.
    let (stop, mut stopped) = tokio::sync::watch::channel(false);
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        let _ = stop.send(true);
    });
    let mut deadline = stopped.clone();
    let server = axum::serve(listener, router(app.clone())).with_graceful_shutdown(async move {
        let _ = stopped.wait_for(|s| *s).await;
    });
    tokio::select! {
        r = async { server.await } => r.map_err(|e| e.to_string())?,
        () = async {
            let _ = deadline.wait_for(|s| *s).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        } => {}
    }
    let _ = tokio::time::timeout(Duration::from_secs(4), app.accounts().save_all()).await;
    Ok(())
}
