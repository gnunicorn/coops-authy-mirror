use coops_authy::config::AppConfig;
use coops_authy::state::AppState;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "coops_authy=info".parse().unwrap()),
        )
        .init();

    let config = AppConfig::from_env().expect("failed to load configuration");
    let listen_addr = config.listen_addr;

    let state = AppState::new(config).expect("failed to initialize application state");
    let app = coops_authy::routes::router(state);

    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .expect("failed to bind");
    tracing::info!("listening on {listen_addr}");
    axum::serve(listener, app).await.unwrap();
}
