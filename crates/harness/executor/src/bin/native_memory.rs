use harness_core::{ExecutorConfig, Id};
use harness_executor::{Executor, memory::TrackingAlloc};
use serio::{Framed, SinkExt, StreamExt, codec::Bincode};
use tokio::net::TcpListener;
use tokio_util::codec::LengthDelimitedCodec;

#[global_allocator]
static ALLOC: TrackingAlloc = TrackingAlloc;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = std::env::var("CONFIG").expect("CONFIG env var must be set");

    let config: ExecutorConfig = serde_json::from_str(&config)?;

    let rpc_addr = match config.id() {
        Id::Zero => config.network().rpc_0.bind,
        Id::One => config.network().rpc_1.bind,
    };

    let listener = TcpListener::bind(rpc_addr).await?;
    let (stream, _) = listener.accept().await?;

    let mut io = Framed::new(LengthDelimitedCodec::builder().new_framed(stream), Bincode);

    let executor = Executor::new_with_memory_profiling(config);
    while let Some(cmd) = io.next().await.transpose()? {
        io.send(executor.process(cmd).await).await?;
    }

    Ok(())
}
