#[tokio::main]
async fn main() {
    if let Err(err) = asec::run_cli().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
