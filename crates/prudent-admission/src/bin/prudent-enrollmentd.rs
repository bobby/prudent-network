#[cfg(all(unix, not(madsim)))]
#[path = "prudent_enrollmentd/service.rs"]
mod service;

#[cfg(all(unix, not(madsim)))]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match service::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(all(unix, not(madsim))))]
fn main() -> std::process::ExitCode {
    eprintln!("Prudent enrollment service requires Unix and the production runtime");
    std::process::ExitCode::FAILURE
}
