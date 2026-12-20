#[path = "relay-pool/config.rs"]
mod config;
#[path = "relay-pool/custody.rs"]
mod custody;
#[path = "relay-pool/run.rs"]
mod run;
#[cfg(test)]
#[path = "relay-pool/tests.rs"]
mod tests;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = (|| {
        if args.len() != 2 {
            return Err("usage: relay-pool check|custody-check|run <private-config.json>");
        }
        let config = config::Config::load(std::path::Path::new(&args[1]))?;
        match args[0].to_str() {
            Some("check") => {
                println!("{{\"configuration\":\"checked\",\"qualification\":\"not-run\"}}");
                Ok(())
            }
            Some("custody-check") => custody::check(&config),
            Some("run") => run::run(config),
            _ => Err("usage: relay-pool check|custody-check|run <private-config.json>"),
        }
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(stage) => {
            eprintln!("relay-pool: {stage}");
            std::process::ExitCode::FAILURE
        }
    }
}
