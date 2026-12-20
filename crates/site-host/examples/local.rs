use gemot_site_host::{LocalServer, Site, SiteFormat};
fn main() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if !(2..=3).contains(&args.len()) {
        return Err(
            "Usage: local SITE_FOLDER PUBLIC_CERT_PATH [scroll|gemini|spartan|micron]".into(),
        );
    }
    let format = match args.get(2).map(String::as_str).unwrap_or("scroll") {
        "scroll" => SiteFormat::Scroll,
        "gemini" => SiteFormat::Gemini,
        "spartan" => SiteFormat::Spartan,
        "micron" => SiteFormat::Micron,
        _ => return Err("Unknown site format".into()),
    };
    let root = std::path::Path::new(&args[0]);
    let site = if root.exists() {
        Site::open(root)?
    } else {
        Site::create_for(root, format)?
    };
    let server = LocalServer::start(site.publication()?, 0)?;
    std::fs::write(&args[1], &server.certificate_pem).map_err(|e| e.to_string())?;
    println!("{}", server.url());
    println!("Press Enter to stop serving.");
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .map_err(|e| e.to_string())?;
    Ok(())
}
