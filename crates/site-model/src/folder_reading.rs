use crate::folder::Folder;

/// The most text one reading carries. A folder's other files are only named.
pub const MAX_READING_BYTES: usize = 1024 * 1024;

pub fn media_type_of(path: &str) -> &'static str {
    let extension = path.rsplit_once('.').map(|(_, end)| end.to_lowercase());
    match extension.as_deref() {
        Some("md" | "markdown" | "knot" | "dj") => "text/markdown",
        Some("txt" | "text" | "toml" | "csv") => "text/plain",
        Some("gmi" | "gemini") => "text/gemini",
        Some("html" | "htm") => "text/html",
        Some("json") => "application/json",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

fn escaped(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} bytes"),
        1024..1_048_576 => format!("{} KB", bytes.div_ceil(1024)),
        _ => format!("{} MB", bytes.div_ceil(1_048_576)),
    }
}

/// A fence longer than any run of backticks inside, so text cannot leave it.
fn fenced(text: &str) -> String {
    let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}\n{}\n{fence}", text.trim_end_matches('\n'))
}

fn first(path: &str) -> bool {
    let name = path.rsplit_once('.').map_or(path, |(name, _)| name);
    ["index", "readme"].contains(&name.to_lowercase().as_str())
}

impl Folder {
    /// The folder as one Markdown page: its list, then every text file.
    pub fn reading(&self) -> String {
        let mut files: Vec<_> = self.files().collect();
        files.sort_by_key(|(file, _)| !first(&file.path));
        let mut list = String::from("Files in this folder:\n\n");
        let mut pages = String::new();
        for (file, bytes) in files {
            let kind = file.media_type.split(';').next().unwrap_or_default().trim();
            let text = std::str::from_utf8(bytes)
                .ok()
                .filter(|text| pages.len() + text.len() <= MAX_READING_BYTES);
            let page = match (kind, text) {
                ("text/markdown", Some(text)) => Some(text.trim_end().to_owned()),
                ("text/plain" | "text/gemini", Some(text)) => Some(fenced(text)),
                _ => None,
            };
            let name = escaped(&file.path);
            let note = if page.is_some() {
                ""
            } else {
                ", not shown here"
            };
            list.push_str(&format!("- {name} ({}{note})\n", size(file.byte_len)));
            if let Some(page) = page {
                pages.push_str(&format!("\n---\n\n**{name}**\n\n{page}\n"));
            }
        }
        list + &pages
    }
}
