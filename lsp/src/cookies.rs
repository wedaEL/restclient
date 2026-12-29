use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use cookie_store::serde::json::{load_all, save_incl_expired_and_nonpersistent};
pub use cookie_store::CookieStore;

const JAR: &str = "cookies.json";

/// Load the jar kept beside the .http file. The second value is a warning to
/// show the user when a jar exists but cannot be read.
pub fn load_cookie_jar(http_file_dir: &Path) -> (CookieStore, Option<String>) {
    let path = http_file_dir.join(".http-client").join(JAR);
    let loaded = match fs::read(&path) {
        Ok(bytes) => load_all(bytes.as_slice()).map_err(|e| e.to_string()),
        Err(e) if e.kind() == ErrorKind::NotFound => return (CookieStore::default(), None),
        Err(e) => Err(e.to_string()),
    };

    match loaded {
        Ok(store) => (store, None),
        Err(e) => (
            CookieStore::default(),
            Some(format!("Ignoring unreadable {}: {e}", path.display())),
        ),
    }
}

/// Save every cookie, including session cookies, which must survive between runs.
pub fn save_cookie_jar(http_file_dir: &Path, store: &CookieStore) -> Result<(), String> {
    let dir = http_file_dir.join(".http-client");
    let fail = |e: String| format!("Failed to save cookies in {}: {e}", dir.display());

    fs::create_dir_all(&dir).map_err(|e| fail(e.to_string()))?;
    ignore_jar(&dir).map_err(|e| fail(e.to_string()))?;

    let mut bytes = Vec::new();
    save_incl_expired_and_nonpersistent(store, &mut bytes).map_err(|e| fail(e.to_string()))?;

    // Rename over the jar so a concurrent run never reads half a file.
    let temp = dir.join(format!("{JAR}.{}.tmp", std::process::id()));
    fs::write(&temp, bytes)
        .and_then(|()| fs::rename(&temp, dir.join(JAR)))
        .map_err(|e| {
            let _ = fs::remove_file(&temp);
            fail(e.to_string())
        })
}

/// Keep session cookies out of the host project's git history.
fn ignore_jar(dir: &Path) -> std::io::Result<()> {
    let path = dir.join(".gitignore");
    let mut content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };

    if content.lines().any(|line| line.trim() == JAR) {
        return Ok(());
    }
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(JAR);
    content.push('\n');
    fs::write(path, content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::Url;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("http-client-cookies-{name}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn url() -> Url {
        Url::parse("http://example.test/").unwrap()
    }

    #[test]
    fn missing_jar_is_empty_without_warning() {
        let dir = temp_dir("missing");
        let (store, warning) = load_cookie_jar(&dir);
        assert_eq!(store.iter_any().count(), 0);
        assert!(warning.is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn session_cookie_survives_save_and_load() {
        let dir = temp_dir("session");
        let mut store = CookieStore::default();
        store.parse("sid=abc; Path=/", &url()).unwrap();
        save_cookie_jar(&dir, &store).unwrap();
        let (loaded, _) = load_cookie_jar(&dir);
        assert_eq!(
            loaded.get_request_values(&url()).collect::<Vec<_>>(),
            vec![("sid", "abc")]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_jar_warns_and_loads_empty() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(dir.join(".http-client")).unwrap();
        fs::write(dir.join(".http-client/cookies.json"), "{not json").unwrap();
        let (store, warning) = load_cookie_jar(&dir);
        assert_eq!(store.iter_any().count(), 0);
        assert!(warning.unwrap().contains("cookies.json"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn save_writes_gitignore_and_keeps_existing_lines() {
        let dir = temp_dir("gitignore");
        let gitignore = dir.join(".http-client/.gitignore");
        fs::create_dir_all(dir.join(".http-client")).unwrap();
        fs::write(&gitignore, "history/").unwrap();
        let store = CookieStore::default();
        save_cookie_jar(&dir, &store).unwrap();
        save_cookie_jar(&dir, &store).unwrap();
        assert_eq!(
            fs::read_to_string(&gitignore)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            vec!["history/", "cookies.json"]
        );
        let _ = fs::remove_dir_all(dir);
    }
}
