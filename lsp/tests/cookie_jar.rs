//! Runs the http-client binary once per request, as Zed does.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Path and `Cookie` header of each request the server received.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

fn serve() -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let log = seen.clone();

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let log = log.clone();
            std::thread::spawn(move || {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut path, mut cookie, mut line) = (String::new(), None, String::new());

            while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                if path.is_empty() {
                    path = line.split_whitespace().nth(1).unwrap().to_string();
                } else if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("cookie") {
                        cookie = Some(value.trim().to_string());
                    }
                }
                line.clear();
            }

            let (status, extra) = match path.as_str() {
                "/login" => ("200 OK", "Set-Cookie: sid=abc; Path=/\r\n"),
                "/login-redirect" => (
                    "302 Found",
                    "Set-Cookie: sid=abc; Path=/\r\nLocation: /me\r\n",
                ),
                "/dead-redirect" => (
                    "302 Found",
                    "Set-Cookie: sid=abc; Path=/\r\nLocation: http://127.0.0.1:1/\r\n",
                ),
                "/slow-set" => ("200 OK", "Set-Cookie: other=1; Path=/\r\n"),
                "/logout" => ("200 OK", "Set-Cookie: sid=; Path=/; Max-Age=0\r\n"),
                _ => ("200 OK", ""),
            };
            let slow = path.starts_with("/slow");
            log.lock().unwrap().push((path, cookie));
            if slow {
                std::thread::sleep(Duration::from_millis(3000));
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            });
        }
    });

    (base, seen)
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("http-client-e2e-{name}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Start a slow request and return once the server has received it.
fn start_slow(dir: &PathBuf, base: &str, path: &str, seen: &Seen) -> Child {
    let file = dir.join("slow.rest");
    fs::write(&file, format!("GET {base}{path}\n")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_http-client"))
        .arg(&file)
        .arg("1")
        .env("NO_PROXY", "127.0.0.1")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    while !seen.lock().unwrap().iter().any(|(p, _)| p == path) {
        std::thread::sleep(Duration::from_millis(10));
    }
    child
}

/// Write a one-request file and send it with a fresh process.
fn send(dir: &PathBuf, request: &str) -> Output {
    let file = dir.join("request.rest");
    fs::write(&file, format!("{request}\n")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_http-client"))
        .arg(&file)
        .arg("1")
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    output
}

fn last_me_cookie(seen: &Seen) -> Option<String> {
    let seen = seen.lock().unwrap();
    let (_, cookie) = seen.iter().rev().find(|(path, _)| path == "/me").unwrap();
    cookie.clone()
}

#[test]
fn login_cookie_is_sent_by_next_run() {
    let ((base, seen), dir) = (serve(), temp_dir("login"));
    send(&dir, &format!("GET {base}/login"));
    send(&dir, &format!("GET {base}/me"));
    assert_eq!(last_me_cookie(&seen).as_deref(), Some("sid=abc"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn cookie_from_redirect_is_stored() {
    let ((base, seen), dir) = (serve(), temp_dir("redirect"));
    send(&dir, &format!("GET {base}/login-redirect"));
    send(&dir, &format!("GET {base}/me"));
    assert_eq!(last_me_cookie(&seen).as_deref(), Some("sid=abc"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn expired_cookie_is_not_sent() {
    let ((base, seen), dir) = (serve(), temp_dir("logout"));
    send(&dir, &format!("GET {base}/login"));
    send(&dir, &format!("GET {base}/logout"));
    send(&dir, &format!("GET {base}/me"));
    assert_eq!(last_me_cookie(&seen), None);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn explicit_cookie_header_wins() {
    let ((base, seen), dir) = (serve(), temp_dir("manual"));
    send(&dir, &format!("GET {base}/login"));
    send(&dir, &format!("GET {base}/me\nCookie: sid=manual"));
    assert_eq!(last_me_cookie(&seen).as_deref(), Some("sid=manual"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn corrupt_jar_does_not_block_request() {
    let ((base, seen), dir) = (serve(), temp_dir("corrupt"));
    fs::create_dir_all(dir.join(".http-client")).unwrap();
    fs::write(dir.join(".http-client/cookies.json"), "{not json").unwrap();
    let first = send(&dir, &format!("GET {base}/login"));
    assert!(String::from_utf8_lossy(&first.stderr).contains("cookies.json"));
    send(&dir, &format!("GET {base}/me"));
    assert_eq!(last_me_cookie(&seen).as_deref(), Some("sid=abc"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn unwritable_jar_still_shows_response() {
    let ((base, _seen), dir) = (serve(), temp_dir("unwritable"));
    fs::write(dir.join(".http-client"), "a file, not a directory").unwrap();
    let output = send(&dir, &format!("GET {base}/login"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("HTTP 200"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cookies"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn cookie_is_kept_when_redirect_target_is_down() {
    let ((base, seen), dir) = (serve(), temp_dir("dead"));
    let file = dir.join("request.rest");
    fs::write(&file, format!("GET {base}/dead-redirect\n")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_http-client"))
        .arg(&file)
        .arg("1")
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap();
    assert!(!output.status.success());
    send(&dir, &format!("GET {base}/me"));
    assert_eq!(last_me_cookie(&seen).as_deref(), Some("sid=abc"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn slow_request_does_not_drop_a_newer_login() {
    let ((base, seen), dir) = (serve(), temp_dir("slow-login"));
    let mut slow = start_slow(&dir, &base, "/slow", &seen);
    send(&dir, &format!("GET {base}/login"));
    assert!(slow.wait().unwrap().success());
    send(&dir, &format!("GET {base}/me"));
    assert_eq!(last_me_cookie(&seen).as_deref(), Some("sid=abc"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn slow_request_does_not_undo_a_logout() {
    let ((base, seen), dir) = (serve(), temp_dir("slow-logout"));
    send(&dir, &format!("GET {base}/login"));
    let mut slow = start_slow(&dir, &base, "/slow", &seen);
    send(&dir, &format!("GET {base}/logout"));
    assert!(slow.wait().unwrap().success());
    send(&dir, &format!("GET {base}/me"));
    assert_eq!(last_me_cookie(&seen), None);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn overlapping_requests_keep_both_cookies() {
    let ((base, seen), dir) = (serve(), temp_dir("both"));
    let mut slow = start_slow(&dir, &base, "/slow-set", &seen);
    send(&dir, &format!("GET {base}/login"));
    assert!(slow.wait().unwrap().success());
    send(&dir, &format!("GET {base}/me"));
    let cookie = last_me_cookie(&seen).unwrap();
    assert!(cookie.contains("sid=abc") && cookie.contains("other=1"), "{cookie}");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn request_without_cookies_creates_no_files() {
    let ((base, _seen), dir) = (serve(), temp_dir("nofiles"));
    send(&dir, &format!("GET {base}/me"));
    assert!(!dir.join(".http-client").exists());
    let _ = fs::remove_dir_all(dir);
}
