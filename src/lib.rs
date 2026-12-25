//! Resumable, verified file downloads.
//!
//! One function: [`download`] fetches a URL into a file, continuing from an
//! interrupted earlier attempt and refusing to hand over anything that does not
//! match the expected size and sha256.
//!
//! # Interrupted downloads resume
//!
//! Bytes land in `<dest>.part` and the file is only renamed into place after
//! its digest matches. A later call sends `Range: bytes=<part length>-` and
//! appends, so a dropped connection costs nothing. A server that answers 200
//! instead of 206 ignored the range, and the part file is started over rather
//! than appended to.
//!
//! # Cancelling is dropping the future
//!
//! Chunks are written straight to the file, one syscall each, so the moment the
//! [`download`] future is dropped the part file holds exactly the bytes reported
//! so far. There is no cancellation token because none is needed: wrap the call
//! in `tokio::select!`, abort the task, or let the caller's own future be
//! dropped, and the next call resumes from there.
//!
//! # Verification streams
//!
//! The digest is computed while chunks arrive, and on resume the existing
//! prefix is hashed before the request goes out. The whole file is read
//! sequentially exactly once; nothing is re-read after the download.
//!
//! The caller supplies the [`reqwest::Client`], so TLS backend, proxies and
//! timeouts stay the application's decision.

use std::{
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

/// What the downloaded file must be.
#[derive(Debug, Clone)]
pub struct Expected {
    /// Size in bytes.
    pub size: u64,
    /// Hex-encoded sha256, compared case-insensitively.
    pub sha256: String,
}

/// Everything that can go wrong. Each variant names the file or URL involved.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The request could not be sent, the server answered with an error
    /// status, or the body stopped arriving.
    #[error("{url}: {source}")]
    Http {
        /// The URL that was being fetched.
        url: String,
        /// The underlying reqwest error.
        #[source]
        source: reqwest::Error,
    },
    /// Reading or writing the part file failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The body ended at a different length than [`Expected::size`].
    #[error("{path}: expected {expected} bytes, got {got}")]
    Size {
        /// The part file that was written.
        path: PathBuf,
        /// Length announced by the caller.
        expected: u64,
        /// Length actually received.
        got: u64,
    },
    /// The content does not hash to [`Expected::sha256`].
    #[error("{path}: sha256 mismatch, expected {expected}, got {got}")]
    Sha256 {
        /// The part file that was written.
        path: PathBuf,
        /// Digest announced by the caller.
        expected: String,
        /// Digest computed over the received bytes.
        got: String,
    },
}

/// Progress callbacks fire at most once per this many bytes, plus once at the
/// start and once at the end, so a large file does not flood the caller.
const PROGRESS_STEP: u64 = 512 * 1024;

/// Fetch `url` into `dest`, resuming from a leftover `dest.part`.
///
/// `progress` receives the number of bytes of the whole file on disk so far.
/// On a resumed download it starts above zero, and it drops back to zero if
/// the server ignores the range and the transfer has to start over.
///
/// The parent directory of `dest` is created if it does not exist. A part file
/// longer than `expected.size` cannot be a prefix of the file and is deleted
/// before the request. Bytes beyond `expected.size` are never written.
///
/// # Errors
///
/// [`Error::Http`] for transport failures, [`Error::Io`] for filesystem
/// failures, [`Error::Size`] / [`Error::Sha256`] when the received bytes are
/// not what was expected; in the last two cases the part file is removed so
/// the next call starts clean.
pub async fn download(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    expected: &Expected,
    mut progress: impl FnMut(u64),
) -> Result<(), Error> {
    let part = part_path(dest);
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut have = part_len(&part)?;
    if have > expected.size {
        std::fs::remove_file(&part)?;
        have = 0;
    }
    // Everything arrived on an earlier attempt that died before the rename;
    // only the digest is still in question.
    if have > 0 && have == expected.size {
        let digest = hex(&hash_prefix(&part, have).await?.finalize());
        if digest.eq_ignore_ascii_case(&expected.sha256) {
            std::fs::rename(&part, dest)?;
            progress(have);
            return Ok(());
        }
        std::fs::remove_file(&part)?;
        have = 0;
    }
    let mut hasher = if have > 0 {
        hash_prefix(&part, have).await?
    } else {
        Sha256::new()
    };

    let mut request = client.get(url);
    if have > 0 {
        request = request.header(reqwest::header::RANGE, format!("bytes={have}-"));
    }
    let http_error = |source| Error::Http {
        url: url.to_owned(),
        source,
    };
    let mut response = request
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .map_err(http_error)?;
    // Only a 206 whose Content-Range starts where the part file ends may be
    // appended to. A 200 carries the whole file because the server ignored the
    // range, so the part file starts over; a 206 for any other slice is
    // likewise written from scratch and fails verification below.
    let resumed = response.status() == reqwest::StatusCode::PARTIAL_CONTENT
        && have > 0
        && response
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with(&format!("bytes {have}-")));
    let (mut file, mut done) = if resumed {
        (std::fs::OpenOptions::new().append(true).open(&part)?, have)
    } else {
        hasher = Sha256::new();
        (std::fs::File::create(&part)?, 0)
    };

    let mut reported = done;
    progress(reported);
    while done < expected.size {
        let Some(chunk) = response.chunk().await.map_err(http_error)? else {
            break;
        };
        let keep = chunk.len().min((expected.size - done) as usize);
        file.write_all(&chunk[..keep])?;
        hasher.update(&chunk[..keep]);
        done += keep as u64;
        if done - reported >= PROGRESS_STEP {
            reported = done;
            progress(reported);
        }
    }
    progress(done);
    drop(file);

    if done != expected.size {
        let _ = std::fs::remove_file(&part);
        return Err(Error::Size {
            path: part,
            expected: expected.size,
            got: done,
        });
    }
    let digest = hex(&hasher.finalize());
    if !digest.eq_ignore_ascii_case(&expected.sha256) {
        let _ = std::fs::remove_file(&part);
        return Err(Error::Sha256 {
            path: part,
            expected: expected.sha256.clone(),
            got: digest,
        });
    }
    std::fs::rename(&part, dest)?;
    Ok(())
}

/// `<dest>` with `.part` appended to its file name.
pub fn part_path(dest: &Path) -> PathBuf {
    let mut name = dest
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    name.push_str(".part");
    dest.with_file_name(name)
}

/// Length of `part`, or 0 when no earlier attempt left one behind.
fn part_len(part: &Path) -> std::io::Result<u64> {
    match std::fs::metadata(part) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// sha256 state after the first `len` bytes of `part`, on the blocking pool
/// because a multi-gigabyte prefix takes seconds to read.
async fn hash_prefix(part: &Path, len: u64) -> Result<Sha256, Error> {
    let part = part.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<Sha256, Error> {
        let mut file = std::fs::File::open(&part)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut left = len;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let read = file.read(&mut buf[..want])?;
            // The part file shrank under us, which no caller can cause: a
            // prefix shorter than its own length is not a prefix.
            if read == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("{}: shorter than {len} bytes", part.display()),
                )
                .into());
            }
            hasher.update(&buf[..read]);
            left -= read as u64;
        }
        Ok(hasher)
    })
    .await
    .map_err(std::io::Error::other)?
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One HTTP/1.1 server per test, on a background thread, answering either
    /// with the requested slice or with the whole body (as a server that ignores
    /// `Range` does) and recording every `Range` header it saw.
    struct Server {
        url: String,
        ranges: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl Server {
        fn start(body: Vec<u8>, honor_range: bool) -> Self {
            use std::io::{BufRead, BufReader};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/file", listener.local_addr().unwrap());
            let body = std::sync::Arc::new(body);
            let ranges = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen = ranges.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let (body, seen) = (body.clone(), seen.clone());
                    let mut stream = stream.unwrap();
                    std::thread::spawn(move || {
                        let mut reader = BufReader::new(
                            stream
                                .try_clone()
                                .expect("cloning a TCP stream within its own thread"),
                        );
                        let mut range = None;
                        let mut missing = false;
                        let mut line = String::new();
                        while reader.read_line(&mut line).unwrap() > 0 {
                            if line.starts_with("GET ") {
                                missing = line.contains("/missing");
                            }
                            if line == "\r\n" {
                                break;
                            }
                            if let Some(value) = line.strip_prefix("range: ") {
                                range = Some(value.trim().to_owned());
                            }
                            line.clear();
                        }
                        seen.lock().unwrap().push(range.clone().unwrap_or_default());
                        if missing {
                            stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                                .unwrap();
                            return;
                        }
                        let start = match &range {
                            Some(value) if honor_range => {
                                let start: usize = value
                                    .strip_prefix("bytes=")
                                    .and_then(|rest| rest.strip_suffix('-'))
                                    .and_then(|start| start.parse().ok())
                                    .expect("the crate sends `bytes=<start>-`");
                                start
                            }
                            _ => 0,
                        };
                        let response = if range.is_some() && honor_range {
                            format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{}/{}\r\n",
                                body.len() - 1,
                                body.len()
                            )
                        } else {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n",
                                body.len() - start
                            )
                        };
                        stream
                            .write_all(
                                format!("{response}Content-Type: application/octet-stream\r\n\r\n")
                                    .as_bytes(),
                            )
                            .unwrap();
                        stream.write_all(&body[start..]).unwrap();
                    });
                }
            });
            Self { url, ranges }
        }
    }

    fn body(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 % 251) as u8).collect()
    }

    fn expected(body: &[u8]) -> Expected {
        use sha2::Digest;
        let digest = Sha256::digest(body);
        Expected {
            size: body.len() as u64,
            sha256: digest.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("resumable-download-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[tokio::test]
    async fn downloads_and_verifies_a_fresh_file() {
        let body = body(3 * 1024 * 1024 + 7);
        let server = Server::start(body.clone(), true);
        let dest = temp("fresh.bin");
        let mut reports = Vec::new();
        download(&client(), &server.url, &dest, &expected(&body), |done| {
            reports.push(done)
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        assert!(!part_path(&dest).exists());
        assert_eq!(server.ranges.lock().unwrap().as_slice(), [""]);
        assert_eq!(reports.first(), Some(&0));
        assert_eq!(reports.last(), Some(&(body.len() as u64)));
        assert!(reports.windows(2).all(|pair| pair[0] <= pair[1]));
        // Progress is throttled: one report per PROGRESS_STEP, not per chunk.
        assert!((reports.len() as u64) < body.len() as u64 / PROGRESS_STEP + 3);
    }

    #[tokio::test]
    async fn resumes_from_a_partial_file() {
        let body = body(1024 * 1024);
        let server = Server::start(body.clone(), true);
        let dest = temp("resume.bin");
        let split = 300_000;
        std::fs::write(part_path(&dest), &body[..split]).unwrap();
        let mut reports = Vec::new();
        download(&client(), &server.url, &dest, &expected(&body), |done| {
            reports.push(done)
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        assert_eq!(
            server.ranges.lock().unwrap().as_slice(),
            [format!("bytes={split}-")]
        );
        // The first report is the bytes already on disk, not zero.
        assert_eq!(reports.first(), Some(&(split as u64)));
        assert_eq!(reports.last(), Some(&(body.len() as u64)));
    }

    #[tokio::test]
    async fn starts_over_when_the_server_ignores_range() {
        let body = body(200_000);
        let server = Server::start(body.clone(), false);
        let dest = temp("ignored.bin");
        // Garbage in the part file: appending the 200 body after it would fail
        // the digest, so a passing test proves the file was truncated first.
        std::fs::write(part_path(&dest), b"stale bytes from another transfer").unwrap();
        let mut reports = Vec::new();
        download(&client(), &server.url, &dest, &expected(&body), |done| {
            reports.push(done)
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        // A restarted transfer reports zero before climbing again.
        assert_eq!(reports.first(), Some(&0));
    }

    #[tokio::test]
    async fn finishes_without_a_request_when_the_part_file_is_already_whole() {
        let body = body(50_000);
        let server = Server::start(body.clone(), true);
        let dest = temp("whole.bin");
        std::fs::write(part_path(&dest), &body).unwrap();
        download(&client(), &server.url, &dest, &expected(&body), |_| {})
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        assert!(server.ranges.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn discards_a_part_file_that_is_too_long() {
        let body = body(10_000);
        let server = Server::start(body.clone(), true);
        let dest = temp("too-long.bin");
        std::fs::write(part_path(&dest), vec![0u8; 20_000]).unwrap();
        download(&client(), &server.url, &dest, &expected(&body), |_| {})
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        // Asking for `bytes=20000-` on a 10 000 byte file would be a 416.
        assert_eq!(server.ranges.lock().unwrap().as_slice(), [""]);
    }

    #[tokio::test]
    async fn stops_at_the_expected_size() {
        let body = body(10_000);
        let server = Server::start(body.clone(), true);
        let dest = temp("truncated.bin");
        let head = expected(&body[..5_000]);
        download(&client(), &server.url, &dest, &head, |_| {})
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body[..5_000]);
    }

    #[tokio::test]
    async fn rejects_bytes_that_do_not_match_the_digest() {
        let body = body(10_000);
        let server = Server::start(body.clone(), true);
        let dest = temp("corrupt.bin");
        let mut wrong = expected(&body);
        wrong.sha256.replace_range(
            ..1,
            if wrong.sha256.starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        let error = download(&client(), &server.url, &dest, &wrong, |_| {})
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Sha256 { .. }), "{error:?}");
        assert!(
            !part_path(&dest).exists(),
            "a failed digest leaves no part file behind"
        );
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn rejects_a_body_shorter_than_expected() {
        let body = body(10_000);
        let server = Server::start(body.clone(), true);
        let dest = temp("short.bin");
        let mut wrong = expected(&body);
        wrong.size += 1;
        let error = download(&client(), &server.url, &dest, &wrong, |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Size { got, .. } if got == 10_000),
            "{error:?}"
        );
        assert!(!part_path(&dest).exists());
    }
    #[tokio::test]
    async fn reports_error_statuses_as_http_errors() {
        let server = Server::start(b"unused".to_vec(), true);
        let dest = temp("missing.bin");
        let url = server.url.replace("/file", "/missing");
        let error = download(&client(), &url, &dest, &expected(b""), |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Http { ref source, .. } if source.status() == Some(reqwest::StatusCode::NOT_FOUND)),
            "{error:?}"
        );
        assert!(!part_path(&dest).exists());
    }
}
