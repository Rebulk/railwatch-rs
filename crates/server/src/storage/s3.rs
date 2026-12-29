//! Laravel Rust's lightweight S3-compatible disk signs path-style requests
//! against the configured endpoint. Despite the driver's name, it requires
//! neither a Laravel Cloud account nor an AWS SDK credential provider.
//! The CLI and dedicated backup thread each drive a disk for one pass.

use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{TryStreamExt, stream};
use laravel::config::filesystems::LaravelCloudDisk;
use laravel::storage::{ByteStream, Bytes, Disk, StorageManager};
use tokio::runtime::Runtime;

#[derive(Clone)]
pub struct S3 {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    /// Key prefix inside the bucket ("" or "railwatch/").
    pub prefix: String,
}

impl std::fmt::Debug for S3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3").field("endpoint", &self.endpoint).field("bucket", &self.bucket).field("prefix", &self.prefix).finish_non_exhaustive()
    }
}

pub(super) struct BackupDisk<'a> {
    s3: &'a S3,
    runtime: Runtime,
    prefix: &'a str,
}

impl S3 {
    pub(super) fn open(&self) -> Result<BackupDisk<'_>, String> {
        // Disk paths normalize empty and "." segments. Never silently write
        // to a different prefix or list the root of a shared bucket.
        if !self.prefix.is_empty() && self.prefix.strip_suffix('/').is_none_or(|p| p.split('/').any(|s| matches!(s, "" | "." | ".."))) {
            return Err("backup_s3_prefix must be a relative directory without empty, . or .. segments".into());
        }
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        Ok(BackupDisk { s3: self, runtime, prefix: &self.prefix })
    }

    /// The doctor command probes a bucket without running a backup.
    pub fn list(&self, directory: &str) -> Result<Vec<String>, String> {
        self.open()?.list(directory)
    }
}

impl BackupDisk<'_> {
    /// A disk with an HTTP client of its own, for one operation. A pass
    /// copies a database between two of them, for longer than S3 keeps an
    /// idle connection open (about 20 s), and nothing runs this runtime
    /// meanwhile to see it close: the next request went out on the dead
    /// connection and failed the pass.
    fn disk(&self) -> Result<Disk, String> {
        let mut config = LaravelCloudDisk::new(&self.s3.bucket, &self.s3.endpoint, &self.s3.access_key, &self.s3.secret_key);
        config.region.clone_from(&self.s3.region);
        StorageManager::new(&Default::default(), Path::new(".")).build(config).map_err(|e| format!("backup disk: {e:#}"))
    }

    fn wait<T>(&self, future: impl Future<Output = laravel::Result<T>>) -> Result<T, String> {
        self.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(600), future)
                .await
                .map_err(|_| "backup storage timed out after 600s".to_string())?
                .map_err(|e| format!("{e:#}"))
        })
    }

    /// Let the disk assemble and upload parts as zstd produces bytes, so
    /// even multi-gigabyte snapshots never need a full compressed buffer.
    pub(super) fn put(&self, name: &str, mut reader: impl Read + Send + 'static) -> Result<u64, String> {
        let key = format!("{}{name}", self.prefix);
        let written = Arc::new(AtomicU64::new(0));
        let counter = written.clone();
        let chunks = stream::iter(std::iter::from_fn(move || {
            let mut buf = vec![0; 128 * 1024];
            match reader.read(&mut buf) {
                Ok(0) => None,
                Ok(n) => {
                    counter.fetch_add(n as u64, Ordering::Relaxed);
                    buf.truncate(n);
                    Some(Ok(Bytes::from(buf)))
                }
                Err(e) => Some(Err(e)),
            }
        }));
        let disk = self.disk()?;
        self.wait(disk.write_stream(&key, chunks)).map_err(|e| format!("PUT {key}: {e}"))?;
        Ok(written.load(Ordering::Relaxed))
    }

    /// Disk::get is capped at 8 MiB. Feed the response directly to the
    /// bounded restore decoder, including objects from older releases.
    pub(super) fn get(&self, name: &str) -> Result<impl Read + '_, String> {
        let key = format!("{}{name}", self.prefix);
        let disk = self.disk()?;
        let file = self.wait(disk.read_stream(&key)).map_err(|e| format!("GET {key}: {e}"))?;
        Ok(Download { disk: self, stream: file.stream, chunk: Bytes::new() })
    }

    pub(super) fn list(&self, directory: &str) -> Result<Vec<String>, String> {
        let path = format!("{}{directory}", self.prefix);
        let disk = self.disk()?;
        let mut entries = disk.all_files(&path);
        let mut keys = Vec::new();
        while let Some(key) = self.wait(entries.try_next()).map_err(|e| format!("LIST {path}: {e}"))? {
            if !key.starts_with(&path) {
                return Err(format!("LIST {path}: unexpected key outside the requested prefix"));
            }
            keys.push(key[self.prefix.len()..].to_owned());
        }
        Ok(keys)
    }
}

struct Download<'a> {
    disk: &'a BackupDisk<'a>,
    stream: ByteStream,
    chunk: Bytes,
}

impl Read for Download<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.chunk.is_empty() {
            let Some(chunk) = self.disk.wait(self.stream.try_next()).map_err(io::Error::other)? else { return Ok(0) };
            self.chunk = chunk;
        }
        let n = buf.len().min(self.chunk.len());
        buf[..n].copy_from_slice(&self.chunk.split_to(n));
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::backup;
    use axum::Router;
    use axum::extract::{DefaultBodyLimit, Query};
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use rusqlite::Connection;
    use std::collections::HashMap;
    use std::sync::Mutex;

    fn settings(endpoint: String) -> S3 {
        S3 {
            endpoint,
            region: "test-region".into(),
            bucket: "rw-bucket".into(),
            prefix: "a + b/".into(),
            access_key: "test-access".into(),
            secret_key: "test-secret".into(),
        }
    }

    #[test]
    fn ambiguous_prefixes_are_never_silently_normalized() {
        let mut cfg = settings("http://127.0.0.1".into());
        for prefix in ["/", "a//b/", "a/./", "a/../"] {
            cfg.prefix = prefix.into();
            assert!(cfg.open().is_err());
        }
        assert!(!format!("{cfg:?}").contains("test-secret"));
    }

    /// An upload opens its own connection: the one an earlier operation of
    /// the pass left idle may have been closed by S3 while a database was
    /// being copied.
    #[test]
    fn an_upload_does_not_reuse_an_idle_connection() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = settings(format!("http://{}", listener.local_addr().unwrap()));
        let connections = Arc::new(AtomicU64::new(0));
        let accepted = connections.clone();
        std::thread::spawn(move || {
            for mut c in listener.incoming().map_while(Result::ok) {
                accepted.fetch_add(1, Ordering::SeqCst);
                // Keep-alive: answers for as long as the client sends.
                std::thread::spawn(move || {
                    let (mut seen, mut buf) = (Vec::new(), [0u8; 4096]);
                    while let Ok(n) = c.read(&mut buf)
                        && n > 0
                    {
                        seen.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&seen).to_ascii_lowercase();
                        let Some((head, _)) = text.split_once("\r\n\r\n") else { continue };
                        let body = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.trim().parse().unwrap());
                        if seen.len() >= head.len() + 4 + body {
                            seen.clear();
                            let xml = "<ListBucketResult></ListBucketResult>";
                            c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{xml}", xml.len()).as_bytes()).unwrap();
                        }
                    }
                });
            }
        });
        let disk = cfg.open().unwrap();
        assert!(disk.list("tenants/").unwrap().is_empty());
        let before = connections.load(Ordering::SeqCst);
        disk.put("tenants/a.sqlite3.zst", &b"copy"[..]).unwrap();
        assert!(connections.load(Ordering::SeqCst) > before, "the upload went out on the listing's connection");
    }

    /// Exercise the real disk against a path-style bucket. Listing one
    /// object per page makes the restore depend on following pagination.
    #[tokio::test]
    async fn signed_prefixed_backup_lists_every_page_and_restores_control_last() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = settings(format!("http://{}/", listener.local_addr().unwrap()));
        let objects = Arc::new(Mutex::new(HashMap::<String, Bytes>::new()));
        let app = Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes| {
            let objects = objects.clone();
            async move {
                let auth = headers["authorization"].to_str().unwrap();
                assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=test-access/") && auth.contains("/test-region/s3/aws4_request"));
                if uri.path() == "/rw-bucket" {
                    assert_eq!(q["list-type"], "2");
                    assert_eq!(q["prefix"], "a + b/");
                    let xml = if let Some(token) = q.get("continuation-token") {
                        assert_eq!(token, "a+/=");
                        "<Contents><Key>a + b/tenants/old.sqlite3.zst</Key></Contents>"
                    } else {
                        "<Contents><Key>a + b/control/latest.sqlite3.zst</Key></Contents><IsTruncated>true</IsTruncated><NextContinuationToken>a+/=</NextContinuationToken>"
                    };
                    return format!("<ListBucketResult>{xml}</ListBucketResult>").into_response();
                }
                let key = uri.path().strip_prefix("/rw-bucket/a%20%2B%20b/").unwrap();
                let mut objects = objects.lock().unwrap();
                if method == Method::PUT {
                    objects.insert(key.to_owned(), body);
                    return StatusCode::OK.into_response();
                }
                if key.starts_with("control/") {
                    assert!(!objects.contains_key("tenants/old.sqlite3.zst"));
                }
                objects.remove(key).unwrap().into_response()
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::task::spawn_blocking(move || {
            let root = std::env::temp_dir().join(format!("rw-s3-{}", uuid::Uuid::new_v4()));
            let tenants = root.join("telemetry");
            std::fs::create_dir_all(&tenants).unwrap();
            for file in ["control.sqlite3", "telemetry/old.sqlite3"] {
                let db = Connection::open(root.join(file)).unwrap();
                db.execute_batch("CREATE TABLE data (v TEXT)").unwrap();
                db.execute("INSERT INTO data VALUES (?)", [file]).unwrap();
            }
            let mut uploaded = backup::Uploaded::default();
            let first = backup::run_pass(&cfg, &root, &tenants, 0, &mut uploaded).unwrap();
            assert_eq!(first.snapshots, 2);
            assert!(first.bytes_compressed > 0);
            assert_eq!(backup::run_pass(&cfg, &root, &tenants, 0, &mut uploaded).unwrap().unchanged, 2);
            let target = root.join("restored");
            assert_eq!(backup::restore(&cfg, &target).unwrap().files, 2);
            for file in ["control.sqlite3", "telemetry/old.sqlite3"] {
                let db = Connection::open(target.join(file)).unwrap();
                assert_eq!(db.query_row("SELECT v FROM data", [], |r| r.get::<_, String>(0)).unwrap(), file);
            }
            drop(uploaded);
            std::fs::remove_dir_all(root).unwrap();
        })
        .await
        .unwrap();
        server.abort();
    }

    /// Production snapshots regularly exceed the disk's 8 MiB get limit.
    /// The object must still download as the original contiguous byte stream.
    #[tokio::test]
    async fn large_objects_round_trip_through_multipart_uploads() {
        const PART: usize = 8 * 1024 * 1024;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = settings(format!("http://{}", listener.local_addr().unwrap()));
        let object = Arc::new(Mutex::new(Vec::<u8>::new()));
        let app = Router::new()
            .fallback(move |method: Method, Query(q): Query<HashMap<String, String>>, body: Bytes| {
                let object = object.clone();
                async move {
                    if method == Method::GET {
                        return std::mem::take(&mut *object.lock().unwrap()).into_response();
                    }
                    if q.contains_key("uploads") {
                        return "<InitiateMultipartUploadResult><UploadId>1</UploadId></InitiateMultipartUploadResult>".into_response();
                    }
                    assert_eq!(q["uploadId"], "1");
                    if method == Method::PUT {
                        assert_eq!(body.len(), if q["partNumber"] == "1" { PART } else { 91 });
                        object.lock().unwrap().extend_from_slice(&body);
                        return ([("etag", "tag")], "").into_response();
                    }
                    assert!(std::str::from_utf8(&body).unwrap().contains("<PartNumber>2</PartNumber>"));
                    "<CompleteMultipartUploadResult/>".into_response()
                }
            })
            .layer(DefaultBodyLimit::max(PART));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::task::spawn_blocking(move || {
            let disk = cfg.open().unwrap();
            let mut uploaded = Vec::new();
            let size = PART as u64 + 91;
            assert_eq!(disk.put("large", io::repeat(17).take(size)).unwrap(), size);
            assert_eq!(disk.get("large").unwrap().read_to_end(&mut uploaded).unwrap() as u64, size);
            assert!(uploaded.iter().all(|&b| b == 17));
        })
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn failed_requests_are_not_treated_as_missing_objects_or_empty_lists() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = settings(format!("http://{}", listener.local_addr().unwrap()));
        cfg.prefix.clear();
        let app = Router::new().fallback(|| async { (StatusCode::FORBIDDEN, "<Error><Code>AccessDenied</Code></Error>") });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::task::spawn_blocking(move || {
            let disk = cfg.open().unwrap();
            let list = disk.list("control/").unwrap_err();
            let put = disk.put("control/test", io::empty()).unwrap_err();
            let get = disk.get("control/test").err().unwrap();
            for (error, operation) in [(list, "LIST control/"), (put, "PUT control/test"), (get, "GET control/test")] {
                assert!(error.contains(operation) && error.contains("AccessDenied"), "{error}");
            }
        })
        .await
        .unwrap();
        server.abort();
    }
}
