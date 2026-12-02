//! Cached identification of the configured core, separate from the panel version.
//!
//! The panel polls state frequently. Only a different binary path or changed
//! executable metadata may launch another `version` command.

use std::fs;
#[cfg(unix)]
use std::io::{self, Read};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::sync::Mutex;
#[cfg(unix)]
use std::thread;
use std::time::{Duration, SystemTime};
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
const MAX_OUTPUT: usize = 1024;
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
struct BinaryKey {
    path: PathBuf,
    size: Option<u64>,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    identity: Option<(u64, u64)>,
}

impl BinaryKey {
    fn for_path(path: &str) -> Self {
        let metadata = fs::metadata(path).ok();
        Self {
            path: PathBuf::from(path),
            size: metadata.as_ref().map(fs::Metadata::len),
            modified: metadata.as_ref().and_then(|m| m.modified().ok()),
            #[cfg(unix)]
            identity: metadata.as_ref().map(|m| {
                use std::os::unix::fs::MetadataExt;
                (m.dev(), m.ino())
            }),
        }
    }
}

#[derive(Default)]
struct Cache {
    entry: Option<(BinaryKey, Option<String>)>,
}

impl Cache {
    fn get_with(&mut self, key: BinaryKey, probe: impl FnOnce() -> Option<String>) -> Option<String> {
        if let Some((cached_key, value)) = &self.entry {
            if cached_key == &key {
                return value.clone();
            }
        }
        // Cache failures too: a missing/broken executable should not be spawned
        // on every poll. Installing/replacing it changes the metadata key.
        let value = if key.size.is_some() { probe() } else { None };
        self.entry = Some((key, value.clone()));
        value
    }
}

static CACHE: Mutex<Cache> = Mutex::new(Cache { entry: None });

pub fn get(binary: &str) -> Option<String> {
    let key = BinaryKey::for_path(binary);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.get_with(key, || probe(binary, TIMEOUT))
}

#[cfg(unix)]
fn probe(binary: &str, timeout: Duration) -> Option<String> {
    use std::os::fd::AsRawFd;

    let started = Instant::now();
    let mut command = Command::new(binary);
    command.arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            // A concurrent write can briefly make a binary or wrapper busy.
            // Retry this transient exec error only, within
            // the same deadline used for the running version command.
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) && started.elapsed() < timeout => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_error) => {
                #[cfg(test)]
                eprintln!("core version spawn failed for {binary}: {_error}");
                return None;
            }
        }
    };
    let mut stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    // The pipe can stay open after the direct child exits if a wrapper starts
    // another process. Nonblocking reads need no reader thread or EOF, and
    // dropping stdout below always releases this daemon's read descriptor.
    let fd = stdout.as_raw_fd();
    // SAFETY: fd belongs to the live ChildStdout; neither fcntl takes ownership.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        #[cfg(test)]
        eprintln!("core version nonblocking setup failed: {}", io::Error::last_os_error());
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let mut bytes = Vec::new();
    loop {
        if let Err(_error) = read_available(&mut stdout, &mut bytes) {
            #[cfg(test)]
            eprintln!("core version pipe read failed: {_error}");
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    #[cfg(test)]
                    eprintln!("core version command failed: {status}");
                    return None;
                }
                // Include bytes written between the previous read and exit.
                read_available(&mut stdout, &mut bytes).ok()?;
                let result = parse_version(&bytes);
                #[cfg(test)]
                if result.is_none() {
                    eprintln!("core version banner rejected: {:?}", String::from_utf8_lossy(&bytes));
                }
                return result;
            }
            Ok(None) if started.elapsed() < timeout => thread::sleep(Duration::from_millis(10)),
            _result => {
                #[cfg(test)]
                eprintln!("core version wait failed after {:?}: {_result:?}", started.elapsed());
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(unix)]
fn read_available(reader: &mut impl Read, bytes: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0; MAX_OUTPUT];
    while bytes.len() < MAX_OUTPUT {
        let remaining = MAX_OUTPUT - bytes.len();
        match reader.read(&mut buffer[..remaining]) {
            Ok(0) => break,
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

// The daemon targets Unix/OpenWrt. On other platforms, report an unavailable
// core version rather than introducing a potentially blocking pipe reader.
#[cfg(not(unix))]
fn probe(_binary: &str, _timeout: Duration) -> Option<String> {
    None
}

fn parse_version(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut fields = text.lines().next()?.split_whitespace();
    if fields.next()? != "Xray" {
        return None;
    }
    let version = fields.next()?;
    let mut parts = version.split('.');
    for _ in 0..3 {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    if parts.next().is_some() {
        return None;
    }
    Some(version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn reads_only_a_core_version_from_the_banner() {
        assert_eq!(
            parse_version(b"Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6\nA unified platform\n"),
            Some("26.11.9".into())
        );
        assert_eq!(parse_version(b"Xray 1.8.24 (Xray)"), Some("1.8.24".into()));
        for invalid in [
            b"xrayopd 0.2.3".as_slice(),
            b"Warning: Xray 26.11.9",
            b"Xray <script>alert(1)</script>",
            b"Xray 26.11",
            b"Xray 26..9",
            b"Xray 26.11.9.extra",
        ] {
            assert_eq!(parse_version(invalid), None);
        }
    }

    #[test]
    fn cache_tracks_the_executable_and_caches_failures() {
        let calls = Cell::new(0);
        let mut cache = Cache::default();
        let key = |path, size| BinaryKey {
            path: PathBuf::from(path),
            size: Some(size),
            modified: None,
            #[cfg(unix)]
            identity: Some((1, 1)),
        };
        let probe = || {
            calls.set(calls.get() + 1);
            Some("26.11.9".into())
        };
        assert_eq!(cache.get_with(key("/usr/bin/xray", 100), probe), Some("26.11.9".into()));
        cache.get_with(key("/usr/bin/xray", 100), probe);
        assert_eq!(calls.get(), 1, "polling must not spawn the core again");
        cache.get_with(key("/usr/bin/xray", 101), probe);
        cache.get_with(key("/usr/local/bin/xray", 101), probe);
        assert_eq!(calls.get(), 3, "replacement and path changes invalidate the cache");
        cache.get_with(key("/usr/bin/broken-xray", 1), || None);
        cache.get_with(key("/usr/bin/broken-xray", 1), probe);
        assert_eq!(calls.get(), 3, "a failed version query is cached too");
    }

    #[cfg(unix)]
    #[test]
    fn changed_inode_invalidates_an_otherwise_identical_binary() {
        let mut cache = Cache::default();
        let key = |ino| BinaryKey {
            path: PathBuf::from("/usr/bin/xray"),
            size: Some(100),
            modified: None,
            identity: Some((1, ino)),
        };
        cache.get_with(key(1), || Some("26.3.27".into()));
        assert_eq!(cache.get_with(key(2), || Some("26.11.9".into())), Some("26.11.9".into()));
    }

    #[cfg(unix)]
    #[test]
    fn version_probe_reaps_a_hung_executable() {
        use std::os::unix::fs::PermissionsExt;
        let unique = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("xrayop-core-version-{}-{unique}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let executable = dir.join("xray");
        fs::write(&executable, "#!/bin/sh\nprintf 'Xray 26.11.9 (Xray)\\n'\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(probe(executable.to_str().unwrap(), TIMEOUT), Some("26.11.9".into()));
        fs::write(&executable, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
        assert_eq!(probe(executable.to_str().unwrap(), Duration::from_millis(100)), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn version_probe_does_not_wait_for_a_descendants_open_stdout() {
        use std::os::unix::fs::PermissionsExt;
        let unique = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("xrayop-core-version-pipe-{}-{unique}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let executable = dir.join("xray");
        let pidfile = dir.join("descendant.pid");
        // The orphan retains stdout forever, with no pending bytes or EOF.
        // The parent writes a valid version and exits successfully.
        fs::write(&executable, format!(
            "#!/bin/sh\n(while :; do :; done) &\nprintf '%s' \"$!\" > '{}'\nprintf 'Xray 26.11.9 (Xray)\\n'\n",
            pidfile.display()
        )).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let result = probe(executable.to_str().unwrap(), TIMEOUT);
        let pid: libc::pid_t = fs::read_to_string(&pidfile).unwrap().parse().unwrap();
        // SAFETY: this PID was created by our private temporary test script.
        unsafe { libc::kill(pid, libc::SIGKILL); }
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(result, Some("26.11.9".into()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn version_probe_retries_a_transient_executable_write_lock() {
        use std::os::unix::fs::PermissionsExt;
        let unique = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("xrayop-core-version-busy-{}-{unique}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let executable = dir.join("xray");
        fs::write(&executable, "#!/bin/sh\nprintf 'Xray 26.11.9 (Xray)\\n'\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let writer = fs::OpenOptions::new().write(true).open(&executable).unwrap();
        let holder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            drop(writer);
        });
        let result = probe(executable.to_str().unwrap(), TIMEOUT);
        holder.join().unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(result, Some("26.11.9".into()));
    }
}
