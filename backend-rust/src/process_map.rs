//! Local process attribution for kernel sockets.
//!
//! `NETLINK_SOCK_DIAG` reports each socket's inode and owning uid. Every open socket also appears
//! as a `socket:[<inode>]` link under `/proc/<pid>/fd`, so scanning those links tells which program
//! on this host owns the connection. Without root only the current user's processes can be read;
//! other sockets keep their uid/user but report no PID (never guessed).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub name: Option<String>,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub uid: Option<u32>,
    pub user: Option<String>,
}

/// Inode -> owning process, rebuilt from `/proc` on demand.
#[derive(Default)]
pub struct ProcessResolver {
    by_inode: HashMap<u32, (u32, String, Option<String>, Option<String>)>,
    users: HashMap<u32, String>,
}

impl ProcessResolver {
    pub fn new() -> Self {
        let mut r = Self::default();
        r.users = read_passwd(Path::new("/etc/passwd"));
        r
    }

    /// Rescans `/proc/*/fd` for socket inodes. Cost is proportional to open descriptors of
    /// readable processes (typically a few milliseconds).
    pub fn refresh(&mut self) {
        self.refresh_from(Path::new("/proc"));
    }

    pub fn refresh_from(&mut self, proc_root: &Path) {
        self.by_inode.clear();
        let Ok(entries) = fs::read_dir(proc_root) else { return };
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let dir = entry.path();
            let Ok(fds) = fs::read_dir(dir.join("fd")) else { continue };
            let mut inodes = Vec::new();
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    if let Some(inode) = parse_socket_link(&target.to_string_lossy()) {
                        inodes.push(inode);
                    }
                }
            }
            if inodes.is_empty() {
                continue;
            }
            let name = fs::read_to_string(dir.join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| format!("pid-{pid}"));
            let exe = fs::read_link(dir.join("exe")).ok().map(|p| p.to_string_lossy().into_owned());
            let cmdline = fs::read(dir.join("cmdline")).ok().and_then(|raw| {
                let s = raw
                    .split(|b| *b == 0)
                    .filter(|p| !p.is_empty())
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                (!s.is_empty()).then(|| truncate(&s, 300))
            });
            for inode in inodes {
                self.by_inode.insert(inode, (pid, name.clone(), exe.clone(), cmdline.clone()));
            }
        }
    }

    pub fn contains(&self, inode: u32) -> bool {
        self.by_inode.contains_key(&inode)
    }

    pub fn user_name(&self, uid: u32) -> Option<String> {
        self.users.get(&uid).cloned()
    }

    /// Process info for a socket. The uid/user always come from the kernel; PID and program only
    /// when the socket's owner is readable.
    pub fn resolve(&self, inode: u32, uid: u32) -> ProcessInfo {
        let mut info = ProcessInfo {
            uid: Some(uid),
            user: self.user_name(uid).or_else(|| Some(uid.to_string())),
            ..Default::default()
        };
        if inode != 0 {
            if let Some((pid, name, exe, cmd)) = self.by_inode.get(&inode) {
                info.pid = Some(*pid);
                info.name = Some(name.clone());
                info.exe = exe.clone();
                info.cmdline = cmd.clone();
            }
        }
        info
    }
}

pub fn parse_socket_link(target: &str) -> Option<u32> {
    target.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

fn read_passwd(path: &Path) -> HashMap<u32, String> {
    fs::read_to_string(path)
        .map(|s| {
            s.lines()
                .filter_map(|l| {
                    let mut f = l.split(':');
                    let name = f.next()?;
                    let uid = f.nth(1)?.parse().ok()?;
                    Some((uid, name.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

/// The host's name from the kernel, used to label local endpoints.
pub fn local_hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socket_links_only() {
        assert_eq!(parse_socket_link("socket:[12345]"), Some(12345));
        assert_eq!(parse_socket_link("pipe:[12345]"), None);
        assert_eq!(parse_socket_link("/dev/null"), None);
    }

    #[test]
    fn resolves_own_process_socket() {
        // A socket this test process owns must resolve to this PID.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        use std::os::fd::AsRawFd;
        let link = fs::read_link(format!("/proc/self/fd/{}", listener.as_raw_fd())).unwrap();
        let inode = parse_socket_link(&link.to_string_lossy()).unwrap();
        let mut r = ProcessResolver::new();
        r.refresh();
        let uid = unsafe { libc::getuid() };
        let info = r.resolve(inode, uid);
        assert_eq!(info.pid, Some(std::process::id()));
        assert!(info.name.is_some());
        assert_eq!(info.uid, Some(uid));
        // Unknown inode: uid kept, nothing fabricated.
        let unknown = r.resolve(0, uid);
        assert_eq!(unknown.pid, None);
        assert_eq!(unknown.name, None);
    }
}
