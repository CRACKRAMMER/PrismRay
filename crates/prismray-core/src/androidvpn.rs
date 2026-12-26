// SPDX-License-Identifier: MPL-2.0

use std::sync::{Arc, Mutex, RwLock};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::deserialize_null_default;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AndroidVpnConfig {
    #[serde(default)]
    pub protect_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_path: String,
    #[serde(default)]
    pub tun_fd: i32,
    #[serde(default)]
    pub mixed_port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub per_app_mode: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub per_app_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hev_available: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AndroidVpnStatus {
    pub active: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protect_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_path: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub tun_fd: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub mixed_port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub per_app_mode: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub per_app_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

impl Default for AndroidVpnStatus {
    fn default() -> Self {
        Self {
            active: false,
            protect_path: String::new(),
            owner_path: String::new(),
            tun_fd: 0,
            mixed_port: 0,
            per_app_mode: "all".into(),
            per_app_packages: Vec::new(),
            updated_at: String::new(),
        }
    }
}

pub struct AndroidVpnManager {
    status: RwLock<AndroidVpnStatus>,
}

impl Default for AndroidVpnManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AndroidVpnManager {
    pub fn new() -> Self {
        Self {
            status: RwLock::new(AndroidVpnStatus::default()),
        }
    }

    pub fn start(&self, cfg: AndroidVpnConfig) -> Result<AndroidVpnStatus, String> {
        let mode = match cfg.per_app_mode.trim().to_ascii_lowercase().as_str() {
            "" | "all" => "all".to_string(),
            "whitelist" => "whitelist".to_string(),
            "blacklist" => "blacklist".to_string(),
            _ => {
                return Err(format!(
                    "invalid per_app_mode {:?} (expected all, whitelist, or blacklist)",
                    cfg.per_app_mode
                ));
            }
        };
        if cfg.protect_path.trim().is_empty() {
            return Err("protect_path is required".into());
        }
        let pkgs: Vec<String> = cfg
            .per_app_packages
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();

        let next = AndroidVpnStatus {
            active: true,
            protect_path: cfg.protect_path.trim().to_string(),
            owner_path: cfg.owner_path.trim().to_string(),
            tun_fd: cfg.tun_fd,
            mixed_port: cfg.mixed_port,
            per_app_mode: mode,
            per_app_packages: pkgs,
            updated_at: Utc::now().to_rfc3339(),
        };
        *self.status.write().unwrap() = next.clone();
        Ok(next)
    }

    pub fn stop(&self) -> AndroidVpnStatus {
        let mut st = self.status.write().unwrap();
        st.active = false;
        st.tun_fd = 0;
        st.updated_at = Utc::now().to_rfc3339();
        st.clone()
    }

    pub fn status(&self) -> AndroidVpnStatus {
        self.status.read().unwrap().clone()
    }
}

pub trait TunEngine: Send + Sync {
    fn start(&self, tun_fd: i32, mixed_port: i32, mtu: i32) -> Result<(), String>;
    fn stop(&self);
}

#[derive(Default)]
struct TunBridgeInner {
    socket_path: String,
    mixed_port: i32,
    mtu: i32,
    engine_alive: bool,
    active_fd: i32,
    closed: bool,
    generation: u64,
    #[cfg(unix)]
    wake_write_fd: i32,
}

#[cfg(unix)]
struct OwnedFd(i32);

#[cfg(unix)]
impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
            self.0 = -1;
        }
    }
}

/// Listens on a private Unix domain socket (`0600`) for an Android VpnService TUN FD
/// sent via `SCM_RIGHTS` and hands it off to `TunEngine`.
pub struct TunBridge {
    engine: Arc<dyn TunEngine>,
    inner: Arc<Mutex<TunBridgeInner>>,
}

impl TunBridge {
    pub fn new(engine: Arc<dyn TunEngine>) -> Self {
        Self {
            engine,
            inner: Arc::new(Mutex::new(TunBridgeInner {
                mtu: 1500,
                active_fd: -1,
                closed: true,
                generation: 0,
                #[cfg(unix)]
                wake_write_fd: -1,
                ..Default::default()
            })),
        }
    }

    pub fn active(&self) -> bool {
        self.inner.lock().unwrap().engine_alive
    }

    pub fn socket_path(&self) -> String {
        self.inner.lock().unwrap().socket_path.clone()
    }

    pub fn traffic_totals(&self) -> (i64, i64) {
        (0, 0)
    }

    #[cfg(unix)]
    pub fn listen(&self, socket_path: &str, mixed_port: i32, mtu: i32) -> Result<String, String> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixListener;
        use std::path::Path;

        self.stop();
        if socket_path.is_empty() {
            return Err("tun socket path is required".into());
        }
        if mixed_port <= 0 {
            return Err(format!("invalid mixed port: {mixed_port}"));
        }
        let mtu = if mtu <= 0 { 1500 } else { mtu };
        if let Some(parent) = Path::new(socket_path).parent() {
            crate::fileutil::ensure_private_dir(parent)
                .map_err(|e| format!("prepare tun socket dir: {e}"))?;
        }
        let _ = std::fs::remove_file(socket_path);
        let listener =
            UnixListener::bind(socket_path).map_err(|e| format!("listen unix tun socket: {e}"))?;
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
        let raw_ln_fd = listener.into_raw_fd();

        let mut pipe_fds = [-1i32; 2];
        if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            unsafe {
                libc::close(raw_ln_fd);
            }
            return Err(format!(
                "create tun wakeup pipe: {}",
                std::io::Error::last_os_error()
            ));
        }
        for fd in [raw_ln_fd, pipe_fds[0], pipe_fds[1]] {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
            }
        }
        let wake_read_fd = pipe_fds[0];
        let wake_write_fd = pipe_fds[1];

        let gen = {
            let mut g = self.inner.lock().unwrap();
            g.generation = g.generation.wrapping_add(1);
            g.socket_path = socket_path.to_string();
            g.mixed_port = mixed_port;
            g.mtu = mtu;
            g.closed = false;
            g.wake_write_fd = wake_write_fd;
            g.generation
        };

        let inner = Arc::clone(&self.inner);
        let engine = Arc::clone(&self.engine);
        std::thread::spawn(move || {
            accept_loop_unix(
                OwnedFd(raw_ln_fd),
                OwnedFd(wake_read_fd),
                gen,
                inner,
                engine,
            );
        });
        Ok(socket_path.to_string())
    }

    #[cfg(not(unix))]
    pub fn listen(
        &self,
        _socket_path: &str,
        _mixed_port: i32,
        _mtu: i32,
    ) -> Result<String, String> {
        Err("android tun bridge is only supported on unix".into())
    }

    pub fn stop(&self) {
        let (sock_path, alive) = {
            let mut g = self.inner.lock().unwrap();
            g.closed = true;
            g.generation = g.generation.wrapping_add(1);
            #[cfg(unix)]
            {
                if g.wake_write_fd >= 0 {
                    let b: u8 = 1;
                    unsafe {
                        libc::write(g.wake_write_fd, &b as *const u8 as *const libc::c_void, 1);
                        libc::close(g.wake_write_fd);
                    }
                    g.wake_write_fd = -1;
                }
            }
            let path = std::mem::take(&mut g.socket_path);
            let was_alive = g.engine_alive;
            g.engine_alive = false;
            g.active_fd = -1;
            (path, was_alive)
        };
        if !sock_path.is_empty() {
            let _ = std::fs::remove_file(sock_path);
        }
        if alive {
            self.engine.stop();
        }
    }
}

#[cfg(unix)]
fn accept_loop_unix(
    ln_fd: OwnedFd,
    wake_read_fd: OwnedFd,
    my_gen: u64,
    inner: Arc<Mutex<TunBridgeInner>>,
    engine: Arc<dyn TunEngine>,
) {
    loop {
        {
            let g = inner.lock().unwrap();
            if g.closed || g.generation != my_gen {
                return;
            }
        }
        let mut fds = [
            libc::pollfd {
                fd: ln_fd.0,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_read_fd.0,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        if fds[1].revents != 0 {
            return;
        }
        if (fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return;
        }
        if (fds[0].revents & libc::POLLIN) == 0 {
            continue;
        }
        let conn_fd = unsafe { libc::accept(ln_fd.0, std::ptr::null_mut(), std::ptr::null_mut()) };
        if conn_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EINTR)
            {
                continue;
            }
            let g = inner.lock().unwrap();
            if g.closed || g.generation != my_gen {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
            let mut cred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let ok = unsafe {
                libc::getsockopt(
                    conn_fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    &mut cred as *mut _ as *mut libc::c_void,
                    &mut cred_len,
                )
            } == 0
                && cred_len as usize == std::mem::size_of::<libc::ucred>()
                && cred.uid == unsafe { libc::geteuid() };
            if !ok {
                unsafe {
                    libc::close(conn_fd);
                }
                continue;
            }
        }
        // Ensure accepted socket is blocking for recvmsg with SO_RCVTIMEO
        unsafe {
            let fl = libc::fcntl(conn_fd, libc::F_GETFL);
            if fl >= 0 {
                libc::fcntl(conn_fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
            }
        }
        handle_scm_rights_conn(conn_fd, my_gen, &inner, &engine);
        unsafe {
            libc::close(conn_fd);
        }
    }
}

#[cfg(unix)]
fn recv_single_fd(sock_fd: i32) -> Option<i32> {
    #[repr(C)]
    union AlignedCmsgBuf {
        _align: [libc::cmsghdr; 0],
        bytes: [u8; 64],
    }
    let mut data = [0u8; 16];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf { bytes: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() } as *mut libc::c_void;
    msg.msg_controllen = std::mem::size_of::<AlignedCmsgBuf>() as _;

    let tv = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            sock_fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let n = unsafe { libc::recvmsg(sock_fd, &mut msg, 0) };
    if n < 0 {
        return None;
    }

    let mut received_fd = -1i32;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let cmsg_len = (*cmsg).cmsg_len as usize;
                let hdr_len = libc::CMSG_LEN(0) as usize;
                if cmsg_len >= hdr_len + std::mem::size_of::<i32>() {
                    let count = (cmsg_len - hdr_len) / std::mem::size_of::<i32>();
                    for i in 0..count {
                        let mut fd = 0i32;
                        std::ptr::copy_nonoverlapping(
                            data_ptr.add(i * std::mem::size_of::<i32>()),
                            &mut fd as *mut i32 as *mut u8,
                            std::mem::size_of::<i32>(),
                        );
                        if received_fd < 0 {
                            received_fd = fd;
                        } else {
                            libc::close(fd);
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if received_fd >= 0 {
        Some(received_fd)
    } else {
        None
    }
}

#[cfg(unix)]
fn handle_scm_rights_conn(
    conn_fd: i32,
    my_gen: u64,
    inner: &Arc<Mutex<TunBridgeInner>>,
    engine: &Arc<dyn TunEngine>,
) {
    let write_ack = |code: u8| unsafe {
        libc::send(conn_fd, &code as *const u8 as *const libc::c_void, 1, 0);
    };

    let Some(received_fd) = recv_single_fd(conn_fd) else {
        write_ack(1);
        return;
    };

    // Release inner lock BEFORE calling engine.stop()/engine.start() to prevent AB-BA
    // deadlocks with ApiServer::op_mu -> TunBridge::stop().
    let (was_alive, mixed_port, mtu) = {
        let mut g = inner.lock().unwrap();
        if g.closed || g.generation != my_gen {
            drop(g);
            unsafe {
                libc::close(received_fd);
            }
            write_ack(1);
            return;
        }
        let was_alive = g.engine_alive;
        g.engine_alive = false;
        g.active_fd = -1;
        (was_alive, g.mixed_port, g.mtu)
    };

    if was_alive {
        engine.stop();
    }
    if engine.start(received_fd, mixed_port, mtu).is_err() {
        unsafe {
            libc::close(received_fd);
        }
        write_ack(1);
        return;
    }

    let aborted = {
        let mut g = inner.lock().unwrap();
        if g.closed || g.generation != my_gen {
            true
        } else {
            g.engine_alive = true;
            g.active_fd = received_fd;
            false
        }
    };
    if aborted {
        engine.stop();
        write_ack(1);
        return;
    }
    write_ack(0);
}
