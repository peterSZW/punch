use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};

use crate::catalog::{self, ClientRecord, SavedMap};
use crate::config::TcpTune;
use crate::guard::{self, IpGuard, Verdict};
use crate::proto::CtrlMsg;
use crate::util::{self, lock};

#[derive(Debug)]
pub struct MapAck {
    pub status: u8,
    pub message: String,
}

pub struct Client {
    pub id: u64,
    pub name: String,
    pub addr: String,
    pub connected_ms: u64,
    pub token: [u8; 16],
    pub proto: u8,
    pub allow_maps: AtomicBool,
    pub ctrl: mpsc::UnboundedSender<CtrlMsg>,
    pub idle: Mutex<VecDeque<TcpStream>>,
    pub pending_streams: Mutex<HashMap<u32, oneshot::Sender<Result<TcpStream, String>>>>,
    pub pending_acks: Mutex<HashMap<u32, oneshot::Sender<MapAck>>>,
    pub cancel: watch::Sender<bool>,
}

pub struct MapState {
    pub id: u32,
    pub client_name: String,
    pub bind_ip: Mutex<String>,
    pub bind_port: AtomicU16,
    pub target_host: Mutex<String>,
    pub target_port: AtomicU16,
    pub reverse: AtomicBool,
    pub stop: Mutex<watch::Sender<bool>>,
    pub active: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub accepts: AtomicU64,
    pub fail_count: AtomicU64,
    pub last_error: Mutex<String>,
    pub last_error_ms: AtomicU64,
    pub last_event_ms: AtomicU64,
}

impl MapState {
    pub fn bind_text(&self) -> String {
        format!(
            "{}:{}",
            lock(&self.bind_ip),
            self.bind_port.load(Ordering::Relaxed)
        )
    }

    pub fn target_text(&self) -> String {
        format!(
            "{}:{}",
            lock(&self.target_host),
            self.target_port.load(Ordering::Relaxed)
        )
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    pub ts_ms: u64,
    pub kind: String,
    pub client_name: String,
    pub map_id: u32,
    pub message: String,
}

pub struct OpenReq {
    pub client_name: String,
    pub bind_ip: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub fixed_id: Option<u32>,
    pub persist: bool,
    pub reverse: bool,
}

pub struct App {
    pub api_key: Mutex<String>,
    pub config_path: PathBuf,
    pub catalog_path: PathBuf,
    pub records: Mutex<Vec<ClientRecord>>,
    pub tcp: TcpTune,
    pub pipe_size: usize,
    pub max_idle: usize,
    pub pool_idle: u16,
    pub pool_max: u16,
    pub control_addr: SocketAddr,
    pub data_addr: SocketAddr,
    pub web_addr: SocketAddr,
    pub clients: Mutex<HashMap<u64, Arc<Client>>>,
    pub by_name: Mutex<HashMap<String, u64>>,
    pub maps: Mutex<HashMap<u32, Arc<MapState>>>,
    pub next_map: AtomicU32,
    pub next_stream: AtomicU32,
    pub events: Mutex<VecDeque<Event>>,
    pub guard: Mutex<IpGuard>,
    /// 管理页 api key 的下一次允许校验时间。所有 IP 共用，拿着这把锁排队。
    pub admin_login: AsyncMutex<u64>,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub active: AtomicU64,
    pub started_ms: u64,
}

impl App {
    pub fn api_key(&self) -> String {
        lock(&self.api_key).clone()
    }

    pub fn client_by_name(&self, name: &str) -> Option<Arc<Client>> {
        let id = *lock(&self.by_name).get(name)?;
        lock(&self.clients).get(&id).cloned()
    }

    pub fn client_by_id(&self, id: u64) -> Option<Arc<Client>> {
        lock(&self.clients).get(&id).cloned()
    }

    pub fn get_map(&self, id: u32) -> Option<Arc<MapState>> {
        lock(&self.maps).get(&id).cloned()
    }

    pub fn push_event(&self, event: Event) {
        let mut q = lock(&self.events);
        q.push_front(event);
        while q.len() > 200 {
            q.pop_back();
        }
    }

    pub fn note_map_error(&self, map: &MapState, msg: &str) {
        if msg.is_empty() {
            return;
        }
        map.fail_count.fetch_add(1, Ordering::Relaxed);
        let mut cur = lock(&map.last_error);
        let changed = cur.as_str() != msg;
        if changed {
            *cur = msg.to_string();
        }
        drop(cur);
        let now = util::now_ms();
        map.last_error_ms.store(now, Ordering::Relaxed);
        let prev = map.last_event_ms.load(Ordering::Relaxed);
        if changed || now.saturating_sub(prev) > 5_000 {
            map.last_event_ms.store(now, Ordering::Relaxed);
            let kind = if msg.starts_with("listen failed") {
                "listen_fail"
            } else {
                "target_error"
            };
            self.push_event(Event {
                ts_ms: now,
                kind: kind.to_string(),
                client_name: map.client_name.clone(),
                map_id: map.id,
                message: msg.to_string(),
            });
            warn!("map error client={} map={}: {msg}", map.client_name, map.id);
        }
    }

    pub fn clear_map_error(&self, map: &MapState) {
        *lock(&map.last_error) = String::new();
        map.last_error_ms.store(0, Ordering::Relaxed);
    }

    pub fn find_record(&self, name: &str) -> Option<ClientRecord> {
        lock(&self.records).iter().find(|r| r.name == name).cloned()
    }

    pub fn find_secret(&self, secret: &str) -> Option<ClientRecord> {
        lock(&self.records)
            .iter()
            .find(|r| util::keys_equal(&r.secret, secret))
            .cloned()
    }

    pub fn find_listener(&self, ip: &str, port: u16) -> Option<Arc<MapState>> {
        lock(&self.maps)
            .values()
            .find(|m| {
                !m.reverse.load(Ordering::Relaxed)
                    && lock(&m.bind_ip).as_str() == ip
                    && m.bind_port.load(Ordering::Relaxed) == port
            })
            .cloned()
    }

    /// 同一把 secret 只能留一条控制连接。已经在线时拒绝新的登录，原来的会话不动。
    /// 名字还在、连接已经没了，才允许这次接上。
    pub fn insert_client(&self, client: Arc<Client>) -> bool {
        let mut names = lock(&self.by_name);
        if let Some(old_id) = names.get(&client.name).copied() {
            if lock(&self.clients).contains_key(&old_id) {
                return false;
            }
        }
        names.insert(client.name.clone(), client.id);
        drop(names);
        lock(&self.clients).insert(client.id, client);
        true
    }

    pub fn save_catalog(&self) -> Result<(), String> {
        if self.catalog_path.as_os_str().is_empty() {
            return Ok(());
        }
        let clients = lock(&self.records).clone();
        let mut maps: Vec<SavedMap> = lock(&self.maps)
            .values()
            .map(|m| SavedMap {
                id: m.id,
                client_name: m.client_name.clone(),
                bind_ip: lock(&m.bind_ip).clone(),
                bind_port: m.bind_port.load(Ordering::Relaxed),
                target_host: lock(&m.target_host).clone(),
                target_port: m.target_port.load(Ordering::Relaxed),
                reverse: m.reverse.load(Ordering::Relaxed),
            })
            .collect();
        maps.sort_by_key(|m| m.id);
        catalog::save(&self.catalog_path, &clients, &maps).map_err(|err| err.to_string())
    }

    pub fn ip_gate(&self, ip: IpAddr) -> Verdict {
        let mut guard = lock(&self.guard);
        if let Err(err) = guard.refresh() {
            warn!("读取 IP 限制失败: {err}");
        }
        guard.gate(guard::canonical(ip), util::now_ms())
    }

    /// 记一次错误的客户端 secret。暂停和拉黑期间的尝试不记。
    pub fn record_bad_password(&self, ip: IpAddr) -> Verdict {
        let saved = {
            let mut guard = lock(&self.guard);
            guard.fail(ip, util::now_ms())
        };
        let verdict = match saved {
            Ok(verdict) => verdict,
            Err(err) => {
                warn!("保存 IP 限制失败: {err}");
                self.ip_gate(ip)
            }
        };
        match &verdict {
            Verdict::Delayed { fails, until_ms } => {
                let message = format!("{ip} 密码错误 {fails} 次，暂停到 {until_ms}");
                warn!("{message}");
                self.push_event(Event {
                    ts_ms: util::now_ms(),
                    kind: "ip_delayed".into(),
                    client_name: String::new(),
                    map_id: 0,
                    message,
                });
            }
            Verdict::Banned { fails } => {
                let message = format!("{ip} 密码错误累计 {fails} 次，已拉黑");
                warn!("{message}");
                self.push_event(Event {
                    ts_ms: util::now_ms(),
                    kind: "ip_banned".into(),
                    client_name: String::new(),
                    map_id: 0,
                    message,
                });
                self.kick_ip(ip);
            }
            Verdict::Open { .. } => {}
        }
        verdict
    }

    /// 记一次错误的管理页 api key。满 10 次拉黑。已经拉黑的尝试不记。
    pub fn record_admin_fail(&self, ip: IpAddr) -> Verdict {
        let saved = {
            let mut guard = lock(&self.guard);
            guard.admin_fail(ip, util::now_ms())
        };
        let verdict = match saved {
            Ok(verdict) => verdict,
            Err(err) => {
                warn!("保存 IP 限制失败: {err}");
                self.ip_gate(ip)
            }
        };
        match &verdict {
            Verdict::Banned { fails } => {
                let message = format!("{ip} 管理页 api key 错误 {fails} 次，已拉黑");
                warn!("{message}");
                self.push_event(Event {
                    ts_ms: util::now_ms(),
                    kind: "ip_banned".into(),
                    client_name: String::new(),
                    map_id: 0,
                    message,
                });
                self.kick_ip(ip);
            }
            Verdict::Open { fails } => {
                warn!("{ip} 管理页 api key 错误 {fails} 次");
            }
            Verdict::Delayed { .. } => {}
        }
        verdict
    }

    pub fn clear_ip(&self, ip: IpAddr) -> Result<bool, String> {
        lock(&self.guard).clear(ip).map_err(|err| err.to_string())
    }

    fn kick_ip(&self, ip: IpAddr) {
        let ip = guard::canonical(ip);
        for client in lock(&self.clients).values() {
            if socket_ip(&client.addr) == Some(ip) {
                let _ = client.cancel.send(true);
            }
        }
    }

    pub fn disconnect_client(&self, id: u64, name: &str) {
        {
            let mut names = lock(&self.by_name);
            if names.get(name).copied() == Some(id) {
                names.remove(name);
            }
        }
        if let Some(client) = lock(&self.clients).remove(&id) {
            let _ = client.cancel.send(true);
            fail_client_waiters(&client);
        }
    }
}

fn socket_ip(addr: &str) -> Option<IpAddr> {
    addr.parse::<SocketAddr>()
        .ok()
        .map(|socket| guard::canonical(socket.ip()))
}

pub fn fail_client_waiters(client: &Client) {
    for (_, tx) in lock(&client.pending_streams).drain() {
        let _ = tx.send(Err("client disconnected".into()));
    }
    for (_, tx) in lock(&client.pending_acks).drain() {
        let _ = tx.send(MapAck {
            status: 1,
            message: "client disconnected".into(),
        });
    }
    lock(&client.idle).clear();
}
