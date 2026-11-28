//! 按来源 IP 记录密码错误。客户端 secret 每满 5 次暂停 10 分钟，累计 25 次拉黑。
//! 管理页 api key 另计，同一个 IP 累计 10 次直接拉黑。

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const STRIKE: u32 = 5;
pub const BAN_AT: u32 = 25;
pub const ADMIN_BAN_AT: u32 = 10;
pub const DELAY_MS: u64 = 10 * 60 * 1000;
pub const ADMIN_DELAY_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Open { fails: u32 },
    Delayed { fails: u32, until_ms: u64 },
    Banned { fails: u32 },
}

impl Verdict {
    pub fn message(&self) -> String {
        match self {
            Verdict::Open { .. } => "unknown secret".into(),
            Verdict::Delayed { .. } => "密码错误过多，10 分钟后再允许这个 IP".into(),
            Verdict::Banned { .. } => "这个 IP 已被拉黑".into(),
        }
    }
}

#[derive(Clone, Debug)]
struct Rec {
    fails: u32,
    admin_fails: u32,
    cooldown_until_ms: u64,
    banned: bool,
}

pub struct IpGuard {
    path: PathBuf,
    ips: BTreeMap<IpAddr, Rec>,
    seen: Option<SystemTime>,
}

#[derive(Serialize, Deserialize)]
struct FileBody {
    ips: Vec<IpRow>,
}

#[derive(Serialize, Deserialize)]
struct IpRow {
    ip: String,
    fails: u32,
    #[serde(default)]
    admin_fails: u32,
    cooldown_until_ms: u64,
    banned: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LimitRow {
    pub ip: String,
    pub fails: u32,
    pub admin_fails: u32,
    pub banned: bool,
    pub delayed: bool,
    pub cooldown_until_ms: u64,
}

pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// 管理页由本机 nginx 转发时，封禁用请求头里的真实地址。
/// 直连管理端口时忽略这些头，避免对方伪造来源。
pub fn client_addr(peer: IpAddr, real_ip: Option<&str>, forwarded_for: Option<&str>) -> IpAddr {
    let peer = canonical(peer);
    if !peer.is_loopback() {
        return peer;
    }
    if let Some(ip) = header_ip(real_ip, true) {
        return ip;
    }
    if let Some(ip) = header_ip(forwarded_for, false) {
        return ip;
    }
    peer
}

fn header_ip(header: Option<&str>, first: bool) -> Option<IpAddr> {
    let header = header?;
    let parts = header.split(',').map(str::trim).filter(|part| !part.is_empty());
    if first {
        parts.into_iter().find_map(parse_ip)
    } else {
        parts.rev().find_map(parse_ip)
    }
}

pub fn path_for(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join("punch-guard.json")
}

impl IpGuard {
    pub fn load(path: PathBuf) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                path,
                ips: BTreeMap::new(),
                seen: None,
            });
        }
        let text = fs::read_to_string(&path).with_context(|| format!("读取 {}", path.display()))?;
        let body: FileBody = serde_json::from_str(&text)
            .with_context(|| format!("解析 {}", path.display()))?;
        let mut ips = BTreeMap::new();
        for row in body.ips {
            let Ok(ip) = row.ip.parse::<IpAddr>() else {
                continue;
            };
            if row.fails == 0 && row.admin_fails == 0 && !row.banned {
                continue;
            }
            ips.insert(
                canonical(ip),
                Rec {
                    fails: row.fails,
                    admin_fails: row.admin_fails,
                    cooldown_until_ms: row.cooldown_until_ms,
                    banned: row.banned,
                },
            );
        }
        let mut guard = Self {
            path,
            ips,
            seen: None,
        };
        guard.note_mtime();
        Ok(guard)
    }

    /// 文件被 `punch server black rm` 改过时，用磁盘上的记录替换内存。
    pub fn refresh(&mut self) -> Result<()> {
        let seen = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        if seen == self.seen {
            return Ok(());
        }
        let loaded = Self::load(self.path.clone())?;
        self.ips = loaded.ips;
        self.seen = seen;
        Ok(())
    }

    pub fn gate(&self, ip: IpAddr, now: u64) -> Verdict {
        let Some(rec) = self.ips.get(&canonical(ip)) else {
            return Verdict::Open { fails: 0 };
        };
        verdict(rec, now)
    }

    /// 记一次密码错误。暂停或禁止期间不要调用，那些尝试不累计。
    pub fn fail(&mut self, ip: IpAddr, now: u64) -> Result<Verdict> {
        self.refresh()?;
        let ip = canonical(ip);
        let rec = self.ips.entry(ip).or_insert(Rec {
            fails: 0,
            admin_fails: 0,
            cooldown_until_ms: 0,
            banned: false,
        });
        if rec.banned || rec.cooldown_until_ms > now {
            return Ok(verdict(rec, now));
        }
        rec.fails = rec.fails.saturating_add(1);
        if rec.fails >= BAN_AT {
            rec.banned = true;
            rec.cooldown_until_ms = 0;
        } else if rec.fails % STRIKE == 0 {
            rec.cooldown_until_ms = now.saturating_add(DELAY_MS);
        }
        let verdict = verdict(rec, now);
        self.save()?;
        Ok(verdict)
    }

    /// 管理页 api key 错误。累计 10 次拉黑。已经拉黑的尝试不累计。
    pub fn admin_fail(&mut self, ip: IpAddr, _now: u64) -> Result<Verdict> {
        self.refresh()?;
        let ip = canonical(ip);
        let rec = self.ips.entry(ip).or_insert(Rec {
            fails: 0,
            admin_fails: 0,
            cooldown_until_ms: 0,
            banned: false,
        });
        if rec.banned {
            return Ok(Verdict::Banned {
                fails: rec.admin_fails,
            });
        }
        rec.admin_fails = rec.admin_fails.saturating_add(1);
        if rec.admin_fails >= ADMIN_BAN_AT {
            rec.banned = true;
        }
        let verdict = if rec.banned {
            Verdict::Banned {
                fails: rec.admin_fails,
            }
        } else {
            Verdict::Open {
                fails: rec.admin_fails,
            }
        };
        self.save()?;
        Ok(verdict)
    }

    pub fn clear(&mut self, ip: IpAddr) -> Result<bool> {
        self.refresh()?;
        let removed = self.ips.remove(&canonical(ip)).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn list(&mut self, now: u64) -> Vec<LimitRow> {
        let _ = self.refresh();
        self.rows(now)
    }

    pub fn blacklist(&mut self) -> Result<Vec<LimitRow>> {
        self.refresh()?;
        Ok(self.rows(0).into_iter().filter(|row| row.banned).collect())
    }

    fn rows(&self, now: u64) -> Vec<LimitRow> {
        self.ips
            .iter()
            .map(|(ip, rec)| LimitRow {
                ip: ip.to_string(),
                fails: rec.fails,
                admin_fails: rec.admin_fails,
                banned: rec.banned,
                delayed: !rec.banned && rec.cooldown_until_ms > now,
                cooldown_until_ms: rec.cooldown_until_ms,
            })
            .collect()
    }

    fn save(&mut self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("创建目录 {}", parent.display()))?;
            }
        }
        let body = FileBody {
            ips: self
                .ips
                .iter()
                .map(|(ip, rec)| IpRow {
                    ip: ip.to_string(),
                    fails: rec.fails,
                    admin_fails: rec.admin_fails,
                    cooldown_until_ms: rec.cooldown_until_ms,
                    banned: rec.banned,
                })
                .collect(),
        };
        let text = serde_json::to_string_pretty(&body).context("编码 IP 限制")?;
        let name = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("punch-guard.json");
        let tmp = self.path.with_file_name(format!(".{name}.tmp"));
        fs::write(&tmp, text).with_context(|| format!("写入 {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path).with_context(|| format!("替换 {}", self.path.display()))?;
        self.note_mtime();
        Ok(())
    }

    fn note_mtime(&mut self) {
        self.seen = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
    }
}

fn verdict(rec: &Rec, now: u64) -> Verdict {
    if rec.banned {
        Verdict::Banned { fails: rec.fails }
    } else if rec.cooldown_until_ms > now {
        Verdict::Delayed {
            fails: rec.fails,
            until_ms: rec.cooldown_until_ms,
        }
    } else {
        Verdict::Open { fails: rec.fails }
    }
}

pub fn parse_ip(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(canonical(ip));
    }
    text.trim_matches(|c| c == '[' || c == ']')
        .parse::<Ipv6Addr>()
        .ok()
        .map(|ip| canonical(IpAddr::V6(ip)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(dir: &Path) -> IpGuard {
        IpGuard::load(dir.join("punch-guard.json")).unwrap()
    }

    #[test]
    fn five_failures_delay_and_twenty_five_ban() {
        let dir = std::env::temp_dir().join(format!("punch-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut g = guard(&dir);
        let ip: IpAddr = "203.0.113.8".parse().unwrap();
        let mut now = 1_000u64;
        for n in 1..=24 {
            match g.fail(ip, now).unwrap() {
                Verdict::Open { fails } => assert_eq!(fails, n),
                Verdict::Delayed { fails, until_ms } => {
                    assert_eq!(fails, n);
                    assert_eq!(n % STRIKE, 0);
                    let held = g.fail(ip, now).unwrap();
                    assert_eq!(held, Verdict::Delayed { fails, until_ms });
                    now = until_ms;
                }
                Verdict::Banned { fails } => panic!("banned at {fails}"),
            }
        }
        let mut g = IpGuard::load(dir.join("punch-guard.json")).unwrap();
        assert_eq!(g.fail(ip, now).unwrap(), Verdict::Banned { fails: 25 });
        assert_eq!(g.gate(ip, now), Verdict::Banned { fails: 25 });
        assert!(g.clear(ip).unwrap());
        assert_eq!(g.gate(ip, now), Verdict::Open { fails: 0 });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mapped_ipv4_shares_one_counter() {
        let dir = std::env::temp_dir().join(format!("punch-guard-v6-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut g = guard(&dir);
        let v4: IpAddr = "198.51.100.4".parse().unwrap();
        let v6: IpAddr = "::ffff:198.51.100.4".parse().unwrap();
        for _ in 0..4 {
            g.fail(v4, 10).unwrap();
        }
        let v = g.fail(v6, 10).unwrap();
        assert_eq!(
            v,
            Verdict::Delayed {
                fails: 5,
                until_ms: 10 + DELAY_MS
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_proxy_uses_the_forwarded_client() {
        let client: IpAddr = "203.0.113.8".parse().unwrap();
        let direct: IpAddr = "198.51.100.4".parse().unwrap();
        let nginx: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            client_addr(nginx, Some("203.0.113.8"), Some("1.1.1.1, 203.0.113.8")),
            client
        );
        assert_eq!(
            client_addr("::1".parse().unwrap(), None, Some("9.9.9.9, 203.0.113.8")),
            client
        );
        assert_eq!(
            client_addr(direct, Some("203.0.113.8"), Some("203.0.113.8")),
            direct
        );
        assert_eq!(client_addr(nginx, None, None), nginx);
    }

    #[test]
    fn ten_admin_failures_blacklist_and_file_remove() {
        let dir = std::env::temp_dir().join(format!("punch-guard-admin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut g = guard(&dir);
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        for n in 1..ADMIN_BAN_AT {
            assert_eq!(g.admin_fail(ip, 1).unwrap(), Verdict::Open { fails: n });
        }
        assert_eq!(
            g.admin_fail(ip, 1).unwrap(),
            Verdict::Banned {
                fails: ADMIN_BAN_AT
            }
        );
        let held = g.admin_fail(ip, 1).unwrap();
        assert_eq!(held, Verdict::Banned { fails: ADMIN_BAN_AT });
        let listed = g.blacklist().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].ip, "192.168.1.1");
        assert_eq!(listed[0].admin_fails, ADMIN_BAN_AT);

        let mut other = IpGuard::load(dir.join("punch-guard.json")).unwrap();
        assert!(other.clear(ip).unwrap());
        let again = IpGuard::load(dir.join("punch-guard.json")).unwrap();
        g.refresh().unwrap();
        assert!(g.blacklist().unwrap().is_empty());
        assert_eq!(again.gate(ip, 1), Verdict::Open { fails: 0 });
        let _ = fs::remove_dir_all(&dir);
    }
}
