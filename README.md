# punch

**一个二进制的高性能反向 TCP 隧道。** 客户端主动连出，服务端在公网接连接，再让客户端去拨它能访问的任意地址。管理页编进二进制，部署不带一堆附属文件。

如果你还在用 **nps** 或 **frp** 做内网穿透，下面是换成 punch 的理由：功能够用、跑得更快、攻击面更小。

在线管理页：<https://punch.flopscloud.cn/>（登录前可看下载、命令行、性能对比）

---

## 为什么不用 nps / frp，用 punch

### 性能：同路径实测，吞吐约 1.7×～2×，高并发尾延迟大幅下降

在公网短连接压测里，同一应用、同一 `/welcome` 页面（内容与状态码完全一致），入口分别走 **punch（8280）** 与 **nps（8180）**：

| 并发 | nps QPS | punch QPS | QPS 提升 | nps P99 | punch P99 |
|------|--------:|----------:|---------:|--------:|----------:|
| c=1  | 18.2    | 37.3      | **+104%** | 67 ms  | 37 ms |
| c=10 | 172.3   | 285.1     | **+66%**  | 70 ms  | 55 ms |
| c=30 | 182.6   | 343.1     | **+88%**  | 502 ms | **128 ms** |
| c=50 | 202.9   | 371.9     | **+83%**  | 667 ms | **196 ms** |

12 组配对全部 punch 胜出，失败 0。高并发时 nps 的 P95/P99 会拉到数百毫秒，punch 仍压在约 200 ms 内。完整图表与限制说明见管理页 [性能对比](https://punch.flopscloud.cn/)「性能对比」页（源码 [`src/perf.html`](src/perf.html)）。

数据面在 Linux 上是 **epoll + splice**，字节尽量留在内核；nps/frp 一类实现常见路径更重（用户态拷贝、更多中间层）。对延迟敏感的 SSH、API、面板，尾延迟往往比平均 QPS 更重要。

### 功能：你真正要的穿透能力，一个包里齐

| 能力 | punch |
|------|--------|
| 正向映射（公网端口 → 内网任意 host:port） | 有 |
| 反向映射（内网监听 → 服务端本机端口） | 有 |
| 管理页增删改映射，离线也保留，上线自动下发 | 有 |
| 客户端自己改映射（可按账号开关） | `punch map list\|add\|update\|del` |
| 单二进制：服务端 + 客户端 + HTTPS 管理页 | 有 |
| macOS / Linux / Windows 客户端下载 | 管理页「下载」 |
| 备份 / 恢复全部账号与映射 | `/api/backup` |
| 拨目标失败上报 | 管理页「事件」 |

不需要再维护「服务端一套、客户端一套、Web 又一套」的目录树；`punch server` / `punch client` 就是同一份程序。

### 安全：默认更收紧，少给攻击面

- **客户端主动出站**：内网机器不用开入站端口；控制面与数据面都由客户端拨出。
- **每客户端独立 secret**：不是一把全局 vkey 大家共用；同一 secret 同时只允许一个进程在线，后登录的会退出。
- **管理页与客户端凭证分离**：api key 只给管理接口；不能拿来当客户端 secret。
- **鉴权失败有代价**：api key 连续错误会排队等待并按 IP 拉黑；客户端 secret 失败有暂停与拉黑（`punch-guard.json`，管理页可解）。
- **经反代时认真实客户端 IP**：配合 `X-Real-IP`，封禁不会误伤成 `127.0.0.1`。
- **映射目标由服务端权威下发**：配置落在服务端；被允许的客户端才能自助改映射，默认可以关掉。

nps / frp 功能很全，但历史里也常见「管理口暴露、弱口令、版本漏洞、默认过宽」的问题。punch 刻意做**薄**：只做可靠的反向 TCP 与可控的管理面，少插件、少旁路、少默认开放。

### 运维：部署路径短

```bash
punch server          # 首次生成 yaml + 自签名证书，终端打印 api key
punch client -s SECRET
```

systemd、OpenResty 反代、下载包同步，仓库里有 `deploy.sh`。管理页、命令行说明、性能页都 **compile 进二进制**，服务器上不用再挂静态站点。

---

## 快速开始

需要 Rust 1.73+ 与系统 OpenSSL。

```bash
cargo build --release
./target/release/punch server
./target/release/punch client -s SECRET
```

默认控制口 `flopscloud.cn:6100`（可用 `--server HOST:PORT`）。连上后会打印当前映射。改映射：

```bash
punch map list
punch map add 0.0.0.0:8080=10.0.0.8:80
punch map update 3 0.0.0.0:8080=10.0.0.9:80
punch map del 3
```

更细的命令见管理页「命令行」或 [`src/cli.html`](src/cli.html)；功能说明见 [`docs/guide.html`](docs/guide.html)。

## 服务端要点

```bash
punch server -c /var/local/punch/punch-server.yaml
punch server black list -c /var/local/punch/punch-server.yaml
punch server black rm 192.168.1.1 -c /var/local/punch/punch-server.yaml
```

常见端口：控制 `6100`，数据 `6101`，管理页 `6102`。名册 `punch-clients.json`，拉黑 `punch-guard.json`。Windows 下载包不含服务端。

## 压测隧道本身

```bash
punch client -s SECRET --bench 127.0.0.1:19090 --expose-bench 0.0.0.0:18080
wrk -t4 -c256 -d30s http://HOST:18080/bench?size=1048576
```

## 部署

本机交叉编 macOS/Windows 客户端，同步到服务器再编 Linux 服务端并重启。已有 yaml / certs / clients / guard **不会被覆盖**。主机写在 `deploy.local.env`（已 gitignore）：

```bash
PUNCH_HOST=user@host
./deploy.sh
```

---

**结论：** 要的是稳定、好管、在公网短连接下更吃得住的反向 TCP，而不是又一个「什么都有一点」的穿透全家桶——用 punch。和 nps 的同路径对比数据在管理页「性能对比」；命令与下载登录前就能看。
