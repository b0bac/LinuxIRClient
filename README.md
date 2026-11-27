# LinuxIRClient — Linux 应急响应客户端

面向安全团队的 Linux 应急响应工具：SSH 连接目标主机（零 Agent、默认零落盘），多方式采集主机风险面数据，大模型基于**真实采集数据**给出启发式排查思路，命令分级门控 + 处置强制确认，快照对比验证处置效果，一键导出应急报告。

> **截图中的主机名 / IP / 账号 / 命令均为虚构演示数据**（使用 RFC 5737 文档保留网段 192.0.2.x / 203.0.113.x 与 example.com），不含任何真实环境信息。

---

## 功能总览

| 模块 | 能力 |
|------|------|
| **AI 应急对话** | 流式对话；勾选已采集模块注入真实数据上下文；AI 建议命令渲染为卡片，按风险分级执行；内置挖矿/Webshell/后门账号/恶意定时任务/异常外联/暴力破解六场景 Playbook，支持自定义追加 |
| **用户与登录** | 账号清单与风险标注（UID=0 非 root / 空密码）、当前在线、历史与失败登录、sudoers、authorized_keys、命令历史可疑行扫描 |
| **进程与线程** | ps / top / /proc 三种读取方式，线程级明细；隐藏进程检测（/proc 与 ps 差集）；临时目录可执行、CPU 异常等标注 |
| **性能占用** | 主机级 CPU/内存/磁盘概览、进程 TOP 榜、负载持续采样 |
| **网络连接** | ss / netstat / /proc/net 三种方式 + 自动降级；监听/已建立视图、高危端口与可疑监听标注 |
| **近 N 天文件** | 可配置目录集扫描（默认敏感目录）；命令模式无痕 / 脚本模式并发；SUID、临时目录可执行、隐藏文件、Web 脚本、24h 新增标注 |
| **启动项** | systemd 服务/timer、rc.local、init.d、rcN.d、profile 系、**ld.so.preload（rootkit 劫持点）**、udev、桌面自启；关键文件内容风险扫描 |
| **计划任务** | 用户/系统 crontab、cron.d、周期目录、at、anacron、systemd timer；下载执行/反弹 shell/挖矿特征标注 |
| **快照与 diff** | 一键全模块快照；A/B 对比三色呈现（新增红·重点排查 / 消失绿·处置验证 / 变更橙） |
| **报告** | 基于快照导出 HTML（可打印 PDF）/ Markdown，含审计时间线 |

## 界面

### AI 应急对话（启发式引导 + 命令卡片）
![AI 应急对话](docs/screenshots/01-ai-chat.png)

### 用户与登录（异常账号 / 失败登录 / 可疑命令历史）
![用户与登录](docs/screenshots/02-users.png)

### 进程与线程（三方式 + 隐藏进程检测）
![进程与线程](docs/screenshots/03-processes.png)

### 性能占用
![性能占用](docs/screenshots/04-performance.png)

### 网络连接（ss / netstat / /proc）
![网络连接](docs/screenshots/05-network.png)

### 近 7 天变化文件
![近 7 天文件](docs/screenshots/06-files.png)

### 启动项（ld.so.preload 劫持检测）
![启动项](docs/screenshots/07-startup.png)

### 计划任务
![计划任务](docs/screenshots/08-cron.png)

### 配置（大模型多套管理 / 服务器凭据加密存储 / 偏好）
![配置](docs/screenshots/09-settings.png)

### 快照对比（处置前后验证）
![快照对比](docs/screenshots/10-snapshot-diff.png)

## 安装

从 [Releases](https://github.com/b0bac/LinuxIRClient/releases) 下载（接收后建议核对 SHA256 与 Release 说明一致）：

- **macOS（推荐）**：[ir-client-v0.2.0-mac.dmg](https://github.com/b0bac/LinuxIRClient/releases/download/v0.2.0/ir-client-v0.2.0-mac.dmg)（31 MB，零依赖）
- **macOS / Linux**：[ir-client-v0.2.0-20261127.tar.gz](https://github.com/b0bac/LinuxIRClient/releases/download/v0.2.0/ir-client-v0.2.0-20261127.tar.gz)（312 KB，需 Python ≥ 3.10）

### 方式一：DMG（macOS，推荐）

双击 DMG 挂载 → 将 IR-Client.app 拖入 Applications → 启动台打开。零依赖（内置 Python 运行时与全部组件）。首次打开：右键 app → 打开（未签名分发，仅一次）。

### 方式二：tar.gz（macOS / Linux）

```bash
tar -xzf ir-client-*.tar.gz && cd ir-client-*/
./install.sh          # venv + 依赖（自动切镜像）+ 启动器 + 桌面图标
./bin/ir-client       # 原生窗口；--browser 浏览器模式；--no-browser 纯服务
```

### 方式三：源码运行

```bash
git clone git@github.com:b0bac/LinuxIRClient.git
cd LinuxIRClient
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/python run_app.py
```

## 快速上手

1. 「配置」→ 新增大模型（OpenAI 兼容：base_url + api_key + model）→ 测试连通 → 设为默认
2. 「新建 SSH 连接」：密码/私钥认证，支持多级跳板机；默认开启 **sudo 提权**（非 root 账户自动探测免密/密码 sudo，可采集 shadow/lastb 等）
3. 各页签一键采集 → 「AI 应急对话」描述现象（如"CPU 异常，疑似挖矿"）
4. 处置 → 「快照对比」A/B 验证 → 导出报告

## 命令执行安全模型

所有经 AI 建议或内置处置生成的命令，执行前必须通过**参数级风险分类器**（shell 词法解析，防管道/命令替换绕过，未知命令 fail-safe 判高危）：

| 等级 | 判定 | 执行策略 |
|------|------|---------|
| L0 只读 | 白名单命令且参数无写语义（`find -delete`、`crontab -r` 判 L2） | 随会话模式：自动 / 确认 |
| L1 低危写 | 服务启停等可回退操作 | 强制人工确认 |
| L2 高危写 | kill / rm / chmod / iptables / usermod 等 | 强制确认 + 影响说明 + 审计留痕，**无任何开关可关闭此确认** |

## 数据安全

- SSH 凭据与 LLM api_key 以本机派生密钥加密存储（源码版 `data/`，DMG 版 `~/Library/Application Support/IR-Client/`），不落明文
- 产物零数据：DMG/tar.gz 构建带"数据零残留门禁"（数据库/密钥文件/密钥特征扫描，命中即构建失败）
- 默认纯 SSH 命令采集，目标机零落盘零依赖（文件扫描脚本模式可选，界面明示有痕）
- 工具唯一出站流量为所配置的 LLM API；高敏环境建议内网私有化模型
- 全部操作本机审计留痕（配置 → 操作审计），随报告导出

## 开发

```bash
./venv/bin/python -m pytest tests/ -q        # 单元测试（解析器纯函数 + FakeConn 采集器 e2e + 风险分类器）
cd web && npm run build                       # 前端构建（产物输出到 ir_client/web/，随 FastAPI 服务）
./build_release.sh                            # 打包 tar.gz（含敏感文件自动校验）
./build_dmg.sh                                # 打包 DMG（PyInstaller + hdiutil + 数据零残留门禁）
```

目录结构：

```
ir_client/            Python 后端（FastAPI + asyncssh）
  core/               配置 / SQLite / 凭据加密 / 风险分类器 / AI 上下文 / 快照 diff
  ssh/                连接管理（密码/私钥/多级跳板机 + sudo 提权 + keepalive）
  collectors/         采集器（users/processes/network/files/startup/cron/system_info）
  api/                REST + SSE（routes/ai/actions/report）
  web/                前端构建产物（自动生成）
web/                  Vue 3 + Vite + TS + Naive UI + Tailwind 前端源码
tests/                单元测试
install.sh            一键部署（接收方）
build_release.sh      tar.gz 发布脚本（维护者）
build_dmg.sh          DMG 发布脚本（维护者）
run_app.py            PyInstaller 打包入口
PRD.md                产品需求文档
```

## License

见 [LICENSE](LICENSE)。
