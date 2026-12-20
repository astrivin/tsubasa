# FakeTCP、Android CLI 与 TCP 转发

本文对应 `astrivin/tsubasa` 和 `astrivin/yamabiko` 的
`feat/faketcp-android-forward` 分支。服务端使用 `tsubasa-tun`，客户端使用
`yamabiko`。配置仍沿用项目的 TOML 风格；服务端配置键与命令行参数同名。

## 1. 实现选择

| 项目 | 本分支的行为 |
| --- | --- |
| 防火墙 | 自动安装 raw OUTPUT 的 RST DROP；客户端按服务器 IP、目的端口匹配，服务端按监听地址和源端口匹配。连接不需要随本地源端口改规则。同一进程引用计数，不同进程有独立标记；正常退出自动移除自己持有的规则。无 iptables/ip6tables 时使用 nft。 |
| 源端口 | 使用内核 TCP `bind(..., 0)` 分配并保留端口，不再盲选 32768–65535；关闭时释放。 |
| IPv6 | Linux/Android 可用公网 IPv6 建立外层 FakeTCP 连接；内层地址仍可保持 IPv4。Windows 原有 IPv4 FakeTCP 保留。 |
| 多路径 | 建立固定数量的独立 FakeTCP 流，复用已有双向丢包/RTT测量，主要由最优的一条承载业务，其他流探测和备用。没有把 UDP 的持续探索循环直接搬过来。 |
| SNI | 保留已有 TLS look，并让附加路径也完成自己的 TLS外观握手、加入同一会话。SNI不是新加的真实 TLS反向代理。 |
| 端口变化 | 保留 `hop` 的会话/源端口轮换，以及服务器端口范围和失败重连时的目的端口切换。 |
| TCP转发 | 复用已有可靠流；客户端只增加回环监听，服务端只增加精确TCP目标允许列表，不改线协议。 |
| 性能 | 保持现有FEC、拥塞控制、GRO和封装边界。不同源端口是否经过不同路径取决于网络，不能保证每个网络都增加吞吐。 |

设计依据及可复现测试记录见 [faketcp-validation.md](faketcp-validation.md)。

## 2. 手动执行 GitHub Actions

两个仓库均增加 `.github/workflows/build.yml`，名称为 **Build**。它只构建、
打包并上传 artifact，不发布 Release、不部署服务，也不修改主分支。

### 分支首次注册

GitHub 的网页“Run workflow”按钮受默认分支上的工作流注册影响。因此本分支
只在该工作流文件推送到 `feat/faketcp-android-forward` 时自动构建一次
Linux amd64，以登记工作流。普通代码提交不触发这个构建工作流。
之后可用 CLI 指定本分支手动运行；若网页未列出按钮，可在审查后把工作流
合入默认分支，再通过网页选择本功能分支。无需把仓库的默认分支改掉。

若 fork 的 Actions 被禁用，先在仓库 **Actions** 页面启用。
本地 GitHub CLI 需要先通过 `gh auth login` 登录有仓库写权限的账户。

```sh
# 服务端：Linux x86-64；ARM64服务器改为 linux-arm64。
gh workflow run build.yml -R astrivin/tsubasa \
  --ref feat/faketcp-android-forward -f platform=linux-amd64

# 客户端：Android arm64，纯命令行。
gh workflow run build.yml -R astrivin/yamabiko \
  --ref feat/faketcp-android-forward -f platform=android-arm64 -f gui=false

# Windows x86-64客户端，包含已有的Flutter桌面面板。
gh workflow run build.yml -R astrivin/yamabiko \
  --ref feat/faketcp-android-forward -f platform=windows-amd64 -f gui=true

# 查询运行编号，然后等待、下载对应产物。
gh run list -R astrivin/tsubasa --workflow build.yml --branch feat/faketcp-android-forward
gh run watch RUN_ID -R astrivin/tsubasa
gh run download RUN_ID -R astrivin/tsubasa -n tsubasa-linux-amd64 --dir server-build

gh run list -R astrivin/yamabiko --workflow build.yml --branch feat/faketcp-android-forward
gh run watch RUN_ID -R astrivin/yamabiko
gh run download RUN_ID -R astrivin/yamabiko -n yamabiko-android-arm64-cli --dir android-build
```

把 `RUN_ID` 替换为相应仓库的实际运行编号。下载目录中有压缩包及
`SHA256SUMS-build-<提交前12位>`，可在该目录执行 `sha256sum -c SHA256SUMS-build-*`。

解开服务端包后，后续安装命令从解包目录运行（其中同时包含二进制及 `deploy/`）：

```sh
cd server-build
sha256sum -c SHA256SUMS-build-*
tar -xzf tsubasa-build-*-linux-amd64.tar.gz
cd tsubasa-build-*-linux-amd64
```

需要在远程服务器部署时，先把该压缩包传到服务器，再在服务器解包。

| 输入 | 可选值与含义 |
| --- | --- |
| `platform` | 两端共有 `linux-amd64`、`linux-arm64`、`windows-amd64`、`darwin-amd64`、`darwin-arm64`、`freebsd-amd64`、`freebsd-arm64`；客户端额外有 `android-arm64`。`all` 构建该仓库列出的全部目标。 |
| `gui` | 仅客户端，默认 `false`。`true` 需要选择 `windows-amd64` 或 `all`；现有仓库只有经过构建支持的Windows桌面runner。Android只生成CLI，不生成APK。 |

平台能够构建不代表平台支持所有传输：FakeTCP服务端面向Linux；Windows客户端
保留原有WinDivert IPv4支持；macOS/FreeBSD产物继续使用其已有传输能力。

### 本地构建

使用 `go.mod` 声明的 Go 1.27.3 或兼容的新版本。客户端的 `go.mod` 通过
`replace` 固定使用 `astrivin/tsubasa` 的提交，保留原模块路径以避免批量改导入。

```sh
git clone -b feat/faketcp-android-forward https://github.com/astrivin/tsubasa.git
cd tsubasa
go build -trimpath -o tsubasa-tun ./cmd/tsubasa-tun
cd ..

git clone -b feat/faketcp-android-forward https://github.com/astrivin/yamabiko.git
cd yamabiko
go build -trimpath -o yamabiko ./cmd/yamabiko

# 原生Android arm64 PIE可执行文件；无需NDK，不是把Linux产物改名。
CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
  go build -trimpath -o yamabiko-android-arm64 ./cmd/yamabiko

# 与Action使用同一个打包脚本。
WITH_GUI=0 bash deploy/build-release.sh local android/arm64
WITH_GUI=0 bash deploy/build-release.sh local windows/amd64
```

Android amd64不在本次Action目标内：Go对它要求外部CGO链接，不能套用上述
无NDK的arm64命令。Windows启用GUI时，先在 `gui/` 运行
`flutter pub get`、`flutter build windows --release`，再设置
`PANEL_DIR` 指向 `gui/build/windows/x64/runner/Release`。

## 3. Linux服务端部署

以下示例用TCP端口15300，既可代理上网，也可把服务端的
`127.0.0.1:8080` 转发到客户端。`tsubasa-server` 是原有UDP服务转发入口；
这里为yamabiko提供出口和可靠流，应运行 `tsubasa-tun`。

安装该系统的 `iproute2`、`iptables`（或 `nftables`），确保存在 `/dev/net/tun`，
云安全组及主机入站防火墙允许TCP15300。自动RST规则不代替入站放行。
监听端口应为本服务专用，不要与普通HTTPS/TCP监听器共用。

```sh
sudo install -m 755 ./tsubasa-tun /usr/local/bin/tsubasa-tun
sudo install -d -m 700 /etc/tsubasa
sudo editor /etc/tsubasa/faketcp.toml
sudo chmod 600 /etc/tsubasa/faketcp.toml
```

`/etc/tsubasa/faketcp.toml`：

```toml
mode = "server"
listen = "0.0.0.0:15300"
transport = "faketcp"
tun-addr = "10.9.0.1/24"
gateway = true
multi = true
streams = true
stream-allow = "127.0.0.1:8080"

mtu = 1452
window = "auto"
fec = true
fec-gen = 16
fec-min = 0
fec-target = 0.001
harq = true
obfs = true
```

密码可以写在权限为600的配置中，也可保留为空，通过环境传入：

```sh
sudo -s
export TSUBASA_PASSWORD='替换为服务端与客户端相同的长随机密码'
/usr/local/bin/tsubasa-tun -config /etc/tsubasa/faketcp.toml
```

正常停止使用Ctrl+C或SIGTERM，让程序清理规则。SIGKILL、掉电和内核崩溃
没有执行清理代码的机会，不能保证自动撤销。

### systemd

可直接复用仓库的 `deploy/systemd/tsubasa-tun.service`：

```sh
sudo install -m 644 deploy/systemd/tsubasa-tun.service /etc/systemd/system/
sudo editor /etc/tsubasa/tun.env
sudo chmod 600 /etc/tsubasa/tun.env
sudo systemctl daemon-reload
sudo systemctl enable --now tsubasa-tun
sudo journalctl -u tsubasa-tun -f
```

`/etc/tsubasa/tun.env`：

```ini
TSUBASA_PASSWORD=替换为相同的长随机密码
TSUBASA_FLAGS=-config /etc/tsubasa/faketcp.toml
```

现有unit包含 `CAP_NET_ADMIN`、`CAP_NET_RAW`，允许程序管理TUN和防火墙。
停止使用 `sudo systemctl stop tsubasa-tun`。

## 4. Linux/Android客户端：SOCKS与TCP转发

将下面的 `203.0.113.10` 替换为服务端公网IPv4。它是文档地址，不能直接连接。

```toml
exits = ["edge=203.0.113.10:15300"]
active = "edge"
transport = "faketcp"
socks-listen = "127.0.0.1:1080"
tcp-forward = ["127.0.0.1:18080=127.0.0.1:8080"]

paths = 4
mtu = 1452
window = "auto"
calibrate = true
pmtu = true
keepalive = "15s"
reorder = true
# hop = "10m"
# control = "127.0.0.1:9301"
# metrics = "127.0.0.1:9302"

[fec]
enabled = true
gen = 16
min = 0
target = 0.001
harq = true

[obfs]
enabled = true

[streams]
tcp = true
```

```sh
sudo -s
export TSUBASA_PASSWORD='与服务端相同的密码'
./yamabiko -config ./yamabiko.toml
```

应用可使用SOCKS5/HTTP CONNECT的 `127.0.0.1:1080`。例如：

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
curl http://127.0.0.1:18080/
```

第二条命令访问服务端的8080；只有远端服务本身是HTTP时才用curl，否则使用该
服务自己的客户端。纯端口转发可以删除 `socks-listen`，同时不设置 `tun-addr`；
这种模式不创建TUN或用户态IP栈。SOCKS/纯转发模式使用 `exits`/`server`，
沿用现有限制，不支持 `nodes`。TUN模式仍可使用 `nodes` 并同时设置转发。

### 转发规则解释

`tcp-forward` 是顶层数组，每项为 `客户端监听地址=服务端目标地址`：

```toml
tcp-forward = ["127.0.0.1:18080=127.0.0.1:8080", "127.0.0.1:15432=127.0.0.1:5432"]
```

对应服务端：

```toml
streams = true
stream-allow = "127.0.0.1:8080,127.0.0.1:5432"
```

本地监听仅接受回环地址。远端可用域名，但 `stream-allow` 必须是字面IP与
非零端口的精确列表；服务端在实际解析后的连接地址上检查，其他本地目标和UDP
仍维持原限制。允许列表适用于该服务端所有已认证客户端的TCP流，包括SOCKS
发起的同一目标，不是某条forward独享权限。

TCP转发支持UDP/FakeTCP可靠流。现有真实TCP/TLS承载没有对应的 `OpenStream`
接口；不要给转发配置 `transport = "tcp"`，也不要依赖 `auto` 回落真实TCP。
需要UDP优先、FakeTCP备用时使用 `faketcp-auto`，并让服务端使用 `transport = "auto"`。

## 5. 公网IPv6连接

服务端配置改为：

```toml
listen = "[::]:15300"
transport = "faketcp"
```

也可以绑定服务端确实拥有的具体地址，例如 `[2001:db8::10]:15300`。
客户端改为：

```toml
exits = ["edge=[2001:db8::10]:15300"]
transport = "faketcp"
```

`2001:db8::10` 同样是文档地址，需替换。地址与端口之间必须使用方括号。
此处只改变外层服务器连接，不需要改内层 `10.9.0.0/24`，也不需要设置
`route.ipv6 = "tunnel"`。`[::]` 的FakeTCP监听为IPv6；需要同时对外提供IPv4时
分别运行配置不同的监听实例，不把它当作隐式双栈监听。

两端需要可用的IPv6路由，服务端需要入站TCP放行；自动RST规则使用
`ip6tables -t raw` 或nft。未扩展link-local zone等额外IPv6功能。

## 6. SNI/TLS外观

FakeTCP原本已有TLS外观。本分支保留它，并给每条多路径连接保持ClientHello。
在上面的配置基础上，服务端设置：

```toml
look = "tls"
obfs = false
# 可选：把原有IPv4陌生连接的网站应答转发给你选择的可达站点。
# look-site = "www.example.com:443"
```

客户端的**顶层**设置：

```toml
look = "tls"
look-name = "www.example.com"
```

并把客户端 `[obfs]` 改成：

```toml
[obfs]
enabled = false
```

`look-name` 是ClientHello中的SNI；填写实际选择的站点域名。
`tcp-sni` 属于真实TCP/TLS传输，FakeTCP使用 `look-name`。
`look` 与原 `obfs` 包装互斥，两端必须一致；内层认证与加密继续按原协议工作。
这描述的是协议外观，不能承诺任何观察者都会将其认作普通HTTPS。
IPv6连接的SNI握手可用；本次没有新增IPv6陌生流的网站反向代理。

## 7. 多路径与端口变化

客户端可设置1–16条路径，从 `paths = 4` 开始；移动网络可先用2，确认有收益再增大。
1表示保持单路径。不同的TCP源端口可能触发不同的ECMP/NAT路径，但也可能
全部经过同一个瓶颈。当前FakeTCP使用固定候选流、探测和最优单流承载；
这不等同于多条物理网卡带宽叠加。

端口范围示例：

```toml
# 服务端，最多64个端口；入站规则也要放行整个TCP范围。
listen = "0.0.0.0:15300-15307"
```

IPv6写成 `listen = "[::]:15300-15307"`。客户端仍从一个已知端口开始：

```toml
exits = ["edge=203.0.113.10:15300"]
hop = "10m"
```

`hop` 在有业务的会话运行约指定时间后（带抖动）建立新会话和新源端口，
新会话就绪后迁移现有流。服务端会告知端口集合，失败重连可轮换目的端口。
这保留了原有行为；它不是Hysteria式每隔几秒强制轮换目的端口，固定FakeTCP
多路径也不会持续随机探索目的端口。

## 8. MTU、丢包与速度调整

`mtu` 的历史含义是 **UDP负载预算**，不是IP总长度或TUN MTU。
FakeTCP自动扣除TCP相对UDP多出的12字节，因此外层包满足：

| 外层 | FakeTCP最大IP包长度 | 常用配置 |
| --- | --- | --- |
| IPv4 | `mtu - 12 + 20 + 20 = mtu + 28` | 路径MTU1500时不超过1472；默认1452更保守 |
| IPv6 | `mtu - 12 + 40 + 20 = mtu + 48` | 路径MTU1500时1452；路径MTU1280时1232 |

应用业务还要扣除协议自身的认证、FEC、封装等开销，不能把这个预算直接当作
应用每次写入大小。SNI握手已按相同预算分段；默认1400字节分段的行为保持兼容。
低MTU IPv6示例可在两端设置 `mtu = 1232`，得到最多1220字节的TCP负载。

| 参数 | 建议起点 | 调整意义 |
| --- | --- | --- |
| `paths`（客户端） | 4，移动网络先2 | 增加可测量的流；无收益时回到1或2，减少探测与连接资源 |
| `mtu` | 1452 | 大包失败或IPv6隧道路径可试1232；两端一致最易排查 |
| `window` | `"auto"` | 避开该网络易丢失的长度区间；通常不应猜测手工窗口 |
| `calibrate`、`pmtu` | 客户端均为true | 保留原有尺寸窗口与路径MTU探测 |
| FEC `gen` | 16 | 保留已有分组规模，避免未经测试扩大等待或内存 |
| FEC `min` | 0 | 让现有自适应策略决定冗余；持续突发损失时可测量比较1 |
| FEC `target` | 0.001 | 接收方向目标残余丢包预算，不是强行给网络增加带宽 |
| `harq` | true | 对未能恢复的代请求补充修复；两端都开启 |
| `keepalive` | 15s | 维持NAT状态；移动网络按耗电与断线观察调整 |
| `reorder` | true | 保留原有重排处理 |
| `hop` | 默认关闭；需要时10m | 周期刷新会话与源端口，有额外握手成本 |
| `max-rate` | 留空，或实测可持续上传速率 | 限制可靠流的发送速率：服务端影响下载，客户端影响上传；`"100M"` 为100Mbit/s，普通包转发不受此上限约束 |
| `[cc].enabled` / 服务端 `cc` | false | 继续保持上游的实验性默认，不把未评估的拥塞控制更改混入本分支 |

改变一项后用同一服务、同一时段的上传/下载、延迟和丢包数据比较。
不要仅因为一个短测速峰值更高就保留设置。程序未自动关闭GRO/GSO/TSO，也没有
添加NOTRACK规则；本次没有证明这类全局改动有收益。

## 9. Android与WSL

Android推荐使用arm64 CLI的SOCKS或纯转发模式，不需要VPN GUI、TUN、修改系统DNS。

```sh
# 从上面gh下载使用的目录运行；Action包内可执行文件名是yamabiko。
tar -xzf android-build/yamabiko-build-*-android-arm64.tar.gz -C android-build
adb push android-build/yamabiko-build-*-android-arm64/yamabiko /data/local/tmp/yamabiko
adb push yamabiko.toml /data/local/tmp/yamabiko.toml
adb shell
su
chmod 755 /data/local/tmp/yamabiko
chmod 600 /data/local/tmp/yamabiko.toml
export TSUBASA_PASSWORD='与服务端相同的密码'
/data/local/tmp/yamabiko -config /data/local/tmp/yamabiko.toml
```

如果使用前文的本地 `go build -o yamabiko-android-arm64`，则把第一条 `adb push`
的源路径改为 `yamabiko-android-arm64`，不需要解包。

也可在root shell中直接下载并解包Action产物。确保该shell的PATH可找到设备的
`iptables` / `ip6tables` 或 `nft`。root身份本身不保证SELinux、容器策略和内核
允许raw socket、raw表或IPv6；应依据设备报错确认。这是CLI和Linux系统接口层面的
支持，不是本分支已经在所有Android ROM上实测。

WSL2使用Linux构建，在具备raw socket和防火墙权限的Linux环境中启动相同配置。
优先SOCKS/转发模式。WSL1不是完整Linux内核，不能作同等保证。
Android/WSL的完整系统TUN/DNS接管没有在本次新增范围内；现有TUN功能保持原样。

## 10. 防火墙检查与排障

本程序只自动管理抑制内核RST的规则，不会自动打开云安全组。

```sh
sudo iptables -t raw -S OUTPUT
sudo ip6tables -t raw -S OUTPUT
sudo nft list ruleset
```

客户端规则的关键匹配为 `-d SERVER_IP --dport SERVER_PORT --tcp-flags RST RST`，
没有动态客户端源端口或本地IP条件。服务端按监听IP及源端口/范围匹配。
规则带实例标记，正常退出只释放自己的引用。异常强杀后，如确认进程已不存在，
按输出的**完整匹配规则**逐条删除其遗留项；不要清空整个raw表或其他防火墙规则。

常见排查顺序：确认服务端监听地址族与客户端一致；确认TCP端口入站放行；确认
两端密码、FEC、look/obfs设置匹配；查看raw权限和规则安装报错；最后用单路径、
`mtu=1232`以及关闭可选SNI分别定位路径、MTU或外观问题。域名有A/AAAA双记录时，
先用明确的公网字面地址验证对应地址族。

## 参考

- [Go构建约束：Android同时匹配Linux标签](https://pkg.go.dev/cmd/go#hdr-Build_constraints)
- [GitHub手动运行工作流](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)
- [GitHub workflow_dispatch事件](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)
- 参考实现：`astrivin/hysteria` 的 `faketcp` 分支，主要借鉴防火墙与socket资源管理。
