# Claude 流量哨兵 · claude-sentinel

给 Claude Code 装一台"**安检机**":它每次发给 Anthropic 的东西,都被**解密、翻成大白话**——这次带了什么、正不正常、有没有夹带不该带的。**看不懂代码也能一眼看明白。**

> 🔒 全程在你本机完成。不改你的代理链路、出口 IP 不变;日志**只存分析结论,不存你的原始请求内容、不存任何密钥明文**——哨兵自己不会变成泄密源。

---

## 为什么做它

有人逆向发现:Claude Code 客户端存在**隐写打标**逻辑(据你的时区 / 接入地址,把系统提示里的撇号换成特殊字符回传);而且它是一个**闭源、拥有你完整文件系统 + shell 权限、会自动更新**的二进制。

你能做的不是"让闭源程序别算什么",而是**让它发出去的每一个字节都可见**——把"看不见的隐写"变成"逐条记录在案的明文台账"。想偷偷夹带,就会被你当场看见。这就是这台安检机。

## 它盯什么

每一条发往 `api.anthropic.com` 的请求,自动判定 🟢正常 / 🟡留意 / 🔴可疑:

| 检查 | 说明 |
|---|---|
| 🚩 **隐写撇号** | 系统提示日期行的撇号是不是被换成了 `U+2019/02BC/02B9`、分隔符从 `-` 变 `/`(即那段打标逻辑) |
| 🔑 **密钥外泄** | body 里出现 `sk-ant-` / AWS / GitHub / 私钥等**明文密钥**(正常密钥只该走 `x-api-key` 头) |
| 📁 **偷读敏感文件** | 提到 `~/.ssh`、`.env`、`~/.aws/credentials`、`.claude.json`、钥匙串等 |
| 🌐 **去向异常** | 请求发往非 `api.anthropic.com` 的域名(信标) |
| 🈶 **语言指纹** | `Accept-Language` 头带不带中文(暴露中文偏好) |
| 📦 **体积/字段异常** | body 突然巨大、或出现基线外字段 |
| ✅ **本次携带** | 逐项列出:你的邮箱、当前目录、git 状态、系统信息、几个文件…… |

## 它怎么工作

```
[平时] Claude Code ──▶ 你的代理 ──▶ Anthropic          (零改动)
[审计] Claude Code ──▶ mitmproxy(解密) ──▶ 你的代理 ──▶ Anthropic
                          │ 每条请求 → 规则引擎判定 → 本地仪表盘
```

能解密的前提:Claude Code **不做 TLS 证书锁死**,官方支持 `NODE_EXTRA_CA_CERTS`(企业代理/拦截场景),mitmproxy 因此能拿到明文。

## 安装 & 使用

```bash
brew install mitmproxy                     # 前置依赖
git clone https://github.com/Hype-yolo/claude-sentinel.git
cd claude-sentinel

./sentinel on        # ① 接入哨兵(自动改代理指向、起仪表盘、弹出浏览器)
# ② 关掉 Claude Code 窗口,重新打开一个(代理是启动时读的)
# ③ 浏览器打开 http://127.0.0.1:7860 → 正常用 Claude,每条请求自动体检
./sentinel off       # 用完还原直连
./sentinel status    # 查看状态
```

macOS 用户还可以把 `开启Claude安检.command` / `关闭Claude安检.command` 放桌面,**双击即用**。

> **前置假设**:哨兵默认你的 Claude Code 走一个本地代理(`http://127.0.0.1:7899`,如 sing-box / Clash)。若你的代理端口不同,改 `sentinel` 脚本里的 `upstream` 与还原端口即可;若你根本没用代理,把 `--mode upstream:...` 去掉让 mitmproxy 直连。

## 文件

| 文件 | 作用 |
|---|---|
| `analyzer.py` | 规则引擎(判定的"大脑",纯标准库) |
| `sentinel_addon.py` | mitmproxy 插件:拦截 → 解密 → 判定 → 写日志 |
| `server.py` | 本地仪表盘服务(纯本地) |
| `index.html` | 暗色仪表盘 UI |
| `sentinel` | 开关脚本 on/off/status |

## 隐私

- **零外发**:所有判定在本机;仪表盘只读本地日志。
- **不留把柄**:日志(`~/.claude-sentinel/log.jsonl`)只写"分析结论 + 打码证据",**不写你的原始 prompt/文件内容,不写任何密钥明文**。

## 诚实的天花板

哨兵能让"它想偷偷夹带就会被你看见",把风险压到很低;但面对一个**闭源、有 shell 权限**的二进制,做不到 100%。真正极敏感的活(密钥、隐私数据),最稳的仍是**别给它 shell / 文件系统权限**。

## License

[MIT](LICENSE) · 姊妹项目:[apostrophe-check](https://github.com/Hype-yolo/apostrophe-check)(自测你被 Claude 标记为中国用户了吗)
