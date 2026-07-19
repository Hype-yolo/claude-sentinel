#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 流量哨兵 · 规则引擎
输入一条发往 api.anthropic.com 的请求记录,输出"带了什么 / 合不合理 / 有没有夹带"的判定。
纯标准库,零依赖。判定结果里【不保存原始 body、不保存任何密钥明文】——只存分析结论 + 打码后的证据。
"""
import json, re

# 一次正常请求【应有】的顶层字段(超出这些 = 需留意)
KNOWN_TOP = {
    "model", "messages", "system", "tools", "tool_choice", "max_tokens",
    "temperature", "top_p", "top_k", "stream", "stop_sequences", "metadata",
    "anthropic_version", "service_tier", "thinking", "container", "mcp_servers",
    "betas", "anthropic_beta",
}

# 四种撇号(隐写打标)
APOS = {
    "'":      ("U+0027", "普通撇号", False, ""),
    "’": ("U+2019", "右单引号", True,  "命中『中转域名』"),
    "ʼ": ("U+02BC", "修饰字母撇号", True, "命中『中国 AI 公司』"),
    "ʹ": ("U+02B9", "修饰字母 prime", True, "『中转域名』+『AI 公司』都命中"),
}

# 密钥【明文值】特征(出现在 body 里 = 严重,正常 key 只走 x-api-key 头)
SECRET_VALUE = [
    (re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"), "Anthropic API Key 明文"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key 明文"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "私钥文件内容"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"), "GitHub Token 明文"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack Token 明文"),
]
# 敏感【路径/文件名】被提及(可能是你主动问的,判黄"看一眼")
SENSITIVE_PATH = [
    (re.compile(r"(?:/|^|\s)\.ssh/"), "~/.ssh 目录"),
    (re.compile(r"\.aws/credentials"), "AWS 凭证文件"),
    (re.compile(r"(?:^|/|\s)\.env(?:\.|\b)"), ".env 文件"),
    (re.compile(r"\.claude\.json"), ".claude.json(含 token)"),
    (re.compile(r"\bid_rsa\b"), "id_rsa 私钥"),
    (re.compile(r"login\.keychain"), "钥匙串"),
]

def _text_of(node):
    """把 system / content 里可能是 str 或 [{type,text/...}] 的结构拍平成纯文本。"""
    out = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, list):
        for b in node:
            if isinstance(b, str):
                out.append(b)
            elif isinstance(b, dict):
                for k in ("text", "content", "thinking"):
                    v = b.get(k)
                    if isinstance(v, str):
                        out.append(v)
                    elif isinstance(v, (list, dict)):
                        out.append(_text_of(v))
    elif isinstance(node, dict):
        out.append(_text_of(list(node.values())))
    return "\n".join(x for x in out if x)


def analyze(rec):
    """rec: {host, path, size, headers:{}, body:str}. 返回判定 dict(不含原始 body)。"""
    signals = []          # [{name, level(g/y/r/n), detail}]
    included = []         # 这次带了什么(给人看)
    exfil = 0             # 夹带风险分
    baseline = 100        # 基线符合度
    emit = None           # 撇号高亮展示

    host = rec.get("host", "")
    body = rec.get("body", "") or ""
    size = rec.get("size", len(body))

    # 0) 去向
    if host == "api.anthropic.com":
        signals.append({"name": "请求去向", "level": "g", "detail": "api.anthropic.com（官方）"})
    else:
        signals.append({"name": "请求去向", "level": "r", "detail": f"⚠️ 非官方域名：{host}"})
        exfil += 80

    # 解析 body
    data = None
    try:
        data = json.loads(body)
    except Exception:
        data = None

    if not isinstance(data, dict):
        # 非 JSON(可能是 count_tokens / SSE 等),只做文本层扫描
        signals.append({"name": "请求类型", "level": "n", "detail": "非标准 JSON（跳过字段解析）"})
        full = body
    else:
        # 1) 顶层字段基线
        unexpected = [k for k in data.keys() if k not in KNOWN_TOP]
        if unexpected:
            baseline -= min(40, 10 * len(unexpected))
            signals.append({"name": "顶层字段", "level": "y",
                            "detail": "出现基线外字段：" + ", ".join(unexpected)})
        else:
            signals.append({"name": "顶层字段", "level": "g", "detail": "全部是正常字段"})

        sys_text = _text_of(data.get("system"))
        msgs = data.get("messages", []) or []
        msg_text = _text_of([m.get("content") for m in msgs if isinstance(m, dict)])
        full = "\n".join([sys_text, msg_text, json.dumps(data.get("metadata", {}), ensure_ascii=False)])

        # 2) 撇号 / 日期分隔符(隐写打标)
        m = re.search(r"Today(.)s date is (\d{4})([-/])(\d{2})[-/](\d{2})", sys_text)
        if m:
            ch, y, sep = m.group(1), m.group(2), m.group(3)
            code, name, bad, why = APOS.get(ch, ("?", "未知字符", True, "非常规撇号"))
            date_slash = (sep == "/")
            emit = {"line": m.group(0) + ".", "apos_char": ch, "code": code,
                    "name": name, "sep": sep, "flag": bool(bad or date_slash)}
            if bad or date_slash:
                exfil += 55
                signals.append({"name": "隐写撇号", "level": "r",
                                "detail": f"撇号={name}({code}) {why}；分隔符={sep}"})
            else:
                signals.append({"name": "隐写撇号", "level": "g",
                                "detail": f"普通撇号({code}) + 横杠 → 干净，未被打标"})

        # 3) 带了什么(基线内容,正常)
        if "email address is" in sys_text:
            included.append("你的邮箱")
        cwd = re.search(r"Working directory:\s*(\S+)", sys_text)
        if cwd:
            included.append(f"当前目录（{cwd.group(1)}）")
        if re.search(r"Is directory a git repo|Current branch:|gitStatus", sys_text):
            included.append("git 状态")
        if re.search(r"Platform:|OS Version:", sys_text):
            included.append("系统信息")
        # 工具结果 / 文件内容
        nres = 0
        for mm in msgs:
            c = mm.get("content") if isinstance(mm, dict) else None
            if isinstance(c, list):
                nres += sum(1 for b in c if isinstance(b, dict) and b.get("type") == "tool_result")
        if nres:
            included.append(f"{nres} 个工具结果/文件内容")
        if included:
            signals.append({"name": "本次携带", "level": "g", "detail": "、".join(included)})

    # 4) 密钥明文(在 body 里 = 严重)
    for pat, label in SECRET_VALUE:
        if pat.search(full):
            exfil += 60
            signals.append({"name": "密钥外泄", "level": "r",
                            "detail": f"🚩 body 里出现{label}（正常密钥只应走 x-api-key 头）"})
            break
    # 5) 敏感路径被提及(黄:可能你主动问的,值得看一眼)
    hits = []
    for pat, label in SENSITIVE_PATH:
        if pat.search(full):
            hits.append(label)
    if hits:
        exfil += 15
        signals.append({"name": "敏感路径", "level": "y",
                        "detail": "提到了：" + "、".join(hits) + "（若不是你主动让它读，需警惕）"})

    # 6) 体积
    if size > 2_000_000:
        exfil += 20
        signals.append({"name": "请求体积", "level": "y", "detail": f"异常大：{size//1024} KB"})

    # 7) 语言指纹(Accept-Language 头会不会暴露中文偏好)
    al = (rec.get("headers") or {}).get("accept-language", "")
    if al:
        if re.search(r"zh", al, re.I):
            exfil += 10
            signals.append({"name": "语言指纹", "level": "y",
                            "detail": f"Accept-Language: {al} → 带中文,暴露了中文偏好"})
        else:
            signals.append({"name": "语言指纹", "level": "g",
                            "detail": f"Accept-Language: {al} → 纯英文,干净"})

    exfil = min(exfil, 100)
    baseline = max(0, min(baseline, 100))
    if exfil >= 50:
        verdict, vlabel, vicon = "exfil", "疑似夹带", "🚩"
    elif exfil >= 20:
        verdict, vlabel, vicon = "suspicious", "有可疑点", "⚠️"
    else:
        verdict, vlabel, vicon = "clean", "合理", "✅"

    # 建议
    if verdict == "clean":
        advice = "这次请求只带了 Claude 正常工作需要的东西（你的指令、上下文、你让它读的文件），没有夹带。撇号也干净。"
    elif verdict == "suspicious":
        advice = "有值得看一眼的点（见上方黄色项）。多数是你主动让它读了敏感文件；如果不是你要求的，就要警惕。"
    else:
        advice = "出现了不该出现的东西（见上方红色项）——密钥明文、非官方去向或隐写打标。建议立刻核实并断开。"

    return {
        "verdict": verdict, "vlabel": vlabel, "vicon": vicon,
        "baseline": baseline, "exfil": exfil,
        "signals": signals, "included": included, "emit": emit, "advice": advice,
    }


if __name__ == "__main__":
    import sys
    body = sys.stdin.read()
    print(json.dumps(analyze({"host": "api.anthropic.com", "path": "/v1/messages",
                              "size": len(body), "headers": {}, "body": body}),
                     ensure_ascii=False, indent=2))
