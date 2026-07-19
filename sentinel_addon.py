#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mitmproxy addon:拦截发往 api.anthropic.com 的请求 → 解密后交给 analyzer 判定 → 追加日志。
其余所有流量原样放行。日志【只写分析结论】,不写原始 body。
用法:mitmdump -q -s sentinel_addon.py --mode upstream:http://127.0.0.1:7899 --listen-port 7898
"""
import os, sys, json, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyzer import analyze  # noqa: E402
from mitmproxy import http     # noqa: E402

LOGDIR = os.path.expanduser("~/.claude-sentinel")
LOG = os.path.join(LOGDIR, "log.jsonl")
os.makedirs(LOGDIR, exist_ok=True)


def request(flow: http.HTTPFlow):
    try:
        if flow.request.pretty_host != "api.anthropic.com":
            return  # 非 Anthropic 流量:不看、原样放行
        body = flow.request.get_text(strict=False) or ""
        # 只留非敏感的头做展示;x-api-key 只标"在/不在",不存值
        hdr = {}
        for k in ("anthropic-version", "anthropic-beta", "user-agent", "content-type", "accept-language", "accept-encoding"):
            if k in flow.request.headers:
                hdr[k] = flow.request.headers[k]
        hdr["x-api-key"] = "***已隐藏(存在)***" if "x-api-key" in flow.request.headers else "(无)"
        res = analyze({"host": flow.request.pretty_host, "path": flow.request.path,
                       "size": len(body), "headers": hdr, "body": body})
        out = {"ts": time.time(), "method": flow.request.method,
               "path": flow.request.path.split("?")[0], "size": len(body),
               "headers": hdr, **res}  # res 不含原始 body
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(out, ensure_ascii=False) + "\n")
    except Exception as e:
        try:
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": time.time(), "error": repr(e)}, ensure_ascii=False) + "\n")
        except Exception:
            pass
