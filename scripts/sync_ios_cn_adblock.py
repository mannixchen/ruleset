#!/usr/bin/env python3
"""Fetch, security-audit, and merge upstream iOS CN adblock modules into
module/ios-cn-adblock.sgmodule (Surge iOS) and module/ios-cn-adblock.stoverride (Stash).

Intended to run locally or via GitHub Actions (.github/workflows/sync-ios-cn-adblock.yml).
Fails closed if any upstream module introduces forbidden MITM hostnames,
broad wildcards, obfuscated JS, or rules overlapping surge/ai_extra.list.
"""

from __future__ import annotations

import concurrent.futures
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SGMODULE_OUT = REPO_ROOT / "module" / "ios-cn-adblock.sgmodule"
STOVERRIDE_OUT = REPO_ROOT / "module" / "ios-cn-adblock.stoverride"
AI_EXTRA_PATH = REPO_ROOT / "surge" / "ai_extra.list"

MODULE_NAME = "iOS 国产 App 去开屏合集"
MODULE_DESC_SURGE = (
    "仅限 iOS 启用（GitHub Actions 每日自动同步上游并经安全护栏审计：HTTPDNS/广告平台底座 + "
    "高德/百度地图/滴滴/12306/航旅纵横/去哪儿/淘宝/京东/拼多多/闲鱼/菜鸟/美团/盒马/瑞幸/麦当劳/"
    "小红书/微信公众号/知乎/百度网盘/阿里云盘/中国联通；严禁与海外 AI/Google/网银 MITM 混用）"
)
MODULE_DESC_STASH = (
    "GitHub Actions 每日自动同步上游并经 MITM 安全白名单审计（23 项国产 App 去开屏与广告平台底座）"
)

# Ordered source list: base blockers first, then audited single-App modules.
SOURCES: list[tuple[str, str, str]] = [
    # --- 底座 (2) ---
    (
        "HTTPDNS 拦截器",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/Block_HTTPDNS.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/Block_HTTPDNS.stoverride",
    ),
    (
        "广告平台拦截器",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/BlockAdvertisers.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/BlockAdvertisers.stoverride",
    ),
    # --- 出行与地图 (6) ---
    (
        "高德地图",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/Amap_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/Amap_remove_ads.stoverride",
    ),
    (
        "百度地图",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/split/partB/BaiduMaps.sgmodule",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Stash/override/split/partB/BaiduMaps.stoverride",
    ),
    (
        "滴滴出行",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/DiDi_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/DiDi_remove_ads.stoverride",
    ),
    (
        "铁路 12306",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/12306_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/12306_remove_ads.stoverride",
    ),
    (
        "航旅纵横",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/Umetrip_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/Umetrip_remove_ads.stoverride",
    ),
    (
        "去哪儿",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/split/partQ/Qunar.sgmodule",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Stash/override/split/partQ/Qunar.stoverride",
    ),
    # --- 购物、快递与餐饮生活 (9) ---
    (
        "淘宝",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/Taobao_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/Taobao_remove_ads.stoverride",
    ),
    (
        "京东",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/JD_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/JD_remove_ads.stoverride",
    ),
    (
        "拼多多",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/PinDuoDuo_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/PinDuoDuo_remove_ads.stoverride",
    ),
    (
        "闲鱼",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/split/partX/XianYu.sgmodule",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Stash/override/split/partX/XianYu.stoverride",
    ),
    (
        "菜鸟",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/split/partC/CaiNiaoGuoGuo.sgmodule",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Stash/override/split/partC/CaiNiaoGuoGuo.stoverride",
    ),
    (
        "美团 & 美团外卖",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/split/partM/Meituan-MeituanWaimai.sgmodule",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Stash/override/split/partM/Meituan-MeituanWaimai.stoverride",
    ),
    (
        "盒马",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/MrHema_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/MrHema_remove_ads.stoverride",
    ),
    (
        "瑞幸咖啡",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/LuckinCoffee_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/LuckinCoffee_remove_ads.stoverride",
    ),
    (
        "麦当劳",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/split/partM/McDonalds.sgmodule",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Stash/override/split/partM/McDonalds.stoverride",
    ),
    # --- 内容社区与网盘 (5) ---
    (
        "小红书",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/RedPaper_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/RedPaper_remove_ads.stoverride",
    ),
    (
        "微信公众号",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/Weixin_Official_Accounts_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/Weixin_Official_Accounts_remove_ads.stoverride",
    ),
    (
        "知乎",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/Zhihu_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/Zhihu_remove_ads.stoverride",
    ),
    (
        "百度网盘",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Module/Kelee/BaiduNetDisk_remove_ads.sgmodule",
        "https://raw.githubusercontent.com/Repcz/Tool/X/Stash/Override/Kelee/BaiduNetDisk_remove_ads.stoverride",
    ),
    (
        "阿里云盘",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/split/partA/AlibabaCloudDrive.sgmodule",
        "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Stash/override/split/partA/AlibabaCloudDrive.stoverride",
    ),
]

# Locally curated & audited entries (still pass through all MITM and ai_extra validators).
LOCAL_SOURCES: list[tuple[str, str, str]] = [
    (
        "中国联通（精选清洗）",
        """[Rule]
DOMAIN-SUFFIX,ad.10010.com,REJECT
DOMAIN-SUFFIX,smartad.10010.com,REJECT

[Map Local]
(?i)^https?://m\\.client\\.10010\\.com/mobileService/customer/accountListData\\.htm data-type=text data="{\\"imgIndex\\":\\"0\\",\\"adv\\":{\\"startup_adv\\":{\\"advCntList\\":[],\\"buttonList\\":[]}},\\"respCode\\":\\"0000\\"}" status-code=200 header="Content-Type:application/json"
(?i)^https?://m\\.client\\.10010\\.com/mobileService/(activity|customer)/(get_client_adv|get_startadv) data-type=tiny-gif status-code=200
(?i)^https?://m\\.client\\.10010\\.com/mobileService/customer/getclientconfig\\.htm data-type=text data="{}" status-code=200 header="Content-Type:application/json"
(?i)^https?://m\\.client\\.10010\\.com/uniAdmsInterface/(getHomePageAd|getWelcomeAd) data-type=tiny-gif status-code=200
(?i)^https?://m\\.client\\.10010\\.com/mobileserviceimportant/customer/querySmartServicekhd\\.htm data-type=text data="{}" status-code=200 header="Content-Type:application/json"
(?i)^https?://m\\.client\\.10010\\.com/clientIndex/api/v1/index/queryIndexExclusiveOffers data-type=text data="{}" status-code=200 header="Content-Type:application/json"

[MITM]
hostname = %APPEND% m.client.10010.com
""",
        """rules:
  - DOMAIN-SUFFIX,ad.10010.com,REJECT
  - DOMAIN-SUFFIX,smartad.10010.com,REJECT
http:
  mitm:
    - "m.client.10010.com"
  mock:
    - match: '(?i)^https?://m\\.client\\.10010\\.com/mobileService/customer/accountListData\\.htm'
      text: '{"imgIndex":"0","adv":{"startup_adv":{"advCntList":[],"buttonList":[]}},"respCode":"0000"}'
      status-code: 200
  url-rewrite:
    - '(?i)^https?://m\\.client\\.10010\\.com/mobileService/(activity|customer)/(get_client_adv|get_startadv) - reject-200'
    - '(?i)^https?://m\\.client\\.10010\\.com/mobileService/customer/getclientconfig\\.htm - reject-dict'
    - '(?i)^https?://m\\.client\\.10010\\.com/uniAdmsInterface/(getHomePageAd|getWelcomeAd) - reject-200'
    - '(?i)^https?://m\\.client\\.10010\\.com/mobileserviceimportant/customer/querySmartServicekhd\\.htm - reject-dict'
    - '(?i)^https?://m\\.client\\.10010\\.com/clientIndex/api/v1/index/queryIndexExclusiveOffers - reject-dict'
""",
    ),
]

# Hard-coded MITM denylist: fail closed if any upstream update ever adds these.
FORBIDDEN_MITM_SUBSTRINGS = (
    "openai",
    "chatgpt",
    "anthropic",
    "claude",
    "google",
    "gstatic",
    "youtube",
    "stripe",
    "apple.com",
    "icloud",
    "alipay",
    "tenpay",
    "wechatpay",
    "cmbchina",
    "bankcomm",
    "icbc",
    "ccb.com",
    "abchina",
    "boc.cn",
    "unionpay",
    "cloudpnr",
    "paypal",
    "twitter",
    "x.com",
    "reddit",
    "cloudflare",
    "github",
    "cursor",
    "zking",
    "gnim.top",
    "jr.mi.com",
)

FORBIDDEN_MITM_EXACT = {
    "*",
    "*.com",
    "*.cn",
    "*.net",
    "*.qq.com",
    "*.weixin.qq.com",
    "*.baidu.com",
    "*.taobao.com",
    "*.alibaba.com",
    "*.meituan.com",
    "*.dianping.com",
    "*.jd.com",
    "*.163.com",
}

# Known cert-pinned hosts that break core App functionality under Surge iOS MITM
# (silently stripped from both MITM and rewrite/script entries during sync).
STRIPPED_MITM_HOSTS = {
    # DiDi v8.1.2 enforces strict cert pinning on POI address search; Kelee's
    # toggles? rootca_pin bypass exceeds Surge's 1 MiB body-rewrite limit.
    "poi.map.xiaojukeji.com",
}

# Local protocol-downgrade guard rules appended during sync so Apps cannot bypass
# MITM via custom non-HTTP/TLS TCP sockets or UDP/QUIC.
# Use REJECT-NO-DROP so Surge never auto-upgrades api.m.jd.com to REJECT-DROP
# (which would make JD's private socket hang waiting for TCP timeout instead of
# failing fast back to standard HTTPS).
EXTRA_SURGE_RULES: list[tuple[str, list[str]]] = [
    (
        "去广告误杀豁免（留在去广告模块内，不污染正常分流 direct_yes.list）",
        [
            # adblockloonlite.list 误杀阿里橙盾风控签名网关并触发 REJECT-DROP，导致高德打车等页面提示「网络不畅」
            "DOMAIN-SUFFIX,alibabachengdun.com,DIRECT",
            "DOMAIN-SUFFIX,alibabachengdun.net,DIRECT",
            # adblockloonlite.list + BanProgramAD.list 误杀字节设备注册（device_register）、核心账号与风控签名域，
            # 导致抖省省/抖音系冷启动首页一直 loading 且登录提示「系统繁忙」
            "DOMAIN,log.snssdk.com,DIRECT",
            "DOMAIN,ib.snssdk.com,DIRECT",
            "DOMAIN,mssdk.bytedance.com,DIRECT",
            # 三大运营商本机号码一键登录/校验网关（联通曾被上游 adblockloonlite.list 误杀，电信 id6.me 仍被拦截）
            "DOMAIN,auth.wosms.cn,DIRECT",
            "DOMAIN,enrichgw.10010.com,DIRECT",
            "DOMAIN-SUFFIX,id6.me,DIRECT",
        ],
    ),
    (
        "京东私有长连/QUIC降级（强制秒退回标准 HTTPS，用 REJECT-NO-DROP 防误升 DROP 卡顿）",
        [
            "AND,((DOMAIN,api.m.jd.com),(PROTOCOL,TCP),(NOT,((PROTOCOL,HTTPS))),(NOT,((PROTOCOL,HTTP)))),REJECT-NO-DROP",
            "AND,((DOMAIN,api.m.jd.com),(PROTOCOL,UDP)),REJECT-NO-DROP",
        ],
    ),
]

EXTRA_STASH_RULES: list[str] = [
    "DOMAIN-SUFFIX,alibabachengdun.com,DIRECT",
    "DOMAIN-SUFFIX,alibabachengdun.net,DIRECT",
    "DOMAIN,log.snssdk.com,DIRECT",
    "DOMAIN,ib.snssdk.com,DIRECT",
    "DOMAIN,mssdk.bytedance.com,DIRECT",
    "DOMAIN,auth.wosms.cn,DIRECT",
    "DOMAIN,enrichgw.10010.com,DIRECT",
    "DOMAIN-SUFFIX,id6.me,DIRECT",
    "AND,((DOMAIN,api.m.jd.com),(PROTOCOL,UDP)),REJECT",
]

SURGE_SECTIONS = ("Rule", "URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local", "Script", "MITM")


def fetch_text(url: str) -> str:
    proc = subprocess.run(
        ["curl", "-fsSL", "--retry", "2", "--max-time", "25", url],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"Failed to fetch {url}: rc={proc.returncode} {proc.stderr.strip()}")
    return proc.stdout


def load_ai_extra_domains() -> list[str]:
    if not AI_EXTRA_PATH.is_file():
        return []
    domains: list[str] = []
    for raw in AI_EXTRA_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 2 and parts[0] in ("DOMAIN", "DOMAIN-SUFFIX"):
            domains.append(parts[1].lower())
    return domains


def validate_mitm_host(host: str, source_name: str) -> None:
    h = host.strip().lower()
    if not h:
        return
    if h in FORBIDDEN_MITM_EXACT or "*" in h:
        raise ValueError(f"[{source_name}] Forbidden wildcard MITM hostname: {host!r}")
    for bad in FORBIDDEN_MITM_SUBSTRINGS:
        if bad in h:
            raise ValueError(f"[{source_name}] Forbidden sensitive MITM hostname ({bad}): {host!r}")


def validate_rule_against_ai_extra(rule: str, ai_domains: list[str], source_name: str) -> None:
    parts = [p.strip() for p in rule.split(",")]
    if len(parts) < 2 or parts[0] not in ("DOMAIN", "DOMAIN-SUFFIX"):
        return
    target = parts[1].lower()
    for ai_d in ai_domains:
        if ai_d == target or ai_d.endswith("." + target) or target.endswith("." + ai_d):
            raise ValueError(
                f"[{source_name}] Rule {rule!r} overlaps surge/ai_extra.list domain {ai_d!r}"
            )


def mentions_stripped_host(text: str) -> bool:
    # Match both literal `poi.map.xiaojukeji.com` and regex-escaped `poi\.map\.xiaojukeji\.com`
    normalized = text.replace("\\.", ".").lower()
    return any(h in normalized for h in STRIPPED_MITM_HOSTS)


def parse_sgmodule(text: str, source_name: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {k: [] for k in SURGE_SECTIONS}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            if sec not in sections:
                raise ValueError(f"[{source_name}] Unexpected sgmodule section [{sec}]")
            current = sec
            continue
        if current is None:
            continue
        if current == "MITM":
            if line.lower().startswith("hostname"):
                val = line.split("=", 1)[1].strip()
                val = re.sub(r"^%APPEND%\s*", "", val, flags=re.I)
                for h in val.split(","):
                    host = h.strip()
                    if host:
                        if host.lower() in STRIPPED_MITM_HOSTS:
                            continue
                        validate_mitm_host(host, source_name)
                        sections["MITM"].append(host)
        else:
            if current != "Rule" and mentions_stripped_host(line):
                continue
            sections[current].append(line)
    return sections


def sanitize_stash_rule(rule: str) -> str:
    # Stash classical rules reject Surge-specific pre-matching / extended-matching flags.
    parts = [p.strip() for p in rule.split(",")]
    cleaned = [p for p in parts if p.lower() not in ("pre-matching", "extended-matching")]
    return ",".join(cleaned)


def parse_stoverride(text: str, source_name: str) -> dict[str, Any]:
    # Preserve Stash's YAML structure; normalize `#!append` comment so PyYAML loads cleanly.
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError(f"[{source_name}] Invalid stoverride YAML")
    http = data.get("http") or {}
    for host in http.get("mitm") or []:
        validate_mitm_host(str(host), source_name)
    return data


def audit_remote_scripts(script_urls: set[str]) -> None:
    def check(url: str) -> tuple[str, str]:
        return url, fetch_text(url)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for url, body in ex.map(check, sorted(script_urls)):
            head = body[:600]
            if "jsjiami" in head or re.search(r"var\s+_0x[0-9a-f]{4,}", head):
                raise ValueError(f"Obfuscated black-box JS detected in {url}")


def build_sgmodule(
    fetched: list[tuple[str, str, str]], ai_domains: list[str]
) -> tuple[str, set[str], int]:
    merged: dict[str, list[tuple[str, list[str]]]] = {
        k: [] for k in SURGE_SECTIONS if k != "MITM"
    }
    seen_lines: dict[str, set[str]] = {k: set() for k in merged}
    used_script_names: dict[str, int] = {}
    mitm_hosts: list[str] = []
    seen_mitm: set[str] = set()
    script_urls: set[str] = set()

    for name, sg_text, _ in fetched:
        parsed = parse_sgmodule(sg_text, name)
        for host in parsed["MITM"]:
            key = host.lower()
            if key not in seen_mitm:
                seen_mitm.add(key)
                mitm_hosts.append(host)

        for sec in merged:
            out_lines: list[str] = []
            for line in parsed[sec]:
                if sec == "Rule":
                    validate_rule_against_ai_extra(line, ai_domains, name)
                if sec == "Script":
                    m = re.search(r"script-path\s*=\s*([^,\s]+)", line)
                    if m:
                        script_urls.add(m.group(1))
                    if "=" in line:
                        sname, rest = line.split("=", 1)
                        sname = sname.strip()
                        rest = rest.strip()
                        # Exact line dedup on body (ignore name duplicates when identical)
                        if rest in seen_lines[sec]:
                            continue
                        seen_lines[sec].add(rest)
                        cnt = used_script_names.get(sname, 0) + 1
                        used_script_names[sname] = cnt
                        unique_name = sname if cnt == 1 else f"{sname}_{cnt}"
                        out_lines.append(f"{unique_name} = {rest}")
                        continue
                if line in seen_lines[sec]:
                    continue
                seen_lines[sec].add(line)
                out_lines.append(line)
            if out_lines:
                merged[sec].append((name, out_lines))

    for extra_name, extra_items in EXTRA_SURGE_RULES:
        deduped = [r for r in extra_items if r not in seen_lines["Rule"]]
        for r in deduped:
            seen_lines["Rule"].add(r)
        if deduped:
            merged["Rule"].append((extra_name, deduped))

    lines: list[str] = [
        f"#!name={MODULE_NAME}",
        f"#!desc={MODULE_DESC_SURGE}",
        "#!system=ios",
        "",
    ]

    for sec in ("Rule", "URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local", "Script"):
        if not merged[sec]:
            continue
        lines.append(f"[{sec}]")
        for src_name, items in merged[sec]:
            lines.append(f"# --- {src_name} ---")
            lines.extend(items)
        lines.append("")

    lines.append("[MITM]")
    lines.append("hostname = %APPEND% " + ", ".join(mitm_hosts))
    lines.append("")
    return "\n".join(lines), script_urls, len(mitm_hosts)


def build_stoverride(
    fetched: list[tuple[str, str, str]], ai_domains: list[str]
) -> tuple[str, set[str], int]:
    rules: list[str] = []
    seen_rules: set[str] = set()
    mitm: list[str] = []
    seen_mitm: set[str] = set()
    url_rewrites: list[str] = []
    seen_url_rewrites: set[str] = set()
    body_rewrites: list[Any] = []
    seen_body_rewrites: set[str] = set()
    mocks: list[Any] = []
    seen_mocks: set[str] = set()
    scripts: list[dict[str, Any]] = []
    seen_scripts: set[str] = set()
    providers: dict[str, dict[str, Any]] = {}
    url_to_provider_name: dict[str, str] = {}
    script_urls: set[str] = set()

    for name, _, st_text in fetched:
        data = parse_stoverride(st_text, name)
        for r in data.get("rules") or []:
            sr = sanitize_stash_rule(str(r).strip())
            if not sr:
                continue
            validate_rule_against_ai_extra(sr, ai_domains, name)
            if sr not in seen_rules:
                seen_rules.add(sr)
                rules.append(sr)

        http = data.get("http") or {}
        for h in http.get("mitm") or []:
            hs = str(h).strip()
            if hs and hs.lower() in STRIPPED_MITM_HOSTS:
                continue
            if hs and hs.lower() not in seen_mitm:
                seen_mitm.add(hs.lower())
                mitm.append(hs)

        for rw in http.get("url-rewrite") or []:
            rws = str(rw).strip()
            if rws and mentions_stripped_host(rws):
                continue
            if rws and rws not in seen_url_rewrites:
                seen_url_rewrites.add(rws)
                url_rewrites.append(rws)

        for br in http.get("body-rewrite") or []:
            key = yaml.safe_dump(br, sort_keys=True, allow_unicode=True)
            if mentions_stripped_host(key):
                continue
            if key not in seen_body_rewrites:
                seen_body_rewrites.add(key)
                body_rewrites.append(br)

        for mk in http.get("mock") or []:
            key = yaml.safe_dump(mk, sort_keys=True, allow_unicode=True)
            if mentions_stripped_host(key):
                continue
            if key not in seen_mocks:
                seen_mocks.add(key)
                mocks.append(mk)

        local_name_map: dict[str, str] = {}
        for pname, pcfg in (data.get("script-providers") or {}).items():
            if not isinstance(pcfg, dict) or not pcfg.get("url"):
                continue
            purl = str(pcfg["url"]).strip()
            script_urls.add(purl)
            if purl in url_to_provider_name:
                local_name_map[pname] = url_to_provider_name[purl]
                continue
            target_name = str(pname).strip()
            if target_name in providers:
                idx = 2
                while f"{target_name}_{idx}" in providers:
                    idx += 1
                target_name = f"{target_name}_{idx}"
            providers[target_name] = {
                "url": purl,
                "interval": int(pcfg.get("interval", 86400)),
            }
            url_to_provider_name[purl] = target_name
            local_name_map[pname] = target_name

        for sc in http.get("script") or []:
            if not isinstance(sc, dict):
                continue
            entry = dict(sc)
            orig_name = entry.get("name")
            if orig_name in local_name_map:
                entry["name"] = local_name_map[orig_name]
            key = yaml.safe_dump(entry, sort_keys=True, allow_unicode=True)
            if key not in seen_scripts:
                seen_scripts.add(key)
                scripts.append(entry)

    for r in EXTRA_STASH_RULES:
        if r not in seen_rules:
            seen_rules.add(r)
            rules.append(r)

    http_doc: dict[str, Any] = {
        "mitm": mitm,
        "url-rewrite": url_rewrites,
        "body-rewrite": body_rewrites,
    }
    if mocks:
        http_doc["mock"] = mocks
    http_doc["script"] = scripts

    doc: dict[str, Any] = {
        "name": MODULE_NAME,
        "desc": MODULE_DESC_STASH,
        "category": "🛡️ iOS 去开屏",
        "rules": rules,
        "http": http_doc,
        "script-providers": providers,
    }
    raw_yaml = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000)
    # Restore Stash's required `#!append` directive on `http.mitm`
    raw_yaml = re.sub(r"^(\s{2}mitm:)\s*$", r"\1 #!append", raw_yaml, count=1, flags=re.M)
    if "  mitm: #!append" not in raw_yaml:
        raise RuntimeError("Failed to inject Stash `mitm: #!append` directive")
    return raw_yaml, script_urls, len(mitm)


def main() -> int:
    ai_domains = load_ai_extra_domains()

    def load_source(item: tuple[str, str, str]) -> tuple[str, str, str]:
        name, sg_url, st_url = item
        return name, fetch_text(sg_url), fetch_text(st_url)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        fetched = list(ex.map(load_source, SOURCES))

    all_modules = fetched + LOCAL_SOURCES
    sg_out, sg_scripts, sg_mitm_cnt = build_sgmodule(all_modules, ai_domains)
    st_out, st_scripts, st_mitm_cnt = build_stoverride(all_modules, ai_domains)

    all_scripts = sg_scripts | st_scripts
    audit_remote_scripts(all_scripts)

    SGMODULE_OUT.write_text(sg_out, encoding="utf-8")
    STOVERRIDE_OUT.write_text(st_out, encoding="utf-8")

    print(
        f"Synced {len(all_modules)} modules ({len(SOURCES)} upstream + {len(LOCAL_SOURCES)} local curated) successfully.\n"
        f"  Surge : {SGMODULE_OUT.relative_to(REPO_ROOT)} ({len(sg_out)} B, {sg_mitm_cnt} MITM hosts, {len(sg_scripts)} scripts)\n"
        f"  Stash : {STOVERRIDE_OUT.relative_to(REPO_ROOT)} ({len(st_out)} B, {st_mitm_cnt} MITM hosts, {len(st_scripts)} scripts)\n"
        f"  Audit : 0 forbidden MITM hosts, 0 ai_extra overlaps, 0 obfuscated JS ({len(all_scripts)} remote scripts checked)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
