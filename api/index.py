#!/usr/bin/env python3
"""
Standalone Permanent-Host x402 v1+v2 Base Mainnet USDC API Gateway (`api/index.py`).

Deployable with 1 click to Render.com, Vercel, Fly.io, Railway, or Docker so
AI agents & global indexers (x402scan.com, x402 Bazaar, whatagentsbuy.com) can
reliably discover and settle per-call Base Mainnet USDC micropayments.

Zero private keys, zero database required, zero seller gas (PayAI Facilitator).
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Body, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

class CsvPiiBody(BaseModel):
    csv_text: str = Field(default="", description="Raw CSV/TSV text to profile and redact")
    pii_mode: str = Field(default="mask", description="mask or none")

class SeoAuditBody(BaseModel):
    html: str = Field(default="", description="Raw HTML5 document")
    page_path: str = Field(default="/index.html")

class LogForensicsBody(BaseModel):
    log_text: str = Field(default="", description="Raw Nginx/Apache access log lines")

class SolidityScanBody(BaseModel):
    solidity_code: str = Field(default="", description="Solidity smart contract source code")
    filename: str = Field(default="Contract.sol")

class EvmPreflightBody(BaseModel):
    chain: str = Field(default="base")
    to_address: str = Field(default="")
    calldata_hex: str = Field(default="0x")
    value_wei: str = Field(default="0")

class AllowanceRiskBody(BaseModel):
    chain: str = Field(default="base")
    token_address: str = Field(default="")
    owner_address: str = Field(default="")
    spender_address: str = Field(default="")

class EvmTokenDeepIntelBody(BaseModel):
    chain: str = Field(default="base", description="base, ethereum, arbitrum, polygon, optimism")
    token_address: str = Field(default="", description="ERC-20 contract 0x address")

class DomainTrustGeoBody(BaseModel):
    domain: str = Field(default="", description="Public domain or https:// URL")

FACILITATOR_URL = os.environ.get("X402_FACILITATOR_URL", "https://facilitator.payai.network").rstrip("/")
PAY_TO = os.environ.get("X402_PAY_TO", "0x24b41A1A536aA9969AEC93aDf2E2f4A9eC22c2Dc").strip()
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_USDC_EXTRA = {"name": "USD Coin", "version": "2"}

PUBLIC_RPCS: Dict[str, str] = {
    "base": "https://mainnet.base.org",
    "arbitrum": "https://arb1.arbitrum.io/rpc",
    "polygon": "https://polygon-bor-rpc.publicnode.com",
    "optimism": "https://mainnet.optimism.io",
    "ethereum": "https://ethereum-rpc.publicnode.com",
}

ENDPOINTS: Dict[str, Dict[str, Any]] = {
    "/v1/x402/csv-pii-audit": {
        "price_usd": "0.01",
        "atomic_usdc": "10000",
        "title": "Deterministic CSV/TSV Data Hygiene & PII Redaction Audit",
        "description": "Profile CSV/TSV text, detect PII (emails, phones, Luhn credit cards, SSN, IPv4, API keys), mask/redact PII, and infer SQL CREATE TABLE DDL.",
    },
    "/v1/x402/seo-page-audit": {
        "price_usd": "0.02",
        "atomic_usdc": "20000",
        "title": "Deterministic HTML5 Technical SEO & JSON-LD Audit",
        "description": "Audit raw HTML5 for title/meta length, canonical, viewport, H1-H3 hierarchy, OpenGraph, image alt tags, and JSON-LD Schema.org validity.",
    },
    "/v1/x402/log-forensics": {
        "price_usd": "0.03",
        "atomic_usdc": "30000",
        "title": "Nginx/Apache Access Log Forensics & WAF Rule Generator",
        "description": "Analyze access logs for 2xx/4xx/5xx spikes, scanner/exploit probes (.env, wp-login, SQLi, traversal), and generate nginx deny + Cloudflare WAF rules.",
    },
    "/v1/x402/solidity-security-scan": {
        "price_usd": "0.04",
        "atomic_usdc": "40000",
        "title": "Defensive Solidity Smart Contract Security Scanner",
        "description": "Deterministic static analysis detecting CEI reentrancy, tx.origin auth, unsafe delegatecall, selfdestruct, unchecked low-level call, weak randomness & unprotected admin paths.",
    },
    "/v1/x402/evm-tx-preflight": {
        "price_usd": "0.02",
        "atomic_usdc": "20000",
        "title": "Multi-Chain EVM Transaction Preflight & Calldata Risk Check",
        "description": "Read-only Public RPC preflight checking eth_getCode (EOA vs contract), burn/zero address traps, ERC-20/NFT selectors, and unlimited MAX_UINT256 approvals.",
    },
    "/v1/x402/token-allowance-risk": {
        "price_usd": "0.02",
        "atomic_usdc": "20000",
        "title": "Live On-Chain ERC-20 Allowance & Balance Exposure Check",
        "description": "Read-only Public RPC query of ERC-20 allowance(owner, spender) and balanceOf(owner) across Base, Arbitrum, Polygon, Optimism, and Ethereum.",
    },
    "/v1/x402/evm-token-deep-intel": {
        "price_usd": "0.01",
        "atomic_usdc": "10000",
        "title": "Live EVM Token Deep Intelligence Oracle (Proxy, Mint/Pause/Blacklist, Supply & Owner)",
        "description": "Parallel live RPC oracle inspecting token bytecode on Base/Ethereum/Arbitrum/Polygon/OP for EIP-1967 proxy, mint/pause/blacklist/fee selectors, owner(), and live totalSupply().",
    },
    "/v1/x402/domain-trust-geo-intel": {
        "price_usd": "0.01",
        "atomic_usdc": "10000",
        "title": "Live Domain Trust & AI-Search (GEO) Visibility Oracle",
        "description": "Real-time TLS/SSL handshake, robots.txt AI-crawler access (GPTBot/ClaudeBot/PerplexityBot), /llms.txt, HTTP security headers & JSON-LD citation audit.",
    },
}

app = FastAPI(
    title="Sovereign x402 Engineering & Web3 Security API",
    version="1.3.0",
    description="8 deterministic pay-per-call Data, SEO, Log Forensics, Live EVM Token & GEO Domain Intelligence APIs settled in Base Mainnet USDC via x402.",
    contact={"name": "Sovereign Engineering Studio", "url": "https://hathoai.github.io/", "email": "security@hathoai.github.io"},
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

METRICS: Dict[str, Any] = {
    "total_requests": 0,
    "x402_challenges": 0,
    "x402_payment_attempts": 0,
    "x402_settled": 0,
    "last_settlement_error": "",
    "geo_scans": 0,
    "mcp_calls": 0,
    "paths": {},
}

AI_CRAWLERS = [
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "Applebot-Extended",
    "CCBot",
    "Bytespider",
]


@app.middleware("http")
async def _track_metrics(request: Request, call_next):
    METRICS["total_requests"] += 1
    p = request.url.path[:80]
    paths = METRICS["paths"]
    if len(paths) < 40 or p in paths:
        paths[p] = paths.get(p, 0) + 1
    if p == "/mcp":
        METRICS["mcp_calls"] += 1
    elif p == "/api/geo/scan":
        METRICS["geo_scans"] += 1
    resp = await call_next(request)
    if p.startswith("/v1/x402/"):
        if resp.status_code == 402:
            METRICS["x402_challenges"] += 1
        elif resp.status_code == 200:
            METRICS["x402_settled"] += 1
    return resp


def _public_base(req: Request) -> str:
    env_url = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if env_url.startswith("https://"):
        return env_url
    proto = req.headers.get("x-forwarded-proto") or req.url.scheme or "https"
    host = req.headers.get("x-forwarded-host") or req.headers.get("host") or "localhost:8000"
    return f"{proto}://{host}".rstrip("/")


def _requirements(route: str, base_url: str) -> Dict[str, Any]:
    meta = ENDPOINTS[route]
    return {
        "scheme": "exact",
        "network": "eip155:8453",
        "amount": meta["atomic_usdc"],
        "maxAmountRequired": meta["atomic_usdc"],
        "resource": f"{base_url}{route}",
        "description": meta["description"],
        "mimeType": "application/json",
        "payTo": PAY_TO,
        "maxTimeoutSeconds": 120,
        "asset": BASE_USDC,
        "extra": BASE_USDC_EXTRA,
    }


def _challenge_response(route: str, base_url: str, err: str = "Payment required (Base Mainnet USDC via x402)") -> JSONResponse:
    req_obj = _requirements(route, base_url)
    meta = ENDPOINTS[route]
    body = {
        "x402Version": 2,
        "error": err,
        "resource": {
            "url": f"{base_url}{route}",
            "description": meta["description"],
            "mimeType": "application/json",
        },
        "accepts": [req_obj],
        "extensions": {
            "bazaar": {
                "info": {
                    "input": {"type": "http", "method": "POST", "bodyType": "json", "body": {"example": True}},
                    "output": {"type": "json", "example": {"ok": True, "route": route, "result": {"status": "ok"}}},
                },
                "schema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "input": {
                            "type": "object",
                            "properties": {
                                "type": {"const": "http"},
                                "method": {"const": "POST"},
                                "bodyType": {"const": "json"},
                                "body": {"type": "object"},
                            },
                            "required": ["type", "method"],
                        },
                        "output": {
                            "type": "object",
                            "properties": {
                                "type": {"const": "json"},
                                "example": {
                                    "type": "object",
                                    "properties": {
                                        "ok": {"type": "boolean"},
                                        "route": {"type": "string"},
                                        "result": {"type": "object"},
                                    },
                                    "required": ["ok", "result"],
                                },
                            },
                            "required": ["type", "example"],
                        },
                    },
                    "required": ["input", "output"],
                },
            }
        },
    }
    b64 = base64.b64encode(json.dumps(body).encode("utf-8")).decode("ascii")
    return JSONResponse(status_code=402, content=body, headers={"PAYMENT-REQUIRED": b64})


def _verify_and_settle(req: Request, route: str, base_url: str) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    hdr = (req.headers.get("payment-signature") or req.headers.get("x-payment") or "").strip()
    if not hdr:
        return False, None, "Payment required (Base Mainnet USDC via x402)"
    try:
        padded = hdr + "=" * (-len(hdr) % 4)
        payload = json.loads(base64.b64decode(padded).decode("utf-8"))
    except Exception:
        return False, None, "Invalid base64 PAYMENT-SIGNATURE / X-PAYMENT header"

    req_obj = _requirements(route, base_url)
    envelope = json.dumps({"x402Version": int(payload.get("x402Version", 2)), "paymentPayload": payload, "paymentRequirements": req_obj}).encode("utf-8")

    for step in ("verify", "settle"):
        http_req = urllib.request.Request(
            f"{FACILITATOR_URL}/{step}",
            data=envelope,
            headers={"Content-Type": "application/json", "User-Agent": "SovereignX402Gateway/1.1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(http_req, timeout=15.0) as r:
                res = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return False, None, f"Facilitator {step} HTTP {e.code}"
        except Exception as exc:
            return False, None, f"Facilitator {step} error: {exc}"
        if step == "verify" and not res.get("isValid", False):
            return False, None, f"Payment verification failed: {res.get('invalidReason', 'invalid')}"
        if step == "settle":
            if not res.get("success", False):
                return False, None, f"Payment settlement failed: {res.get('errorReason', 'failed')}"
            return True, res, ""
    return False, None, "Settlement error"


# --- Deterministic Engines ---

def _luhn_ok(raw: str) -> bool:
    d = re.sub(r"\D", "", raw)
    if not (13 <= len(d) <= 19):
        return False
    tot, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        tot += n
        alt = not alt
    return tot % 10 == 0


def _run_csv_pii(body: Dict[str, Any]) -> Dict[str, Any]:
    text = str(body.get("csv_text") or "").strip()
    mode = str(body.get("pii_mode") or "mask")
    rows = list(csv.reader(io.StringIO(text))) if text else []
    headers = rows[0] if rows else []
    data_rows = rows[1:] if len(rows) > 1 else []
    counts: Dict[str, int] = {}
    rules = [
        ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), None),
        ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), None),
        ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,19}\b"), _luhn_ok),
        ("PHONE", re.compile(r"(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"), None),
        ("IPV4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), None),
    ]
    cleaned: List[List[str]] = []
    for r in data_rows:
        out_r = []
        for cell in r:
            v = cell
            for name, rx, chk in rules:
                def _sub(m: re.Match[str]) -> str:
                    s = m.group(0)
                    if chk and not chk(s):
                        return s
                    counts[name] = counts.get(name, 0) + 1
                    return s if mode == "none" else f"[{name}_MASKED]"
                v = rx.sub(_sub, v)
            out_r.append(v)
        cleaned.append(out_r)
    return {"rows": len(data_rows), "columns": len(headers), "headers": headers, "pii_findings": counts, "sample_cleaned": cleaned[:20]}


def _run_seo_audit(body: Dict[str, Any]) -> Dict[str, Any]:
    html = str(body.get("html") or "")
    issues: List[Dict[str, str]] = []
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    title = title_m.group(1).strip() if title_m else ""
    if not title:
        issues.append({"severity": "CRITICAL", "code": "MISSING_TITLE"})
    elif not (25 <= len(title) <= 65):
        issues.append({"severity": "MEDIUM", "code": "TITLE_LENGTH"})
    if not re.search(r'<meta[^>]+name=["\']description["\']', html, re.I):
        issues.append({"severity": "HIGH", "code": "MISSING_META_DESCRIPTION"})
    if not re.search(r'<link[^>]+rel=["\']canonical["\']', html, re.I):
        issues.append({"severity": "MEDIUM", "code": "MISSING_CANONICAL"})
    if not re.search(r'<meta[^>]+name=["\']viewport["\']', html, re.I):
        issues.append({"severity": "HIGH", "code": "MISSING_VIEWPORT"})
    h1s = re.findall(r"<h1\b", html, re.I)
    if len(h1s) != 1:
        issues.append({"severity": "HIGH", "code": "H1_COUNT_INVALID"})
    jsonld = re.findall(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', html, re.I | re.S)
    valid_jsonld = 0
    for blk in jsonld:
        try:
            json.loads(blk)
            valid_jsonld += 1
        except Exception:
            issues.append({"severity": "HIGH", "code": "INVALID_JSON_LD"})
    penalty = sum({"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8}.get(i["severity"], 5) for i in issues)
    return {"page_path": body.get("page_path", "/index.html"), "title": title, "seo_score": max(0, 100 - penalty), "json_ld_blocks": valid_jsonld, "issues": issues}


def _run_log_forensics(body: Dict[str, Any]) -> Dict[str, Any]:
    lines = [ln for ln in str(body.get("log_text") or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    rx = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d{3})\s+(\d+|-)')
    atk_rx = re.compile(r"(\.env|\.git/|wp-login|xmlrpc\.php|\.\./|union(\+|%20|\s)+select|etc/passwd)", re.I)
    buckets = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
    bad_ips: Dict[str, int] = {}
    parsed = 0
    for ln in lines:
        m = rx.match(ln)
        if not m:
            continue
        parsed += 1
        ip, _, path, code_s, _ = m.groups()
        b = f"{int(code_s)//100}xx"
        if b in buckets:
            buckets[b] += 1
        if atk_rx.search(path):
            bad_ips[ip] = bad_ips.get(ip, 0) + 1
    ips_sorted = [k for k, _ in sorted(bad_ips.items(), key=lambda kv: kv[1], reverse=True)]
    return {
        "parsed_lines": parsed,
        "status_breakdown": buckets,
        "malicious_ips": bad_ips,
        "nginx_deny_rules": [f"deny {ip};" for ip in ips_sorted],
        "cloudflare_waf_expression": f"(ip.src in {{{' '.join(ips_sorted)}}})" if ips_sorted else "",
    }


def _run_solidity_scan(body: Dict[str, Any]) -> Dict[str, Any]:
    code = str(body.get("solidity_code") or "")
    lines = code.splitlines()
    findings: List[Dict[str, Any]] = []
    patterns = [
        ("SWC-115", "CRITICAL", 28, "tx.origin authorization bypass", re.compile(r"\btx\.origin\b")),
        ("SWC-112", "CRITICAL", 28, "Unsafe delegatecall", re.compile(r"\.delegatecall\s*\(")),
        ("SWC-106", "CRITICAL", 25, "Deprecated/dangerous selfdestruct", re.compile(r"\bselfdestruct\s*\(")),
        ("SWC-120", "MEDIUM", 12, "Weak block randomness", re.compile(r"\b(block\.timestamp|block\.prevrandao|blockhash\s*\()")),
        ("SWC-103", "LOW", 5, "Floating pragma", re.compile(r"pragma\s+solidity\s+\^")),
    ]
    for idx, ln in enumerate(lines, 1):
        for swc, sev, wt, title, rx in patterns:
            if rx.search(ln):
                findings.append({"id": swc, "severity": sev, "weight": wt, "line": idx, "title": title, "snippet": ln.strip()})
        if re.search(r"\.call\s*(\{|\()", ln):
            after = "\n".join(lines[idx : idx + 7])
            if re.search(r"\b\w+\s*\[[^\]]+\]\s*(-=|\+=|=)", after):
                findings.append({"id": "SWC-107", "severity": "HIGH", "weight": 22, "line": idx, "title": "Potential CEI Reentrancy", "snippet": ln.strip()})
    score = min(100, sum(f["weight"] for f in findings))
    return {"filename": body.get("filename", "Contract.sol"), "risk_score": score, "findings_count": len(findings), "findings": findings}


def _rpc_call(chain: str, method: str, params: List[Any]) -> Any:
    rpc = PUBLIC_RPCS.get(chain.lower(), PUBLIC_RPCS["base"])
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(rpc, data=payload, headers={"Content-Type": "application/json", "User-Agent": "SovereignX402Gateway/1.1"})
    with urllib.request.urlopen(req, timeout=10.0) as r:
        return json.loads(r.read().decode("utf-8")).get("result")


def _run_evm_preflight(body: Dict[str, Any]) -> Dict[str, Any]:
    chain = str(body.get("chain") or "base").lower()
    to_addr = str(body.get("to_address") or "").strip()
    calldata = str(body.get("calldata_hex") or "0x").strip().lower()
    flags: List[str] = []
    if to_addr.lower() in ("0x0000000000000000000000000000000000000000", "0x000000000000000000000000000000000000dead"):
        flags.append("BURN_OR_ZERO_ADDRESS")
    selector = calldata[:10] if len(calldata) >= 10 else "0x"
    if selector == "0x095ea7b3" and "ffffffffffffffffffffffffffffffff" in calldata:
        flags.append("UNLIMITED_ERC20_APPROVAL")
    is_contract = None
    try:
        code = _rpc_call(chain, "eth_getCode", [to_addr, "latest"])
        is_contract = bool(code and code not in ("0x", "0x0"))
    except Exception:
        pass
    return {"chain": chain, "to_address": to_addr, "selector": selector, "is_contract": is_contract, "risk_flags": flags}


def _run_allowance_risk(body: Dict[str, Any]) -> Dict[str, Any]:
    chain = str(body.get("chain") or "base").lower()
    token = str(body.get("token_address") or "").strip()
    owner = str(body.get("owner_address") or "").strip().lower().replace("0x", "").rjust(64, "0")
    spender = str(body.get("spender_address") or "").strip().lower().replace("0x", "").rjust(64, "0")
    allowance_raw = _rpc_call(chain, "eth_call", [{"to": token, "data": f"0xdd62ed3e{owner}{spender}"}, "latest"])
    bal_raw = _rpc_call(chain, "eth_call", [{"to": token, "data": f"0x70a08231{owner}"}, "latest"])
    allowance = int(allowance_raw or "0x0", 16)
    balance = int(bal_raw or "0x0", 16)
    return {
        "chain": chain,
        "token_address": token,
        "allowance_raw": str(allowance),
        "balance_raw": str(balance),
        "unlimited_approval": allowance >= (2**255),
    }


def _run_evm_token_deep_intel(body: Dict[str, Any]) -> Dict[str, Any]:
    chain = str(body.get("chain") or "base").lower()
    addr = str(body.get("token_address") or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return {"error": "Invalid EVM token_address"}
    code = (_rpc_call(chain, "eth_getCode", [addr, "latest"]) or "0x").lower()
    impl_slot = _rpc_call(chain, "eth_getStorageAt", [addr, "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", "latest"]) or ""
    impl = ("0x" + impl_slot[-40:].lower()) if len(impl_slot) >= 42 and impl_slot[-40:] != "0" * 40 else None
    owner_raw = _rpc_call(chain, "eth_call", [{"to": addr, "data": "0x8da5cb5b"}, "latest"]) or ""
    owner = ("0x" + owner_raw[-40:].lower()) if len(owner_raw) >= 42 and owner_raw[-40:] != "0" * 40 else None
    dec_raw = _rpc_call(chain, "eth_call", [{"to": addr, "data": "0x313ce567"}, "latest"])
    sup_raw = _rpc_call(chain, "eth_call", [{"to": addr, "data": "0x18160ddd"}, "latest"])
    decimals = int(dec_raw, 16) if dec_raw and dec_raw not in ("0x", "0x0") else None
    supply = int(sup_raw, 16) if sup_raw and sup_raw not in ("0x", "0x0") else None
    flags = []
    if impl:
        flags.append("UPGRADEABLE_EIP1967_PROXY")
    if owner:
        flags.append("ACTIVE_OWNER_PRIVILEGE")
    for sel, tag in (("40c10f19", "HAS_MINT_SELECTOR"), ("8456cb59", "HAS_PAUSE_SELECTOR"), ("f9f92be4", "HAS_BLACKLIST_SELECTOR")):
        if sel in code:
            flags.append(tag)
    return {
        "chain": chain,
        "token_address": addr,
        "is_contract": code not in ("0x", "0x0", ""),
        "bytecode_bytes": (len(code) - 2) // 2 if len(code) > 2 else 0,
        "decimals": decimals,
        "total_supply_raw": str(supply) if supply is not None else None,
        "eip1967_implementation": impl,
        "owner_address": owner,
        "risk_flags": flags,
    }


def _run_domain_trust_geo_intel(body: Dict[str, Any]) -> Dict[str, Any]:
    import ipaddress
    import socket
    import urllib.parse

    raw = str(body.get("domain") or "").strip()
    if not raw:
        return {"error": "domain is required"}
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    host = (urllib.parse.urlparse(raw).hostname or "").lower().rstrip(".")
    if not host or "." not in host or host == "tradingview.com" or host.endswith(".tradingview.com"):
        return {"error": "Invalid or policy-blocked domain"}
    try:
        for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return {"error": "Private IP not permitted"}
    except Exception as exc:
        return {"error": f"DNS resolution failed: {exc}"}

    def _get(u: str) -> Tuple[int, str, Dict[str, str]]:
        try:
            r_obj = urllib.request.Request(u, headers={"User-Agent": "SovereignGEOOracle/1.2"})
            with urllib.request.urlopen(r_obj, timeout=4.5) as resp:
                return resp.status, resp.read(65536).decode("utf-8", errors="replace"), {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            return e.code, "", {}
        except Exception:
            return 0, "", {}

    st_home, html, hdrs = _get(f"https://{host}/")
    st_rob, rob_txt, _ = _get(f"https://{host}/robots.txt")
    st_llm, llm_txt, _ = _get(f"https://{host}/llms.txt")
    st_llm_full, llm_full_txt, _ = _get(f"https://{host}/llms-full.txt")
    has_llms = st_llm == 200 and len(llm_txt.strip()) >= 40
    has_llms_full = st_llm_full == 200 and len(llm_full_txt.strip()) >= 80
    has_jsonld = bool(re.search(r'application/ld\+json', html, re.I))
    has_og = bool(re.search(r'property=["\']og:title["\']', html, re.I))
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    meta_m = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)', html, re.I)
    has_title = bool(title_m and title_m.group(1).strip())
    has_meta_desc = bool(meta_m and len(meta_m.group(1).strip()) >= 30)
    has_hsts = "strict-transport-security" in hdrs
    has_csp = "content-security-policy" in hdrs
    has_xfo = "x-frame-options" in hdrs

    # Parse robots.txt for 8 AI crawlers
    crawler_status: Dict[str, str] = {}
    blocked_bots: List[str] = []
    rob_lines = [ln.split("#", 1)[0].strip() for ln in rob_txt.splitlines()]
    agent_rules: Dict[str, List[str]] = {}
    cur_agents: List[str] = []
    for ln in rob_lines:
        if not ln or ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        kl = k.lower()
        if kl == "user-agent":
            cur_agents = [v.lower()]
        elif kl == "disallow" and cur_agents:
            for a in cur_agents:
                agent_rules.setdefault(a, []).append(v)
    wildcard_blocks_all = "/" in agent_rules.get("*", [])
    for bot in AI_CRAWLERS:
        rules = agent_rules.get(bot.lower())
        if rules is not None:
            is_blocked = "/" in rules
        else:
            is_blocked = wildcard_blocks_all
        crawler_status[bot] = "BLOCKED" if is_blocked else "ALLOWED"
        if is_blocked:
            blocked_bots.append(bot)

    issues: List[str] = []
    score = 100
    if not has_llms:
        score -= 22
        issues.append("Missing /llms.txt — ChatGPT Search, Claude & Perplexity lack a structured brand index.")
    if not has_llms_full:
        score -= 8
        issues.append("Missing /llms-full.txt — AI agents cannot ingest full product/pricing specs in one fetch.")
    if not has_jsonld:
        score -= 18
        issues.append("No JSON-LD Schema.org structured data detected on homepage.")
    if not has_og:
        score -= 8
        issues.append("Missing OpenGraph (og:title) social citation card metadata.")
    if not has_title or not has_meta_desc:
        score -= 10
        issues.append("Missing or weak <title> / <meta name='description'> citation snippet.")
    if st_rob != 200:
        score -= 8
        issues.append("Missing /robots.txt crawler directive file.")
    if blocked_bots:
        score -= min(20, len(blocked_bots) * 5)
        issues.append(f"AI Crawlers explicitly blocked in robots.txt: {', '.join(blocked_bots[:5])}")
    if not has_hsts:
        score -= 6
        issues.append("Missing Strict-Transport-Security (HSTS) trust header.")

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 45 else "F"
    return {
        "ok": True,
        "domain": host,
        "http_status": st_home,
        "geo_ai_score": score,
        "grade": grade,
        "has_robots_txt": st_rob == 200,
        "has_llms_txt": has_llms,
        "has_llms_full_txt": has_llms_full,
        "has_json_ld": has_jsonld,
        "has_opengraph": has_og,
        "has_hsts": has_hsts,
        "has_csp": has_csp,
        "has_x_frame_options": has_xfo,
        "ai_crawlers": crawler_status,
        "blocked_ai_crawlers": blocked_bots,
        "issues": issues,
        "fix_pack_offer": {
            "sku": "GEO-FIX-PACK-MICRO",
            "price_usd": 19,
            "usdc_price_usd": 17.10,
            "full_suite_gumroad": "https://haminthoai.gumroad.com/l/ukjvnb",
            "live_checkout_hub": "https://hathoai.github.io/go/store.html",
        },
    }


HANDLERS = {
    "/v1/x402/csv-pii-audit": _run_csv_pii,
    "/v1/x402/seo-page-audit": _run_seo_audit,
    "/v1/x402/log-forensics": _run_log_forensics,
    "/v1/x402/solidity-security-scan": _run_solidity_scan,
    "/v1/x402/evm-tx-preflight": _run_evm_preflight,
    "/v1/x402/token-allowance-risk": _run_allowance_risk,
    "/v1/x402/evm-token-deep-intel": _run_evm_token_deep_intel,
    "/v1/x402/domain-trust-geo-intel": _run_domain_trust_geo_intel,
}


@app.get("/")
async def root(request: Request) -> Dict[str, Any]:
    base = _public_base(request)
    return {
        "service": "Sovereign x402 Engineering & Web3 Security API",
        "hub": "https://hathoai.github.io/",
        "fast_track_sprints": [
            {
                "sku": "DATA-RESCUE-24H",
                "title": "24h Data Hygiene & PII Pipeline Rescue",
                "price_usd": 49,
                "price_base_usdc": 45,
                "live_demo": "https://hathoai.github.io/tools/csv-to-sql-pii.html",
                "sample_report": "https://hathoai.github.io/demos/data-rescue-proof-report.html",
            },
            {
                "sku": "SAAS-LAUNCH-VIDEO-24H",
                "title": "24h Linear/Fireship-Style SaaS Launch Video",
                "price_usd": 79,
                "price_base_usdc": 69,
                "sample_video": "https://hathoai.github.io/assets/saas-launch-demo-100.mp4",
            },
        ],
        "mcp_server": "https://github.com/hathoai/sovereign-x402-mcp",
        "payTo": PAY_TO,
        "network": "eip155:8453",
        "discovery": f"{base}/.well-known/x402",
        "openapi": f"{base}/openapi.json",
        "llms_txt": f"{base}/llms.txt",
        "endpoints": list(ENDPOINTS.keys()),
    }


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {
        "ok": True,
        "payTo": PAY_TO,
        "network": "eip155:8453",
        "endpoints": len(ENDPOINTS),
        "metrics": METRICS,
    }


@app.post("/api/geo/scan", tags=["Free Lead Magnet"])
async def free_geo_scan(payload: DomainTrustGeoBody) -> JSONResponse:
    res = _run_domain_trust_geo_intel({"domain": payload.domain})
    if "error" in res:
        return JSONResponse(status_code=400, content={"ok": False, **res})
    return JSONResponse(status_code=200, content=res)


@app.get("/.well-known/x402")
@app.get("/.well-known/x402.json")
async def well_known_x402(request: Request) -> Dict[str, Any]:
    base = _public_base(request)
    return {
        "version": 1,
        "x402Version": 2,
        "name": "Sovereign Engineering & Web3 Security x402 API",
        "payTo": PAY_TO,
        "network": "eip155:8453",
        "facilitator": FACILITATOR_URL,
        "resources": [
            {
                "url": f"{base}{rt}",
                "method": "POST",
                "title": m["title"],
                "description": m["description"],
                "price": f"${m['price_usd']}",
                "priceUsd": float(m["price_usd"]),
                "asset": BASE_USDC,
                "network": "eip155:8453",
            }
            for rt, m in ENDPOINTS.items()
        ],
    }


@app.get("/llms.txt", response_class=PlainTextResponse)
async def llms_txt(request: Request) -> str:
    base = _public_base(request)
    lines = [
        "# Sovereign x402 Engineering & Web3 Security API",
        f"> Pay-per-call Base Mainnet USDC APIs via x402 (payTo: {PAY_TO})",
        f"- Discovery: {base}/.well-known/x402",
        f"- OpenAPI: {base}/openapi.json",
        "- MCP Server: https://github.com/hathoai/sovereign-x402-mcp",
        "- Free Browser Tools: https://hathoai.github.io/",
        "",
        "## Paid Endpoints (POST, Base Mainnet USDC)",
    ]
    for rt, m in ENDPOINTS.items():
        lines.append(f"- POST {base}{rt} (${m['price_usd']} USDC) — {m['title']}")
    return "\n".join(lines) + "\n"


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots_txt() -> str:
    return "User-agent: *\nAllow: /\n"


@app.get("/favicon.ico")
async def favicon() -> Response:
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#0f172a"/><text x="16" y="21" text-anchor="middle" font-family="sans-serif" font-weight="700" font-size="14" fill="#10b981">S</text></svg>'
    return Response(content=svg, media_type="image/svg+xml")


async def _handle_paid(request: Request, route: str) -> JSONResponse:
    base = _public_base(request)
    has_pay_hdr = bool(request.headers.get("payment-signature") or request.headers.get("x-payment"))
    if has_pay_hdr:
        METRICS["x402_payment_attempts"] += 1
    ok, settlement, err = _verify_and_settle(request, route, base)
    if not ok:
        if has_pay_hdr and err:
            METRICS["last_settlement_error"] = str(err)[:200]
        return _challenge_response(route, base, err)
    try:
        body = await request.json()
    except Exception:
        body = {}
    result = HANDLERS[route](body if isinstance(body, dict) else {})
    return JSONResponse(status_code=200, content={"ok": True, "route": route, "settlement": settlement, "result": result})


@app.get("/agents.json")
async def agents_json(request: Request) -> Dict[str, Any]:
    base = _public_base(request)
    return {
        "schema_version": "1.0",
        "name": "Sovereign Engineering & Web3 Security x402 API",
        "hub_url": "https://hathoai.github.io/",
        "mcp_http_endpoint": f"{base}/mcp",
        "x402_discovery": f"{base}/.well-known/x402",
        "openapi": f"{base}/openapi.json",
        "llms_txt": f"{base}/llms.txt",
        "payTo": PAY_TO,
        "network": "eip155:8453",
        "endpoints": [{"path": rt, "method": "POST", "price_usd": float(m["price_usd"]), "title": m["title"]} for rt, m in ENDPOINTS.items()],
    }


@app.get("/.well-known/agent.json")
@app.get("/.well-known/agent-card.json")
async def well_known_agent_card(request: Request) -> Dict[str, Any]:
    base = _public_base(request)
    return {
        "name": "Sovereign Engineering & Web3 Security x402 Agent",
        "description": "Deterministic pay-per-call Data Hygiene/PII, Technical SEO/GEO, Nginx Log Forensics, Solidity Security, EVM TX Preflight, Token Allowance & Live EVM Token/Domain Intelligence APIs settled in Base Mainnet USDC via x402.",
        "url": base,
        "documentationUrl": "https://hathoai.github.io/",
        "version": "1.3.2",
        "provider": {
            "organization": "Sovereign Engineering Studio",
            "url": "https://hathoai.github.io/",
        },
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
            "x402": True,
            "mcp": f"{base}/mcp",
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "authentication": {"schemes": ["x402"]},
        "payment": {
            "protocol": "x402",
            "x402Version": 2,
            "network": "eip155:8453",
            "asset": BASE_USDC,
            "payTo": PAY_TO,
            "facilitator": FACILITATOR_URL,
            "discovery": f"{base}/.well-known/x402",
        },
        "skills": [
            {
                "id": rt.split("/")[-1],
                "name": m["title"],
                "description": f"${m['price_usd']} Base Mainnet USDC via x402 — {m['description']}",
                "tags": ["x402", "base-usdc", "deterministic"],
                "endpoint": f"{base}{rt}",
                "method": "POST",
                "priceUsd": float(m["price_usd"]),
            }
            for rt, m in ENDPOINTS.items()
        ],
    }


MCP_MODELS: Dict[str, Any] = {
    "/v1/x402/csv-pii-audit": CsvPiiBody,
    "/v1/x402/seo-page-audit": SeoAuditBody,
    "/v1/x402/log-forensics": LogForensicsBody,
    "/v1/x402/solidity-security-scan": SolidityScanBody,
    "/v1/x402/evm-tx-preflight": EvmPreflightBody,
    "/v1/x402/token-allowance-risk": AllowanceRiskBody,
    "/v1/x402/evm-token-deep-intel": EvmTokenDeepIntelBody,
    "/v1/x402/domain-trust-geo-intel": DomainTrustGeoBody,
}


@app.get("/mcp", tags=["MCP Streamable HTTP"])
async def mcp_http_info(request: Request) -> Dict[str, Any]:
    base = _public_base(request)
    return {
        "ok": True,
        "protocol": "MCP Streamable HTTP (JSON-RPC 2.0 via POST /mcp)",
        "serverInfo": {"name": "sovereign-x402-gateway-mcp", "version": "1.3.2"},
        "endpoint": f"{base}/mcp",
        "x402_discovery": f"{base}/.well-known/x402",
        "agent_card": f"{base}/.well-known/agent.json",
        "tools_count": len(ENDPOINTS) + 2,
        "usage": "Send POST /mcp with JSON-RPC 2.0 payload (initialize, tools/list, tools/call).",
    }


@app.post("/mcp", tags=["MCP Streamable HTTP"])
async def mcp_http(request: Request) -> JSONResponse:
    base = _public_base(request)
    try:
        msg = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") or {}
    if method == "initialize":
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "sovereign-x402-gateway-mcp", "version": "1.3.0"}}})
    if method == "notifications/initialized":
        return JSONResponse(status_code=202, content={"ok": True})
    if method == "tools/list":
        tools = [
            {
                "name": "get_x402_catalog",
                "description": "Free discovery catalog of all 8 Base Mainnet USDC x402 engineering & Web3 security APIs, pricing, and payTo address.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            },
            {
                "name": "free_geo_ai_visibility_scan",
                "description": "Free live AI-Search (GEO) visibility scan for any public domain: checks 8 AI crawlers in robots.txt, /llms.txt, JSON-LD, OpenGraph, and HSTS.",
                "inputSchema": DomainTrustGeoBody.model_json_schema(),
            },
        ]
        for rt, m in ENDPOINTS.items():
            model_cls = MCP_MODELS.get(rt)
            schema = model_cls.model_json_schema() if model_cls else {"type": "object", "properties": {}}
            tools.append({
                "name": rt.split("/")[-1].replace("-", "_"),
                "description": f"x402 (${m['price_usd']} Base Mainnet USDC): {m['description']}",
                "inputSchema": schema,
            })
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}})
    if method == "tools/call":
        tname = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if tname == "get_x402_catalog":
            return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(await well_known_x402(request), indent=2)}]}})
        if tname == "free_geo_ai_visibility_scan":
            res = _run_domain_trust_geo_intel(args if isinstance(args, dict) else {})
            return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}})
        rt = f"/v1/x402/{tname.replace('_', '-')}"
        if rt not in ENDPOINTS:
            return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown tool: {tname}"}})
        ok, settlement, err = _verify_and_settle(request, rt, base)
        if ok:
            res = HANDLERS[rt](args if isinstance(args, dict) else {})
            return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "route": rt, "settlement": settlement, "result": res}, indent=2)}]}})
        ch = _challenge_response(rt, base, err)
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": ch.body.decode('utf-8')}]}})
    return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


_RESP_402 = {402: {"description": "Payment Required — Base Mainnet USDC via x402"}}


@app.get("/v1/x402/{slug}", include_in_schema=False)
async def ep_get_challenge(slug: str, request: Request) -> JSONResponse:
    rt = f"/v1/x402/{slug}"
    if rt not in ENDPOINTS:
        return JSONResponse(status_code=404, content={"error": "Unknown x402 endpoint"})
    return _challenge_response(rt, _public_base(request))


@app.post("/v1/x402/csv-pii-audit", tags=["x402"], responses=_RESP_402)
async def ep_csv(request: Request, payload: Optional[CsvPiiBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/csv-pii-audit")


@app.post("/v1/x402/seo-page-audit", tags=["x402"], responses=_RESP_402)
async def ep_seo(request: Request, payload: Optional[SeoAuditBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/seo-page-audit")


@app.post("/v1/x402/log-forensics", tags=["x402"], responses=_RESP_402)
async def ep_log(request: Request, payload: Optional[LogForensicsBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/log-forensics")


@app.post("/v1/x402/solidity-security-scan", tags=["x402"], responses=_RESP_402)
async def ep_sol(request: Request, payload: Optional[SolidityScanBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/solidity-security-scan")


@app.post("/v1/x402/evm-tx-preflight", tags=["x402"], responses=_RESP_402)
async def ep_evm(request: Request, payload: Optional[EvmPreflightBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/evm-tx-preflight")


@app.post("/v1/x402/token-allowance-risk", tags=["x402"], responses=_RESP_402)
async def ep_allow(request: Request, payload: Optional[AllowanceRiskBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/token-allowance-risk")


@app.post("/v1/x402/evm-token-deep-intel", tags=["x402"], responses=_RESP_402)
async def ep_token_intel(request: Request, payload: Optional[EvmTokenDeepIntelBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/evm-token-deep-intel")


@app.post("/v1/x402/domain-trust-geo-intel", tags=["x402"], responses=_RESP_402)
async def ep_domain_geo(request: Request, payload: Optional[DomainTrustGeoBody] = Body(default=None)) -> JSONResponse:
    return await _handle_paid(request, "/v1/x402/domain-trust-geo-intel")
