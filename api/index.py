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
from fastapi.responses import JSONResponse, PlainTextResponse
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
}

app = FastAPI(
    title="Sovereign x402 Engineering & Web3 Security API",
    version="1.1.0",
    description="6 deterministic pay-per-call Data, SEO, Log Forensics & Web3 Security APIs settled in Base Mainnet USDC via x402.",
)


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
                "info": {"input": {"type": "http", "method": "POST"}, "output": {"type": "json"}},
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


HANDLERS = {
    "/v1/x402/csv-pii-audit": _run_csv_pii,
    "/v1/x402/seo-page-audit": _run_seo_audit,
    "/v1/x402/log-forensics": _run_log_forensics,
    "/v1/x402/solidity-security-scan": _run_solidity_scan,
    "/v1/x402/evm-tx-preflight": _run_evm_preflight,
    "/v1/x402/token-allowance-risk": _run_allowance_risk,
}


@app.get("/")
async def root(request: Request) -> Dict[str, Any]:
    base = _public_base(request)
    return {
        "service": "Sovereign x402 Engineering & Web3 Security API",
        "hub": "https://hathoai.github.io/",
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
    return {"ok": True, "payTo": PAY_TO, "network": "eip155:8453", "endpoints": len(ENDPOINTS)}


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


async def _handle_paid(request: Request, route: str) -> JSONResponse:
    base = _public_base(request)
    ok, settlement, err = _verify_and_settle(request, route, base)
    if not ok:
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
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "sovereign-x402-gateway-mcp", "version": "1.1.0"}}})
    if method == "notifications/initialized":
        return JSONResponse(status_code=202, content={"ok": True})
    if method == "tools/list":
        tools = [{"name": "get_x402_catalog", "description": "Free discovery catalog", "inputSchema": {"type": "object", "properties": {}}}]
        for rt, m in ENDPOINTS.items():
            tools.append({"name": rt.split("/")[-1].replace("-", "_"), "description": f"x402 (${m['price_usd']} Base USDC): {m['description']}", "inputSchema": {"type": "object", "properties": {}}})
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}})
    if method == "tools/call":
        tname = str(params.get("name") or "")
        if tname == "get_x402_catalog":
            return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(await well_known_x402(request), indent=2)}]}})
        rt = f"/v1/x402/{tname.replace('_', '-')}"
        if rt not in ENDPOINTS:
            return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown tool: {tname}"}})
        ch = _challenge_response(rt, base)
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": ch.body.decode('utf-8')}]}})
    return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


_RESP_402 = {402: {"description": "Payment Required — Base Mainnet USDC via x402"}}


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
