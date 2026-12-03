from fastapi.testclient import TestClient

from api.index import PAY_TO, app

client = TestClient(app)


def test_health_and_discovery():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["endpoints"] == 8
    assert r.json()["payTo"] == PAY_TO

    wk = client.get("/.well-known/x402")
    assert wk.status_code == 200
    assert len(wk.json()["resources"]) == 8

    llms = client.get("/llms.txt")
    assert llms.status_code == 200
    assert "Base Mainnet USDC" in llms.text

    assert client.get("/.well-known/x402.json").status_code == 200
    assert client.get("/agents.json").status_code == 200
    a2a = client.get("/.well-known/agent.json")
    assert a2a.status_code == 200
    assert len(a2a.json()["skills"]) == 8
    assert client.get("/.well-known/agent-card.json").status_code == 200
    assert client.get("/mcp").status_code == 200
    assert client.get("/robots.txt").status_code == 200
    assert client.get("/favicon.ico").status_code == 200
    assert client.get("/v1/x402/domain-trust-geo-intel").status_code == 402
    mcp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert mcp.status_code == 200
    tools = mcp.json()["result"]["tools"]
    assert len(tools) == 10
    paid_tools = [t for t in tools if t["name"] != "get_x402_catalog"]
    assert all(len(t["inputSchema"].get("properties", {})) >= 1 for t in paid_tools)


def test_all_six_endpoints_return_honest_402():
    routes = [
        "/v1/x402/csv-pii-audit",
        "/v1/x402/seo-page-audit",
        "/v1/x402/log-forensics",
        "/v1/x402/solidity-security-scan",
        "/v1/x402/evm-tx-preflight",
        "/v1/x402/token-allowance-risk",
        "/v1/x402/evm-token-deep-intel",
        "/v1/x402/domain-trust-geo-intel",
    ]
    for rt in routes:
        resp = client.post(rt, json={})
        assert resp.status_code == 402
        assert "PAYMENT-REQUIRED" in resp.headers
        body = resp.json()
        assert body["x402Version"] == 2
        assert body["accepts"][0]["payTo"] == PAY_TO
        assert body["accepts"][0]["network"] == "eip155:8453"


def test_free_geo_scan_blacklist_and_validation():
    bad = client.post("/api/geo/scan", json={"domain": "https://tradingview.com"})
    assert bad.status_code == 400
    assert bad.json()["ok"] is False

    empty = client.post("/api/geo/scan", json={"domain": ""})
    assert empty.status_code == 400

