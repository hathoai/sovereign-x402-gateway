# sovereign-x402-gateway

Standalone, permanent-host **FastAPI x402 v1+v2 Base Mainnet USDC API Gateway** exposing 6 deterministic Engineering & Web3 Security endpoints (`$0.01–$0.04` Base USDC via PayAI Facilitator, zero API keys, zero seller gas).

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/hathoai/sovereign-x402-gateway)
[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https://github.com/hathoai/sovereign-x402-gateway)

## Endpoints

| Route | Price (Base USDC) | Description |
|---|---:|---|
| `POST /v1/x402/csv-pii-audit` | `$0.01` | CSV/TSV profiling, Luhn/PII detection & redaction |
| `POST /v1/x402/seo-page-audit` | `$0.02` | Deterministic HTML5 Technical SEO & JSON-LD audit |
| `POST /v1/x402/log-forensics` | `$0.03` | Nginx/Apache 5xx/scanner forensics & Nginx/Cloudflare WAF rules |
| `POST /v1/x402/solidity-security-scan` | `$0.04` | Solidity CEI reentrancy, `tx.origin`, `delegatecall` & access-control scan |
| `POST /v1/x402/evm-tx-preflight` | `$0.02` | Multi-chain `eth_getCode`, burn-address & unlimited approval preflight |
| `POST /v1/x402/token-allowance-risk` | `$0.02` | Live on-chain ERC-20 `allowance` & `balanceOf` exposure scan |

## Discovery & MCP
- `GET /.well-known/x402`
- `GET /openapi.json`
- `GET /llms.txt`
- `GET /health`
- Official MCP Server: https://github.com/hathoai/sovereign-x402-mcp
- Free Browser Tools & Offline Pro Suites: https://hathoai.github.io/

## Local Run & Tests
```bash
pip install -r requirements.txt
pytest -q
uvicorn api.index:app --host 0.0.0.0 --port 8000
```
