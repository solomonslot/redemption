# Solslot Redemption Verifier

FastAPI backend that verifies BLS-signed NFT ownership proofs against MintGarden and issues EIP-712 attested claims for an on-chain `NftRedemption` contract.

This README walks you through generating an attestor key, configuring environment variables, running the service, and sanity-checking endpoints.

---

## Prerequisites

- Python 3.10+ (3.12 recommended)
- A deployed `NftRedemption` contract address on Base (chainId 8453)
- Network egress to:
  - MintGarden API (default https://api.mintgarden.io)
  - IPFS gateway (default https://ipfs.io/ipfs/)

Project layout (relevant parts):

- `redemption/verifier.py` — FastAPI app
- `redemption/requirements.txt` — Python dependencies
- `tools/new_attestor.py` — helper to generate a new attestor EVM keypair
- `redemption/.env.example` — example environment file

---

## Quickstart

1) Create and activate a virtual environment

    cd /path/to/your/repo
    python3 -m venv .venv
    . .venv/bin/activate

2) Install dependencies

    pip install -r redemption/requirements.txt

3) Generate an attestor key (Option B: new random key, recommended)

    python tools/new_attestor.py

This prints:

- `ATTESTOR_ADDRESS = 0x...`
- `ATTESTOR_EVM_PRIVKEY = 0x...`

Keep the private key secret. This key never needs ETH; it only signs data.

4) Configure environment

Copy the example file and edit values:

    cp redemption/.env.example redemption/.env
    # then open redemption/.env in your editor

Required variables:

- `REDEMPTION_CONTRACT` — the deployed NftRedemption contract address on Base
- `ATTESTOR_EVM_PRIVKEY` — the private key from step 3

Defaults exist for most other settings; see the “Environment variables” section for details.

5) Run the server

    uvicorn redemption.verifier:app --host 0.0.0.0 --port 8000

The app auto-loads `redemption/.env` at startup. If any required variable is missing, the process will terminate with a helpful message.

---

## Health check

With the server running:

    curl -s http://localhost:8000/healthz
    # => {"ok": true, "ts": 1730000000}

---

## Endpoints

- GET `/` — service info
- GET `/healthz` — basic health
- GET `/config` — runtime config snapshot (includes solslot_base and require_redeemed_status)
- POST `/verify_nft_proof` — validates a BLS-signed proof and verifies current NFT ownership (MintGarden)
- POST `/attest_redemption` — same validation as `/verify_nft_proof`, then constructs and EIP-712 signs a `RedemptionClaim` using the attestor key. If REQUIRE_REDEEMED_STATUS=1 (default), the backend resolves the property from the provided NFT(s) and requires its saleStatus to be REDEEMED; otherwise the request is rejected with:
  - 403 when the property exists but is not yet REDEEMED
  - 400 when marketId/propertyId cannot be resolved from NFT metadata/slug
  - 404 when the property API cannot find the resolved market/property

Notes:

- Proof freshness: requests older than `PROOF_TTL_SECONDS` are rejected (default 600s).
- Ownership source: MintGarden (`/nfts/{nft_id}` → `owner_address.encoded_id`).
- Redemption gating: When enabled (REQUIRE_REDEEMED_STATUS=1), the service derives marketId/propertyId from the NFT metadata (external_url or attributes), or — if absent — by parsing the final metadata URL slug like https://static.solslot.com/&lt;marketId&gt;-&lt;slug&gt;-&lt;propertyId&gt;/metadata.json. It then enforces saleStatus == "REDEEMED" before attesting. There is no dependency on a property-by-nft endpoint.
- Development mode: set `SKIP_OWNER_LOOKUP=1` to bypass owner fetches while you bring up the rest of the flow.
- BLS verification mode is controlled by `VERIFY_MODE` (default `chip`), and mirrors FE signing rules.

Responses:

- `/verify_nft_proof` returns a JSON with `success`, `verified_bls`, `checked_nfts`, and `matched_owner_address` when successful.
- `/attest_redemption` returns:
  - `claim` — the EIP-712 message fields (poolId, evmAddress, blsPubkey, nftSetHash, pricingHash, nftCount, totalReward, issuedAt, nonce)
  - `attestation` — 0x-prefixed signature
  - `digest` — 0x-prefixed EIP-712 digest
  - `domain` — EIP-712 domain used
  - `nft_ids_32` — keccak32 of normalized NFT ids, sorted
  - `pricing_hash`, `total_reward`, `checked_nfts`, and `owner_required`

Error codes:

- 400 — invalid input, stale proof, BLS verification failure, or ownership mismatch
- 502 — upstream explorer/metadata fetch failure

---

## Environment variables

Place these in `redemption/.env` (or provide via your process manager). The service loads this file automatically.

Required:

- `REDEMPTION_CONTRACT` — deployed NftRedemption address (e.g., Base mainnet)
- `ATTESTOR_EVM_PRIVKEY` — 0x-prefixed EVM private key used to sign EIP-712 claims

Network/chain:

- `CHAIN_ID` — EIP-712 chain id (default: 8453)
- `EVM_RPC_URL` — Base RPC endpoint (default: https://mainnet.base.org)

EIP-712 domain:

- `EIP712_DOMAIN_NAME` — default: `Solslot-Redemption`
- `EIP712_DOMAIN_VERSION` — default: `1`

Verification behavior:

- `VERIFY_MODE` — `chip` | `raw` | `both` (default: `chip`)
- `PROOF_TTL_SECONDS` — proof freshness window in seconds (default: `600`)
- `DEBUG` — include diagnostic info in some error responses (default: `0`)
- `SKIP_OWNER_LOOKUP` — bypass on-chain ownership checks (dev only) (default: `0`)
- `REQUIRE_REDEEMED_STATUS` — if `1` (default), require SolsLot property saleStatus to be `REDEEMED` before issuing an attestation

Pricing/rewards:

- `REWARD_TOKEN_DECIMALS` — payout token decimals (default: `6`)
- `REWARD_EXCHANGE_RATE` — multiplier applied to Original DAC Price (default: `1.15`)
- `REDEMPTION_TOKEN` — optional payout token address (not required by backend)

CORS:

- `CORS_ALLOW_ORIGINS` — CSV of allowed origins (default: `*`)
- `CORS_ALLOW_METHODS` — CSV of methods (default: `POST,OPTIONS`)
- `CORS_ALLOW_HEADERS` — CSV of headers (default: `*`)
- `CORS_ALLOW_CREDENTIALS` — `0`/`1` (default: `0`)

External services:

- `MINTGARDEN_BASE` — default: `https://api.mintgarden.io`
- `IPFS_GATEWAY` — default: `https://ipfs.io/ipfs/`
- `SOLSLOT_BASE` — default: `https://solslot.com`

---

## Security

- Treat `ATTESTOR_EVM_PRIVKEY` as a secret. Store it in a secure secrets manager or a locked-down environment file. Do not commit it.
- This key never needs ETH and should not be used for on-chain transactions.
- Limit CORS in production to explicit origins.
- Consider running behind a reverse proxy (e.g., nginx) and adding rate limiting.

---

## Production tips

- Use a process manager (e.g., systemd, Supervisor) or a container runtime to keep the service alive.
- Example command:

      uvicorn redemption.verifier:app --host 0.0.0.0 --port 8000 --workers 2

- Provide environment variables via your orchestrator, not via checked-in files.
- Monitor `/healthz` and application logs.

---

## Troubleshooting

- Process exits at startup:
  - Ensure `REDEMPTION_CONTRACT` and `ATTESTOR_EVM_PRIVKEY` are set in `redemption/.env`.
- 502 errors on proof verification:
  - Upstream MintGarden or IPFS may be temporarily unavailable.
- 403 property not in redeemed state:
  - The SolsLot backend reports a non-REDEEMED saleStatus for the resolved property. This is authoritative and can be retried after the property state changes.
- 400 unable to resolve property:
  - The NFT metadata lacked explicit IDs and the final metadata URL did not contain a canonical slug (<marketId>-<slug>-<propertyId>).
- 404 property not found:
  - The property API /rehoboam/market/{m}/property/{p} returned 404; verify IDs or backend availability.
- Ownership mismatches:
  - Verify the `vault.p2_bech32` in your proof matches current MintGarden ownership.
- Local development:
  - Set `SKIP_OWNER_LOOKUP=1` to bypass ownership fetches while testing BLS flow.