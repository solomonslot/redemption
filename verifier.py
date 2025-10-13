import json
import os
import re
import time
import hashlib
from typing import Any, Dict, List, Optional, Tuple

import requests
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
from eth_account import Account
try:
    # eth-account <=0.8
    from eth_account.messages import encode_structured_data  # type: ignore
except ImportError:
    # eth-account >=0.9 renamed to encode_typed_data
    from eth_account.messages import encode_typed_data as _encode_typed_data  # type: ignore
    import inspect

    def encode_structured_data(typed_message):
        """
        Compatibility shim across eth-account versions.
        Prefer positional call; if it fails, inspect the callable to decide which kw to use.
        """
        try:
            return _encode_typed_data(typed_message)
        except TypeError:
            try:
                sig = inspect.signature(_encode_typed_data)
                params = sig.parameters
                if "primitive" in params:
                    return _encode_typed_data(primitive=typed_message)  # type: ignore[call-arg]
                if "message" in params:
                    return _encode_typed_data(message=typed_message)     # type: ignore[call-arg]
                if "typed_message" in params:
                    return _encode_typed_data(typed_message=typed_message)  # type: ignore[call-arg]
            except Exception:
                pass
            # Fallback: try positional again (better error visibility if it still fails)
            return _encode_typed_data(typed_message)
from eth_utils.crypto import keccak
from eth_utils.address import to_checksum_address
from hexbytes import HexBytes
import secrets
from decimal import Decimal, ROUND_HALF_UP, getcontext
# Web3 import removed (unused)

getcontext().prec = 50
# Logging setup
import logging
import sys

_DEBUG_ENV = os.getenv("DEBUG", "0").strip().lower() in ("1", "true", "yes", "on") or os.getenv("VERBOSE", "0").strip().lower() in ("1", "true", "yes", "on")

FORMAT="%(asctime)s %(levelname)s %(name)s: %(message)s"

logging.basicConfig(
    level=logging.DEBUG if _DEBUG_ENV else logging.INFO,
    format=FORMAT,
    force=True,
)
logger = logging.getLogger("verifier")
if _DEBUG_ENV:
    logger.setLevel(logging.DEBUG)

# Create a StreamHandler that writes to sys.stderr
handler = logging.StreamHandler(sys.stderr)

# Define a formatter (optional, but good practice)
formatter = logging.Formatter(FORMAT)
handler.setFormatter(formatter)

# Add the handler to the logger
logger.addHandler(handler)

# Optional: load environment variables from .env next to this file
try:
    from dotenv import load_dotenv, find_dotenv, dotenv_values  # type: ignore

    # Try module-local .env and nearest discovered .env (override existing env with .env values)
    _DOTENV_LOADED = False
    _DOTENV_PATHS: List[str] = []
    _module_env = os.path.join(os.path.dirname(__file__), ".env")
    if os.path.exists(_module_env):
        if load_dotenv(_module_env, override=True):
            _DOTENV_LOADED = True
            _DOTENV_PATHS.append(_module_env)

    _found_env = find_dotenv(usecwd=True)
    if _found_env and os.path.exists(_found_env):
        if _found_env != _module_env:
            if load_dotenv(_found_env, override=True):
                _DOTENV_LOADED = True
                _DOTENV_PATHS.append(_found_env)
except Exception:
    _DOTENV_LOADED = False
    _DOTENV_PATHS = []
    def dotenv_values(_path):  # type: ignore
        return {}

# Parsed .env key-values (merged from discovered files)
_DOTENV_VALUES: Dict[str, str] = {}
try:
    # Merge values from discovered .env files (later paths override earlier)
    for _p in _DOTENV_PATHS:
        try:
            for _k, _v in (dotenv_values(_p) or {}).items():
                if _v is not None:
                    _DOTENV_VALUES[_k] = _v
        except Exception:
            pass
except Exception:
    _DOTENV_VALUES = {}

def _getenv(key: str, default: Optional[str] = None) -> str:
    """
    Read environment variable with fallback to parsed .env contents.
    - Returns empty string if not found and default is None.
    - Does not strip: the caller decides on .strip() usage.
    """
    v = os.getenv(key)
    if v is not None and str(v).strip() != "":
        return str(v)
    if key in _DOTENV_VALUES and str(_DOTENV_VALUES[key]).strip() != "":
        return str(_DOTENV_VALUES[key])
    return "" if default is None else str(default)

# --- BLS (Chia) ---
from blspy import G1Element, G2Element, AugSchemeMPL  # type: ignore


# -------------------------
# Config / constants
# -------------------------
def _getenv_bool(key: str, default: str = "0") -> bool:
    v = os.getenv(key, default).strip().lower()
    return v in ("1", "true", "yes", "on")

def _getenv_list(key: str, default: str) -> List[str]:
    v = os.getenv(key, default)
    return [s.strip() for s in v.split(",") if s.strip()]

XCH_ADDR_RE = re.compile(r"^xch1[ac-hj-np-z0-9]{58}$", re.IGNORECASE)
NFT_ID_RE   = re.compile(r"^nft1[ac-hj-np-z0-9]+$", re.IGNORECASE)

# How fresh a proof must be (seconds). Client can re-issue easily.
PROOF_TTL_SECONDS = int(os.getenv("PROOF_TTL_SECONDS", "600"))



# MintGarden base (no key required)
MINTGARDEN_BASE = os.getenv("MINTGARDEN_BASE", "https://api.mintgarden.io")


VERIFY_MODE = os.getenv("VERIFY_MODE", "chip").strip().lower()  # "chip" | "raw" | "both"
DEBUG_VERIFIER = _getenv_bool("DEBUG", "0") or _getenv_bool("VERBOSE", "0") or _DEBUG_ENV
SKIP_OWNER_LOOKUP = _getenv_bool("SKIP_OWNER_LOOKUP", "0")

# CORS configuration (dev-friendly defaults)
CORS_ALLOW_ORIGINS = _getenv_list("CORS_ALLOW_ORIGINS", "*")
CORS_ALLOW_METHODS = _getenv_list("CORS_ALLOW_METHODS", "POST,OPTIONS")
CORS_ALLOW_HEADERS = _getenv_list("CORS_ALLOW_HEADERS", "*")
CORS_ALLOW_CREDENTIALS = _getenv_bool("CORS_ALLOW_CREDENTIALS", "0")

# --- EIP-712 / Attestor config ---
DOMAIN_NAME = os.getenv("EIP712_DOMAIN_NAME", "Solslot-Redemption")
DOMAIN_VERSION = os.getenv("EIP712_DOMAIN_VERSION", "1")
EVM_CHAIN_ID = int(os.getenv("EVM_CHAIN_ID", "8453"))  # Base mainnet
REDEMPTION_CONTRACT = (
    _getenv("REDEMPTION_CONTRACT", "").strip()
    or _getenv("NFT_REDEMPTION_CONTRACT", "").strip()
    or _getenv("REDEMPTION_CONTRACT_ADDR", "").strip()
    or _getenv("CONTRACT_ADDRESS", "").strip()
    or _getenv("CONTRACT", "").strip()
    or _getenv("REDEMPTION_ADDR", "").strip()
    or _getenv("CONTRACT_ADDR", "").strip()
)  # NftRedemption address

if not REDEMPTION_CONTRACT or REDEMPTION_CONTRACT.lower() == "0x0000000000000000000000000000000000000000":
    # Defer contract address validation to request time so the server can start.
    # Endpoints will validate when needed.
    REDEMPTION_CONTRACT = ""

# Pricing/chain/env config
EVM_RPC_URL = os.getenv("EVM_RPC_URL", "https://mainnet.base.org")
CHAIN_ID = int(os.getenv("CHAIN_ID", "8453"))
REDEMPTION_CONTRACT_ADDR = REDEMPTION_CONTRACT
ATTESTOR_EVM_PRIVKEY = (
    _getenv("ATTESTOR_EVM_PRIVKEY", "").strip()
    or _getenv("ATTESTOR_PRIVATE_KEY", "").strip()
    or _getenv("ATTESTOR_PRIVKEY", "").strip()
    or _getenv("ATTESTOR_ECDSA_PRIVKEY", "").strip()
    or _getenv("ATTESTOR_EVM_PRIVATE_KEY", "").strip()
)
if not ATTESTOR_EVM_PRIVKEY:
    # Defer attestor key validation to request time so the server can start.
    ATTESTOR_EVM_PRIVKEY = ""
REWARD_EXCHANGE_RATE = Decimal(os.getenv("REWARD_EXCHANGE_RATE", "1.15"))
REWARD_TOKEN_ADDR = os.getenv("REDEMPTION_TOKEN", "").strip()
REWARD_TOKEN_DECIMALS = int(os.getenv("REWARD_TOKEN_DECIMALS", "6"))
IPFS_GATEWAY = os.getenv("IPFS_GATEWAY", "https://ipfs.io/ipfs/")

# Optional resolver toggles and paths (Rehoboam API)
USE_PROPERTY_BY_NFT = _getenv_bool("USE_PROPERTY_BY_NFT", "0")
PROPERTY_BY_NFT_PATH = os.getenv("PROPERTY_BY_NFT_PATH", "/rehoboam/property-by-nft/{nft_id}")
MARKET_LIST_PATH = os.getenv("MARKET_LIST_PATH", "/rehoboam/markets")
MARKET_PROPS_PATHS = _getenv_list("MARKET_PROPS_PATHS", "/rehoboam/market/{market_id}/properties,/rehoboam/market/{market_id}")

# Simple process-local caches for market/property listings
_MARKET_IDS_CACHE: Optional[List[int]] = None
_PROPS_CACHE: Dict[int, List[dict]] = {}

# Attribute key normalizer: lowercase and strip spaces/underscores/hyphens
_ATTR_KEY_NORMALIZER = re.compile(r"[\s_\-]+")

def _norm_attr_key(k: str) -> str:
    return _ATTR_KEY_NORMALIZER.sub("", (k or "").strip().lower())

# SolsLot backend base URL (rehoboam API lives under this)
SOLSLOT_BASE = os.getenv("SOLSLOT_BASE", "https://solslot.com")

# Require property to be REDEEMED before attesting
REQUIRE_REDEEMED_STATUS = _getenv_bool("REQUIRE_REDEEMED_STATUS", "1")

# Optional delay (milliseconds) between property status checks for multiple NFTs
PROPERTY_CHECK_DELAY_MS = int(os.getenv("PROPERTY_CHECK_DELAY_MS", "0"))

# Derive attestor EOA (address) if key is present; tolerate invalid keys
try:
    _ATTESTOR_ACCOUNT = Account.from_key(ATTESTOR_EVM_PRIVKEY) if ATTESTOR_EVM_PRIVKEY else None
    ATTESTOR_EOA = _ATTESTOR_ACCOUNT.address if _ATTESTOR_ACCOUNT else ""
except Exception:
    ATTESTOR_EOA = ""


# -------------------------
# Models (subset of your proof)
# -------------------------
class VaultNftSummary(BaseModel):
    nft_id: str
    launcher_id: Optional[str] = None
    edition_number: Optional[int] = None
    edition_total: Optional[int] = None
    data_hash: Optional[str] = None
    metadata_hash: Optional[str] = None
    metadata_uris: Optional[List[str]] = None
    license_hash: Optional[str] = None
    license_uris: Optional[List[str]] = None
    p2_address: Optional[str] = None
    mint_height: Optional[int] = None

    @field_validator("nft_id")
    @classmethod
    def v_nft_id(cls, v: str) -> str:
        v = v.strip()
        if not NFT_ID_RE.match(v):
            raise ValueError("nft_id must be bech32-like starting with nft1")
        return v


class VaultContext(BaseModel):
    vault_bech32: Optional[str] = None   # optional/audit
    p2_bech32: str                       # REQUIRED

    @field_validator("p2_bech32")
    @classmethod
    def v_p2(cls, v: str) -> str:
        vv = v.strip().lower()
        if not XCH_ADDR_RE.match(vv):
            raise ValueError("vault.p2_bech32 must be a valid mainnet xch1 address")
        return vv

    @field_validator("vault_bech32")
    @classmethod
    def v_vault(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        vv = v.strip().lower()
        # Some vaults may be puzzle addresses (also xch1...). If present, normalize to lower.
        return vv


class Signer(BaseModel):
    bls_public_key_hex: Optional[str] = None  # 48-byte G1, hex without 0x (your FE does that)
    bls_bech32: Optional[str] = None
    evm_source: Optional[str] = None  # 'coinbase' | 'walletconnect' | None
    evm_address: Optional[str] = None


class ProofPayload(BaseModel):
    domain: str
    type: str
    version: int
    issued_at: str   # ISO8601 string
    vault: VaultContext
    signer: Signer
    nfts: List[VaultNftSummary]
    nonce: str

    @field_validator("domain")
    @classmethod
    def v_domain(cls, v: str) -> str:
        if v.strip().lower() != "solslot.com":
            raise ValueError("domain must be 'solslot.com'")
        return "solslot.com"

    @field_validator("type")
    @classmethod
    def v_type(cls, v: str) -> str:
        if v.strip() != "VAULT_NFT_OWNERSHIP":
            raise ValueError("type must be 'VAULT_NFT_OWNERSHIP'")
        return v

    @field_validator("version")
    @classmethod
    def v_version(cls, v: int) -> int:
        if v != 1:
            raise ValueError("version must be 1")
        return v


class VerifyRequest(BaseModel):
    proof_payload: ProofPayload
    signature_hex: str
    signer_pubkey: str  # hex (no 0x preferred; 0x is tolerated)
    header: str = Field(default="SOLSLOT_VAULT_NFT_PROOF_V1")
    proof_canonical: Optional[str] = None


class VerifyResponse(BaseModel):
    success: bool
    message: str
    verified_bls: bool
    matched_owner_address: Optional[str] = None
    checked_nfts: int = 0
    mismatch_examples: Optional[List[Dict[str, str]]] = None

class AttestClaimRequest(VerifyRequest):
    pool_id: str = Field(default="SOLSLOT_POOL_DEV")
    verifying_contract: Optional[str] = Field(default=None)
    evm_address_override: Optional[str] = Field(default=None)

class AttestClaimResponse(BaseModel):
    success: bool
    message: str
    claim: Dict[str, Any]              # EIP-712 message
    attestation: str                   # 0x...
    digest: str                        # 0x...
    domain: Dict[str, Any]             # name/version/chainId/verifyingContract
    nft_ids_32: List[str]              # ["0x...", ...] sorted
    checked_nfts: int                  # number of NFTs included in the claim (eligible only)
    owner_required: str
    pricing_hash: str
    total_reward: int
    attestor: Optional[str] = None
    eligible_nft_ids: List[str]                       # nft1... included in claim (REDEEMED)
    ineligible_nfts: Optional[List[Dict[str, Any]]] = None  # [{ nft_id, reason, marketId, propertyId, saleStatus }]


# -------------------------
# Helpers: canonical JSON (mirror your stableStringify)
# -------------------------
HEX_0X_RE = re.compile(r"^0x[0-9a-fA-F]+$")



def _stable_normalize(obj: Any) -> Any:
    """
    Mirrors the FE stableStringify:
      - sort dict keys recursively
      - keep array order
      - lowercase hex strings that start with '0x'
    """
    if isinstance(obj, dict):
        out = {}
        for k in sorted(obj.keys()):
            out[k] = _stable_normalize(obj[k])
        return out
    if isinstance(obj, list):
        return [_stable_normalize(x) for x in obj]
    if isinstance(obj, str):
        return obj.lower() if HEX_0X_RE.match(obj) else obj
    return obj

def stable_dumps(obj: Any) -> str:
    norm = _stable_normalize(obj)
    # No spaces, deterministic ordering
    return json.dumps(norm, separators=(",", ":"), ensure_ascii=False)


# -------------------------
# Helpers: CHIP-0002 tree-hash
# -------------------------
LEAF = b"\x01"
NODE = b"\x02"

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def atom_tree_hash(atom: bytes) -> bytes:
    return sha256(LEAF + atom)

def nil_tree_hash() -> bytes:
    # tree-hash of () in CLVM
    return sha256(LEAF)

def pair_tree_hash(left_hash: bytes, right_hash: bytes) -> bytes:
    return sha256(NODE + left_hash + right_hash)

def list_tree_hash(items: List[bytes]) -> bytes:
    """
    tree-hash of (x y ...) as nested pairs: (x . (y . (... . ())))
    """
    cur = nil_tree_hash()
    for item in reversed(items):
        cur = pair_tree_hash(atom_tree_hash(item), cur)
    return cur

def chip0002_message_hash(message_bytes: bytes) -> bytes:
    """
    CHIP-0002 specifies signing the tree-hash of:
      ( "Chia Signed Message"  <raw UTF-8 message bytes> )
    """
    prefix = b"Chia Signed Message"
    return list_tree_hash([prefix, message_bytes])


# -------------------------
# Helpers: Explorer lookups
# -------------------------
# EIP-712 attestor config moved to constants section

def _mintgarden_owner_address(nft_id: str) -> Optional[str]:
    """
    Fetch the current owner address from MintGarden (public API).
    GET /nfts/{nft_id} -> data["owner_address"]["encoded_id"] (bech32).
    """
    url = f"{MINTGARDEN_BASE}/nfts/{nft_id}"
    data = _http_get_json(url, timeout=15, max_redirects=3)
    if not isinstance(data, dict):
        logger.debug("owner_lookup: failed url=%s", url)
        return None

    # Official field: owner_address.encoded_id (bech32)
    try:
        addr = data["owner_address"]["encoded_id"]
        if isinstance(addr, str) and XCH_ADDR_RE.match(addr):
            return addr.lower()
        logger.debug("owner_lookup: bad addr format url=%s val=%s", url, addr)
        return None
    except Exception as e:
        logger.debug("owner_lookup: missing field url=%s err=%s keys=%s", url, type(e).__name__, list(data.keys()))
        return None





def resolve_owner_address(nft_id: str) -> Optional[str]:
    # Use MintGarden authoritative owner_address.encoded_id only
    return _mintgarden_owner_address(nft_id)

# -------------------------
# Helpers: Property lookup and saleStatus (SolsLot)
# -------------------------

def _parse_market_property_from_url(url: str) -> Tuple[Optional[int], Optional[int]]:
    try:
        s = (url or "").strip()
        if not s:
            return None, None
        parts = s.rstrip("/").split("/")
        if "market" in parts and "property" in parts:
            m_index = len(parts) - 1 - parts[::-1].index("market")
            p_index = len(parts) - 1 - parts[::-1].index("property")
            if m_index >= 0 and p_index >= 0 and m_index + 1 < len(parts) and p_index + 1 < len(parts):
                return int(parts[m_index + 1]), int(parts[p_index + 1])
    except Exception:
        pass
    return None, None

def _mintgarden_nft_metadata(nft_id: str) -> Optional[dict]:
    """
    Fetch the NFT's original metadata (or first metadata URI) for parsing external_url/attributes.
    Mirrors the tolerant fetch logic used in pricing.
    """
    url = f"{MINTGARDEN_BASE}/nfts/{nft_id}/metadata"
    data = _http_get_json(url, timeout=20, max_redirects=5)
    if not isinstance(data, dict):
        return None

    meta: Optional[dict] = None

    # 1) Embedded metadata
    embedded = data.get("metadata")
    if isinstance(embedded, dict):
        meta = embedded

    # 2) Endpoint directly served metadata
    if meta is None:
        looks_like_meta = any(k in data for k in ("attributes", "name", "description"))
        if looks_like_meta:
            meta = data

    # 3) Follow metadata URIs
    if meta is None:
        uris: List[str] = []
        raw_uris = data.get("metadata_uris") or data.get("uris") or data.get("metadataUri")
        if isinstance(raw_uris, list):
            uris.extend(str(u) for u in raw_uris if u)
        elif isinstance(raw_uris, str) and raw_uris:
            uris.append(raw_uris)
        for raw in uris:
            m = _fetch_metadata_json(str(raw))
            if m:
                meta = m
                break

    return meta

def _derive_property_ids_from_metadata(meta: dict) -> Tuple[Optional[int], Optional[int]]:
    if not isinstance(meta, dict):
        return None, None

    # Prefer external URL with known structure
    ext_url = meta.get("external_url") or meta.get("externalLink") or meta.get("externalUrl")
    if isinstance(ext_url, str):
        mi, pi = _parse_market_property_from_url(ext_url)
        if mi and pi:
            return mi, pi

    # Attributes-based IDs
    attrs = meta.get("attributes")
    if isinstance(attrs, list):
        keys = {}
        for a in attrs:
            k = _norm_attr_key(str(a.get("trait_type") or a.get("name") or ""))
            v = a.get("value")
            keys[k] = v
        mi: Optional[int] = None
        pi: Optional[int] = None
        for mk in ("marketid", "market"):
            try:
                if mk in keys and keys[mk] is not None:
                    mi = int(str(keys[mk]))
                    break
            except Exception:
                mi = None
        for pk in ("propertyid", "property"):
            try:
                if pk in keys and keys[pk] is not None:
                    pi = int(str(keys[pk]))
                    break
            except Exception:
                pi = None
        return mi, pi

    return None, None

def _get_meta_attributes(meta: dict) -> List[dict]:
    attrs = meta.get("attributes")
    return attrs if isinstance(attrs, list) else []

def _extract_address_fields(meta: dict) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    """
    Pull street/city/state/zip from metadata.
    - meta["name"] often contains the street address (e.g., "2614 Jenkins Ct")
    - attributes may include City/State/Zip/Street/Address
    """
    street = None
    city = None
    state = None
    zipc = None

    if isinstance(meta.get("name"), str) and meta["name"].strip():
        street = meta["name"].strip()

    for a in _get_meta_attributes(meta):
        t = str(a.get("trait_type") or a.get("name") or "")
        v = str(a.get("value") or "").strip()
        tk = _norm_attr_key(t)
        if not v:
            continue
        if tk in ("street","streetaddress","address","addressstreet"):
            street = street or v
        elif tk in ("city","locality"):
            city = v
        elif tk in ("state","region","province"):
            state = v
        elif tk in ("zip","zipcode","postal","postalcode"):
            zipc = v

    return street, city, state, zipc

# Basic street canonicalization so "Ct"=="Court", "St"=="Street", etc.
_suffix_map = {
    "street": "st", "st": "st",
    "avenue": "ave", "ave": "ave",
    "boulevard": "blvd", "blvd": "blvd",
    "road": "rd", "rd": "rd",
    "drive": "dr", "dr": "dr",
    "lane": "ln", "ln": "ln",
    "court": "ct", "ct": "ct",
    "place": "pl", "pl": "pl",
    "terrace": "ter", "ter": "ter",
    "circle": "cir", "cir": "cir",
    "highway": "hwy", "hwy": "hwy",
}

def _canon_street(s: str) -> str:
    s = (s or "").strip().lower()
    tokens = re.sub(r"[^a-z0-9 ]+", " ", s).split()
    if not tokens:
        return ""
    last = tokens[-1]
    tokens[-1] = _suffix_map.get(last, last)
    return " ".join(tokens)

def _house_number(s: str) -> str:
    m = re.match(r"\s*(\d+)", s or "")
    return m.group(1) if m else ""

def _zip5(z: Optional[str]) -> Optional[str]:
    if not z:
        return None
    m = re.match(r"^\s*(\d{5})", str(z))
    return m.group(1) if m else None

def _rehoboam_get_json_path(path: str, *, timeout: int = 15) -> Optional[dict]:
    base = SOLSLOT_BASE.rstrip("/")
    url = f"{base}/{path.lstrip('/')}"
    return _http_get_json(url, timeout=timeout, max_redirects=3)

def _rehoboam_markets() -> List[int]:
    global _MARKET_IDS_CACHE
    if _MARKET_IDS_CACHE is not None:
        return _MARKET_IDS_CACHE

    mids: List[int] = []
    data = _rehoboam_get_json_path(MARKET_LIST_PATH)
    arrays = []
    if isinstance(data, list):
        arrays = [data]
    elif isinstance(data, dict):
        for key in ("markets", "items", "data", "list"):
            if isinstance(data.get(key), list):
                arrays = [data[key]]
                break
        if not arrays:
            for v in data.values():
                if isinstance(v, list):
                    arrays = [v]; break

    for arr in arrays:
        for it in arr:
            if isinstance(it, int):
                mids.append(int(it))
            elif isinstance(it, dict):
                for k in ("id", "marketId", "market_id"):
                    if k in it:
                        try:
                            mids.append(int(it[k]))
                            break
                        except Exception:
                            pass

    if not mids:
        mids = list(range(1, 11))

    _MARKET_IDS_CACHE = sorted(set(mids))
    return _MARKET_IDS_CACHE

def _rehoboam_list_properties(market_id: int) -> List[dict]:
    if market_id in _PROPS_CACHE:
        return _PROPS_CACHE[market_id]

    props: List[dict] = []
    for tmpl in MARKET_PROPS_PATHS:
        path = (tmpl or "").format(market_id=int(market_id))
        data = _rehoboam_get_json_path(path)
        if not isinstance(data, (dict, list)):
            continue

        candidate_lists: List[List[dict]] = []
        if isinstance(data, list):
            candidate_lists.append(data)
        else:
            for k in ("properties", "items", "data", "list"):
                if isinstance(data.get(k), list):
                    candidate_lists.append(data[k])
            if not candidate_lists and all(isinstance(v, (list, dict)) for v in data.values()):
                for v in data.values():
                    if isinstance(v, list) and v and isinstance(v[0], dict):
                        candidate_lists.append(v)

        for arr in candidate_lists:
            for row in arr:
                if isinstance(row, dict):
                    props.append(row)

        if props:
            break

    _PROPS_CACHE[market_id] = props
    return props

def _match_property_by_address(rows: List[dict], street: str, city: Optional[str], state: Optional[str], zipc: Optional[str]) -> Optional[dict]:
    if not rows:
        return None
    street_c = _canon_street(street)
    hn = _house_number(street)
    zip5 = _zip5(zipc)

    def row_field(d: dict, keys: List[str]) -> Optional[str]:
        for k in keys:
            if k in d and isinstance(d[k], str) and d[k].strip():
                return d[k]
        return None

    for r in rows:
        r_street = row_field(r, ["addressStreet", "streetAddress", "address", "street", "address_line1"])
        r_city   = row_field(r, ["city", "locality", "town"])
        r_state  = row_field(r, ["state", "region", "province"])
        r_zip    = row_field(r, ["zipCode", "zip", "postal", "postalCode"])

        if not r_street:
            continue

        if hn and _house_number(r_street) != hn:
            continue

        if zip5 and _zip5(r_zip) and _zip5(r_zip) != zip5:
            continue

        if city and r_city and r_city.strip().lower() != city.strip().lower():
            continue

        if _canon_street(r_street) != street_c:
            if street_c not in _canon_street(r_street) and _canon_street(r_street) not in street_c:
                continue

        return r

    return None

def _lookup_property_by_address(street: str, city: Optional[str], state: Optional[str], zipc: Optional[str]) -> Tuple[Optional[int], Optional[int]]:
    for mid in _rehoboam_markets():
        rows = _rehoboam_list_properties(mid)
        match = _match_property_by_address(rows, street, city, state, zipc)
        if match:
            pid = match.get("id") or match.get("propertyId") or match.get("property_id")
            try:
                return int(mid), int(pid)
            except Exception:
                pass
    return None, None

def _lookup_property_by_nft_endpoint(nft_id: str) -> Tuple[Optional[int], Optional[int]]:
    if not USE_PROPERTY_BY_NFT:
        return None, None
    path = PROPERTY_BY_NFT_PATH.format(nft_id=nft_id)
    data = _rehoboam_get_json_path(path)
    if isinstance(data, dict):
        for mk in ("marketId", "market_id", "market"):
            for pk in ("propertyId", "property_id", "id", "property"):
                mi = data.get(mk)
                pi = data.get(pk)
                if mi is not None and pi is not None:
                    try:
                        return int(mi), int(pi)
                    except Exception:
                        pass
    return None, None



def _get_property_ids_for_nft(nft_id: str) -> Tuple[Optional[int], Optional[int]]:
    """
    Resolve (market_id, property_id) from a given NFT by:
      1) Using metadata (external_url or normalized ID attributes).
      2) (Optional) Querying a backend resolver /rehoboam/property-by-nft/{nft_id} when enabled.
      3) Falling back to address-based market traversal (match by street/city/zip).
    """
    # 1) Metadata path
    meta = _mintgarden_nft_metadata(nft_id)
    if meta:
        mi, pi = _derive_property_ids_from_metadata(meta)
        if mi and pi:
            logger.debug("resolver: ids from metadata ext/attrs nft_id=%s -> (%s,%s)", nft_id, mi, pi)
            return mi, pi

    # 2) Backend resolver (if implemented and enabled)
    mi, pi = _lookup_property_by_nft_endpoint(nft_id)
    if mi and pi:
        logger.debug("resolver: ids from backend endpoint nft_id=%s -> (%s,%s)", nft_id, mi, pi)
        return mi, pi

    # 3) Address-based traversal (mirror FE)
    if meta:
        street, city, state, zipc = _extract_address_fields(meta)
        if street and (city or zipc):
            mi, pi = _lookup_property_by_address(street, city, state, zipc)
            if mi and pi:
                logger.debug("resolver: ids from address match '%s' %s %s %s -> (%s,%s)",
                             street, city, state, zipc, mi, pi)
                return mi, pi

    return None, None

def _get_property_sale_status(market_id: int, property_id: int) -> Optional[str]:
    """
    Fetch authoritative property JSON to read saleStatus.
    GET /rehoboam/market/{market_id}/property/{property_id} -> saleStatus
    """
    try:
        base = SOLSLOT_BASE.rstrip("/")
        url = f"{base}/rehoboam/market/{int(market_id)}/property/{int(property_id)}"
        data = _http_get_json(url, timeout=15, max_redirects=3)
        if isinstance(data, dict):
            s = data.get("saleStatus") or data.get("sale_status")
            return str(s) if isinstance(s, str) else None
    except Exception:
        pass
    return None

# -------------------------
# Helpers: metadata pricing via MintGarden
# -------------------------
def _ipfs_to_http(uri: str) -> Optional[str]:
    if not uri:
        return None
    if uri.startswith("ipfs://"):
        return IPFS_GATEWAY + uri[len("ipfs://") :]
    return uri

def _http_get_json(url: str, *, timeout: int = 20, max_redirects: int = 3) -> Optional[dict]:
    """
    Simple HTTP GET JSON with manual redirect handling and debug logs.
    Returns parsed JSON dict on 200 OK, or None otherwise.
    """
    try:
        cur = url
        for i in range(max_redirects + 1):
            resp = requests.get(cur, timeout=timeout, allow_redirects=False)
            logger.debug("http_get_json: GET %s -> %s", cur, resp.status_code)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location")
                logger.debug("http_get_json: redirect %s -> %s", cur, loc)
                if not loc:
                    return None
                if loc.startswith("/"):
                    from urllib.parse import urljoin
                    cur = urljoin(cur, loc)
                else:
                    cur = loc
                continue
            if resp.status_code != 200:
                return None
            if not resp.content:
                return None
            try:
                return resp.json()
            except Exception:
                return None
        return None
    except Exception as e:
        logger.debug("http_get_json: error url=%s err=%s", url, type(e).__name__)
        return None

def _fetch_metadata_json(uri: str) -> Optional[dict]:
    u = _ipfs_to_http(uri)
    if not u:
        return None
    j = _http_get_json(u, timeout=20, max_redirects=3)
    if j is None:
        logger.debug("fetch_metadata_json: failed uri=%s http=%s", uri, u)
    return j

def _extract_original_dac_price_usd(meta: dict) -> Optional[str]:
    # 1) attributes array
    attrs = meta.get("attributes")
    if isinstance(attrs, list):
        for a in attrs:
            k = str(a.get("trait_type") or a.get("name") or "").lower()
            if "original" in k and "dac" in k and "price" in k:
                v = str(a.get("value", ""))
                m = re.search(r"(\d+(\.\d+)?)", v)
                if m:
                    return m.group(1)
    # 2) shallow keys
    for k, v in (meta or {}).items():
        kl = str(k).lower()
        if "original" in kl and "dac" in kl and "price" in kl:
            m = re.search(r"(\d+(\.\d+)?)", str(v))
            if m:
                return m.group(1)
    # 3) deep scan
    stack: List[Any] = [meta]
    while stack:
        o = stack.pop()
        if isinstance(o, dict):
            for k, v in o.items():
                kl = str(k).lower()
                if "original" in kl and "dac" in kl and "price" in kl:
                    m = re.search(r"(\d+(\.\d+)?)", str(v))
                    if m:
                        return m.group(1)
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(o, list):
            stack.extend(o)
    return None

def _get_price_usd_from_mintgarden(nft_id: str) -> Decimal:
    # GET NFT original metadata via dedicated endpoint, then extract Original DAC Price
    url = f"{MINTGARDEN_BASE}/nfts/{nft_id}/metadata"
    data = _http_get_json(url, timeout=20, max_redirects=5)
    if not isinstance(data, dict):
        logger.debug("metadata_fetch: failed url=%s", url)
        raise HTTPException(status_code=502, detail=f"MintGarden metadata fetch failed: {nft_id}")

    meta: Optional[dict] = None

    # 1) Prefer embedded metadata if present
    embedded = data.get("metadata") if isinstance(data, dict) else None
    if isinstance(embedded, dict):
        meta = embedded
        logger.debug("metadata_fetch: using embedded metadata for %s", nft_id)

    # 2) If the endpoint redirected to raw metadata JSON (common), data itself is the metadata
    if meta is None and isinstance(data, dict):
        looks_like_meta = any(k in data for k in ("attributes", "name", "description"))
        if looks_like_meta:
            meta = data
            logger.debug("metadata_fetch: using direct JSON as metadata for %s", nft_id)

    # 3) Else try URIs returned by the endpoint
    if meta is None and isinstance(data, dict):
        uris: List[str] = []
        raw_uris = data.get("metadata_uris") or data.get("uris") or data.get("metadataUri")
        if isinstance(raw_uris, list):
            uris.extend(str(u) for u in raw_uris if u)
        elif isinstance(raw_uris, str) and raw_uris:
            uris.append(raw_uris)

        for raw in uris:
            meta = _fetch_metadata_json(str(raw))
            logger.debug("metadata_fetch: uri try %s -> %s", raw, "ok" if meta else "fail")
            if meta:
                break

    if not meta:
        logger.debug("metadata_fetch: no metadata available for %s; keys=%s", nft_id, list(data.keys()))
        raise HTTPException(status_code=400, detail=f"Original metadata not available for {nft_id}")

    v = _extract_original_dac_price_usd(meta)
    if not v:
        logger.debug("metadata_parse: Original DAC Price not found for %s", nft_id)
        raise HTTPException(status_code=400, detail=f"Original DAC Price not found in metadata for {nft_id}")
    try:
        return Decimal(v)
    except Exception:
        logger.debug("metadata_parse: bad price value for %s val=%s", nft_id, v)
        raise HTTPException(status_code=400, detail=f"Bad price value for {nft_id}: {v}")

def _usd_to_token_units(price_usd: Decimal, rate: Decimal, token_decimals: int) -> int:
    # Compute in micro-dollars to avoid FP error:
    # micro = round(price_usd * rate * 10^6)
    micro = (price_usd * rate * Decimal(10**6)).quantize(Decimal(1), rounding=ROUND_HALF_UP)
    micro_int = int(micro)
    # scale to token units
    if token_decimals >= 6:
        return micro_int * (10 ** (token_decimals - 6))
    # round half-up on division
    divisor = 10 ** (6 - token_decimals)
    return (micro_int + divisor // 2) // divisor

def _pricing_hash(id32_sorted_hex: List[str], per_nft_units: List[int]) -> str:
    # lines: "<hex_no0x>:<amount>\n..."
    lines = []
    for i in range(len(id32_sorted_hex)):
        lines.append(f"{id32_sorted_hex[i][2:].lower()}:{per_nft_units[i]}")
    joined = "\n".join(lines)
    return "0x" + keccak(text=joined).hex()


# -------------------------
# Verify pipeline
# -------------------------
# ----- NFT ID binding and hashing (must mirror Solidity) -----

def _ensure_bytes32(value: str) -> str:
    """Return 0x-prefixed 32-byte hex. If already bytes32, keep it; else keccak(text)."""
    v = (value or "").strip()
    if re.fullmatch(r"0x[0-9a-fA-F]{64}", v or ""):
        return v.lower()
    return "0x" + keccak(text=v).hex()

def _nft_id_to_id32(nft_id: str) -> bytes:
    """Map 'nft1...' -> bytes32 by keccak256(lowercase UTF-8 string)."""
    return keccak(text=(nft_id or "").strip().lower())

def _bytes32_to_lower_hex_no0x(b: bytes) -> str:
    return b.hex()  # already lowercase

def _hash_nft_list_lower_hex_with_newlines(ids32_sorted: List[bytes]) -> bytes:
    joined = "\n".join(_bytes32_to_lower_hex_no0x(x) for x in ids32_sorted)
    return keccak(text=joined)

def _rand_bytes32_hex() -> str:
    return "0x" + secrets.token_hex(32)

def _checksum_evm(addr: str) -> str:
    try:
        return to_checksum_address(addr)
    except Exception:
        raise HTTPException(status_code=400, detail=f"invalid evm address: {addr}")

# ----- EIP-712 typed data for RedemptionClaim (must match Solidity) -----

def _build_typed_data(verifying_contract: str, message: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "RedemptionClaim": [
                {"name": "poolId",      "type": "bytes32"},
                {"name": "evmAddress",  "type": "address"},
                {"name": "blsPubkey",   "type": "bytes"},
                {"name": "nftSetHash",  "type": "bytes32"},
                {"name": "pricingHash", "type": "bytes32"},
                {"name": "nftCount",    "type": "uint256"},
                {"name": "totalReward", "type": "uint256"},
                {"name": "issuedAt",    "type": "uint64"},
                {"name": "nonce",       "type": "bytes32"},
            ],
        },
        "primaryType": "RedemptionClaim",
        "domain": {
            "name": DOMAIN_NAME,
            "version": DOMAIN_VERSION,
            "chainId": CHAIN_ID,
            "verifyingContract": verifying_contract,
        },
        "message": message,
    }

# _sign_typed_data removed; signing is done inline using ATTESTOR_EVM_PRIVKEY

def verify_bls_signature(
    header: str,
    proof_payload: Dict[str, Any],
    signer_pubkey_hex: str,
    signature_hex: str,
    verify_mode: str = "chip",
    debug: bool = False,
    *,
    canonical_override: Optional[str] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Verify BLS signature according to VERIFY_MODE:
      - "chip": verify over CHIP-0002 tree-hash(header + "\n" + canonical_json)
      - "raw":  verify over raw bytes (header + "\n" + canonical_json)
      - "both": try CHIP-0002 first, then raw
    Returns (ok, diagnostics)
    """
    diag: Dict[str, Any] = {
        "mode": verify_mode,
        "ok_chip": False,
        "ok_raw": False,
    }

    # 1) Canonical JSON like the FE (prefer exact string from client if provided)
    if canonical_override is not None:
        canonical = canonical_override
    else:
        canonical = stable_dumps(proof_payload)
    diag["canonical_len"] = len(canonical)

    # 2) Rebuild the exact message the FE signed
    message_str = f"{header}\n{canonical}"
    message_bytes = message_str.encode("utf-8")
    diag["message_len"] = len(message_bytes)

    # 3) CHIP-0002 tree-hash
    chip_digest = chip0002_message_hash(message_bytes)
    # small hint: expose first bytes only in debug
    if debug:
        diag["chip_digest_hex_prefix"] = chip_digest.hex()[:16]

    # 4) Verify via AugSchemeMPL
    pk_hex = signer_pubkey_hex.lower().replace("0x", "")
    sig_hex = signature_hex.lower().replace("0x", "")
    diag["pk_hex_len"] = len(pk_hex)
    diag["sig_hex_len"] = len(sig_hex)

    try:
        pk = G1Element.from_bytes(bytes.fromhex(pk_hex))
        sig = G2Element.from_bytes(bytes.fromhex(sig_hex))
    except Exception as e:
        diag["error"] = f"bad_pub_or_sig: {type(e).__name__}"
        return False, diag

    mode = (verify_mode or "chip").strip().lower()
    if mode not in ("chip", "raw", "both"):
        mode = "chip"
        diag["mode_normalized"] = mode

    ok = False
    if mode in ("chip", "both"):
        try:
            ok_chip = AugSchemeMPL.verify(pk, chip_digest, sig)
        except Exception as e:
            ok_chip = False
            if debug:
                diag["chip_verify_error"] = type(e).__name__
        diag["ok_chip"] = bool(ok_chip)
        ok = ok or ok_chip

    if not ok and mode in ("raw", "both"):
        try:
            ok_raw = AugSchemeMPL.verify(pk, message_bytes, sig)
        except Exception as e:
            ok_raw = False
            if debug:
                diag["raw_verify_error"] = type(e).__name__
        diag["ok_raw"] = bool(ok_raw)
        ok = ok or ok_raw

    return ok, diag


# -------------------------
# FastAPI app
# -------------------------
app = FastAPI(title="Solslot Local NFT Proof Verifier", version="1.0.0")

@app.on_event("startup")
async def _log_startup():
    logger.info("startup: DEBUG=%s VERIFY_MODE=%s CHAIN_ID=%s REWARD_TOKEN_DECIMALS=%s", DEBUG_VERIFIER, VERIFY_MODE, CHAIN_ID, REWARD_TOKEN_DECIMALS)
    logger.info("startup: REDEMPTION_CONTRACT set=%s, ATTESTOR_EVM_PRIVKEY set=%s", bool(REDEMPTION_CONTRACT_ADDR), bool(ATTESTOR_EVM_PRIVKEY))
    logger.info("startup: dotenv_loaded=%s paths=%s", _DOTENV_LOADED, _DOTENV_PATHS)
    if ATTESTOR_EOA:
        logger.info("startup: attestor_eoa=%s", ATTESTOR_EOA)

# CORS middleware to handle browser preflight (OPTIONS) and cross-origin POSTs
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOW_ORIGINS,
    allow_credentials=CORS_ALLOW_CREDENTIALS,
    allow_methods=CORS_ALLOW_METHODS,
    allow_headers=CORS_ALLOW_HEADERS,
)

@app.get("/")
def root():
    return {
        "name": "Solslot Local NFT Proof Verifier",
        "version": "1.0.0",
        "dotenv_loaded": bool(_DOTENV_LOADED),
    }

@app.get("/healthz")
def healthz():
    return {"ok": True, "ts": int(time.time())}

@app.get("/config")
def config():
    # Do not leak secrets in this response.
    return {
        "debug": bool(DEBUG_VERIFIER),
        "verify_mode": VERIFY_MODE,
        "chain_id": CHAIN_ID,
        "proof_ttl_seconds": PROOF_TTL_SECONDS,
        "mintgarden_base": MINTGARDEN_BASE,
        "ipfs_gateway": IPFS_GATEWAY,
        "solslot_base": SOLSLOT_BASE,
        "require_redeemed_status": bool(REQUIRE_REDEEMED_STATUS),
        "property_check_delay_ms": PROPERTY_CHECK_DELAY_MS,
        "redemption_contract": REDEMPTION_CONTRACT_ADDR,
        "redemption_contract_present": bool(REDEMPTION_CONTRACT_ADDR),
        "attestor_key_present": bool(ATTESTOR_EVM_PRIVKEY),
        "attestor": ATTESTOR_EOA,
        "dotenv_loaded": bool(_DOTENV_LOADED),
        "dotenv_paths": _DOTENV_PATHS,
        "cors": {
            "allow_origins": CORS_ALLOW_ORIGINS,
            "allow_methods": CORS_ALLOW_METHODS,
            "allow_headers": CORS_ALLOW_HEADERS,
            "allow_credentials": bool(CORS_ALLOW_CREDENTIALS),
        },
    }


# robust issued_at parsing (UTC) without extra deps
def _parse_issued_at_to_utc_ts(iso_str: str) -> int:
    """
    Parse ISO8601 string like 2025-03-20T15:30:00Z (with/without fractional seconds)
    Return an integer unix timestamp in UTC.
    """
    from datetime import datetime, timezone

    s = iso_str.strip()
    try:
        if s.endswith("Z"):
            base = s[:-1]
            try:
                dt = datetime.fromisoformat(base)
            except ValueError:
                # strip fractional seconds if present
                if "." in base:
                    base = base.split(".")[0]
                dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp())
        else:
            # if includes offset, fromisoformat handles it
            try:
                dt = datetime.fromisoformat(s)
            except ValueError:
                base = s
                if base.endswith("Z"):
                    base = base[:-1]
                if "." in base:
                    base = base.split(".")[0]
                dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
                dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp())

            if dt.tzinfo is None:
                # Assume UTC if no tzinfo provided
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return int(dt.timestamp())
    except Exception:
        raise HTTPException(status_code=400, detail="issued_at is not a valid ISO8601 second-level string")


@app.post("/verify_nft_proof", response_model=VerifyResponse)
def verify_nft_proof(req: VerifyRequest):
    logger.debug(
        "verify_nft_proof: nfts=%d header_len=%d signer_pk_len=%d issued_at=%s",
        len(req.proof_payload.nfts),
        len(req.header or ""),
        len((req.signer_pubkey or "").replace("0x", "")),
        req.proof_payload.issued_at,
    )
    # Sanity checks on the envelope
    payload = req.proof_payload.model_dump()
    signer_in_payload = (req.proof_payload.signer.bls_public_key_hex or "").lower().replace("0x", "")
    signer_user_param = req.signer_pubkey.lower().replace("0x", "")
    if signer_in_payload and signer_in_payload != signer_user_param:
        raise HTTPException(
            status_code=400,
            detail="signer_pubkey mismatch: provided pubkey != proof.signer.bls_public_key_hex",
        )

    # Freshness TTL
    issued_ts = _parse_issued_at_to_utc_ts(req.proof_payload.issued_at)
    now_ts = int(time.time())
    if now_ts - issued_ts > PROOF_TTL_SECONDS:
        raise HTTPException(status_code=400, detail="proof is stale (issued_at exceeded TTL)")

    # BLS verification
    ok_bls, diag = verify_bls_signature(
        header=req.header,
        proof_payload=payload,
        signer_pubkey_hex=signer_user_param,
        signature_hex=req.signature_hex,
        verify_mode=VERIFY_MODE,
        debug=DEBUG_VERIFIER,
        canonical_override=req.proof_canonical,
    )
    if not ok_bls:
        if DEBUG_VERIFIER:
            logger.debug("verify_nft_proof: BLS failed diag=%s", diag)
            raise HTTPException(status_code=400, detail={"message": "BLS verification failed", "diag": diag})
        raise HTTPException(status_code=400, detail="BLS verification failed")

    # Ownership check – all NFTs must be currently owned by vault.p2_bech32
    if SKIP_OWNER_LOOKUP:
        return VerifyResponse(
            success=True,
            message="BLS verified (owner lookup skipped)",
            verified_bls=True,
            matched_owner_address=req.proof_payload.vault.p2_bech32,
            checked_nfts=len(req.proof_payload.nfts),
            mismatch_examples=None,
        )
    owner_required = req.proof_payload.vault.p2_bech32  # already normalized to lowercase
    mismatches: List[Dict[str, str]] = []
    checked = 0

    for item in req.proof_payload.nfts:
        nft_id = item.nft_id.strip().lower()
        owner_addr = resolve_owner_address(nft_id)
        if not owner_addr:
            raise HTTPException(
                status_code=502,
                detail=f"Owner lookup failed for {nft_id} (explorer unavailable or NFT not indexed)",
            )
        checked += 1
        if owner_addr != owner_required:
            mismatches.append({"nft_id": nft_id, "owner_found": owner_addr, "expected": owner_required})

    if mismatches:
        # Reject the entire proof per your policy
        logger.warning("verify_nft_proof: ownership mismatches count=%d examples=%s", len(mismatches), mismatches[:3])
        raise HTTPException(
            status_code=400,
            detail={"message": "vault ownership mismatch", "mismatches": mismatches[:5]},
        )

    return VerifyResponse(
        success=True,
        message="Proof and ownership verified",
        verified_bls=True,
        matched_owner_address=owner_required,
        checked_nfts=checked,
        mismatch_examples=None,
    )

@app.post("/attest_redemption", response_model=AttestClaimResponse)
def attest_redemption(req: AttestClaimRequest):
    logger.debug(
        "attest_redemption: nfts=%d header_len=%d signer_pk_len=%d issued_at=%s",
        len(req.proof_payload.nfts),
        len(req.header or ""),
        len((req.signer_pubkey or "").replace("0x", "")),
        req.proof_payload.issued_at,
    )
    # --- 1) Same BLS + TTL sanity as /verify_nft_proof ---
    payload = req.proof_payload.model_dump()
    signer_in_payload = (req.proof_payload.signer.bls_public_key_hex or "").lower().replace("0x", "")
    signer_user_param = req.signer_pubkey.lower().replace("0x", "")
    if signer_in_payload and signer_in_payload != signer_user_param:
        raise HTTPException(status_code=400, detail="signer_pubkey mismatch: provided pubkey != proof.signer.bls_public_key_hex")

    issued_ts = _parse_issued_at_to_utc_ts(req.proof_payload.issued_at)
    now_ts = int(time.time())
    if now_ts - issued_ts > PROOF_TTL_SECONDS:
        raise HTTPException(status_code=400, detail="proof is stale (issued_at exceeded TTL)")

    ok_bls, bls_diag = verify_bls_signature(
        header=req.header,
        proof_payload=payload,
        signer_pubkey_hex=signer_user_param,
        signature_hex=req.signature_hex,
        verify_mode=VERIFY_MODE,
        debug=DEBUG_VERIFIER,
        canonical_override=req.proof_canonical,
    )
    if not ok_bls and DEBUG_VERIFIER:
        logger.debug("attest_redemption: BLS failed diag=%s", bls_diag)
    if not ok_bls:
        raise HTTPException(status_code=400, detail="BLS verification failed")

    # --- 2) Ownership (MintGarden only) ---
    owner_required = req.proof_payload.vault.p2_bech32.lower()
    checked = 0
    for item in req.proof_payload.nfts:
        nft_id = item.nft_id.strip().lower()
        owner_addr = resolve_owner_address(nft_id)
        if not owner_addr:
            raise HTTPException(status_code=502, detail=f"Owner lookup failed for {nft_id} (explorer unavailable or NFT not indexed)")
        checked += 1
        if owner_addr != owner_required:
            logger.warning("attest_redemption: ownership mismatch nft_id=%s found=%s expected=%s", nft_id, owner_addr, owner_required)
            raise HTTPException(status_code=400, detail=f"vault ownership mismatch for {nft_id}: found {owner_addr}, expected {owner_required}")

    # --- 3) Canonical ids (compute hashes after filtering eligible) ---
    nft_ids_raw = [i.nft_id.strip().lower() for i in req.proof_payload.nfts]

    # --- 4) Per-NFT pricing via MintGarden metadata ---
    # --- Gate by property saleStatus via SolsLot (metadata or backend) ---
    # Determine eligible (REDEEMED) and ineligible NFTs
    eligible_ids: List[str] = []
    ineligible: List[Dict[str, Any]] = []

    if not nft_ids_raw:
        raise HTTPException(status_code=400, detail="no NFTs provided for redemption")

    unique_ids = sorted(set(nft_ids_raw))

    if REQUIRE_REDEEMED_STATUS:
        for idx, nft_id_check in enumerate(unique_ids):
            mi, pi = _get_property_ids_for_nft(nft_id_check)
            if not mi or not pi:
                meta_diag = _mintgarden_nft_metadata(nft_id_check) or {}
                st_addr, ct_addr, st_state, zp_addr = _extract_address_fields(meta_diag) if isinstance(meta_diag, dict) else (None, None, None, None)
                ineligible.append({
                    "nft_id": nft_id_check,
                    "reason": "unresolved_ids",
                    "address": {"street": st_addr, "city": ct_addr, "state": st_state, "zip": zp_addr},
                })
            else:
                sale_status = _get_property_sale_status(mi, pi)
                if sale_status is None:
                    ineligible.append({"nft_id": nft_id_check, "reason": "property_not_found", "marketId": mi, "propertyId": pi})
                elif str(sale_status).upper() == "REDEEMED":
                    eligible_ids.append(nft_id_check)
                else:
                    ineligible.append({"nft_id": nft_id_check, "reason": "not_redeemed", "marketId": mi, "propertyId": pi, "saleStatus": sale_status})

            # Optional pause between checks
            if PROPERTY_CHECK_DELAY_MS and idx + 1 < len(unique_ids):
                try:
                    time.sleep(max(0, int(PROPERTY_CHECK_DELAY_MS)) / 1000.0)
                except Exception:
                    pass

        # If none are eligible, block with 403 (nothing to attest)
        if not eligible_ids:
            raise HTTPException(status_code=403, detail="no NFTs are currently eligible for redemption (saleStatus=REDEEMED)")
    else:
        # If gating disabled, include all NFTs
        eligible_ids = unique_ids
        ineligible = []

    # Recompute canonical ids and nftSetHash from eligible NFTs only
    ids32 = [keccak(text=x) for x in eligible_ids]
    ids32_sorted = sorted(ids32)                      # bytes ascending
    nft_ids_32_hex = ["0x" + b.hex() for b in ids32_sorted]
    nft_set_hash = "0x" + keccak(text="\n".join(h[2:].lower() for h in nft_ids_32_hex)).hex()

    # --- 4) Per-NFT pricing via MintGarden metadata (eligible only) ---
    token_decimals = REWARD_TOKEN_DECIMALS
    per_units: List[int] = []
    for nft_id in eligible_ids:
        usd = _get_price_usd_from_mintgarden(nft_id)
        per_units.append(_usd_to_token_units(usd, REWARD_EXCHANGE_RATE, token_decimals))

    # sort amounts in the same order as ids32_sorted
    id_to_units = {("0x" + keccak(text=x).hex()): per_units[i] for i, x in enumerate(eligible_ids)}
    per_units_sorted = [ id_to_units[h] for h in nft_ids_32_hex ]

    total_reward = sum(per_units_sorted)
    pricing_hash = _pricing_hash(nft_ids_32_hex, per_units_sorted)

    # --- 5) Payout address anchored in the BLS-signed payload ---
    evm_addr_in_proof = (req.proof_payload.signer.evm_address or "").strip()
    if not evm_addr_in_proof:
        raise HTTPException(status_code=400, detail="proof.signer.evm_address missing")
    evm_addr_checksum = _checksum_evm(evm_addr_in_proof)
    if req.evm_address_override and _checksum_evm(req.evm_address_override) != evm_addr_checksum:
        raise HTTPException(status_code=400, detail="evm_address_override != signer.evm_address in proof")

    # --- 6) Build and sign EIP-712 claim ---
    pool_id_b32 = _ensure_bytes32(req.pool_id)
    bls_pub = (req.proof_payload.signer.bls_public_key_hex or "").replace("0x", "")
    if len(bls_pub) != 96:
        raise HTTPException(status_code=400, detail="expected 48-byte compressed BLS pubkey (96 hex chars)")

    claim_msg = {
        "poolId":      HexBytes(pool_id_b32),
        "evmAddress":  evm_addr_checksum,
        "blsPubkey":   HexBytes("0x" + bls_pub),
        "nftSetHash":  HexBytes(nft_set_hash),
        "pricingHash": HexBytes(pricing_hash),
        "nftCount":    len(ids32_sorted),
        "totalReward": total_reward,
        "issuedAt":    int(time.time()),
        "nonce":       HexBytes(_rand_bytes32_hex()),
    }
    verifying_contract = req.verifying_contract or REDEMPTION_CONTRACT_ADDR
    # Validate required config at request time
    if not verifying_contract or verifying_contract.lower() == "0x0000000000000000000000000000000000000000":
        logger.error(
            "misconfig: missing NftRedemption contract address; provide 'verifying_contract' or set REDEMPTION_CONTRACT. req.verifying_contract=%s env_addr_present=%s",
            req.verifying_contract,
            bool(REDEMPTION_CONTRACT_ADDR),
        )
        raise HTTPException(
            status_code=500,
            detail="Server misconfigured: missing NftRedemption contract address. Provide verifying_contract in the request or set REDEMPTION_CONTRACT in the environment.",
        )
    if not ATTESTOR_EVM_PRIVKEY:
        logger.error("misconfig: missing ATTESTOR_EVM_PRIVKEY; cannot sign EIP-712 claims")
        raise HTTPException(
            status_code=500,
            detail="Server misconfigured: missing ATTESTOR_EVM_PRIVKEY for EIP-712 signing.",
        )
    typed = _build_typed_data(verifying_contract, claim_msg)
    logger.debug("claim_build: poolId=%s nftSetHash=%s pricingHash=%s nftCount=%d totalReward=%d issuedAt=%d",
                 pool_id_b32, nft_set_hash, pricing_hash, len(ids32_sorted), total_reward, claim_msg["issuedAt"])
    signable = encode_structured_data(typed)
    acct = Account.from_key(ATTESTOR_EVM_PRIVKEY)
    signed = acct.sign_message(signable)
    # Self-verify the signature to aid debugging
    try:
        rec = Account.recover_message(signable, signature=signed.signature)
        if rec.lower() != acct.address.lower():
            logger.error("server self-check failed: recovered=%s expected=%s", rec, acct.address)
        else:
            logger.debug("server self-check ok: recovered=%s", rec)
    except Exception as e:
        logger.error("server self-check error: %s", type(e).__name__)
    # Convert bytes fields in claim_msg to 0x-hex strings for JSON response
    def _hx(v):
        try:
            h = v.hex()
            return h if str(h).startswith("0x") else "0x" + str(h)
        except Exception:
            return v
    out_claim = dict(claim_msg)
    for _k in ("poolId", "blsPubkey", "nftSetHash", "pricingHash", "nonce"):
        if _k in out_claim:
            out_claim[_k] = _hx(out_claim[_k])

    return AttestClaimResponse(
        success=True,
        message="Proof verified, claim attested",
        claim=out_claim,
        attestation=signed.signature.hex(),
        digest=signed.messageHash.hex(),
        domain=typed["domain"],
        nft_ids_32=nft_ids_32_hex,
        checked_nfts=len(ids32_sorted),
        owner_required=owner_required,
        pricing_hash=pricing_hash,
        total_reward=total_reward,
        attestor=acct.address,
        eligible_nft_ids=eligible_ids,
        ineligible_nfts=ineligible or None,
    )
