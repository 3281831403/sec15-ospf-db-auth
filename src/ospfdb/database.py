"""OSPF database exchange: hello, lsa intake, sequence rules and checksums."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid ospf database"
STAGES = ("hello", "exchange", "database", "checksum", "verdict")
AUTH_TYPES = ("none", "md5")
LSA_TYPES = ("router", "network", "summary", "external")
MAX_LSAS = 12
MIN_MTU = 576
MAX_MTU = 9000
MAX_AGE = 3600
RESERVED_SEQ = 0x80000000
MAX_SEQ = 0xFFFFFFFF
HEX = "0123456789abcdef"
ZERO = "0.0.0.0"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _integer(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(ERROR)
    return value


def _ipv4(value):
    text = _text(value, 15)
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not part or len(part) > 3 or any(char not in "0123456789" for char in part):
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        number = int(part)
        if not 0 <= number <= 255:
            raise ValueError(ERROR)
    return text


def _auth(value):
    if not isinstance(value, dict) or set(value) != {"type", "key_id", "key"}:
        raise ValueError(ERROR)
    kind = _text(value["type"], 8)
    if kind not in AUTH_TYPES:
        raise ValueError(ERROR)
    key_id = _integer(value["key_id"])
    key = value["key"]
    if kind == "none":
        # 无认证：密钥号必须为 0 且密钥必须为空串，两种组合不得串用。
        if key_id != 0 or key != "":
            raise ValueError(ERROR)
    else:
        # 消息鉴别：密钥号 1..255，密钥恰为 32 位小写十六进制。
        if not 1 <= key_id <= 255:
            raise ValueError(ERROR)
        if not isinstance(key, str) or len(key) != 32:
            raise ValueError(ERROR)
        if any(char not in HEX for char in key):
            raise ValueError(ERROR)
    return {"type": kind, "key_id": key_id, "key": key}


def _body(value):
    text = _text(value, 64)
    if len(text) % 2 or not 2 <= len(text) <= 64:
        raise ValueError(ERROR)
    if any(char not in HEX for char in text):
        raise ValueError(ERROR)
    return text


def canonical_database(raw):
    """Serialize a database submission into compact canonical bytes."""
    return json.dumps(raw, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode(
        "ascii"
    )


def database_digest(raw):
    """Return the lowercase digest of the canonical submission."""
    return hashlib.sha256(canonical_database(raw)).hexdigest()


def fletcher16(text):
    """Return the four hex digit fletcher checksum of a canonical lsa string."""
    first = 0
    second = 0
    for byte in text.encode("ascii"):
        first = (first + byte) % 255
        second = (second + first) % 255
    return "%04x" % ((second << 8) | first)


def lsa_checksum(record):
    """Recompute the checksum over the immutable lsa fields."""
    covered = "%s|%s|%s|%s" % (
        record["type"], record["id"], record["adv_router"], record["body"]
    )
    return fletcher16(covered)


def ospf_profile(auth_type="md5"):
    """Report the vocabulary, the limits and the stage list."""
    if auth_type not in AUTH_TYPES:
        raise ValueError(ERROR)
    return {
        "auth_type": auth_type,
        "auth_types": list(AUTH_TYPES),
        "lsa_types": list(LSA_TYPES),
        "stages": list(STAGES),
        "max_lsas": MAX_LSAS,
        "min_mtu": MIN_MTU,
        "max_mtu": MAX_MTU,
        "max_age": MAX_AGE,
        "reserved_seq": RESERVED_SEQ,
        "max_seq": MAX_SEQ,
    }


def parse_hello(raw):
    """Check the area, the authentication material and the router identity."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"area", "auth", "router_id", "mtu", "lsas"}:
        raise ValueError(ERROR)
    area = _ipv4(raw["area"])
    auth = _auth(raw["auth"])
    router_id = _ipv4(raw["router_id"])
    if router_id in (ZERO, "255.255.255.255"):
        raise ValueError(ERROR)
    mtu = _integer(raw["mtu"])
    if not MIN_MTU <= mtu <= MAX_MTU:
        raise ValueError(ERROR)
    if not isinstance(raw["lsas"], list):
        raise ValueError(ERROR)
    return {
        "state": "hello",
        "stage": "hello",
        "stages": list(STAGES[:1]),
        "source": raw,
        "area": area,
        "auth": auth,
        "router_id": router_id,
        "mtu": mtu,
        "records": [],
    }


def check_exchange(state):
    """Validate every lsa shape and the overall database size."""
    if state.get("state") != "hello":
        return state
    lsas = state["source"]["lsas"]
    if not 1 <= len(lsas) <= MAX_LSAS:
        raise ValueError(ERROR)
    records = []
    for item in lsas:
        if not isinstance(item, dict) or set(item) != {
            "type", "id", "adv_router", "seq", "age", "checksum", "body"
        }:
            raise ValueError(ERROR)
        kind = _text(item["type"], 8)
        if kind not in LSA_TYPES:
            raise ValueError(ERROR)
        ident = _ipv4(item["id"])
        adv_router = _ipv4(item["adv_router"])
        if adv_router == ZERO:
            raise ValueError(ERROR)
        seq = _integer(item["seq"])
        if not 0 <= seq <= MAX_SEQ:
            raise ValueError(ERROR)
        age = _integer(item["age"])
        if not 0 <= age <= MAX_AGE:
            raise ValueError(ERROR)
        checksum = _text(item["checksum"], 4)
        if len(checksum) != 4 or any(char not in HEX for char in checksum):
            raise ValueError(ERROR)
        records.append(
            {
                "type": kind,
                "id": ident,
                "adv_router": adv_router,
                "seq": seq,
                "age": age,
                "checksum": checksum,
                "body": _body(item["body"]),
            }
        )
    out = dict(state)
    out["records"] = records
    out["state"] = "exchanged"
    out["stage"] = "exchange"
    out["stages"] = list(STAGES[:2])
    return out


def check_database(state):
    """Apply sequence, age and uniqueness rules to the exchanged records."""
    if state.get("state") != "exchanged":
        return state
    seen = set()
    for record in state["records"]:
        if record["seq"] == RESERVED_SEQ:
            raise ValueError(ERROR)
        key = (record["type"], record["id"], record["adv_router"])
        if key in seen:
            raise ValueError(ERROR)
        seen.add(key)
    out = dict(state)
    out["state"] = "database"
    out["stage"] = "database"
    out["stages"] = list(STAGES[:3])
    return out


def check_checksums(state):
    """Recompute every lsa checksum before the database is installed."""
    if state.get("state") != "database":
        return state
    for record in state["records"]:
        expected = lsa_checksum(record)
        if record["checksum"] != expected:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "checked"
    out["stage"] = "checksum"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: index + 1]),
        "area": "",
        "router_id": "",
        "installed": 0,
        "maxage": 0,
        "database": [],
        "digest": "",
    }


def run_ospf(raw):
    """Walk hello, exchange, database, checksum and verdict with rollback."""
    if not isinstance(raw, dict):
        return _reject("hello", "malformed_hello")
    try:
        hello = parse_hello(raw)
    except ValueError:
        return _reject("hello", "malformed_hello")
    try:
        exchanged = check_exchange(hello)
    except ValueError:
        return _reject("exchange", "exchange_refused")
    try:
        database = check_database(exchanged)
    except ValueError:
        return _reject("database", "database_refused")
    try:
        checked = check_checksums(database)
    except ValueError:
        return _reject("checksum", "checksum_refused")
    installed = sum(1 for record in checked["records"] if record["age"] < MAX_AGE)
    maxage = sum(1 for record in checked["records"] if record["age"] == MAX_AGE)
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "area": checked["area"],
        "router_id": checked["router_id"],
        "installed": installed,
        "maxage": maxage,
        "database": [
            {
                "type": record["type"],
                "id": record["id"],
                "adv_router": record["adv_router"],
                "seq": record["seq"],
                "age": record["age"],
                "checksum": record["checksum"],
            }
            for record in checked["records"]
        ],
        "digest": database_digest(raw),
    }