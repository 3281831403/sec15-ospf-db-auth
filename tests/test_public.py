"""Public smoke tests for the OSPF database authentication pipeline."""

from __future__ import annotations

import hashlib

import pytest

from ospfdb import (
    STAGES,
    canonical_database,
    check_checksums,
    check_database,
    check_exchange,
    database_digest,
    lsa_checksum,
    ospf_profile,
    parse_hello,
    run_ospf,
)

KEY = "aa" * 16


def fletcher16(text):
    first = 0
    second = 0
    for byte in text.encode("ascii"):
        first = (first + byte) % 255
        second = (second + first) % 255
    return "%04x" % ((second << 8) | first)


def lsa(kind="router", ident="1.1.1.0", adv="1.1.1.1", seq=0x80000001, age=10,
        body="0102", checksum=None):
    if checksum is None:
        checksum = fletcher16("%s|%s|%s|%s" % (kind, ident, adv, body))
    return {"type": kind, "id": ident, "adv_router": adv, "seq": seq, "age": age,
            "checksum": checksum, "body": body}


def db(area="0.0.0.0", auth=None, router_id="1.1.1.1", mtu=1500, lsas=None):
    return {
        "area": area,
        "auth": {"type": "md5", "key_id": 1, "key": KEY} if auth is None else dict(auth),
        "router_id": router_id,
        "mtu": mtu,
        "lsas": [lsa()] if lsas is None else list(lsas),
    }


def exchanged(raw, up_to="exchange"):
    state = parse_hello(raw)
    state = check_exchange(state)
    if up_to == "database":
        state = check_database(state)
    return state


def test_profile_limits_and_auth_vocabulary():
    front = ospf_profile()
    assert front["auth_types"] == ["none", "md5"]
    assert front["max_lsas"] == 12 and front["max_age"] == 3600
    assert front["min_mtu"] == 576 and front["max_mtu"] == 9000
    assert front["reserved_seq"] == 0x80000000
    assert front["max_seq"] == 0xFFFFFFFF
    assert front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        ospf_profile("sha")


def test_hello_area_auth_and_router_id():
    assert parse_hello(db(area="255.255.255.0"))["area"] == "255.255.255.0"
    assert parse_hello(db(auth={"type": "none", "key_id": 0, "key": ""}))["auth"]["type"] == "none"
    for bad in (
        db(area="0.0.0.256"),
        db(area="0.0.00.0"),
        db(area="0.0.0"),
        db(router_id="0.0.0.0"),
        db(router_id="255.255.255.255"),
        db(mtu=575),
        db(mtu=9001),
        dict(db(), extra=1),
        db(auth={"type": "md5", "key_id": 1, "key": "aa" * 15}),
        db(auth={"type": "md5", "key_id": 1, "key": "AA" * 16}),
        db(auth={"type": "md5", "key_id": 0, "key": KEY}),
        db(auth={"type": "none", "key_id": 1, "key": ""}),
        db(auth={"type": "none", "key_id": 0, "key": "aa"}),
    ):
        with pytest.raises(ValueError):
            parse_hello(bad)


def test_database_sequence_uniqueness_and_age():
    reserved = db(lsas=[lsa(seq=0x80000000)])
    with pytest.raises(ValueError):
        check_database(check_exchange(parse_hello(reserved)))
    assert check_database(check_exchange(parse_hello(db(lsas=[lsa(seq=0x80000001)]))))
    two_adv = db(lsas=[lsa(adv="1.1.1.1"), lsa(adv="2.2.2.2")])
    assert len(check_database(check_exchange(parse_hello(two_adv)))["records"]) == 2
    duplicate = db(lsas=[lsa(), lsa()])
    with pytest.raises(ValueError):
        check_database(check_exchange(parse_hello(duplicate)))
    maxage = check_database(check_exchange(parse_hello(db(lsas=[lsa(age=3600)]))))
    assert maxage["records"][0]["age"] == 3600
    with pytest.raises(ValueError):
        check_exchange(parse_hello(db(lsas=[lsa(age=3601)])))
    with pytest.raises(ValueError):
        check_exchange(parse_hello(db(lsas=[lsa(body="010")])))


def test_checksum_is_recomputed_and_database_is_bounded():
    good = lsa()
    assert lsa_checksum(good) == good["checksum"]
    checked = check_checksums(check_database(check_exchange(parse_hello(db()))))
    assert checked["stage"] == "checksum"
    tampered = lsa(body="0103")
    tampered["checksum"] = good["checksum"]
    with pytest.raises(ValueError):
        check_checksums(check_database(check_exchange(parse_hello(db(lsas=[tampered])))))
    many = db(lsas=[lsa(ident="1.1.1.%d" % index, adv="1.1.1.1", seq=0x80000010 + index)
                    for index in range(13)])
    with pytest.raises(ValueError):
        check_exchange(parse_hello(many))
    twelve = db(lsas=[lsa(ident="1.1.1.%d" % index, adv="1.1.1.1", seq=0x80000010 + index)
                      for index in range(12)])
    assert len(check_exchange(parse_hello(twelve))["records"]) == 12


def test_publish_install_counts_and_digest():
    raw = db(lsas=[lsa(age=10), lsa(ident="10.0.0.0", kind="network", adv="2.2.2.2",
                              age=3500)])
    out = run_ospf(raw)
    assert out["state"] == "published" and out["stages"] == list(STAGES)
    assert out["installed"] == 2 and out["maxage"] == 0
    assert out["area"] == "0.0.0.0" and out["router_id"] == "1.1.1.1"
    assert out["digest"] == database_digest(raw)
    assert canonical_database({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'
    assert run_ospf(raw) == run_ospf(raw)
    stale = run_ospf(db(lsas=[lsa(age=3600)]))
    assert stale["maxage"] == 1 and stale["installed"] == 0