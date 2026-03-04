import pytest
from pathlib import Path

from src.rmap.identity_manager import IdentityManager
import src.rmap.rmap as rmap_mod  # 用来 monkeypatch nonce 生成（可选）


KEYS = Path("/app/tatou_keys")
SERVER_PUB = KEYS / "server_pub.asc"


def _im_for_client() -> IdentityManager:
    # client 侧：只需要 server 公钥就能 encrypt_for_server
    return IdentityManager(KEYS, SERVER_PUB)


def _pack_for_server(obj: dict) -> str:
    """
    Produce a real payload that the server can decrypt:
    base64(ASCII-armored PGP MESSAGE)
    """
    return _im_for_client().encrypt_for_server(obj)


def test_initiate_missing_identity(client):
    # 缺 identity（或为空）应返回 400/422
    msg1 = _pack_for_server({"nonceClient": "1" * 20})
    r = client.post("/api/rmap-initiate", json={"payload": msg1})
    assert r.status_code in (400, 422)


def test_respond_missing_payload(client):
    #json is empty
    r = client.post("/api/rmap-get-link", json={})
    assert r.status_code in (400, 422)


def test_respond_wrong_server_nonce(client, monkeypatch):
    """
    目标：Step1 先成功建立 session，
    然后 Step2 发一个!!!!错误!!!!的 nonceServer，应被拒绝。

    注意：我们这里不解密服务器返回的 payload（因为没有 client private key），
    而是通过 monkeypatch 把 server 生成的 nonceServer 固定成可预测值，
    这样我们就知道“正确的 Ns 是什么”，从而构造一个“错误的 Ns”。
    """

    # 让 server 生成一个固定 nonceServer，避免随机导致我们无法知道 Ns
    FIXED_NS = 12345678901234567890
    monkeypatch.setattr(rmap_mod.secrets, "randbits", lambda n: FIXED_NS)

    # Step 1：发合法 msg1（注意 identity 名字：Group_08）
    msg1 = _pack_for_server({"identity": "Group_08", "nonceClient": "1" * 20})
    r1 = client.post("/api/rmap-initiate", json={"payload": msg1})
    assert r1.status_code == 200, r1.data

    # Step 2：发“错误的” nonceServer（与 FIXED_NS 不同）
    bad_msg2 = _pack_for_server({"nonceServer": 99999999999999999999})
    r2 = client.post("/api/rmap-get-link", json={"payload": bad_msg2})

    # server 必须拒绝（具体码看实现，通常 400/401/403）
    assert r2.status_code in (400, 401, 403), r2.data
