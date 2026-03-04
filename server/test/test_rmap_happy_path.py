from pathlib import Path
import json
import base64

from pgpy import PGPKey, PGPMessage
from src.rmap.identity_manager import IdentityManager


KEYS = Path("/app/tatou_keys")
SERVER_PUB = KEYS / "server_pub.asc"

# 你用于解密 server->client payload 的 client 私钥（如路径不同就改这里）
CLIENT_PRIV = KEYS / "client_priv" / "Group_07_Private_Key.asc"
CLIENT_PASSPHRASE = None


def _decrypt_for_client(payload_b64: str) -> dict:
    """
    payload_b64 is base64(ASCII-armored PGP MESSAGE)
    Decrypt with client private key to recover JSON.
    """
    priv, _ = PGPKey.from_file(str(CLIENT_PRIV))
    if CLIENT_PASSPHRASE:
        priv.unlock(CLIENT_PASSPHRASE)

    armored = base64.b64decode(payload_b64.encode()).decode()
    msg = PGPMessage.from_blob(armored)
    plain = priv.decrypt(msg).message
    return json.loads(plain)


def test_full_handshake(client):
    # Client-side helper: only needs server public key to encrypt to server
    im = IdentityManager(KEYS, SERVER_PUB)

    # Step 1: initiate
    nonce_c = 11111111111111111111
    msg1_payload = im.encrypt_for_server({"identity": "Group_07", "nonceClient": nonce_c})
    r1 = client.post("/api/rmap-initiate", json={"payload": msg1_payload})
    assert r1.status_code == 200, r1.data

    data1 = r1.get_json()
    assert "payload" in data1

    # Decrypt server response (needs client private key)
    plain1 = _decrypt_for_client(data1["payload"])
    assert plain1["nonceClient"] == nonce_c
    assert "nonceServer" in plain1
    ns = plain1["nonceServer"]

    # Step 2: get link
    msg2_payload = im.encrypt_for_server({"nonceServer": ns})
    r2 = client.post("/api/rmap-get-link", json={"payload": msg2_payload})
    assert r2.status_code == 200, r2.data

    data2 = r2.get_json()
    assert "result" in data2
    token = data2["result"]
    assert isinstance(token, str) and len(token) > 0

    # Step 3: download
    r3 = client.get(f"/api/get-version/{token}")
    assert r3.status_code == 200
    assert r3.headers.get("Content-Type", "").startswith("application/pdf")

