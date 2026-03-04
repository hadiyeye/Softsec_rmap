from rmap.identity_manager import IdentityManager
from rmap.rmap import RMAP
from rmap_routes import _SESS, _save_session, _pop_session_by_ns
from pathlib import Path

KEYROOT = Path("/app/tatou_keys")

def setup():
    im = IdentityManager(
        client_keys_dir = KEYROOT / "client_keys",
        server_public_key_path = KEYROOT / "server_pub.asc",
        server_private_key_path = KEYROOT / "server_priv.asc",
    )
    return im, RMAP(im)


def test_multiple_sessions_same_identity():
    im, rmap = setup()

    # first handshake
    msg1a = {"payload": im.encrypt_for_server({
        "nonceClient": 111,
        "identity": "Group_07"
    })}
    resp1a = rmap.handle_message1(msg1a)

    Ns1 = resp1a["nonceServer"]
    Nc1 = resp1a["nonceClient"]
    identity = resp1a["identity"]

    _save_session(identity, Nc1, Ns1)

    # second handshake (same identity)
    msg1b = {"payload": im.encrypt_for_server({
        "nonceClient": 222,
        "identity": "Group_07"
    })}
    resp1b = rmap.handle_message1(msg1b)

    Ns2 = resp1b["nonceServer"]
    Nc2 = resp1b["nonceClient"]

    _save_session(identity, Nc2, Ns2)

    assert Ns1 != Ns2

    # message2 session1
    msg2a = {"payload": im.encrypt_for_server({
        "nonceServer": Ns1
    })}

    parsed = rmap.handle_message2(msg2a)
    sess1 = _pop_session_by_ns(parsed["nonceServer"])

    # message2 session2
    msg2b = {"payload": im.encrypt_for_server({
        "nonceServer": Ns2
    })}

    parsed = rmap.handle_message2(msg2b)
    sess2 = _pop_session_by_ns(parsed["nonceServer"])

    assert sess1 is not None
    assert sess2 is not None
