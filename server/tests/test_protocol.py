"""Protocol tests incl. cross-language vectors shared with the Go agent."""

import hashlib
import json
import os
import pathlib

import pytest

from eam_server import identity
from eam_server import protocol as p

VEC_DIR = pathlib.Path(__file__).resolve().parents[2] / "testdata" / "vectors"


def det(label: str) -> bytes:
    return hashlib.sha256((identity.TEST_SEED_CONTEXT + label).encode()).digest()


def det_identity(who: str) -> p.Identity:
    return p.Identity(det(f"{who} sign"), det(f"{who} box"))


def test_roundtrip_and_tamper():
    a, b = p.Identity.generate(), p.Identity.generate()
    for pt in (b'{"kind":"ping"}', b'{"x":"' + b"a" * 5000 + b'"}'):
        env = p.seal(a, b.pub, pt, t=p.T_MSG, src="server", dst="dev", seq=3)
        env2 = p.Envelope.parse(env.to_json())
        env2.verify(a.pub.sign_pub)
        assert env2.open(b, a.pub.box_pub) == pt
    env2.seq = 4
    with pytest.raises(p.ProtocolError):
        env2.verify(a.pub.sign_pub)


def test_device_id_length():
    assert len(p.device_id(os.urandom(32))) == 24


def test_topics_parse():
    t = p.Topics("ab" * 16)
    assert t.parse(t.enroll) == ("enroll", None)
    assert t.parse(t.up("dev1")) == ("up", "dev1")
    assert t.parse(t.lwt("dev1")) == ("lwt", "dev1")
    assert t.parse(t.down("dev1"))[0] == "unknown"


def _open_vectors(path: pathlib.Path):
    vf = json.loads(path.read_text())
    snd = p.Identity(p.b64d(vf["sender"]["sign_seed"]), p.b64d(vf["sender"]["box_priv"]))
    rcp = p.Identity(p.b64d(vf["recipient"]["sign_seed"]), p.b64d(vf["recipient"]["box_priv"]))
    assert p.device_id(snd.pub.sign_pub) == vf["sender_device_id"]
    link = p.link_key(rcp, snd.pub.box_pub)  # from the other side on purpose
    for tg in vf["tags"]:
        assert p.tag(link, tg["epoch"]) == tg["tag"]
    for case in vf["cases"]:
        env = p.Envelope.parse(json.dumps(case["envelope"]).encode())
        assert p.b64e(env.signing_input()) == case["signing_input_b64"], case["name"]
        env.verify(snd.pub.sign_pub)
        sender_box = env.ephemeral_pub() if env.t == p.T_ENROLL else snd.pub.box_pub
        assert env.open(rcp, sender_box).decode() == case["plaintext"], case["name"]
    return vf, snd, rcp


def test_open_go_vectors():
    path = VEC_DIR / "go_vectors.json"
    if not path.exists():
        pytest.skip("go vectors not generated")
    vf, snd, rcp = _open_vectors(path)
    # Uncompressed cases (<= 512 bytes) must be byte-identical when sealed by Python with the same inputs.
    for case in vf["cases"]:
        e = case["envelope"]
        if len(case["plaintext"]) > p.COMPRESS_ABOVE:
            continue
        mine = p.seal(snd, rcp.pub, case["plaintext"].encode(), t=e["t"], src=e["src"], dst=e["dst"], seq=e["seq"],
                      now=e["ts"], ttl=e["exp"] - e["ts"], nonce=det("nonce")[:24], ephemeral=det("ephemeral"))
        assert mine.c == e["c"] and mine.sig == e["sig"] and mine.bpk == e.get("bpk", ""), case["name"]


def test_padding_and_anonymous_enroll():
    a, b = p.Identity.generate(), p.Identity.generate()
    sizes = {len(p.seal(a, b.pub, pt, t=p.T_MSG, src="s", dst="d", seq=1).c)
             for pt in (b'{"kind":"heartbeat"}', b'{"kind":"cmd","body":{"action":"wipe.crypto"}}', b"x" * 900)}
    assert len(sizes) == 1
    env = p.seal(a, b.pub, b"{}", t=p.T_ENROLL, src="", dst="server", seq=1).to_json()
    assert p.b64e(a.pub.sign_pub).encode() not in env and p.b64e(a.pub.box_pub).encode() not in env
    with pytest.raises(p.ProtocolError):
        p.unframe(b"\x00ab\x00\x00")


def test_write_py_vectors():
    """Regenerate testdata/vectors/py_vectors.json (UPDATE_VECTORS=1); the Go tests open it."""
    if os.environ.get("UPDATE_VECTORS") != "1":
        pytest.skip("set UPDATE_VECTORS=1 to regenerate")
    snd, rcp = det_identity("sender"), det_identity("recipient")
    link = p.link_key(snd, rcp.pub.box_pub)
    now = 1763550000
    tag = p.tag(link, p.epoch(now))
    nonce = det("nonce")[:24]
    cases = []
    specs = [
        ("server_cmd_small", '{"kind":"cmd","id":"00000000-0000-0000-0000-000000000003","body":{"action":"ping"}}',
         dict(t=p.T_MSG, src="server", dst=tag, seq=9, now=now, ttl=3600)),
        ("compressed", '{"kind":"policy","body":{"pad":"' + "x" * 3000 + '"}}',
         dict(t=p.T_MSG, src=tag, dst="server", seq=10, now=now, ttl=600)),
        ("enroll", '{"kind":"enroll.request","body":{}}',
         dict(t=p.T_ENROLL, src="", dst="server", seq=1, now=now, ttl=600, ephemeral=det("ephemeral"))),
    ]
    for name, pt, kw in specs:
        env = p.seal(snd, rcp.pub, pt.encode(), nonce=nonce, **kw)
        cases.append({"name": name, "envelope": json.loads(env.to_json()), "plaintext": pt,
                      "signing_input_b64": p.b64e(env.signing_input())})
    out = {"sender": {"sign_seed": p.b64e(snd.sign_seed), "box_priv": p.b64e(snd.box_priv)},
           "recipient": {"sign_seed": p.b64e(rcp.sign_seed), "box_priv": p.b64e(rcp.box_priv)},
           "sender_device_id": p.device_id(snd.pub.sign_pub),
           "tags": [{"epoch": p.epoch(now), "tag": tag}, {"epoch": p.epoch(now) + 1, "tag": p.tag(link, p.epoch(now) + 1)}],
           "cases": cases}
    VEC_DIR.mkdir(parents=True, exist_ok=True)
    (VEC_DIR / "py_vectors.json").write_text(json.dumps(out, indent=2) + "\n")
    _open_vectors(VEC_DIR / "py_vectors.json")
