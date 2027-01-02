import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient

from reference.envelope import RAW, seal
from relay.app import create_app
from relay.config import Config

TOKEN = "a" * 64


def sealed():
    return seal(X25519PrivateKey.generate().public_key().public_bytes(*RAW), {"t": "Print finished"})


class FakeApns:
    def __init__(self, result=("sent", 200)):
        self.result, self.calls = result, []

    async def send(self, token, sealed, **kw):
        self.calls.append((token, sealed, kw))
        return self.result


def make(cfg=None, apns=None, fcm=None):
    cfg = cfg or Config(apns_topics=["us.artisanprints.hub"])
    return TestClient(create_app(cfg, apns=apns, fcm=fcm))


def test_status_says_what_it_keeps():
    s = make().get("/status").json()
    assert s["delivery_log"] is False
    assert s["stores"].startswith("nothing")
    assert s["source"].startswith("https://")


def test_sends_sealed_bytes_unchanged():
    a = FakeApns()
    env = sealed()
    r = make(apns=a).post("/v1/send", json={"platform": "apns", "token": TOKEN, "sealed": env, "urgent": True})
    assert r.status_code == 200
    assert a.calls[0][1] == env and a.calls[0][2]["urgent"] is True


def test_gone_device_answers_410():
    body = {"platform": "apns", "token": TOKEN, "sealed": sealed()}
    r = make(apns=FakeApns(("gone", 410))).post("/v1/send", json=body)
    assert r.status_code == 410 and r.json()["gone"] is True


def test_rejects_plain_text():
    plain = base64.urlsafe_b64encode(json.dumps({"t": "hello"}).encode()).decode()
    r = make(apns=FakeApns()).post("/v1/send", json={"platform": "apns", "token": TOKEN, "sealed": plain})
    assert r.status_code == 422


def test_no_key_for_platform():
    r = make().post("/v1/send", json={"platform": "fcm", "token": "x" * 40, "sealed": sealed()})
    assert r.status_code == 503


def test_access_key():
    cfg = Config(apns_topics=["t"], access_keys=["k1"])
    c = make(cfg, apns=FakeApns())
    body = {"platform": "apns", "token": TOKEN, "sealed": sealed()}
    assert c.post("/v1/send", json=body).status_code == 401
    assert c.post("/v1/send", json=body, headers={"authorization": "Bearer k1"}).status_code == 200


def test_rate_limit_per_device():
    cfg = Config(apns_topics=["t"], per_device_per_minute=2)
    c = make(cfg, apns=FakeApns())
    body = {"platform": "apns", "token": TOKEN, "sealed": sealed()}
    assert [c.post("/v1/send", json=body).status_code for _ in range(3)] == [200, 200, 429]


@pytest.mark.parametrize("on", [False, True])
def test_delivery_log_only_when_on(on, capsys):
    cfg = Config(apns_topics=["t"], delivery_log=on)
    env = sealed()
    make(cfg, apns=FakeApns()).post("/v1/send", json={"platform": "apns", "token": TOKEN, "sealed": env})
    out = capsys.readouterr().out
    if not on:
        assert out == ""
    else:
        line = json.loads(out.strip())
        assert set(line) == {"t", "platform", "device", "bytes", "result", "ms"}
        assert TOKEN not in out and env not in out


@pytest.fixture
def apple(tmp_path):
    """The relay with a key of its own and an Apple that answers what the test wants; the requests it got."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from relay.apns import Apns

    key = tmp_path / "k.p8"
    key.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    cfg = Config(apns_key_file=str(key), apns_key_id="KEY", apns_team_id="TEAM", apns_topics=["us.artisanprints.hub"])
    got, answer = [], {"now": httpx.Response(200)}

    def handler(req: httpx.Request):
        got.append({"url": str(req.url), "headers": req.headers, "body": json.loads(req.content)})
        return answer["now"]

    a = Apns(cfg, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    return create_app(cfg, apns=a), got, answer


def test_apns_request_shape(apple):
    app, got, _ = apple
    env = sealed()
    body = {"platform": "apns", "token": TOKEN, "sealed": env, "collapse": "abc"}
    assert TestClient(app).post("/v1/send", json=body).status_code == 200
    seen = got[-1]
    assert seen["url"] == f"https://api.push.apple.com/3/device/{TOKEN}"
    assert seen["headers"]["apns-topic"] == "us.artisanprints.hub"
    assert seen["headers"]["apns-collapse-id"] == "abc"
    assert seen["body"]["e"] == env
    assert seen["body"]["aps"]["mutable-content"] == 1
    assert "Print finished" not in json.dumps(seen["body"])


def test_a_live_status_stays_sealed(apple):
    app, got, _ = apple
    env = sealed()
    body = {"platform": "apns", "token": "b" * 160, "sealed": env, "urgent": True}
    c = TestClient(app)
    for live in ({"event": "start"}, {"event": "update", "stale_at": 99}, {"event": "end", "dismiss_at": 5}):
        assert c.post("/v1/send", json={**body, "live": live}).status_code == 200
    start, update, end = (g["body"]["aps"] for g in got)
    assert {g["headers"]["apns-topic"] for g in got} == {"us.artisanprints.hub.push-type.liveactivity"}
    assert {g["headers"]["apns-push-type"] for g in got} == {"liveactivity"}
    assert all(a["content-state"] == {"e": env} for a in (start, update, end))
    assert (
        start["attributes-type"] == "PrintsAttributes"
        and start["attributes"] == {}
        and start["alert"]["title"] == "OpenPrintHQ"
    )
    assert update["stale-date"] == 99 and "alert" not in update
    assert end["dismissal-date"] == 5


def test_an_alert_for_a_car_says_nothing_to_apple(apple):
    app, got, _ = apple
    env = sealed()
    c = TestClient(app)
    assert "car" in c.get("/status").json()["features"]
    body = {"platform": "apns", "token": "b" * 160, "sealed": env, "urgent": True}
    for live in (
        {"event": "update", "alert": True, "sound": "0123456789abcdef.caf"},
        {"event": "start", "alert": True},
        {"event": "update"},
    ):
        assert c.post("/v1/send", json={**body, "live": live}).status_code == 200
    said, first, plain = (g["body"]["aps"] for g in got[-3:])
    line = {"title": "OpenPrintHQ", "body": "News from your printers"}
    assert said["alert"] == {**line, "sound": "0123456789abcdef.caf"} and said["content-state"] == {"e": env}
    assert first["alert"] == {**line, "sound": "default"} and first["attributes-type"] == "PrintsAttributes"
    assert "alert" not in plain
    for sound in ("H2D finished.caf", "../x.caf", "0123456789abcdef", "0123456789abcdef.caf\n"):
        r = c.post("/v1/send", json={**body, "live": {"event": "update", "alert": True, "sound": sound}})
        assert r.status_code == 422, sound


def test_a_badge_is_a_number_and_nothing_else(apple):
    app, got, _ = apple
    c = TestClient(app)
    assert c.post("/v1/send", json={"platform": "apns", "token": TOKEN, "badge": 0}).status_code == 200
    assert got[-1]["body"] == {"aps": {"badge": 0}}
    for wrong in ({"badge": 2, "sealed": sealed()}, {"badge": -1}, {}, {"live": {"event": "start"}}):
        assert c.post("/v1/send", json={"platform": "apns", "token": TOKEN, **wrong}).status_code == 422
    assert c.post("/v1/send", json={"platform": "fcm", "token": "x" * 40, "badge": 1}).status_code == 422


def test_status_says_when_apple_refuses_the_key(apple):
    app, got, answer = apple
    answer["now"] = httpx.Response(400, json={"reason": "BadDeviceToken"})
    with TestClient(app) as c:
        assert c.get("/status").json()["apns"] is True
    assert got[-1]["url"].endswith("/" + "0" * 64)
    answer["now"] = httpx.Response(403, json={"reason": "InvalidProviderToken"})
    with TestClient(app) as c:
        assert c.get("/status").json()["apns"] is False


def test_fcm_unregistered_is_gone(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from relay.fcm import Fcm

    pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        .decode()
    )
    sa = tmp_path / "sa.json"
    sa.write_text(
        json.dumps(
            {
                "client_email": "x@y.iam.gserviceaccount.com",
                "private_key": pem,
                "private_key_id": "k",
                "project_id": "proj",
            }
        )
    )

    def handler(req: httpx.Request):
        if req.url.host == "oauth2.googleapis.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        assert req.url.path == "/v1/projects/proj/messages:send"
        body = json.loads(req.content)
        assert body["message"]["data"]["v"] == "1" and "notification" not in body["message"]
        return httpx.Response(404, json={"error": {"status": "NOT_FOUND", "details": [{"errorCode": "UNREGISTERED"}]}})

    cfg = Config(fcm_service_account_file=str(sa))
    f = Fcm(cfg, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    r = make(cfg, fcm=f).post("/v1/send", json={"platform": "fcm", "token": "t" * 40, "sealed": sealed()})
    assert r.status_code == 410
