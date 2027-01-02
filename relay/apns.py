"""Apple Push Notification service, with a token signing key (no certificates)."""

import contextlib
import time

import httpx
import jwt

from .config import Config

HOSTS = {"production": "https://api.push.apple.com", "sandbox": "https://api.sandbox.push.apple.com"}
# Apple answers these when the device token is no longer valid; the hub should forget that device.
GONE_REASONS = {"BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic", "ExpiredToken"}
# Apple answers these when it does not take the relay's own key.
KEY_REASONS = {"InvalidProviderToken", "MissingProviderToken", "BadCertificate", "Forbidden"}
LIVE_TOPIC = ".push-type.liveactivity"
# What Apple and the phone's lock screen see before the app decrypts an alert: a fixed line, nothing about it. The app's
# notification service extension replaces it with the decrypted title and text.
ALERT = {
    "alert": {"title": "OpenPrintHQ", "body": "New update from your hub"},
    "mutable-content": 1,
    "sound": "default",
}


class Apns:
    def __init__(self, cfg: Config, client: httpx.AsyncClient | None = None):
        self.cfg = cfg
        self._client = client
        self._key: str | None = None
        self._jwt: tuple[str, float] | None = None
        self.refused = False  # Apple's last answer was that it does not take this key

    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(http2=True, timeout=15)
        return self._client

    def _token(self) -> str:
        # Apple accepts a provider token for up to an hour and refuses one refreshed more than every 20 minutes.
        if self._jwt and time.time() - self._jwt[1] < 40 * 60:
            return self._jwt[0]
        if self._key is None:
            with open(self.cfg.apns_key_file) as f:
                self._key = f.read()
        now = time.time()
        tok = jwt.encode(
            {"iss": self.cfg.apns_team_id, "iat": int(now)},
            self._key,
            algorithm="ES256",
            headers={"kid": self.cfg.apns_key_id},
        )
        self._jwt = (tok, now)
        return tok

    async def send(
        self,
        token: str,
        sealed: str | None,
        *,
        topic: str | None,
        env: str,
        urgent: bool,
        collapse: str | None,
        live: dict | None = None,
        badge: int | None = None,
    ) -> tuple[str, int]:
        """Answers (result, status): result is sent, gone or failed:<reason>."""
        topic = topic if topic in self.cfg.apns_topics else self.cfg.apns_topics[0]
        kind = "alert"
        if live:
            topic, kind = topic + LIVE_TOPIC, "liveactivity"
            body = {"aps": live_status(sealed, live)}
        elif badge is not None:
            body = {"aps": {"badge": badge}}
        else:
            body = {"aps": ALERT, "e": sealed}
        headers = {
            "apns-topic": topic,
            "apns-push-type": kind,
            "apns-priority": "10" if urgent else "5",
            "apns-expiration": str(int(time.time()) + 86400),
        }
        if collapse:
            headers["apns-collapse-id"] = collapse[:64]
        status, reason = await self._post(token, env, body, headers)
        if status == 200:
            return "sent", 200
        if status == 410 or reason in GONE_REASONS:
            return "gone", 410
        return f"failed:{reason or status}", 502

    async def check(self) -> None:
        """Whether Apple takes this key. It is asked with a device that does not exist, so nobody gets anything."""
        with contextlib.suppress(Exception):  # Apple out of reach says nothing about the key
            headers = {"apns-topic": self.cfg.apns_topics[0], "apns-push-type": "alert", "apns-priority": "5"}
            await self._post("0" * 64, "production", {"aps": {"content-available": 1}}, headers)

    async def _post(self, token: str, env: str, body: dict, headers: dict) -> tuple[int, str]:
        r = await self.client().post(
            f"{HOSTS.get(env, HOSTS['production'])}/3/device/{token}",
            json=body,
            headers={"authorization": f"bearer {self._token()}", **headers},
        )
        reason = "" if r.status_code == 200 else _reason(r)
        self.refused = reason in KEY_REASONS
        if reason == "ExpiredProviderToken":
            self._jwt = None
        return r.status_code, reason


def live_status(sealed: str, live: dict) -> dict:
    """A Live Activity on an iPhone's lock screen. What it shows is in the sealed bytes; only the phone opens them."""
    aps = {"timestamp": int(time.time()), "event": live["event"], "content-state": {"e": sealed}}
    if live.get("stale_at"):
        aps["stale-date"] = live["stale_at"]
    if live["event"] == "end" and live.get("dismiss_at") is not None:
        aps["dismissal-date"] = live["dismiss_at"]
    if live["event"] == "start":  # Apple wants a line to show with it, and the app's own name for what starts
        aps |= {"attributes-type": live["type"], "attributes": {}}
        aps["alert"] = {"title": "OpenPrintHQ", "body": "How your prints are going"}
    if live.get("alert"):
        aps["alert"] = {
            "title": "OpenPrintHQ",
            "body": "News from your printers",
            "sound": live.get("sound") or "default",
        }
    return aps


def _reason(r: httpx.Response) -> str:
    try:
        return str(r.json().get("reason") or "")
    except Exception:  # noqa: BLE001
        return ""
