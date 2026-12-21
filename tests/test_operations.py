"""Tool logic: queries, summaries, redaction, validation, confirmation flow."""

from unifi_network_mcp.confirm import ConfirmationStore
from unifi_network_mcp.health import detect_unifi_issues
from unifi_network_mcp.redact import REDACTED, redact
from unifi_network_mcp.validation import api_request_block_reason, is_allowed_path, normalize_mac


async def test_devices_are_summarized_and_secrets_redacted(ops_factory):
    res = await ops_factory().query("devices")
    data = res["data"]
    assert data["total"] == 4 and data["truncated"] is False
    first = data["items"][0]
    assert first["state"] == "connected" and first["cpu"] == "12.0"
    assert "radio_table" not in first and "x_authkey" not in first

    full = await ops_factory().query("devices", detail=True)
    assert full["data"]["items"][0]["x_authkey"] == REDACTED
    assert full["data"]["items"][0]["x_has_ssh_hostkey"] is True


async def test_wlan_passphrase_never_leaks(ops_factory):
    for detail in (False, True):
        res = await ops_factory().query("wlans", detail=detail)
        assert "correct horse" not in str(res)


async def test_redaction_can_be_disabled(ops_factory):
    res = await ops_factory(redact_secrets=False).query("wlans", detail=True)
    assert res["data"]["items"][0]["x_passphrase"] == "correct horse battery staple"


async def test_search_and_limit(ops_factory):
    res = await ops_factory().query("devices", search="10.0.0.1", limit=1)
    assert res["data"]["total"] == 4  # 10.0.0.1x matches all
    assert res["data"]["returned"] == 1 and res["data"]["truncated"] is True
    res = await ops_factory().query("devices", search="gateway")
    assert [d["name"] for d in res["data"]["items"]] == ["gateway"]


async def test_api_get_validation(ops_factory):
    ops = ops_factory()
    for bad in (
        "/etc/passwd",
        "/api/s/../status",
        "/api/s/default/%2e%2e/x",
        "/api/s/default//x",
        "/api/s/default/x?y=1",
    ):
        assert not (await ops.query("api_get", endpoint=bad))["ok"], bad
    assert (await ops.query("api_get", endpoint="/api/s/default/stat/device"))["ok"]


async def test_integration_devices_fallback(controller, ops_factory):
    controller.routes["/api/s/default/stat/device"] = lambda r: __import__("httpx").Response(500)
    ops = ops_factory(username="", password="", api_key="K")
    res = await ops.query("devices")
    assert res["ok"]
    assert controller.paths()[-1] == "GET /integration/v1/sites/88f7af54-98f8-306a-a1c7-c9349722b1f6/devices"


async def test_system_status(ops_factory):
    assert (await ops_factory().query("system_status"))["ok"]


async def test_health_check(ops_factory):
    res = await ops_factory().health_check()
    ids = [f["id"] for f in res["data"]["findings"]]
    assert ids == [
        "unifi_upgrade:aa:bb:cc:00:00:01:6.7.10",
        "unifi_offline:aa:bb:cc:00:00:02",
        "unifi_adopt:aa:bb:cc:00:00:03",
        "unifi_load:aa:bb:cc:00:00:04",
        "unifi_alarm:64b0c0ffee0000000000dd01",
    ]
    assert res["data"]["open_alarm_count"] == 1


def test_detect_issues_ignores_garbage():
    assert detect_unifi_issues([None, "x", {"state": 1}], [{"archived": False}]) == []  # type: ignore[list-item]


# -- writes ------------------------------------------------------------------------
async def test_safe_mode_preview_token_then_execute(controller, ops_factory):
    ops = ops_factory()
    preview = await ops.device_command("restart", "AA-BB-CC-00-00-01")
    assert preview["data"]["status"] == "confirmation_required"
    assert not any("cmd/devmgr" in p for p in controller.paths())
    token = preview["data"]["confirm_token"]

    res = await ops.device_command("restart", "aa:bb:cc:00:00:01", confirm_token=token)
    assert res["ok"] and controller.paths()[-1] == "POST /api/s/default/cmd/devmgr"
    assert controller.requests[-1].content == b'{"cmd":"restart","mac":"aa:bb:cc:00:00:01"}'

    again = await ops.device_command("restart", "aa:bb:cc:00:00:01", confirm_token=token)
    assert not again["ok"] and "already used" in again["error"]


async def test_token_is_bound_to_payload(ops_factory):
    ops = ops_factory()
    token = (await ops.client_command("block", "aa:bb:cc:00:00:01"))["data"]["confirm_token"]
    res = await ops.client_command("block", "aa:bb:cc:00:00:02", confirm_token=token)
    assert not res["ok"] and "does not match" in res["error"]
    res = await ops.client_command("unblock", "aa:bb:cc:00:00:01", confirm_token=token)
    assert not res["ok"]


async def test_made_up_token_rejected(ops_factory):
    res = await ops_factory().client_command("block", "aa:bb:cc:00:00:01", confirm_token="true")
    assert not res["ok"]


def test_token_expiry():
    now = [1000.0]
    store = ConfirmationStore(ttl=10, clock=lambda: now[0])
    token = store.issue("a", {"x": 1})
    now[0] += 11
    assert "expired" in (store.consume(token, "a", {"x": 1}) or "")


async def test_approver_executes_or_declines(controller, ops_factory):
    ops = ops_factory()

    async def yes(msg):
        assert "reconnect client aa:bb:cc:00:00:01" in msg
        return True

    async def no(msg):
        return False

    async def unavailable(msg):
        return None

    assert (await ops.client_command("reconnect", "aa:bb:cc:00:00:01", approve=yes))["ok"]
    assert controller.paths()[-1] == "POST /api/s/default/cmd/stamgr"
    declined = await ops.client_command("reconnect", "aa:bb:cc:00:00:01", approve=no)
    assert not declined["ok"] and "declined" in declined["error"]
    fallback = await ops.client_command("reconnect", "aa:bb:cc:00:00:01", approve=unavailable)
    assert fallback["data"]["status"] == "confirmation_required"


async def test_safe_mode_off_and_read_only(controller, ops_factory):
    assert (await ops_factory(safe_mode=False).device_command("locate_on", "aa:bb:cc:00:00:01"))["ok"]
    assert controller.requests[-1].content == b'{"cmd":"set-locate","mac":"aa:bb:cc:00:00:01"}'
    res = await ops_factory(read_only=True, safe_mode=False).device_command("restart", "aa:bb:cc:00:00:01")
    assert not res["ok"] and "read-only" in res["error"]


async def test_wlan_id_traversal_is_rejected(controller, ops_factory):
    ops = ops_factory(safe_mode=False)
    res = await ops.set_wlan_enabled("x/../../../cmd/sitemgr", True)
    assert not res["ok"]
    assert not any("sitemgr" in p for p in controller.paths())
    ok = await ops.set_wlan_enabled("64b0c0ffee0000000000bb02", True)
    assert ok["ok"] and controller.paths()[-1] == "PUT /api/s/default/rest/wlanconf/64b0c0ffee0000000000bb02"


async def test_mac_validation(ops_factory):
    ops = ops_factory(safe_mode=False)
    for bad in (None, "", "aa:bb", "zz:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff/../x"):
        assert not (await ops.client_command("block", bad))["ok"], bad
    assert normalize_mac("AABBCCDDEEFF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aa:bb-cc:dd:ee:ff") is None


async def test_invalid_site_is_rejected(ops_factory):
    assert not (await ops_factory(site="../x").query("clients"))["ok"]


async def test_api_request_policy(controller, ops_factory):
    ops = ops_factory(safe_mode=False)
    assert not (await ops.api_request("GET", "/api/s/default/x"))["ok"]
    for blocked in (
        "/api/s/default/cmd/sitemgr",
        "/api/s/default/cmd/system",
        "/api/s/default/cmd/backup",
        "/api/s/default/rest/setting/mgmt/abc",
        "/status",
    ):
        assert not (await ops.api_request("POST", blocked, {"cmd": "x"}))["ok"], blocked
    assert (
        await ops.api_request("PUT", "/api/s/default/rest/networkconf/64b0c0ffee0000000000cc01", {"enabled": True})
    )["ok"]

    tight = ops_factory(safe_mode=False, api_request_allow=("/api/s/default/rest/portforward",))
    assert not (await tight.api_request("PUT", "/api/s/default/rest/networkconf/x"))["ok"]
    extra = ops_factory(safe_mode=False, api_request_deny=(r"/rest/firewallrule",))
    assert not (await extra.api_request("POST", "/api/s/default/rest/firewallrule"))["ok"]


def test_validation_helpers():
    assert is_allowed_path("/integration/v1/sites")
    assert not is_allowed_path("/api/login")
    assert api_request_block_reason("/api/s/default/rest/wlanconf/1") is None


def test_redact_nested():
    data = {"a": [{"x_secret": "s", "radius": {"secret": "r"}, "name": "n", "wpa_psk_radius": "disabled"}]}
    out = redact(data)
    assert out["a"][0]["x_secret"] == REDACTED and out["a"][0]["radius"]["secret"] == REDACTED
    assert out["a"][0]["name"] == "n" and out["a"][0]["wpa_psk_radius"] == "disabled"
