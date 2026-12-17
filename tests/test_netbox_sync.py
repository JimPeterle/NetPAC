import io
import json
import urllib.error
import urllib.parse

import pytest

from netpacapp.services.netbox_sync import (NetBoxError, NoRedirects, auth_header, clean_token, clean_url, fetch_objects, netbox_vars, parse_filter,
                         parse_platform_map, plan_sync, to_host)

BASE = "https://netbox.example.com"


def device(device_id, name, **extra):
    return {"id": device_id, "name": name, "description": extra.get("description", ""),
            "status": {"value": "active"}, "site": {"name": "Berlin", "slug": "berlin"},
            "role": {"name": "Core switch", "slug": "core-switch"},
            "platform": {"name": "Cisco IOS", "slug": "cisco-ios"},
            "primary_ip": {"address": "10.0.0.%d/24" % device_id}, **extra}


def host(device_id, name):
    return to_host(device(device_id, name), "device", BASE)


def existing(host_id, hostname, type="netbox", netbox_id=None, missing=0):
    return {"host_id": host_id, "hostname": hostname, "type": type, "netbox_id": netbox_id, "netbox_missing": missing}


def test_to_host_keeps_what_netpac_needs():
    result = to_host(device(7, " core-sw01 ", description="Core switch Berlin"), "device", BASE)
    assert result == {
        "netbox_id": "device:7", "name": "core-sw01", "description": "Core switch Berlin",
        "data": {"kind": "device", "status": "active", "site": "Berlin", "role": "Core switch", "platform": "Cisco IOS",
                 "platform_slug": "cisco-ios", "oob_ip": None, "primary_ip": "10.0.0.7", "url": f"{BASE}/dcim/devices/7/"},
    }


def test_to_host_handles_vms_and_old_netbox_fields():
    vm = {"id": 3, "name": "app01", "device_role": {"name": "Server"}, "site": None, "platform": None, "primary_ip": None}
    result = to_host(vm, "vm", BASE)
    assert result["netbox_id"] == "vm:3"
    assert result["data"]["role"] == "Server" and result["data"]["primary_ip"] is None
    assert result["data"]["url"] == f"{BASE}/virtualization/virtual-machines/3/"


@pytest.mark.parametrize("item", [{"id": 1, "name": None}, {"id": 1, "name": ""}, {"id": "1", "name": "x"}, "x"])
def test_objects_without_name_or_id_are_skipped(item):
    assert to_host(item, "device", BASE) is None


def test_plan_creates_updates_and_marks_missing():
    hosts = [
        existing(1, "core-sw01", netbox_id="device:1"),
        existing(2, "old-sw", netbox_id="device:2"),
        existing(3, "local-sw", type="netpac"),
    ]
    plan = plan_sync(hosts, [host(1, "core-sw01-renamed"), host(5, "edge-sw01")])
    assert [h["name"] for h in plan["create"]] == ["edge-sw01"]
    assert [(host_id, h["name"]) for host_id, h in plan["update"]] == [(1, "core-sw01-renamed")]
    assert plan["missing"] == [2]
    assert plan["conflicts"] == []


def test_netpac_host_with_the_same_name_is_not_taken_over():
    plan = plan_sync([existing(3, "core-sw01", type="netpac")], [host(1, "CORE-SW01")])
    assert plan["create"] == [] and plan["update"] == []
    assert plan["conflicts"] == [("CORE-SW01", "a NetPAC host has this name")]


def test_host_that_comes_back_is_restored():
    plan = plan_sync([existing(1, "core-sw01", netbox_id="device:1", missing=1)], [host(1, "core-sw01")])
    assert plan["update"][0][0] == 1 and plan["restored"] == 1 and plan["missing"] == []


def test_device_recreated_in_netbox_keeps_the_netpac_host():
    plan = plan_sync([existing(1, "core-sw01", netbox_id="device:1")], [host(99, "core-sw01")])
    assert plan["update"] == [(1, host(99, "core-sw01"))]
    assert plan["create"] == [] and plan["missing"] == []


def test_already_missing_hosts_are_not_reported_again():
    plan = plan_sync([existing(1, "gone", netbox_id="device:1", missing=1)], [])
    assert plan["missing"] == []


def test_invalid_and_duplicate_names_are_skipped():
    plan = plan_sync([], [host(1, "core sw 01"), host(2, "sw01"), to_host(device(3, "sw01"), "vm", BASE)])
    assert [h["name"] for h in plan["create"]] == ["sw01"]
    assert [name for name, _ in plan["conflicts"]] == ["core sw 01", "sw01"]


def test_rename_onto_an_existing_host_is_a_conflict():
    hosts = [existing(1, "a", netbox_id="device:1"), existing(2, "b", type="netpac")]
    plan = plan_sync(hosts, [host(1, "b")])
    assert plan["update"] == [] and plan["conflicts"] == [("b", "a NetPAC host has this name")]
    assert plan["missing"] == []  # it is still in NetBox, so jobs keep using it under its old name


@pytest.mark.parametrize("name", ["localhost", "LOCALHOST", "localhost.localdomain", "127.0.0.1", "::1"])
def test_names_of_the_netpac_server_are_never_imported(name):
    plan = plan_sync([], [host(1, name)])
    assert plan["create"] == [] and "reserved name" in plan["conflicts"][0][1]


def test_loopback_address_is_not_used_as_ansible_host():
    data = {**host(4, "r4")["data"], "primary_ip": "127.0.0.1"}
    assert "ansible_host" not in netbox_vars(data, {})


def test_redirects_are_not_followed():
    assert NoRedirects().redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example/") is None
    error = urllib.error.HTTPError(BASE, 302, "Found", {}, None)
    with pytest.raises(NetBoxError, match="redirected"):
        fetch_objects(BASE, "t", "device", {}, opener=FakeNetBox([], error))


def test_variables_from_netbox():
    data = host(4, "r4")["data"]
    assert netbox_vars(data, {"cisco-ios": "cisco.ios.ios"}) == {"ansible_host": "10.0.0.4", "ansible_network_os": "cisco.ios.ios"}
    assert netbox_vars({**data, "primary_ip": None}, {}) == {}


@pytest.mark.parametrize("oob, primary, address", [
    ("10.99.0.4", "10.0.0.4", "10.99.0.4"),   # OOB first
    (None, "10.0.0.4", "10.0.0.4"),           # then the primary IP
    ("127.0.0.1", "10.0.0.4", "10.0.0.4"),    # a loopback OOB IP is skipped
    (None, None, None),                       # else Ansible uses the hostname
])
def test_connection_address_order(oob, primary, address):
    data = {**host(4, "r4")["data"], "oob_ip": oob, "primary_ip": primary}
    assert netbox_vars(data, {}).get("ansible_host") == address


def test_oob_ip_is_read_from_netbox():
    result = to_host(device(5, "r5", oob_ip={"address": "10.99.0.5/24"}), "device", BASE)
    assert result["data"]["oob_ip"] == "10.99.0.5" and result["data"]["primary_ip"] == "10.0.0.5"


@pytest.mark.parametrize("value, result", [
    ("https://netbox.example.com/", ("https://netbox.example.com", None)), ("", ("", None)),
    ("ftp://x", (None, "NetBox URL must start with https:// or http://")), ("https://", (None, "NetBox URL must start with https:// or http://")),
])
def test_clean_url(value, result):
    assert clean_url(value) == result


def test_filters_and_platform_map():
    assert parse_filter("berlin, hamburg  core") == (["berlin", "hamburg", "core"], None)
    assert parse_filter("")[0] == []
    assert parse_filter("berlin&status=x")[1]
    assert parse_platform_map("cisco-ios = cisco.ios.ios\n\narista-eos=arista.eos.eos") == (
        {"cisco-ios": "cisco.ios.ios", "arista-eos": "arista.eos.eos"}, None)
    for bad in ("cisco-ios", "cisco ios=x", "cisco-ios=cisco ios"):
        assert parse_platform_map(bad)[1]


def test_auth_header_for_old_and_new_tokens():
    assert auth_header("0123abcd") == "Token 0123abcd"
    assert auth_header("nbt_abc.def") == "Bearer nbt_abc.def"
    assert auth_header("abc.def") == "Bearer abc.def"


@pytest.mark.parametrize("value", ["Token 0123abcd", "token  0123abcd ", " 0123 abcd", "0123abcd\n"])
def test_copied_prefix_and_whitespace_are_removed(value):
    assert clean_token(value) == "0123abcd"
    assert auth_header(value) == "Token 0123abcd"


def test_copied_bearer_prefix_is_removed():
    assert auth_header("Bearer nbt_abc.def") == "Bearer nbt_abc.def"


class FakeNetBox:
    """Answers NetBox list requests from a list of objects, page by page."""

    def __init__(self, objects, error=None):
        self.objects, self.error, self.requests = objects, error, []

    def __call__(self, request, timeout, context):
        self.requests.append(request)
        if self.error:
            raise self.error
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(request.full_url).query))
        offset, limit = int(query["offset"]), int(query["limit"])
        body = {"count": len(self.objects), "results": self.objects[offset:offset + limit]}
        return io.BytesIO(json.dumps(body).encode())


def test_fetch_reads_all_pages_with_filters(monkeypatch):
    monkeypatch.setattr("netpacapp.services.netbox_sync.PAGE_SIZE", 2)
    fake = FakeNetBox([device(i, f"sw{i}") for i in range(1, 6)])
    result = fetch_objects(BASE, "secret-token", "device", {"site": ["berlin", "hamburg"], "status": ["active"]}, opener=fake)
    assert [d["name"] for d in result] == ["sw1", "sw2", "sw3", "sw4", "sw5"]
    assert len(fake.requests) == 3
    first = fake.requests[0]
    assert first.full_url.startswith(f"{BASE}/api/dcim/devices/?")
    assert "site=berlin" in first.full_url and "site=hamburg" in first.full_url and "status=active" in first.full_url
    assert first.get_header("Authorization") == "Token secret-token"


@pytest.mark.parametrize("error, message", [
    (urllib.error.HTTPError(BASE, 403, "Forbidden", {}, None), "rejected the API token"),
    (urllib.error.HTTPError(BASE, 404, "Not Found", {}, None), "HTTP 404"),
    (urllib.error.URLError("Name or service not known"), "not reachable"),
])
def test_fetch_errors_are_readable(error, message):
    with pytest.raises(NetBoxError, match=message):
        fetch_objects(BASE, "t", "device", {}, opener=FakeNetBox([], error))


def test_fetch_error_shows_the_reason_from_netbox():
    body = io.BytesIO(b'{"detail": "You do not have permission to perform this action."}')
    error = urllib.error.HTTPError(BASE, 403, "Forbidden", {}, body)
    with pytest.raises(NetBoxError, match="reading virtual machines \\(HTTP 403\\): You do not have permission"):
        fetch_objects(BASE, "t", "vm", {}, opener=FakeNetBox([], error))


def test_invalid_filter_names_the_field():
    body = io.BytesIO(b'{"site": ["Select a valid choice. berlin is not one of the available choices."]}')
    error = urllib.error.HTTPError(BASE, 400, "Bad Request", {}, body)
    with pytest.raises(NetBoxError, match="rejected the filters .*site: Select a valid choice. berlin"):
        fetch_objects(BASE, "t", "device", {"site": ["berlin"]}, opener=FakeNetBox([], error))


def test_fetch_rejects_answers_that_are_no_netbox_list():
    class NotNetBox(FakeNetBox):
        def __call__(self, request, timeout, context):
            return io.BytesIO(b"<html>login</html>")

    with pytest.raises(NetBoxError, match="JSON"):
        fetch_objects(BASE, "t", "device", {}, opener=NotNetBox([]))
