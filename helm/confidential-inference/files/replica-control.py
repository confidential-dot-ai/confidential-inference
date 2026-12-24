"""One bounded router operation. Only fixed code and release-defined destinations."""
import http.client
import json
import os
import socket
import time
import uuid
from pathlib import Path


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def resolve(service):
    host = f"{service}.{os.environ['NAMESPACE']}.svc.cluster.local."
    addresses = set(socket.gethostbyname_ex(host)[2])
    require(len(addresses) == 1, "ambiguous_service")
    return addresses.pop()


def request(address, port, path, method="GET", body=None, allow=(200,)):
    # No proxies, redirects, supplied headers or URLs. Never log response bodies.
    conn = http.client.HTTPConnection(address, int(port), timeout=12 if body else 4)
    try:
        conn.request(method, path, json.dumps(body) if body else None, {"Content-Type": "application/json"})
        response = conn.getresponse()
        require(response.status in allow, "http_" + str(response.status))
        if response.status != 200 or path == "/readiness":
            return None
        return json.loads(response.read(262144))
    finally:
        conn.close()


def probe(address, port, model):
    request(address, port, "/readiness")
    result = request(address, port, "/v1/chat/completions", "POST", {
        "model": model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 1,
    })
    choices = result.get("choices")
    require(isinstance(choices, list) and choices and isinstance(choices[0].get("message"), dict),
            "canary_failed")


def run(task):
    action, replica = task["action"], task["replica"]
    wait = task.get("wait", 0)
    require(type(wait) is int and 0 <= wait <= 60, "invalid_wait")
    targets = json.loads(os.environ["TARGETS"])
    require(action in ("status", "drain", "resume") and replica in targets, "invalid_request")
    pd, model = targets[replica]
    port = os.environ["PD_PORT"]
    router = resolve(os.environ["ROUTER"])
    require(router == task["router"], "router_changed")
    url = f"http://{task['ip']}:{port}"

    def api(path, method="GET", allow=(200,)):
        return request(router, os.environ["ROUTER_PORT"], path, method, allow=allow)

    def registry():
        rows = api("/workers")["workers"]
        require(len({w["url"] for w in rows}) == len(rows), "duplicate_route")
        return {w["url"]: w for w in rows}

    def target():
        ip = resolve("c8s-" + pd)
        require(ip == task["ip"], "target_changed")
        return ip

    def healthy(row):
        return (row and row["is_healthy"] is True and row["worker_type"] == "regular"
                and row["connection_mode"].lower() == "http" and row["model_id"] == model)

    def peer(rows):
        for other, (name, served) in targets.items():
            if other == replica or model != served:
                continue
            try:
                ip = resolve("c8s-" + name)
            except (OSError, Refused):
                continue
            if ip != task["ip"] and healthy(rows.get(f"http://{ip}:{port}")):
                return ip
        return None

    rows = registry()
    row = rows.get(url)
    worker = task.get("worker")
    if not worker:
        require(action == "status", "missing_worker_id")
        target()
        require(healthy(row), "route_not_healthy")
        return {"state": "serving", "worker": str(uuid.UUID(row["id"])), "peer": bool(peer(rows))}

    require(str(uuid.UUID(worker)) == worker, "invalid_worker_id")
    path = "/workers/" + worker + "/drain"

    def count(info):
        require(info["worker_id"] == worker and info["url"] == url and info["draining"] is True,
                "wrong_drain")
        active = info["active_requests"]
        require(type(active) is int and active >= 0, "invalid_count")
        return active

    if action == "drain":
        target()
        survivor = peer(rows)
        require(survivor, "no_healthy_peer")
        probe(survivor, port, model)
        rows = registry()
        row = rows.get(url)
        require(healthy(row) and row["id"] == worker, "registration_changed")
        require(healthy(rows.get(f"http://{survivor}:{port}")), "peer_changed")
        require(resolve(os.environ["ROUTER"]) == router and peer(rows) == survivor, "discovery_changed")
        target()
        count(api(path, "POST"))
    if action == "resume":
        info = api(path, allow=(200, 404))
        if info is not None:
            require(count(info) == 0 and url not in registry(), "still_active")
        probe(target(), port, model)
        if info is not None:
            require(resolve(os.environ["ROUTER"]) == router, "router_changed")
            target()
            api(path, "DELETE", (204,))
        # A previous DELETE may have succeeded before the CLI lost its connection.
        # Only the operator's subsequent discovery check can confirm re-admission.
        return {"state": "verify_registration"}

    info = api(path, allow=(200, 404))
    if info is None:
        require(healthy(row) and row["id"] == worker, "unknown_drain")
        return {"state": "serving", "worker": worker, "peer": bool(peer(rows))}
    active = count(info)
    # A long response should not need a new Kubernetes Job for every poll.
    deadline = time.monotonic() + wait
    while active and time.monotonic() < deadline:
        time.sleep(2)
        active = count(api(path))
    rows = registry()
    require(url not in rows, "still_registered")
    return {"state": "draining" if active else "drained", "active": active, "peer": bool(peer(rows))}


if __name__ == "__main__":
    try:
        output = run(json.loads(os.environ["REPLICA_REQUEST"]))
    except Refused as exc:
        output = {"error": str(exc)}
    except (OSError, http.client.HTTPException):
        output = {"error": "connection_failed"}
    except (KeyError, ValueError, TypeError, AttributeError):
        output = {"error": "invalid_request_or_response"}
    Path("/dev/termination-log").write_text(json.dumps(output))
    raise SystemExit(int("error" in output))
