"""Generate the router's Kubernetes client configuration before startup."""

import json
import os
from pathlib import Path
import sys
import tempfile


def write_kubeconfig(config, path):
    for entry in config["users"]:
        if {"exec", "auth-provider"} & entry["user"].keys():
            raise ValueError("router kubeconfig refuses exec and auth-provider entries")
    with path.open("x", encoding="utf-8") as file:
        json.dump(config, file)


def main():
    server, server_name, namespace, credentials, *router_args = sys.argv[1:]
    credentials = Path(credentials)
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{
            "name": "cluster",
            "cluster": {
                "server": server,
                "certificate-authority": str(credentials / "ca.crt"),
                "tls-server-name": server_name,
            },
        }],
        "users": [{
            "name": "sglang-router",
            "user": {"tokenFile": str(credentials / "token")},
        }],
        "contexts": [{
            "name": "discovery",
            "context": {"cluster": "cluster", "user": "sglang-router", "namespace": namespace},
        }],
        "current-context": "discovery",
    }
    # Keep the generated file in a private directory in this container.
    path = Path(tempfile.mkdtemp(prefix="router-", dir="/tmp")) / "kubeconfig"
    write_kubeconfig(config, path)
    os.environ["KUBECONFIG"] = str(path)
    os.execv(sys.executable, [sys.executable, "/usr/local/bin/ci-sglang-router", *router_args])


if __name__ == "__main__":
    main()
