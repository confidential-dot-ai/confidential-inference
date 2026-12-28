#!/usr/bin/env python3
"""Generate the allowlist of a deployment with exact environment and mount rules.

The render tool (scripts/render-allowlist.py) calls `generate` with the image
digests of a verified framework release and the values of one deployment.
The allowlist is not in the repository: it names image digests and
deployment settings, and it is a build output.

Every application container gets `env: exact` and `mounts: exact`. The final
container environment and mount set combine five pinned sources, as the
internal release runbook describes:

1. the image: its `ENV` list. release/inputs/image-config.json records it for
   every image that this repository does not build. The release build reads
   it for a repository image from the registry by digest;
2. the pod specification: the chart rendered with the deployment values
   files and the image digests of the framework release;
3. Kubernetes: the `kubernetes` Service variables and `HOSTNAME`;
4. c8s: the certificate, secret, and volume mounts that its webhook adds;
5. NVIDIA CDI: the driver variables and mounts, recorded for one driver
   version in release/inputs/cdi/.

The script never learns a value from a running container. A value that no
pinned source can give (for example a node IP) is an error. Exceptions:
a DaemonSet container may read its node name (`spec.nodeName`), and the pods
of a StatefulSet differ in HOSTNAME (and a `metadata.name` variable), whatever
its replica count, so that a scale needs no new allowlist. Only the replica-control
client accepts a per-Job request from its designated Pod annotation. An entry with such
a variable is `env: match`, with that variable `present` and every other
variable `exact`. A container that sets its own HOSTNAME has that value.

`c8s allowlist derive` from the pinned c8s release builds each entry, so c8s
itself decides which containers it injects and drops. The c8s core entries
mirror the seed the Trust Authority serves byte for byte: one pinned entry per component
shape and the router pod. The seed is the allowlist-seed-tdx.json asset of the
pinned C8s release. The generator downloads it and takes it only when cosign
verifies the release statement and the asset has the SHA-256 that the
statement names (scripts/c8s_release.py). The
pinned Go tool in tools/c8s-allowlist-canonical writes the canonical bytes,
and `c8s allowlist lint --strict` must pass.

`--refresh-image-config` records the `ENV`, `ENTRYPOINT`, and `CMD` of every
image in release/spec.yaml that this repository does not build, and of the
C8s core images, with crane. Review that diff by hand: it is a release input.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import c8s_release as c8s_releases
import release_spec

ROOT = Path(__file__).resolve().parents[1]
POLICY_SCHEMA = "confidential.ai/release-allowlist-policy/v2"
SEARCH_PATH_FINDING = re.compile(
    r'^error: workload "(?P<entry>[^"]+)" container sha256:[0-9a-f]{64} pins (?P<variable>[A-Z_]+) '
    r'to a search path overlapping (?P<kind>[a-zA-Z]+) mount "(?P<path>[^"]+)"; '
    r'operator-supplied content could be loaded as code$'
)
LINT_SUMMARY = re.compile(r"^(?P<count>[0-9]+) lint (error|warning)\(s\)( with --strict)?$")
CHART = ROOT / "helm/confidential-inference"
CANONICAL_TOOL = ROOT / "tools/c8s-allowlist-canonical"
OCI = re.compile(r"^([^@\s]+)@(sha256:[0-9a-f]{64})$")
C8S_ROOT_MODULE = "github.com/confidential-dot-ai/confidential-kubernetes"
C8S_MODULE = C8S_ROOT_MODULE + "/cmd/c8s"
DATA_ROOT = "/mnt/c8s-data/"
DEFAULT_CERT_DIR = "/etc/c8s/certs"
DEFAULT_SECRET_DIR = "/run/c8s/secrets"
DEFAULT_VOLUME_DIR = "/run/c8s/volumes"
GPU_RESOURCE = "nvidia.com/gpu"
# Mirrors c8s internal/secrets InjectedEntrypoints at the pinned commit. The Trust Authority
# drops a running container from workload matching when its digest has an
# unrestricted entry and its argv[0] is one of these (WorkloadContainers), so
# a workload entry must not declare such a container.
INJECTED_ENTRYPOINTS = ("get-cert", "get-secret", "get-volume", "/c8s")
INJECTED_NAMES = {"c8s-cert", "c8s-cert-wait", "c8s-secret", "c8s-volume"}
INJECTED_MODES = {"get-cert", "probe-file", "get-secret", "get-volume"}
# The pinned node integration uses these NRI socket settings. The mount is
# added to the final OCI spec, so Helm's pod specification does not show it.
CLAIMS_SOCKET_CONSUMERS = {"c8s-cert", "c8s-secret", "c8s-volume", "cds-attest"}
# The first c8s release whose node policy observes the socket directory it
# bind-mounts itself as a platform mount (c8s #915). Earlier releases report it
# as a read-only host mount, which an exact policy must list; from this one a
# host rule for it refuses the secrets grant, and no rule names it.
CLAIMS_SOCKET_PLATFORM_SINCE = (0, 50, 0)
# The first c8s release with the per-pod mesh (C8s #809): the webhook mounts the
# certificate volume only into its own sidecars, so no workload container has it.
PER_POD_MESH_SINCE = (0, 64, 0)
# c8s >= v0.137.0 (C8s #2118) admits a pod's service-account volume only into
# containers whose mounts policy declares it with `serviceAccount`.
SERVICE_ACCOUNT_DECLARED_SINCE = (0, 137, 0)
CLAIMS_SOCKET_SOURCE = "/var/run/nri-image-policy"
CLAIMS_SOCKET_DESTINATION = "/run/c8s/workload-claims"


def c8s_at_least(release: str | None, version: tuple[int, int, int]) -> bool:
    if release is None:
        return False
    match = re.fullmatch(r"v([0-9]+)\.([0-9]+)\.([0-9]+)(?:-beta\.[1-9][0-9]*|-0\.[0-9]{14}-[0-9a-f]{12})?", release)
    if match is None:
        raise GenerationError(f"unsupported c8s release: {release}")
    return tuple(int(part) for part in match.groups()) >= version


def feature_release(c8s: dict[str, Any]) -> str:
    """The c8s release whose features the pinned c8s has, for the version gates.

    A dev build (Go pseudo-version, staging only) names it in `baseRelease`: its
    pseudo-version counts from the last tag, not from the release it previews.
    """
    return c8s.get("baseRelease", c8s["release"])


class GenerationError(ValueError):
    """The release allowlist cannot be generated from pinned inputs."""


def run(command: list[str], *, stdin: bytes | None = None, cwd: Path = ROOT) -> bytes:
    result = subprocess.run(command, input=stdin, cwd=cwd, capture_output=True, check=False)
    if result.returncode:
        detail = (result.stderr + result.stdout).decode("utf-8", errors="replace").strip()
        raise GenerationError(f"command failed: {' '.join(command)}: {detail}")
    return result.stdout


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise GenerationError(f"cannot read {path.relative_to(ROOT) if ROOT in path.parents else path}: {error}") from error


def split_image(image: Any) -> tuple[str, str]:
    match = OCI.fullmatch(image) if isinstance(image, str) else None
    if match is None:
        raise GenerationError(f"a rendered image is not digest-pinned: {image!r}")
    return match.group(1), match.group(2)


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------


def render_chart(
    policy: dict[str, Any], deployment: release_spec.Deployment, overlay: Path,
) -> list[dict[str, Any]]:
    """Render the chart with the deployment values files in order, then the overlay."""
    chart = policy["chart"]
    output = run([
        "helm", "template", chart["release"], str(CHART),
        "--namespace", chart["namespace"], "--kube-version", chart["kubeVersion"],
        *deployment.helm_values_args(overlay),
    ]).decode()
    return [item for item in yaml.safe_load_all(output) if isinstance(item, dict)]


def controllers(documents: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    result = {
        f"{item['kind']}/{item['metadata']['name']}": item
        for item in documents
        if item.get("kind") in {"Deployment", "StatefulSet", "DaemonSet"}
    }
    for item in documents:
        if item.get("kind") == "PodTemplate" and item["metadata"]["name"] == "replica-control":
            # Use the same template path for policy calculations as other controllers.
            result["PodTemplate/replica-control"] = {**item, "spec": {"template": item["template"]}}
    return result


def slot_workloads(workloads: list[dict[str, Any]], rendered: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The policy workloads, with each one that the chart renders in a slot renamed to it.

    A chart slot (gateway.slot) renders the controller `<controller>-<slot>`
    whose pods claim the entry `<name>-<slot>` (confidential.ai/cw), so a new
    version gets an entry next to the serving one. The policy names the
    workload without the slot.
    """
    named = {item["controller"] for item in workloads}
    resolved = []
    for item in workloads:
        if item["controller"] not in rendered:
            slots = [
                (controller, entry) for controller, document in rendered.items()
                if controller not in named and controller.startswith(item["controller"] + "-")
                and (entry := document["spec"]["template"]["metadata"].get("annotations", {})
                     .get("confidential.ai/cw")) == item["name"] + controller[len(item["controller"]):]
            ]
            if len(slots) == 1:
                item = {**item, "controller": slots[0][0], "name": slots[0][1]}
        resolved.append(item)
    return resolved


def image_env_list(values: list[str]) -> dict[str, str]:
    """Return the image environment. The runtime keeps the last value of a name."""
    env: dict[str, str] = {}
    for item in values:
        name, separator, value = item.partition("=")
        if not separator or not name:
            raise GenerationError(f"an image ENV entry is malformed: {item!r}")
        env[name] = value
    return env


def kubernetes_env(service_host: str) -> dict[str, str]:
    """The variables of the `kubernetes` Service, added with service links off."""
    address = f"tcp://{service_host}:443"
    return {
        "KUBERNETES_SERVICE_HOST": service_host,
        "KUBERNETES_SERVICE_PORT": "443",
        "KUBERNETES_SERVICE_PORT_HTTPS": "443",
        "KUBERNETES_PORT": address,
        "KUBERNETES_PORT_443_TCP": address,
        "KUBERNETES_PORT_443_TCP_PROTO": "tcp",
        "KUBERNETES_PORT_443_TCP_PORT": "443",
        "KUBERNETES_PORT_443_TCP_ADDR": service_host,
    }


NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def expand(value: str, known: dict[str, str]) -> str:
    """Mirror the kubelet $(VAR) expansion for names defined earlier.

    `$$` is an escaped `$`. `$(NAME)` becomes the value of an earlier name, and
    stays as written when the name is unknown.
    """
    output: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "$" and index + 1 < len(value):
            following = value[index + 1]
            if following == "$":
                output.append("$")
                index += 2
                continue
            if following == "(":
                end = value.find(")", index + 2)
                name = value[index + 2:end] if end != -1 else ""
                if end != -1 and NAME.fullmatch(name):
                    output.append(known.get(name, value[index:end + 1]))
                    index = end + 1
                    continue
        output.append(char)
        index += 1
    return "".join(output)


def pod_name(controller: dict[str, Any]) -> Any:
    """The pod's name, or OPEN_VALUE when its pods differ in name.

    A StatefulSet names its pods <name>-0, <name>-1 and so on, and the
    StatefulSet controller sets each pod's hostname to that name. All of them
    claim one allowlist entry, so the entry requires HOSTNAME (and a
    `metadata.name` variable) and admits any value, unless the container sets
    its own HOSTNAME. This is so for every
    replica count: the StatefulSet can scale at runtime (for example from 1
    to 2 pods), and a scale must not need a new allowlist.
    """
    kind = controller["kind"]
    name = controller["metadata"]["name"]
    pod = controller["spec"]["template"]["spec"]
    if kind == "StatefulSet":
        return OPEN_VALUE
    if pod.get("hostname"):
        return pod["hostname"]
    raise GenerationError(
        f"{kind}/{name} has a random pod name, so HOSTNAME is not exact; set spec.template.spec.hostname"
    )


# The value of a variable that differs per pod of one entry: a DaemonSet's
# node name (`spec.nodeName`), or the pod name of a StatefulSet. C8s `match` admits it with `present`; no other variable is left
# open.
OPEN_VALUE = object()
NODE_NAME_VALUE = OPEN_VALUE


def env_policy(env: dict[str, Any]) -> dict[str, Any]:
    """The env policy of a container: `exact`, or `match` when a value is open."""
    if not any(value is OPEN_VALUE for value in env.values()):
        return {"policy": "exact", "values": env}
    return {"policy": "match", "variables": {
        name: {"present": True} if value is OPEN_VALUE else {"exact": value}
        for name, value in env.items()}}


def container_env(
    controller: dict[str, Any],
    container: dict[str, Any],
    image_env: dict[str, list[str]],
    policy: dict[str, Any],
    cdi: dict[str, Any] | None,
) -> dict[str, str]:
    label = f"{controller['kind']}/{controller['metadata']['name']} container {container['name']}"
    pod = controller["spec"]["template"]["spec"]
    if pod.get("enableServiceLinks", True) is not False:
        raise GenerationError(f"{label}: enableServiceLinks must be false")
    image = container["image"]
    if image not in image_env:
        raise GenerationError(f"{label}: the image configuration has no record for {image}")
    env = image_env_list(image_env[image]["env"])
    env["HOSTNAME"] = pod_name(controller)
    env.update(kubernetes_env(policy["kubernetes"]["serviceHost"]))
    if container.get("envFrom"):
        raise GenerationError(f"{label}: envFrom values are not pinned by the release")
    defined: dict[str, str] = {}
    for item in container.get("env", []):
        name = item["name"]
        if "value" in item:
            value = expand(str(item["value"]), defined)
        elif "valueFrom" in item and "fieldRef" in item["valueFrom"]:
            field = item["valueFrom"]["fieldRef"]["fieldPath"]
            if field == "metadata.name":
                value = pod_name(controller)
            elif field == "metadata.namespace":
                value = policy["chart"]["namespace"]
            elif (controller["kind"] == "PodTemplate" and controller["metadata"]["name"] == "replica-control"
                  and container["name"] == "client" and name == "REPLICA_REQUEST"
                  and field == "metadata.annotations['confidential.ai/replica-request']"):
                value = OPEN_VALUE
            elif field == "spec.nodeName" and controller["kind"] == "DaemonSet":
                # A DaemonSet pod runs once on each node, so the node name
                # differs per pod: the entry requires the variable and admits
                # any value. Every other variable stays exact.
                value = NODE_NAME_VALUE
            else:
                raise GenerationError(f"{label}: env {name} reads {field}, which differs per node or pod")
        else:
            raise GenerationError(f"{label}: env {name} has a value the release does not pin")
        if value is not OPEN_VALUE:
            defined[name] = value
        env[name] = value
    if requests_gpu(container):
        if cdi is None:
            raise GenerationError(f"{label}: requests GPUs, and the NVIDIA CDI record is absent")
        env.update(cdi["env"])
    return dict(sorted(env.items()))


def refuse_kubelet_expansion(container: dict[str, Any]) -> None:
    """Refuse a pod command or arg that the kubelet rewrites before the process starts.

    The kubelet expands `$(VAR)` and reduces `$$` to `$` in a pod's command and args
    (the image's ENTRYPOINT and CMD stay as they are). The node then sees another
    argv than the pod spec, and so another argv than the allowlist pins: C8s refuses
    the container ("the closest entry differs in args"). Write a single `$` where a
    literal `$` is meant, and pass values through env, not `$(VAR)`.
    """
    for field in ("command", "args"):
        for index, value in enumerate(container.get(field) or []):
            if isinstance(value, str) and ("$$" in value or "$(" in value):
                raise GenerationError(
                    f"container {container.get('name')}: {field}[{index}] has {'$$' if '$$' in value else '$('}, "
                    "which the kubelet rewrites before the process starts, so no allowlist entry can match it; "
                    "write a single $ for a literal $")


def effective_process(container: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """Merge the pod command and args with the image defaults, as the runtime does.

    A pod `command` replaces ENTRYPOINT and drops CMD; pod `args` replace CMD.
    A pod command or arg that the kubelet would rewrite is refused (refuse_kubelet_expansion).
    """
    refuse_kubelet_expansion(container)
    merged = dict(container)
    if container.get("command"):
        merged["command"] = container["command"]
        merged["args"] = container.get("args") or []
    else:
        entrypoint = config.get("entrypoint") or []
        if not entrypoint:
            raise GenerationError(f"container {container['name']}: the image has no ENTRYPOINT and the pod sets no command")
        merged["command"] = entrypoint
        merged["args"] = container["args"] if container.get("args") else (config.get("cmd") or [])
    if not merged["args"]:
        merged.pop("args", None)
    return merged


def automounts_service_account(pod: dict[str, Any], accounts: dict[str, dict[str, Any]]) -> bool:
    """Whether the kubelet mounts the pod's service-account volume.

    The pod's automountServiceAccountToken wins when set; otherwise its
    ServiceAccount's: serviceAccountName, else the deprecated serviceAccount,
    else `default`. A ServiceAccount the chart does not render mounts it.
    """
    if pod.get("automountServiceAccountToken") is not None:
        return pod["automountServiceAccountToken"] is not False
    name = pod.get("serviceAccountName") or pod.get("serviceAccount") or "default"
    return accounts.get(name, {}).get("automountServiceAccountToken") is not False


def requests_gpu(container: dict[str, Any]) -> bool:
    resources = container.get("resources", {})
    return any(GPU_RESOURCE in resources.get(field, {}) for field in ("limits", "requests"))


# A node classifies a persistentVolumeClaim by its PV, which a release cannot see, so it is absent.
POD_DATA_VOLUMES = ("configMap", "secret", "projected", "downwardAPI", "csi")


def data_rule(destination: str, label: str) -> dict[str, str]:
    if not destination.startswith(DATA_ROOT):
        raise GenerationError(
            f"{label}: a data mount at {destination} must be below {DATA_ROOT} for an exact rule"
        )
    return {"destination": destination, "kind": "data"}


def container_mounts(
    controller: dict[str, Any], container: dict[str, Any], cdi: dict[str, Any] | None,
    *, c8s_release: str | None = None,
) -> list[dict[str, Any]]:
    label = f"{controller['kind']}/{controller['metadata']['name']} container {container['name']}"
    template = controller["spec"]["template"]
    pod = template["spec"]
    annotations = template.get("metadata", {}).get("annotations", {})
    volumes = {volume["name"]: volume for volume in pod.get("volumes", [])}
    rules: list[dict[str, Any]] = []
    for mount in container.get("volumeMounts", []):
        volume = volumes.get(mount["name"])
        destination = mount["mountPath"]
        if volume is None:
            raise GenerationError(f"{label}: mount {mount['name']} names no pod volume")
        if mount.get("subPath") or mount.get("subPathExpr"):
            # A node classifies a subPath as data only inside one of these pod volumes.
            if not any(key in volume for key in ("emptyDir", *POD_DATA_VOLUMES)):
                raise GenerationError(f"{label}: mount {mount['name']} takes a subPath of a volume that a node classifies as host")
            rules.append(data_rule(destination, label))
        elif "emptyDir" in volume:
            rules.append({"destination": destination, "kind": "emptyDir"})
        elif "hostPath" in volume:
            rule = {"destination": destination, "kind": "host", "source": volume["hostPath"]["path"]}
            if mount.get("readOnly"):
                rule["readOnly"] = True
            rules.append(rule)
        elif any(key in volume for key in POD_DATA_VOLUMES):
            rules.append(data_rule(destination, label))
        else:
            raise GenerationError(f"{label}: mount {mount['name']} has a volume type the release cannot classify")
    # c8s adds these to every container of an opted-in pod.
    if "confidential.ai/cw" in annotations:
        # c8s >= v0.64.0 (C8s #809, per-pod mesh) mounts the certificate
        # volume only into its own sidecars.
        if not c8s_at_least(c8s_release, PER_POD_MESH_SINCE):
            rules.append({"destination": annotations.get("confidential.ai/c8s-cert-dir", DEFAULT_CERT_DIR), "kind": "emptyDir"})
        if annotations.get("confidential.ai/c8s-secrets"):
            rules.append({"destination": annotations.get("confidential.ai/c8s-secret-dir", DEFAULT_SECRET_DIR), "kind": "emptyDir"})
        if annotations.get("confidential.ai/c8s-volumes"):
            directory = annotations.get("confidential.ai/c8s-volume-dir", DEFAULT_VOLUME_DIR).rstrip("/")
            for entry in annotations["confidential.ai/c8s-volumes"].split(","):
                name = entry.partition("=")[0]
                rules.append(data_rule(f"{directory}/{name}", label))
        if (c8s_at_least(c8s_release, (0, 44, 6)) and not c8s_at_least(c8s_release, CLAIMS_SOCKET_PLATFORM_SINCE)
                and container["name"] in CLAIMS_SOCKET_CONSUMERS):
            rules.append({"destination": CLAIMS_SOCKET_DESTINATION, "kind": "host",
                          "source": CLAIMS_SOCKET_SOURCE, "readOnly": True})
    if requests_gpu(container):
        if cdi is None:
            raise GenerationError(f"{label}: requests GPUs, and the NVIDIA CDI record is absent")
        rules.extend(cdi["mounts"])
    destinations = [rule["destination"] for rule in rules]
    if len(set(destinations)) != len(destinations):
        raise GenerationError(f"{label}: two mounts share one destination")
    return sorted(rules, key=lambda rule: rule["destination"])


NVIDIA_DRIVER_ANNOTATION = "confidential.ai/nvidia-driver"


def read_cdi(policy: dict[str, Any], node_image: str, driver: str | None = None) -> dict[str, Any] | None:
    """Read the CDI record. It must list the pinned node image when one is given.

    A record lists every node image that it holds for. scripts/bump-c8s.py adds
    a node image only when the pinned NVIDIA driver inputs did not change.

    `driver` is the guest driver that a pair set names (the StatefulSet's
    confidential.ai/nvidia-driver annotation, from the chart's nvidiaDriver).
    Its record is the policy's `cdi` when that is of the same driver, else the
    entry of `additionalCdi` with that driverVersion. An additionalCdi entry may
    name the `nodeImage` of the node pools that run that driver (a later C8s
    worker than the release's pin); the record must list it.
    """
    record = policy.get("cdi")
    if driver is not None and (record is None or record.get("driverVersion") != driver):
        found = [item for item in policy.get("additionalCdi", []) if item.get("driverVersion") == driver]
        if len(found) != 1:
            raise GenerationError(f"the policy names no CDI record of the NVIDIA driver {driver} "
                                  "(cdi or one additionalCdi entry with that driverVersion)")
        record = found[0]
        node_image = record.get("nodeImage", node_image)
    if record is None:
        return None
    path = ROOT / record["input"]
    if not path.is_file():
        return None
    value = read_json(path)
    if value.get("driverVersion") != record["driverVersion"]:
        raise GenerationError(f"{record['input']} records a different driver version")
    if node_image not in value.get("nodeImages", []):
        raise GenerationError(f"{record['input']} does not hold for the node image {node_image}")
    # A secrets grant admits a host file only as a read-only nodeRootFile rule (c8s #936).
    for rule in value["mounts"]:
        if (rule.get("kind") != "nodeRootFile" or rule.get("readOnly") is not True
                or not rule.get("source") or not rule.get("destination")):
            raise GenerationError(f"{record['input']} has a mount that is not a read-only nodeRootFile rule")
    return value


# ---------------------------------------------------------------------------
# c8s
# ---------------------------------------------------------------------------


def signed_c8s_cli(release: str, commit: str) -> dict[str, str]:
    """The host CLI entry of the cosign-verified statement of the pinned c8s release."""
    with tempfile.TemporaryDirectory(prefix="c8s-statement-") as directory:
        try:
            entry, _ = c8s_releases.signed_cli(release, commit, Path(directory), allow_beta="-beta." in release)
        except c8s_releases.ReleaseError as error:
            raise GenerationError(str(error)) from error
    return entry


def verify_c8s_binary(executable: Path, commit: str, release: str) -> None:
    """Require a c8s CLI built from the pinned commit.

    A build in a checkout records the commit and whether the tree was
    modified; a module build (`go install …@<release>`) records the release.
    A binary of the C8s release carries neither: its SHA-256 must equal the
    host platform entry of the signed statement of the release, and cosign
    must verify that statement (scripts/c8s_release.py) and it must name the
    C8s repository, the release tag and the commit.
    """
    try:
        lines = run(["go", "version", "-m", str(executable)]).decode().splitlines()
    except GenerationError:
        lines = []
    fields = [line.strip().split("\t") for line in lines]
    if ["path", C8S_MODULE] in fields:
        settings = {field[1].partition("=")[0]: field[1].partition("=")[2] for field in fields
                    if len(field) == 2 and field[0] == "build"}
        checkout = settings.get("vcs.revision") == commit and settings.get("vcs.modified") == "false"
        module = any(field[:3] == ["mod", C8S_ROOT_MODULE, release] for field in fields)
        if checkout or module:
            return
    elif any(field[0] == "path" for field in fields if field):
        raise GenerationError("--c8s is not the c8s command binary")
    try:
        actual = c8s_releases.file_sha256(executable)
    except OSError as error:
        raise GenerationError(f"--c8s was not built from the pinned c8s source commit {commit} ({release}), "
                              f"and it cannot be read: {error}") from error
    try:
        entry = signed_c8s_cli(release, commit)
    except GenerationError as error:
        raise GenerationError(f"--c8s was not built from the pinned c8s source commit {commit} ({release}), "
                              f"and the signed release does not admit it: {error}") from error
    if actual != entry["sha256"]:
        raise GenerationError(f"--c8s was not built from the pinned c8s source commit {commit} ({release}), "
                              f"and its SHA-256 differs from {entry['asset']} of the signed release statement")


def argv0(container: dict[str, Any]) -> str | None:
    command = container.get("command", {})
    if command.get("policy") == "exact" and command.get("argv"):
        return command["argv"][0]
    return None


def is_carved_out(container: dict[str, Any], core_digests: set[str], release: str | None = None) -> bool:
    """Omit injected containers from authored input; retain application sidecars."""
    _reference, digest = split_image(container.get("image"))
    command = container.get("command") or []
    if c8s_at_least(release, (0, 41, 0)):
        argv = command + (container.get("args") or [])
        return (digest in core_digests and container.get("name") in INJECTED_NAMES
                and len(argv) >= 2 and argv[0] == "/c8s" and argv[1] in INJECTED_MODES)
    return digest in core_digests and bool(command) and command[0] in INJECTED_ENTRYPOINTS


# The controller annotation that names the ranges of an exit whose address the
# deployment sets after the release render (router.discovery.apiServer.cidrs).
EGRESS_CIDRS_ANNOTATION = "inference.confidential.ai/egress-cidrs"
# C8s refuses an exit broader than /16 (pkg/allowlist minEgressBits4) and
# more than 8 exits in one entry (MaxEgress).
MIN_EGRESS_PREFIX = 16
MAX_EGRESS = 8
# The IPv4 ranges no C8s exit may overlap (pkg/allowlist nonUnicastRanges).
NON_UNICAST_RANGES = tuple(ipaddress.IPv4Network(text) for text in
                           ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"))


def egress_ranges(label: str, value: str) -> list[str]:
    """The IPv4 ranges of an egress-cidrs annotation, each checked as C8s checks it."""
    ranges = []
    for text in value.split(","):
        try:
            network = ipaddress.IPv4Network(text, strict=True)
        except ValueError as error:
            raise GenerationError(f"{label}: {EGRESS_CIDRS_ANNOTATION} has a bad IPv4 range {text!r}: {error}") from error
        if "/" not in text or network.prefixlen < MIN_EGRESS_PREFIX:
            raise GenerationError(
                f"{label}: {EGRESS_CIDRS_ANNOTATION} range {text} must be a.b.c.d/n with n from {MIN_EGRESS_PREFIX} to 32")
        if any(network.overlaps(special) for special in NON_UNICAST_RANGES):
            raise GenerationError(f"{label}: {EGRESS_CIDRS_ANNOTATION} range {text} is not a range of unicast hosts")
        ranges.append(str(network))
    if len(set(ranges)) != len(ranges) or len(ranges) > MAX_EGRESS:
        raise GenerationError(f"{label}: {EGRESS_CIDRS_ANNOTATION} must name at most {MAX_EGRESS} distinct ranges")
    return ranges


def declared_egress(controller: dict[str, Any], item: dict[str, Any]) -> list[dict[str, Any]]:
    """The exits of a policy item that declares `egress` (C8s #1047).

    Each hostAliases address of the pod is one /32 exit on the declared port,
    so the chart value that names the destination is also the exit. A pod
    with hostAliases whose item declares no egress is refused: without the
    exit, the node drops every connection to those addresses.

    A controller with the egress-cidrs annotation gets one exit per range on
    the declared port, in place of its hostAliases addresses. The deployment
    sets such an address after the release render (the router's API server
    address), so the render knows only the ranges the address can be in.
    """
    aliases = controller["spec"]["template"]["spec"].get("hostAliases", [])
    annotation = controller.get("metadata", {}).get("annotations", {}).get(EGRESS_CIDRS_ANNOTATION)
    if "egress" not in item:
        if aliases or annotation is not None:
            raise GenerationError(f"{item['controller']}: its pod pins hostAliases addresses, and the policy declares no egress")
        return []
    if annotation is not None:
        cidrs = egress_ranges(item["controller"], annotation)
    elif aliases:
        cidrs = [f"{alias['ip']}/32" for alias in aliases]
    else:
        raise GenerationError(f"{item['controller']}: declares egress, and its pod has no hostAliases address")
    # `ports`: more than one exit port (for example a model mirror on 80 and a model server on 443); every
    # address gets each port. `port`: the one port.
    egress = item["egress"]
    ports = egress.get("ports") if "ports" in egress else [egress.get("port")]
    if not (isinstance(ports, list) and ports and all(isinstance(port, int) and 0 < port < 65536 for port in ports)
            and len(set(ports)) == len(ports)):
        raise GenerationError(f"{item['controller']}: egress needs port, or ports: distinct TCP ports")
    exits = [{"cidr": cidr, "port": port} for cidr in cidrs for port in ports]
    if len(exits) > MAX_EGRESS:
        raise GenerationError(f"{item['controller']}: {len(exits)} exits ({len(cidrs)} addresses x {len(ports)} ports); "
                              f"C8s admits at most {MAX_EGRESS}")
    return sorted(exits, key=lambda exit: (ipaddress.ip_network(exit["cidr"]), exit["port"]))


def derive(
    executable: Path,
    name: str,
    controller: dict[str, Any],
    env_policies: dict[str, Any],
    mount_policies: dict[str, Any],
    secret_reads: list[str],
) -> dict[str, Any]:
    if controller["kind"] == "PodTemplate":
        # c8s derives from a Pod. Job metadata is never part of the command.
        controller = {"apiVersion": "v1", "kind": "Pod", **controller["spec"]["template"]}
    with tempfile.TemporaryDirectory(prefix="release-allowlist-") as directory:
        base = Path(directory)
        (base / "object.json").write_text(json.dumps(controller))
        (base / "env.json").write_text(json.dumps(env_policies))
        (base / "mounts.json").write_text(json.dumps(mount_policies))
        command = [
            str(executable), "allowlist", "derive", name, str(base / "object.json"),
            "--env-file", str(base / "env.json"), "--mounts-file", str(base / "mounts.json"),
            "-o", "json",
        ]
        for path in secret_reads:
            command += ["--secret-read", path]
        entry = json.loads(run(command))
    return entry[name] if name in entry else entry


def entry_containers(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """The init containers and containers of an allowlist entry; C8s writes an empty list as null."""
    return (entry.get("initContainers") or []) + (entry.get("containers") or [])


# The signed C8s release of each pin, by (release, source commit): its verified
# statement and its allowlist seed. One render reads them more than once.
SIGNED_RELEASES: dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any]]] = {}


def signed_c8s_release(c8s: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """The statement of the pinned C8s release and its allowlist seed.

    cosign must verify the statement against the C8s release workflow, the
    statement must name the pinned release and source commit, and the seed
    asset must have the SHA-256 that the statement names. A pin without a
    signed release, for example a dev build, has no seed.
    """
    key = (c8s["release"], c8s["sourceCommit"])
    if key not in SIGNED_RELEASES:
        try:
            SIGNED_RELEASES[key] = c8s_releases.verified_seed(c8s)
        except c8s_releases.ReleaseError as error:
            raise GenerationError(str(error)) from error
    signed, seed = SIGNED_RELEASES[key]
    return copy.deepcopy(signed), copy.deepcopy(seed)


def core_seed(c8s: dict[str, Any]) -> dict[str, Any]:
    """The seed entries the release allowlist must mirror: the signed seed asset of the pinned C8s release."""
    _signed, seed = signed_c8s_release(c8s)
    return seed["workloads"]


def component_set_file(c8s: dict[str, Any]) -> bytes:
    try:
        return c8s_releases.component_set_file(c8s, ROOT)
    except c8s_releases.ReleaseError as error:
        raise GenerationError(str(error)) from error


def component_set_version(c8s: dict[str, Any]) -> str:
    """The key of the pinned release's component set: the C8s release without its leading `v`."""
    return c8s["release"].removeprefix("v")


def components_section(c8s: dict[str, Any]) -> dict[str, Any]:
    """The components section every deployment allowlist carries: the set of the pinned release under its version, alone."""
    document = json.loads(component_set_file(c8s))
    version = component_set_version(c8s)
    if (document.get("schema") != "c8s.allowlist/v1" or document.get("workloads")
            or list(document.get("components", {})) != [version]):
        raise GenerationError(f"the C8s component set file does not hold the set {version} alone")
    return document["components"]


def component_set_pin(c8s: dict[str, Any]) -> dict[str, str]:
    try:
        return c8s_releases.component_set_pin(c8s, ROOT)
    except c8s_releases.ReleaseError as error:
        raise GenerationError(str(error)) from error


def render_component_set(executable: Path, inputs: dict[str, Any]) -> bytes:
    """Render the component set file with `c8s node-image render`.

    `inputs` names the hardware platform, the kubelet and Helm versions of the
    worker image build, and the core images. The CLI runs Helm, which must be
    the version that `inputs` names.
    """
    found = run(["helm", "version", "--template", "{{.Version}}"]).decode().strip()
    if found != inputs["helmVersion"]:
        raise GenerationError(f"the C8s component set renders with Helm {inputs['helmVersion']}; "
                              f"put it first on PATH, not {found}")
    images = {split_image(image)[0].rsplit("/", 1)[-1]: split_image(image) for image in inputs["coreImages"]}
    if not {"c8s-operator", "armtls-mesh", "volumed"} <= set(images):
        raise GenerationError("the C8s node image render needs the c8s-operator, armtls-mesh and volumed images")
    with tempfile.TemporaryDirectory(prefix="c8s-node-image-") as directory:
        run([str(executable), "node-image", "render", "--hardware-platform", inputs["hardwarePlatform"],
             "--kube-version", inputs["kubeVersion"],
             "--image-repository", images["c8s-operator"][0], "--image-digest", images["c8s-operator"][1],
             "--armtls-mesh-image-repository", images["armtls-mesh"][0],
             "--armtls-mesh-image-digest", images["armtls-mesh"][1],
             "--volumed-image-repository", images["volumed"][0], "--volumed-image-digest", images["volumed"][1],
             "--output-dir", directory])
        return (Path(directory) / "component-set.json").read_bytes()


def verify_component_set(c8s: dict[str, Any]) -> None:
    """Require the component set file of the pinned commit to have the SHA-256 that the signed statement
    of the pinned C8s release names."""
    signed, _seed = signed_c8s_release(c8s)
    try:
        expected = c8s_releases.signed_component_set_sha256(signed, c8s_releases.PLATFORM)
    except c8s_releases.ReleaseError as error:
        raise GenerationError(str(error)) from error
    if hashlib.sha256(component_set_file(c8s)).hexdigest() != expected:
        raise GenerationError(f"the C8s component set file is not the file that the signed c8s {c8s['release']} "
                              "statement names")


def core_entries(images: list[str], seed: dict[str, Any]) -> dict[str, Any]:
    """Mirror the chart's seed: every entry as rendered, nothing else.

    The seed asset of the C8s release is in canonical form, so the mirrored
    entries are the canonical allowlist's entries byte for byte and the
    manifest contract can require equality.

    The seed pins each component shape's command exactly: at the image
    entrypoint, at a command that extends it (`/c8s get-cert`), or at a
    command of its own (c8s v0.66.0+ runs the router's nginx image as
    `/bin/sh /usr/lib/c8s/router-nginx/reload.sh`). A core image the seed does not bind runs on the node, never as
    a pod (nri-image-policy), and gets no entry.
    """
    for name, entry in seed.items():
        for container in entry_containers(entry):
            image = container.get("image", "")
            if image not in images:
                continue
            if container.get("command", {}).get("policy") != "exact" or not container["command"].get("argv"):
                raise GenerationError(f"seed entry {name} does not preserve its component command pin")
    return copy.deepcopy(seed)


def canonicalize(document: dict[str, Any], tool: Path | None) -> bytes:
    data = json.dumps(document).encode()
    if tool is not None:
        return run([str(tool), "-"], stdin=data)
    return run(["go", "run", ".", "-"], stdin=data, cwd=CANONICAL_TOOL)


# ---------------------------------------------------------------------------
# Generation
# ---------------------------------------------------------------------------


def container_policies(
    controller: dict[str, Any],
    accounts: dict[str, dict[str, Any]],
    image_env: dict[str, Any],
    policy: dict[str, Any],
    cdi: dict[str, Any] | None,
    c8s: dict[str, Any],
    core_digests: set[str],
    errors: list[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The env and mounts policy of each container of the controller, by name.

    An injected container (is_carved_out) takes `any`. From c8s v0.137.0 every
    other container of a pod that mounts its service-account volume declares
    it. A container whose inputs are not pinned adds its error to `errors`.
    """
    pod = controller["spec"]["template"]["spec"]
    service_account = (c8s_at_least(feature_release(c8s), SERVICE_ACCOUNT_DECLARED_SINCE)
                       and automounts_service_account(pod, accounts))
    env_policies: dict[str, Any] = {}
    mount_policies: dict[str, Any] = {}
    for container in pod.get("initContainers", []) + pod.get("containers", []):
        name = container["name"]
        if is_carved_out(effective_process(container, image_env.get(container["image"], {})),
                         core_digests, feature_release(c8s)):
            env_policies[name] = {"policy": "any"}
            mount_policies[name] = {"policy": "any"}
            continue
        try:
            env_policies[name] = env_policy(container_env(controller, container, image_env, policy, cdi))
            rules = container_mounts(controller, container, cdi, c8s_release=feature_release(c8s))
            mount_policies[name] = {"policy": "exact", "rules": rules} if rules else {"policy": "deny"}
            if service_account:
                mount_policies[name]["serviceAccount"] = True
        except GenerationError as error:
            errors.append(str(error))
    return env_policies, mount_policies


def generate(
    deployment: release_spec.Deployment,
    executable: Path,
    tool: Path | None,
    *,
    overlay: Path,
    image_env: dict[str, Any],
    c8s: dict[str, Any],
) -> bytes:
    """Return the canonical allowlist bytes of the deployment.

    `overlay` is the values file with the image digests of the framework
    release, `image_env` holds the configuration of every rendered image, and
    `c8s` is the C8s pin of the framework release (release/spec.yaml).
    """
    policy = read_json(deployment.policy)
    if policy.get("schema") != POLICY_SCHEMA:
        raise GenerationError(f"{deployment.relative(deployment.policy)} has the wrong schema")
    verify_c8s_binary(executable, c8s["sourceCommit"], c8s["release"])
    node_image = f"{c8s['nodeImage']['reference']}@{c8s['nodeImage']['digest']}"
    documents = render_chart(policy, deployment, overlay)
    rendered = controllers(documents)
    accounts = {item["metadata"]["name"]: item for item in documents if item.get("kind") == "ServiceAccount"}
    policy["workloads"] = slot_workloads(policy["workloads"], rendered)
    expected = {item["controller"] for item in policy["workloads"]}
    if set(rendered) != expected:
        raise GenerationError(
            f"the chart workloads differ from the policy: missing={sorted(expected - set(rendered))} "
            f"extra={sorted(set(rendered) - expected)}"
        )
    cdi = read_cdi(policy, node_image)
    for item in policy.get("additionalCdi", []):
        read_cdi(policy, node_image, item.get("driverVersion"))
    core_digests = {split_image(image)[1] for image in c8s["coreImages"]}
    workloads: dict[str, Any] = {}
    errors: list[str] = []
    for item in sorted(policy["workloads"], key=lambda value: value["name"]):
        controller = rendered[item["controller"]]
        driver = controller["metadata"].get("annotations", {}).get(NVIDIA_DRIVER_ANNOTATION)
        controller_cdi = cdi if driver is None else read_cdi(policy, node_image, driver)
        env_policies, mount_policies = container_policies(
            controller, accounts, image_env, policy, controller_cdi, c8s, core_digests, errors)
        if errors:
            continue
        reads = sorted(set(item.get("secretReads", [])) | set(volume_reads(controller)))
        explicit = json.loads(json.dumps(controller))
        explicit_pod = explicit["spec"]["template"]["spec"]
        for field in ("initContainers", "containers"):
            explicit_pod[field] = [
                effective_process(c, image_env.get(c["image"], {})) for c in explicit_pod.get(field, [])
            ] if field in explicit_pod else []
        entry = derive(executable, item["name"], explicit, env_policies, mount_policies, reads)
        # New c8s derive already omits injected names. Authored cds-attest
        # and allowlist-proxy must remain in the exact workload definition.
        if not c8s_at_least(feature_release(c8s), (0, 41, 0)):
            for field in ("initContainers", "containers"):
                entry[field] = [
                    c for c in entry.get(field, [])
                    if not (c["digest"] in core_digests and argv0(c) in INJECTED_ENTRYPOINTS)
                ]
        if exits := declared_egress(controller, item):
            # C8s #1049: the Trust Authority refuses an entry with exits unless it is pinned
            # like a secrets grant: no host mount rule, no open argv.
            for container in entry_containers(entry):
                if any(rule.get("kind") == "host" for rule in container.get("mounts", {}).get("rules", [])):
                    errors.append(f"{item['name']}: an entry with egress has a host mount")
                if container.get("mounts", {}).get("policy") not in {"exact", "deny"} or any(
                        container.get(field, {}).get("policy") not in {"exact", "deny"} for field in ("command", "args")):
                    errors.append(f"{item['name']}: an entry with egress must pin command, args and mounts")
            entry["egress"] = exits
        workloads[item["name"]] = entry
    if errors:
        raise GenerationError("the release allowlist has unpinned inputs:\n  - " + "\n  - ".join(errors))
    for name, entry in core_entries(c8s["coreImages"], core_seed(c8s)).items():
        if name in workloads:
            raise GenerationError(f"the core entry {name} collides with a workload")
        workloads[name] = entry
    canonical = canonicalize({"schema": "c8s.allowlist/v1", "workloads": workloads,
                              "components": components_section(c8s)}, tool)
    kept = json.loads(canonical)["workloads"]
    for name, entry in workloads.items():
        if kept[name].get("egress") != entry.get("egress"):
            raise GenerationError(f"{name}: the pinned c8s does not keep the declared egress (needs C8s #1047)")
    with tempfile.TemporaryDirectory(prefix="release-allowlist-lint-") as directory:
        candidate = Path(directory) / "allowlist.json"
        candidate.write_bytes(canonical)
        accepted = read_accepted_findings(deployment.accepted_findings) if deployment.accepted_findings else set()
        lint(executable, candidate, {finding for finding in accepted if finding[0] in workloads})
    return canonical


def read_accepted_findings(path: Path) -> set[tuple[str, str, str, str, str]]:
    """Read the reviewed lint findings that the release accepts."""
    if not path.is_file():
        return set()
    value = read_json(path)
    if value.get("schema") != "confidential.ai/release-accepted-lint-findings/v1":
        raise GenerationError(f"{path.name} has the wrong schema")
    for field in ("reason", "issue", "reviewedBy"):
        if not isinstance(value.get(field), str) or not value[field]:
            raise GenerationError(f"{path.name} needs a {field}")
    accepted = set()
    for item in value.get("findings", []):
        key = (item.get("entry"), item.get("rule"), item.get("variable"), item.get("mountKind"), item.get("mountPath"))
        if item.get("rule") != "search-path-overlaps-mount" or not all(isinstance(part, str) and part for part in key):
            raise GenerationError(f"{path.name} has an incomplete finding: {item}")
        if key in accepted:
            raise GenerationError(f"{path.name} lists a finding twice: {item}")
        accepted.add(key)
    return accepted


def lint(executable: Path, candidate: Path, accepted: set[tuple[str, str, str, str, str]]) -> None:
    """Run `c8s allowlist lint --strict`, allowing only the accepted findings.

    Every finding must be one that the accepted lint findings list,
    and every listed finding must still appear. A line the parser does not
    know is a failure.
    """
    result = subprocess.run(
        [str(executable), "allowlist", "lint", "--strict", str(candidate)],
        capture_output=True, check=False,
    )
    lines = [line.strip() for line in (result.stdout + result.stderr).decode("utf-8", "replace").splitlines() if line.strip()]
    if result.returncode == 0 and not accepted:
        return
    seen: set[tuple[str, str, str, str, str]] = set()
    unknown: list[str] = []
    summary = None
    for line in lines:
        match = SEARCH_PATH_FINDING.fullmatch(line)
        if match:
            seen.add((match["entry"], "search-path-overlaps-mount", match["variable"], match["kind"], match["path"]))
            continue
        count = LINT_SUMMARY.fullmatch(line)
        if count and summary is None:
            summary = int(count["count"])
            continue
        unknown.append(line)
    problems = [f"a lint line is not an accepted finding: {line}" for line in unknown]
    problems += [f"a lint finding is not accepted: {key}" for key in sorted(seen - accepted)]
    problems += [f"an accepted finding no longer appears; remove it: {key}" for key in sorted(accepted - seen)]
    if result.returncode != 0 and summary != len(seen):
        problems.append(f"lint reported {summary} findings, and {len(seen)} were parsed")
    if result.returncode == 0 and seen:
        problems.append("lint passed but printed findings")
    if problems:
        raise GenerationError("c8s allowlist lint --strict failed:\n  - " + "\n  - ".join(problems))


def volume_reads(controller: dict[str, Any]) -> list[str]:
    annotations = controller["spec"]["template"].get("metadata", {}).get("annotations", {})
    encoded = annotations.get("confidential.ai/c8s-volumes", "")
    return sorted({entry.partition("=")[2] for entry in encoded.split(",") if entry})


def image_config(image: str) -> dict[str, list[str]]:
    """Read the `ENV`, `ENTRYPOINT`, and `CMD` of one digest-pinned image with crane."""
    split_image(image)
    config = json.loads(run(["crane", "config", image])).get("config", {})
    return {
        "env": config.get("Env") or [],
        "entrypoint": config.get("Entrypoint") or [],
        "cmd": config.get("Cmd") or [],
    }


def refresh_image_config(spec: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    """Record the configuration of every pinned image that this repository does not build."""
    images = set(spec["c8s"]["coreImages"])
    for image in spec.get("images", {}).values():
        if not image.startswith(release_spec.REPOSITORY_IMAGES):
            split_image(image)
            images.add(image)
    return {image: image_config(image) for image in sorted(images)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh-image-config", action="store_true", required=True,
                        help="record the image configuration of the pinned images")
    parser.parse_args()
    try:
        path = release_spec.IMAGE_CONFIG
        path.parent.mkdir(parents=True, exist_ok=True)
        record = refresh_image_config(release_spec.read_spec())
        path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    except (GenerationError, release_spec.SpecError, OSError, KeyError) as error:
        print(f"generate-release-allowlist: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"imageConfig": str(path)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
