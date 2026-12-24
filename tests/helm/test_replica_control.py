"""Contract tests for the rendered client, the operator CLI and c8s policies."""
import json
import os
import runpy
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from test_pair_layout import ROOT, VOLUME, documents, load, named, render

# The release builder packages every chart file. Never add a .pyc to its inputs.
with patch.object(sys, "dont_write_bytecode", True):
    CLIENT = load("replica_control", ROOT / "helm/confidential-inference/files/replica-control.py")
GEN = load("control_allowlist", ROOT / "scripts/generate-release-allowlist.py")
ADMIT = load("control_admission", ROOT / "scripts/check-c8s-admission.py")
CLI = runpy.run_path(str(ROOT / "scripts/ci"))
WORKER = "baf4ff9b-5b1c-4d11-94c3-b1500ff72988"
TARGETS = {"blue-0": ["pd-a", "model"], "blue-1": ["pd-b", "model"], "0": ["pd-c", "other"]}
TASK = {"replica": "blue-0", "ip": "10.0.0.1", "router": "10.0.0.4"}
PATH = "/workers/" + WORKER + "/drain"


class TemplateTests(unittest.TestCase):
    def test_only_the_inert_template_and_network_policies_are_added(self):
        args = (*VOLUME, "--set", "router.maxConcurrentRequests=1024", "--set-json",
                "inference.additionalPairPools=" + json.dumps([
                    {"name": "blue", "replicas": 2, "servedModelName": "model-blue"}]))
        before = documents(render(*args))
        after = documents(render(*args, "--set", "replicaControl.enabled=true"))
        self.assertEqual(before, [d for d in after if not d["metadata"]["name"].startswith("replica-control")])
        self.assertEqual(len(after), len(before) + 4)
        control = named(after, "PodTemplate", "replica-control")
        [(_, metadata, pod)] = ADMIT.pods([control])
        self.assertEqual(metadata["annotations"]["confidential.ai/cw"], "replica-control")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["restartPolicy"], "Never")
        client, = pod["containers"]
        self.assertEqual(client["args"][:3], ["-I", "-B", "-c"])
        ids = json.loads(next(v["value"] for v in client["env"] if v["name"] == "TARGETS"))
        self.assertEqual(ids["blue-0"], ["pd-router-blue-0", "model-blue"])
        self.assertEqual(ids["blue-1"], ["pd-router-blue-1", "model-blue"])
        self.assertNotEqual(ids["0"][1], "model-blue")
        policy = {"kubernetes": {"serviceHost": "10.0.0.1"}}
        controller = GEN.controllers(after)["PodTemplate/replica-control"]

        def env():
            return GEN.env_policy(GEN.container_env(controller, client, {client["image"]: {"env": []}},
                                                    policy, None))
        rules = env()["variables"]
        self.assertEqual([k for k in rules if rules[k].get("present")], ["REPLICA_REQUEST"])
        self.assertEqual(rules["HOSTNAME"], {"exact": "replica-control"})
        client["env"][-1]["name"] = "PYTHONPATH"
        with self.assertRaises(GEN.GenerationError):
            env()

    def test_optional_pull_secret_without_a_service_account_token(self):
        for secret in ("", "ghcr-pull"):
            found = documents(render(*VOLUME, "--set", "replicaControl.enabled=true",
                                     "--set-string", "imagePullSecret.name=" + secret))
            pod = named(found, "PodTemplate", "replica-control")["template"]["spec"]
            self.assertEqual(pod.get("imagePullSecrets"), [{"name": secret}] if secret else None)
            self.assertFalse(pod["automountServiceAccountToken"])

    @unittest.skipUnless(os.environ.get("C8S_RELEASE_CLI"), "set C8S_RELEASE_CLI to verify the signed seed online")
    def test_pinned_cli_derives_and_lints_the_control_entry(self):
        release = runpy.run_path(str(ROOT / "tests/release-v1/test_release_tools.py"))
        cli = Path(os.environ["C8S_RELEASE_CLI"]).resolve()
        staging = json.loads(release["staging_allowlist"](cli))
        docs = documents(render(*VOLUME, "--set", "replicaControl.enabled=true,imagePullSecret.name=pull"))
        controller = GEN.controllers(docs)["PodTemplate/replica-control"]
        errors = []
        env, mounts = GEN.container_policies(controller, {}, release["REPOSITORY_CONFIGS"],
                                              json.loads(release["STAGING"].policy.read_bytes()), None,
                                              release["SPEC"].read_spec()["c8s"], set(), errors)
        self.assertEqual(errors, [])
        entry = GEN.derive(cli, "replica-control", controller, env, mounts, [])
        self.assertFalse(entry.get("egress") or entry.get("secretReads"))
        client, = entry["containers"]
        for field in ("command", "args"):
            self.assertEqual(client[field]["policy"], "exact")
            self.assertEqual(client[field]["argv"], controller["template"]["spec"]["containers"][0][field])
        self.assertEqual(client["mounts"]["policy"], "deny")
        variables = client["env"]["variables"]
        self.assertEqual([key for key, rule in variables.items() if rule.get("present")], ["REPLICA_REQUEST"])
        staging["workloads"]["replica-control"] = entry
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "allowlist.json"
            candidate.write_bytes(GEN.canonicalize(staging, None))
            GEN.lint(cli, candidate, set())

    def test_multiple_routers_fail_closed(self):
        result = render(*VOLUME, "--set", "replicaControl.enabled=true,router.replicas=2", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exactly one discovery router", result.stderr)


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.target = {"url": "http://10.0.0.1:8040", "id": WORKER, "model_id": "model",
                       "worker_type": "regular", "connection_mode": "HTTP", "is_healthy": True}
        self.peer = dict(self.target, url="http://10.0.0.2:8040", id="second")
        self.rows = [self.target, self.peer, dict(self.peer, url="http://10.0.0.3:8040", model_id="other")]
        self.drain = {"worker_id": WORKER, "url": self.target["url"], "draining": True, "active_requests": 0}
        self.calls = []
        self.probe_ok = True
        self.enterContext(patch.dict(os.environ, TARGETS=json.dumps(TARGETS), ROUTER="router",
                                     ROUTER_PORT="30000", PD_PORT="8040"))
        self.enterContext(patch.object(CLIENT, "resolve", side_effect={
            "router": TASK["router"], "c8s-pd-a": TASK["ip"], "c8s-pd-b": "10.0.0.2",
            "c8s-pd-c": "10.0.0.3"}.__getitem__))
        self.enterContext(patch.object(CLIENT, "request", side_effect=self.request))

    def request(self, ip, port, path, method="GET", body=None, allow=(200,)):
        self.calls.append((ip, method, path))
        if path == "/workers":
            return {"workers": self.rows}
        if path == "/readiness":
            return None
        if path == "/v1/chat/completions":
            self.assertEqual(body["max_tokens"], 1)
            return {"choices": [{"message": {}}]} if self.probe_ok else {"choices": []}
        self.assertEqual(path, PATH)
        if method == "POST":
            self.rows.remove(self.target)
        return self.drain

    def execute(self, action, **changes):
        return CLIENT.run({**TASK, "action": action, "worker": WORKER, **changes})

    def test_no_peer_in_the_same_model(self):
        self.peer["is_healthy"] = False
        self.assertFalse(self.execute("status", worker=None)["peer"])
        with self.assertRaisesRegex(CLIENT.Refused, "no_healthy_peer"):
            self.execute("drain")
        self.assertTrue(all(call[1] == "GET" for call in self.calls))

    def test_changed_registration_or_bad_canary_never_posts_a_drain(self):
        self.probe_ok = False
        with self.assertRaisesRegex(CLIENT.Refused, "canary"):
            self.execute("drain")
        self.probe_ok = True
        self.target["id"] = "new"
        with self.assertRaisesRegex(CLIENT.Refused, "registration_changed"):
            self.execute("drain")
        self.assertNotIn((TASK["router"], "POST", PATH), self.calls)

    def test_unknown_target_and_stale_identity_send_no_mutation(self):
        for changes in ({"replica": "../../foo"}, {"worker": "../bad"}, {"router": "10.0.0.8"},
                        {"ip": "127.0.0.1"}, {"wait": -1}):
            with self.assertRaises((CLIENT.Refused, ValueError)):
                self.execute("drain", **changes)
        self.assertTrue(all(call[1] == "GET" for call in self.calls))

    def test_wait_for_active_then_canary_before_release(self):
        self.drain["active_requests"] = 2
        self.assertEqual(self.execute("drain"), {"state": "draining", "active": 2, "peer": True})
        self.calls.clear()
        with self.assertRaisesRegex(CLIENT.Refused, "still_active"):
            self.execute("resume")
        self.assertTrue(all(call[1] == "GET" for call in self.calls))
        with patch.object(CLIENT.time, "sleep", side_effect=lambda _: self.drain.update(active_requests=0)):
            self.assertEqual(self.execute("status", wait=10)["state"], "drained")
        self.probe_ok = False
        with self.assertRaisesRegex(CLIENT.Refused, "canary"):
            self.execute("resume")
        self.assertFalse(any(call[1] == "DELETE" for call in self.calls))
        self.probe_ok = True
        self.assertEqual(self.execute("resume")["state"], "verify_registration")
        self.assertEqual(self.calls[-2:], [(TASK["ip"], "POST", "/v1/chat/completions"),
                                          (TASK["router"], "DELETE", PATH)])

    def test_missing_or_malformed_status_is_never_zero(self):
        self.rows.remove(self.target)
        for record in (dict(self.drain, url="http://wrong"), dict(self.drain, active_requests=False),
                       dict(self.drain, active_requests=-1), dict(self.drain, draining=False), None):
            self.drain = record
            with self.assertRaises(CLIENT.Refused):
                self.execute("status")


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.control = object.__new__(CLI["Control"])
        self.control.namespace = "demo"
        self.control.replica = "blue-0"
        self.identity = dict(TASK, router_uid="r", pd_uid="p", router_start="started")
        self.pod = {"metadata": {"labels": {CLI["ELIGIBLE"]: "true"}}}
        self.control.snapshot = Mock(return_value=(self.identity, self.pod))
        self.control.kube = Mock(return_value=None)
        self.control.launch = Mock()
        self.control.eligibility = Mock()

    def record(self, **overrides):
        task = {**self.identity, "worker": WORKER, **overrides}
        self.control.kube.return_value = {
            "metadata": {"uid": "lock"}, "status": {"conditions": [{"type": "Complete", "status": "True"}]},
            "spec": {"template": {"metadata": {"annotations": {CLI["REQUEST"]: json.dumps(task)}}}}}

    def test_snapshot_uses_the_cw_annotation_and_router_process_even_with_a_sidecar(self):
        def pod(component):
            return {"metadata": {"labels": {"app.kubernetes.io/component": component},
                                 "uid": component}, "status": {"podIP": "10.0.0.1"}}
        router, pd = pod("sglang-router"), pod("pd-router")
        router["status"].update(conditions=[{"type": "Ready", "status": "True"}],
                                containerStatuses=[{"name": "mesh", "containerID": "sidecar"},
                                                   {"name": "sglang-router", "ready": True, "containerID": "app"}])
        pd["metadata"]["labels"]["confidential.ai/replica"] = self.control.replica
        pd["metadata"]["annotations"] = {"confidential.ai/cw": "pd-blue-0"}
        self.control.pd_name = "pd-blue-0"
        self.control.kube.return_value = {"items": [router, pd]}
        self.assertEqual(CLI["Control"].snapshot(self.control)[0]["router_start"], "app")
        pd["metadata"]["annotations"]["confidential.ai/cw"] = "other"
        with self.assertRaisesRegex(RuntimeError, "identity"):
            CLI["Control"].snapshot(self.control)

    def test_no_peer_no_mutation(self):
        self.control.launch.return_value = {"state": "serving", "peer": False, "worker": WORKER}
        with self.assertRaisesRegex(RuntimeError, "last healthy"):
            self.control.operate("drain", 1)
        self.control.launch.assert_called_once_with(self.identity, "status", None)
        self.control.eligibility.assert_not_called()

    def test_wrong_target_or_changed_router(self):
        for override in ({"replica": "blue-1"}, {"router_start": "restarted"}, {"pd_uid": "different"}):
            self.record(**override)
            with self.assertRaises(RuntimeError):
                self.control.operate("resume", 1)
        self.control.launch.assert_not_called()

    def test_timeout_preserves_lock(self):
        self.record()
        self.control.launch.return_value = {"state": "draining", "peer": True, "active": 3}
        with self.assertRaisesRegex(RuntimeError, "drain incomplete"):
            self.control.operate("drain", 0)
        self.control.eligibility.assert_called_once_with(self.identity, "false")
        self.assertEqual(self.control.kube.call_count, 1)

    def test_resume_retries_only_transient_registration_delay(self):
        self.record()
        self.control.launch.side_effect = [{"state": "verify_registration"}, RuntimeError("route_not_healthy"),
                                           {"state": "serving"}]
        with patch.object(CLI["time"], "sleep") as pause:
            self.assertEqual(self.control.operate("resume", 1)["state"], "serving")
            pause.assert_called_once_with(2)
        self.assertEqual([call.args[1] for call in self.control.launch.call_args_list], ["resume", "status", "status"])

    def test_release_preserves_lock_until_new_registration_confirmed(self):
        self.record()
        self.control.launch.side_effect = [{"state": "verify_registration"}, RuntimeError("no registration")]
        with self.assertRaisesRegex(RuntimeError, "no registration"):
            self.control.operate("resume", 1)
        self.control.eligibility.assert_called_once_with(self.identity, "true")
        self.assertEqual(self.control.kube.call_count, 1)
        self.control.launch.side_effect = [{"state": "verify_registration"}, {"state": "serving"}]
        self.control.operate("resume", 1)
        self.assertEqual(self.control.kube.call_args.kwargs["data"]["preconditions"], {"uid": "lock"})
