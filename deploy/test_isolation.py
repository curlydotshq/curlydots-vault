# /// script
# dependencies = ["PyYAML>=6,<7"]
# ///
import unittest
from pathlib import Path

import yaml


VAULT = "curlydots-vault"
WORKER = "curlydots-ai-worker"
MYSQL_HOST = "replace-with-cluster.db.ondigitalocean.com"
PROVIDERS = ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"]
APP = "k8s:app.kubernetes.io/name"
SA = "io.cilium.k8s.policy.serviceaccount"
NS = "k8s:io.kubernetes.pod.namespace"
resources = [doc for path in Path(__file__).parent.glob("*.yaml")
             for doc in yaml.safe_load_all(path.read_text())]


def resource(kind, namespace):
    doc, = (r for r in resources if r["kind"] == kind and
            r["metadata"].get("namespace", r["metadata"]["name"]) == namespace)
    return doc


def endpoint(labels, port, direction="toEndpoints"):
    return {direction: [{"matchLabels": labels}],
            "toPorts": [{"ports": [{"port": str(port), "protocol": "TCP"}]}]}


class Isolation(unittest.TestCase):
    def test_only_internal_mtls_service(self):
        self.assertEqual(len(resources), 11)
        service = resource("Service", VAULT)
        self.assertEqual(service["metadata"]["name"], "vault")
        self.assertEqual(service["spec"], {
            "type": "ClusterIP", "selector": {"app.kubernetes.io/name": "vault"},
            "ports": [{"name": "mtls", "port": 8443, "targetPort": "mtls"}],
        })

    def test_default_deny_and_least_privilege(self):
        for ns, name in [(VAULT, "vault"), (WORKER, "ai-worker")]:
            labels = resource("Namespace", ns)["metadata"]["labels"]
            self.assertEqual(labels["pod-security.kubernetes.io/enforce"], "restricted")
            self.assertEqual(resource("NetworkPolicy", ns)["spec"], {
                "podSelector": {}, "policyTypes": ["Ingress", "Egress"],
            })
            policy = resource("CiliumNetworkPolicy", ns)
            self.assertNotIn("specs", policy)
            spec = policy["spec"]
            self.assertEqual(spec["endpointSelector"], {"matchLabels": {APP: name, SA: name}})
            self.assertEqual(spec.get("ingress", []), [endpoint(
                {NS: WORKER, APP: "ai-worker", SA: "ai-worker"}, 8443, "fromEndpoints"
            )] if ns == VAULT else [])
            dns = [MYSQL_HOST]
            allowed = [{
                "toFQDNs": [{"matchName": MYSQL_HOST}],
                "toPorts": [{"ports": [{"port": "25060", "protocol": "TCP"}]}],
            }]
            if ns == WORKER:
                dns += ["redis.curlydots.svc.cluster.local", "vault.curlydots-vault.svc.cluster.local"]
                allowed += [endpoint({NS: "curlydots", APP: "redis"}, 6379),
                            endpoint({NS: VAULT, APP: "vault", SA: "vault"}, 8443)]
            allowed += [{
                "toEndpoints": [{"matchLabels": {NS: "kube-system", "k8s:k8s-app": "kube-dns"}}],
                "toPorts": [{"ports": [{"port": "53", "protocol": "ANY"}],
                             "rules": {"dns": [{"matchName": h} for h in dns + PROVIDERS]}}],
            }, {
                "toFQDNs": [{"matchName": h} for h in PROVIDERS],
                "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}], "serverNames": PROVIDERS}],
            }]
            self.assertCountEqual(spec["egress"], allowed)

    def test_pod_identity_and_secrets(self):
        for ns, name in [(VAULT, "vault"), (WORKER, "ai-worker")]:
            account = resource("ServiceAccount", ns)
            self.assertEqual(account["metadata"]["name"], name)
            self.assertIs(account["automountServiceAccountToken"], False)
            spec = resource("Deployment", ns)["spec"]
            self.assertEqual(spec["replicas"], 2)
            self.assertEqual(spec["template"]["metadata"]["labels"]["app.kubernetes.io/name"], name)
            pod = spec["template"]["spec"]
            self.assertEqual(pod["serviceAccountName"], name)
            self.assertIs(pod["automountServiceAccountToken"], False)
            self.assertIs(pod["securityContext"]["runAsNonRoot"], True)
            self.assertEqual(pod["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
            container, = pod["containers"]
            self.assertEqual(container["securityContext"], {
                "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
            })
            self.assertNotIn("envFrom", container)
            mounts = {m["name"]: m for m in container["volumeMounts"]}
            secrets = {}
            for volume in pod["volumes"]:
                if "secret" in volume:
                    mount = mounts[volume["name"]]
                    self.assertIs(mount["readOnly"], True)
                    self.assertEqual(volume["secret"]["defaultMode"], 0o440)
                    secrets[volume["secret"]["secretName"]] = mount["mountPath"]
            self.assertEqual(secrets, {"vault-material": "/run/vault"} if ns == VAULT else {
                "worker-runtime": "/app/.env", "vault-client": "/run/client",
            })

    def test_worker_mysql_tls(self):
        pod = resource("Deployment", WORKER)["spec"]["template"]["spec"]
        worker, = pod["containers"]
        env = {v["name"]: v.get("value") for v in worker["env"]}
        for key, value in {
            "DB_CONNECTION": "mysql", "DB_URL": "", "DB_SOCKET": "",
            "DB_HOST": MYSQL_HOST, "DB_PORT": "25060",
            "MYSQL_ATTR_SSL_CA": "/doca/ca-certificate.crt",
        }.items():
            self.assertEqual(env[key], value)
        self.assertIn({"name": "mysql-ca", "mountPath": "/doca", "readOnly": True},
                      worker["volumeMounts"])
        self.assertIn({"name": "mysql-ca", "configMap": {
            "name": "digitalocean-mysql-ca", "optional": False,
            "items": [{"key": "ca-certificate.crt", "path": "ca-certificate.crt"}],
        }}, pod["volumes"])

    def test_worker_queue_and_transport(self):
        vault, worker = [resource("Deployment", ns)["spec"]["template"]["spec"]["containers"][0]
                         for ns in (VAULT, WORKER)]
        self.assertEqual(vault["ports"], [{"name": "mtls", "containerPort": 8443}])
        self.assertEqual({v["name"]: v["value"] for v in vault["env"]}, {
            "VAULT_ADDR": ":8443", "VAULT_MODE": "live", "VAULT_DIR": "/run/vault",
        })
        self.assertEqual(worker["command"], ["php", "artisan", "queue:work", "redis", "--queue=ai-vault",
                                             "--tries=1", "--timeout=330", "--no-interaction"])
        env = {v["name"]: v for v in worker["env"]}
        self.assertEqual(env["EXTERNAL_SERVICES_MODE"]["value"], "live")
        for key, value in {
            "ENABLED": "true", "VAULT_ENABLED": "true", "PROCESS_ROLE": "worker",
            "WORKER_QUEUE": "ai-vault", "VAULT_URL": "https://vault.curlydots-vault.svc.cluster.local:8443",
            "VAULT_CA": "/run/client/ca.pem", "VAULT_CERT": "/run/client/client.pem",
            "VAULT_KEY": "/run/client/client.key",
        }.items():
            self.assertEqual(env["AI_CREDENTIALS_" + key]["value"], value)
        for key in ["AI_CREDENTIALS_ATTESTATIONS", "AI_CREDENTIALS_VAULT_PUBLIC_KEY"]:
            self.assertEqual(env[key]["valueFrom"]["configMapKeyRef"]["key"], key)


if __name__ == "__main__":
    unittest.main()
