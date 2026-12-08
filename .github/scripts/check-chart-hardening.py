#!/usr/bin/env python3
"""Fails CI when a rendered Helm chart drops its pod hardening (W-99, NFR-5).

  check-chart-hardening.py RENDERED.yaml...   check `helm template` output
  check-chart-hardening.py --self-test        prove every check can fail

In every rendered file, every container and init container of every workload
(Deployment, DaemonSet, StatefulSet, Job, CronJob) must:

  * run as non-root: runAsNonRoot true and a numeric runAsUser above 0, set on
    the container or inherited from the pod;
  * have a read-only root filesystem;
  * have a seccomp profile of RuntimeDefault or Localhost, on the container or
    the pod (Unconfined, or none at all, fails);
  * drop ALL capabilities and add none, refuse privilege escalation, and not be
    privileged.

Each workload's pods must also be selected by a NetworkPolicy in the same file
that restricts ingress.

The same file lives in the ControlPlane, Gateway, Agent and Dashboard
repositories; keep the copies identical.
"""

import json
import shutil
import subprocess
import sys

WORKLOAD_KINDS = ("Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob")
SECCOMP_TYPES = ("RuntimeDefault", "Localhost")


def load_documents(path):
    """The YAML documents of a file: PyYAML where installed, else yq."""
    try:
        import yaml  # noqa: PLC0415

        with open(path, encoding="utf-8") as handle:
            return [doc for doc in yaml.safe_load_all(handle) if doc]
    except ImportError:
        pass
    if shutil.which("yq") is None:
        raise SystemExit("neither PyYAML nor yq is available to read " + path)
    out = subprocess.run(["yq", "-o=json", "-I=0", ".", path], check=True, capture_output=True, text=True)
    return [doc for doc in (json.loads(line) for line in out.stdout.splitlines() if line.strip()) if doc]


def pod_template(workload):
    spec = workload.get("spec") or {}
    if workload.get("kind") == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec")) or {}
    return spec.get("template") or {}


def container_problems(container, pod_context):
    context = container.get("securityContext") or {}

    def effective(key):
        return context[key] if key in context else pod_context.get(key)

    problems = []
    if effective("runAsNonRoot") is not True:
        problems.append("runAsNonRoot is not true")
    uid = effective("runAsUser")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid <= 0:
        problems.append("runAsUser is not a numeric non-root UID (got %r)" % (uid,))
    if context.get("readOnlyRootFilesystem") is not True:
        problems.append("readOnlyRootFilesystem is not true")
    seccomp = (effective("seccompProfile") or {}).get("type")
    if seccomp not in SECCOMP_TYPES:
        problems.append("seccompProfile is %r, not RuntimeDefault or Localhost" % (seccomp,))
    capabilities = context.get("capabilities") or {}
    if "ALL" not in (capabilities.get("drop") or []):
        problems.append("capabilities do not drop ALL")
    if capabilities.get("add"):
        problems.append("capabilities add %s" % (capabilities["add"],))
    if context.get("allowPrivilegeEscalation") is not False:
        problems.append("allowPrivilegeEscalation is not false")
    if context.get("privileged") is True:
        problems.append("privileged is true")
    return problems


def selects(policy, labels):
    selector = (policy.get("spec") or {}).get("podSelector") or {}
    if selector.get("matchExpressions"):
        return False  # not rendered by these charts; treat as unproven
    wanted = selector.get("matchLabels") or {}
    return all(labels.get(key) == value for key, value in wanted.items())


def restricts_ingress(policy):
    spec = policy.get("spec") or {}
    types = spec.get("policyTypes")
    # Without policyTypes, a policy restricts ingress.
    return types is None or "Ingress" in types


def check(path, documents):
    errors = []
    workloads = [doc for doc in documents if doc.get("kind") in WORKLOAD_KINDS]
    policies = [doc for doc in documents if doc.get("kind") == "NetworkPolicy"]
    if not workloads:
        errors.append("%s: no workload rendered" % path)
    for workload in workloads:
        name = "%s %s" % (workload["kind"], (workload.get("metadata") or {}).get("name"))
        template = pod_template(workload)
        pod = template.get("spec") or {}
        pod_context = pod.get("securityContext") or {}
        containers = [("container", c) for c in pod.get("containers") or []]
        containers += [("initContainer", c) for c in pod.get("initContainers") or []]
        if not containers:
            errors.append("%s: %s has no containers" % (path, name))
        for role, container in containers:
            for problem in container_problems(container, pod_context):
                errors.append("%s: %s %s %s: %s" % (path, name, role, container.get("name"), problem))
        labels = (template.get("metadata") or {}).get("labels") or {}
        if not any(selects(policy, labels) and restricts_ingress(policy) for policy in policies):
            errors.append("%s: %s: no NetworkPolicy selects its pods and restricts ingress" % (path, name))
    return errors


def hardened():
    """A minimal workload and policy that pass every check."""
    return [
        {
            "kind": "Deployment",
            "metadata": {"name": "w"},
            "spec": {
                "template": {
                    "metadata": {"labels": {"app": "w"}},
                    "spec": {
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 65532,
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": [
                            {
                                "name": "c",
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                            }
                        ],
                    },
                }
            },
        },
        {"kind": "NetworkPolicy", "spec": {"podSelector": {"matchLabels": {"app": "w"}}, "policyTypes": ["Ingress"]}},
    ]


def self_test():
    def container(docs):
        return docs[0]["spec"]["template"]["spec"]["containers"][0]["securityContext"]

    def pod(docs):
        return docs[0]["spec"]["template"]["spec"]["securityContext"]

    breakages = {
        "runAsNonRoot": lambda d: pod(d).pop("runAsNonRoot"),
        "root UID": lambda d: pod(d).__setitem__("runAsUser", 0),
        "named UID": lambda d: pod(d).__setitem__("runAsUser", "nonroot"),
        "container overrides to root": lambda d: container(d).__setitem__("runAsUser", 0),
        "writable root filesystem": lambda d: container(d).pop("readOnlyRootFilesystem"),
        "no seccomp": lambda d: pod(d).pop("seccompProfile"),
        "unconfined seccomp": lambda d: container(d).__setitem__("seccompProfile", {"type": "Unconfined"}),
        "capabilities kept": lambda d: container(d).pop("capabilities"),
        "capability added": lambda d: container(d)["capabilities"].__setitem__("add", ["NET_ADMIN"]),
        "privilege escalation": lambda d: container(d).pop("allowPrivilegeEscalation"),
        "privileged": lambda d: container(d).__setitem__("privileged", True),
        "no NetworkPolicy": lambda d: d.pop(1),
        "NetworkPolicy for other pods": lambda d: d[1]["spec"]["podSelector"].__setitem__("matchLabels", {"app": "x"}),
        "egress-only NetworkPolicy": lambda d: d[1]["spec"].__setitem__("policyTypes", ["Egress"]),
        "no workload": lambda d: d.pop(0),
        "unhardened init container": lambda d: d[0]["spec"]["template"]["spec"].__setitem__(
            "initContainers", [{"name": "init"}]
        ),
    }
    failed = []
    if check("hardened", hardened()):
        failed.append("the hardened fixture fails: %s" % check("hardened", hardened()))
    for label, breaking in breakages.items():
        docs = hardened()
        breaking(docs)
        if not check(label, docs):
            failed.append("not caught: " + label)
    for line in failed:
        print("::error::self-test: " + line)
    if failed:
        return 1
    print("self-test: all %d breakages caught" % len(breakages))
    return 0


def main(args):
    if args == ["--self-test"]:
        return self_test()
    if not args:
        print(__doc__)
        return 2
    errors = []
    for path in args:
        found = check(path, load_documents(path))
        errors += found
        if not found:
            print("%s: hardened" % path)
    for error in errors:
        print("::error::" + error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
