#!/usr/bin/env python3
"""Native recipe smoke acceptance only. Never a publishable candidate."""
import hashlib
import json
import os
import platform
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

NATIVE = {"amd64": ("x86_64", "X64"), "arm64": ("aarch64", "ARM64")}
SOCKET = "unix:///var/run/docker.sock"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def capture(*args):
    return subprocess.check_output(args, text=True, timeout=90).strip()

def check_native(arch, builder):
    need(arch in NATIVE, "unapproved platform")
    host, runner_arch = NATIVE[arch]
    need(platform.machine() == host and os.environ.get("RUNNER_ARCH") == runner_arch, "runner architecture mismatch")
    need(os.environ.get("DOCKER_HOST", "") in ("", SOCKET) and os.environ.get("DOCKER_CONTEXT", "") in ("", "default"), "unexpected Docker override")
    need(capture("docker", "context", "show") == "default", "unexpected Docker context")
    need(capture("docker", "context", "inspect", "default", "--format", "{{.Endpoints.docker.Host}}") == SOCKET, "Docker endpoint is not local socket")
    daemon = capture("docker", "info", "--format", "{{.OSType}}/{{.Architecture}}")
    need(daemon == "linux/" + host, "daemon architecture mismatch")
    need(re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", builder), "invalid builder")
    description = capture("docker", "buildx", "inspect", builder)
    endpoints = re.findall(r"(?m)^Endpoint:\s*(\S+)\s*$", description)
    need(re.search(r"(?m)^Driver:\s+docker-container\s*$", description)
         and endpoints in (["default"], [SOCKET])
         and re.findall(r"(?m)^Status:\s*(\S+)\s*$", description) == ["running"], "builder must be one local running node")
    platforms = re.findall(r"(?m)^Platforms:\s*(.+)$", description)
    need(len(platforms) == 1 and "linux/" + arch in {p.strip().rstrip("*") for p in platforms[0].split(",")}, "builder lacks native platform")
    return {"host": host, "runner_arch": runner_arch, "daemon": daemon, "endpoint": endpoints[0], "native": True}

def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def scan_exact_image(tag, receipt, work):
    image_id = receipt["image_id"]
    archive = work / "local-image.tar"
    sbom = work / "sbom.syft.json"
    report = work / "grype.json"
    scanner = work / "scanners"
    state = work / "scanner-home"
    state.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(state), "XDG_CACHE_HOME": str(state / "cache"),
           "GRYPE_MATCH_GOLANG_USING_CPES": "true", "GRYPE_MATCH_DOTNET_USING_CPES": "true",
           "GRYPE_MATCH_JAVASCRIPT_USING_CPES": "true", "GRYPE_MATCH_PYTHON_USING_CPES": "true"}
    need(capture("docker", "image", "inspect", "--format", "{{.Id}}", tag) == image_id,
         "smoke-tested image changed before scanning")
    subprocess.run(["docker", "save", "--output", str(archive), tag], check=True, timeout=600)
    digest = file_hash(archive)
    with sbom.open("xb") as f:
        subprocess.run([str(scanner / "syft"), "docker-archive:" + str(archive), "-o", "syft-json"],
                       stdout=f, check=True, timeout=900, env=env)
    sb = json.loads(sbom.read_text(encoding="utf-8"))
    need(sb.get("source", {}).get("metadata", {}).get("imageID") == image_id
         and sb.get("descriptor", {}).get("name") == "syft"
         and sb["descriptor"].get("version") == "1.58.0"
         and isinstance(sb.get("artifacts"), list) and sb["artifacts"], "invalid exact-image SBOM evidence")
    with report.open("xb") as f:
        scan = subprocess.run([str(scanner / "grype"), "sbom:" + str(sbom), "--fail-on", "high", "-o", "json"],
                              stdout=f, timeout=900, env=env)
    gp = json.loads(report.read_text(encoding="utf-8"))
    desc = gp.get("descriptor", {})
    need(gp.get("source", {}).get("target", {}).get("imageID") == image_id
         and desc.get("name") == "grype" and desc.get("version") == "0.124.0"
         and desc.get("configuration", {}).get("fail-on-severity") == "high"
         and isinstance(gp.get("matches"), list) and not gp.get("ignoredMatches"), "invalid exact-image vulnerability evidence")
    status = desc.get("db", {}).get("status", {})
    need(status.get("valid") is True, "invalid vulnerability database")
    now = datetime.now(timezone.utc)
    stamp = datetime.fromisoformat(status["built"].replace("Z", "+00:00"))
    scanned = datetime.fromisoformat(desc["timestamp"].replace("Z", "+00:00"))
    need(now - timedelta(days=5) <= stamp <= now + timedelta(minutes=5)
         and now - timedelta(days=1) <= scanned <= now + timedelta(minutes=5), "stale or future-dated scan evidence")
    counts = {}
    for match in gp["matches"]:
        severity = match.get("vulnerability", {}).get("severity", "Unknown")
        counts[severity] = counts.get(severity, 0) + 1
    need(file_hash(archive) == digest, "image archive changed during scanning")
    receipt["scan"] = {"archive_sha256": digest, "sbom_sha256": file_hash(sbom), "grype_sha256": file_hash(report),
                       "packages": len(sb["artifacts"]), "matches": counts, "database_built": status["built"],
                       "scanner_exit": scan.returncode}
    need(scan.returncode == 0 and set(counts) <= {"Negligible", "Low", "Medium"}, "security scan did not clear the high/critical gate")

def main():
    arch = os.environ["ARCH"]
    repo = os.environ["RECIPE_REPOSITORY"]
    commit = os.environ["GITHUB_SHA"]
    builder = os.environ["BUILDER"]
    dockerfile = os.environ["RECIPE_DOCKERFILE"]
    output = Path(os.environ["RUNNER_TEMP"]) / "native-receipt.json"
    receipt = {"schema": 1, "purpose": "native-recipe-smoke", "publishable": False,
               "recipe_repository": repo, "recipe_sha": commit, "platform": "linux/" + arch,
               "status": "failed", "stage": "preflight"}
    try:
        need(os.environ.get("GITHUB_REPOSITORY") == repo and os.environ.get("GITHUB_REF") == "refs/heads/main", "only owner recipe main is accepted")
        need(re.fullmatch(r"hhftechnology/hhf-image-[a-z0-9-]+", repo) and re.fullmatch(r"[0-9a-f]{40}", commit), "invalid identity")
        need(capture("git", "rev-parse", "HEAD") == commit and not capture("git", "status", "--porcelain", "--untracked-files=all"), "checkout identity mismatch")
        need(dockerfile in ("Dockerfile", "arch.dockerfile"), "invalid recipe path")
        for name in (dockerfile, "tests/smoke.sh"):
            p = Path(name)
            need(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(Path.cwd().resolve()), "invalid recipe input")
        receipt["native_proof"] = check_native(arch, builder)
        receipt["stage"] = "build"
        tag = "hhf-recipe-smoke:local"
        subprocess.run(["docker", "buildx", "build", "--builder", builder, "--platform", "linux/" + arch,
                        "--pull", "--load", "--progress", "plain", "--provenance=false", "--sbom=false",
                        "--label", "org.opencontainers.image.source=https://github.com/" + repo,
                        "--label", "org.opencontainers.image.revision=" + commit,
                        "--file", dockerfile, "--tag", tag, "."], check=True, timeout=2400)
        receipt["stage"] = "inspect"
        image = json.loads(capture("docker", "image", "inspect", tag))
        need(len(image) == 1, "ambiguous image")
        image = image[0]
        labels = image.get("Config", {}).get("Labels", {})
        need(image.get("Os") == "linux" and image.get("Architecture") == arch
             and re.fullmatch(r"sha256:[0-9a-f]{64}", image.get("Id", ""))
             and labels.get("org.opencontainers.image.source") == "https://github.com/" + repo
             and labels.get("org.opencontainers.image.revision") == commit, "image identity mismatch")
        receipt["image_id"] = image["Id"]
        receipt["stage"] = "smoke"
        subprocess.run(["sh", "tests/smoke.sh", tag], check=True, timeout=600)
        receipt["smoke_passed"] = True
        receipt["stage"] = "scan"
        scan_exact_image(tag, receipt, output.parent)
        receipt["status"] = "passed"
        receipt["stage"] = "complete"
    finally:
        output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(receipt, sort_keys=True))

if __name__ == "__main__":
    main()
