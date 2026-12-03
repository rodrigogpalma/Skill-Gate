import json
import re
import subprocess


_GITHUB_URL = re.compile(
    r"(?P<repo_url>https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/"
    r"(?P<repo>[A-Za-z0-9_.-]{1,100}))"
    r"(?:/tree/(?P<ref>[A-Za-z0-9_][A-Za-z0-9_.-]*)"
    r"/(?P<subpath>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*))?"
)


def parse_repo_url(url):
    match = _GITHUB_URL.fullmatch(url)
    if not match or match["repo"] in {".", "..", ".git"}:
        raise ValueError("Expected a public HTTPS GitHub repository URL.")
    ref, subpath = match.group("ref", "subpath")
    if ref is not None and (
        ".." in ref or ref.endswith((".", ".lock"))
        or any(part in {".", ".."} for part in subpath.split("/"))
    ):
        raise ValueError("Invalid GitHub ref or subdirectory.")
    return match["repo_url"], ref, subpath


def validate_repo_url(url):
    parse_repo_url(url)
    return url


def read_repository(url):
    command = [
        "docker", "run", "--rm", "--pull=never", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user=65534:65534", "--pids-limit=64", "--memory=256m", "--cpus=1",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
        "skillgate-worker:local", validate_repo_url(url),
    ]
    result = subprocess.run(
        command, capture_output=True, encoding="utf-8", timeout=90, check=True,
    )
    return json.loads(result.stdout)
