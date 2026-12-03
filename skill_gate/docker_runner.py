import json
import re
import subprocess


_GITHUB_URL = re.compile(
    r"https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}"
)


def validate_repo_url(url):
    if not _GITHUB_URL.fullmatch(url) or url.rsplit("/", 1)[1] in {".", "..", ".git"}:
        raise ValueError("Expected a public HTTPS GitHub repository URL.")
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
