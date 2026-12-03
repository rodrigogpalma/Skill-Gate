import json
import os
import subprocess
from tempfile import TemporaryDirectory

from skill_gate.docker_runner import parse_repo_url


def read_git_tree(url):
    repo_url, ref, subpath = parse_repo_url(url)
    with TemporaryDirectory(dir="/tmp") as directory:
        environment = {
            "PATH": os.defpath,
            "HOME": directory,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "https",
        }

        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "http.followRedirects=false", *args],
                cwd=directory, env=environment, stderr=subprocess.DEVNULL,
            )

        branch = ("--branch", ref) if ref else ()
        git("clone", "--quiet", "--depth=1", "--no-checkout", *branch, "--", repo_url, "repo")
        # A trailing slash limits the pathspec to descendants of a directory.
        scope = ("--", f"{subpath}/") if subpath else ()
        tree = git("-C", "repo", "ls-tree", "-rlz", "HEAD", *scope)
        if subpath and not tree:
            raise ValueError("Subdirectory does not exist or contains no files.")
        files = {}
        total = 0
        for entry in tree.split(b"\0")[:-1]:
            metadata, path = entry.split(b"\t", 1)
            mode, kind, oid, size = metadata.split()
            if kind != b"blob" or mode not in {b"100644", b"100755"}:
                raise ValueError("Unsupported repository entry.")
            total += int(size)
            if total > 512_000 or len(files) >= 256:
                raise ValueError("Repository exceeds audit limits.")
            content = git("-C", "repo", "cat-file", "blob", oid.decode("ascii"))
            if b"\0" in content:
                raise ValueError("Binary content requires manual review.")
            files[path.decode("utf-8")] = content.decode("utf-8")
        return files


if __name__ == "__main__":
    import sys

    try:
        print(json.dumps(read_git_tree(sys.argv[1])))
    except (ValueError, OSError, subprocess.SubprocessError):
        sys.exit("Worker could not read the complete repository.")
