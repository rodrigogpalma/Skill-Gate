import argparse
import json
import subprocess

from skill_gate.audit import Finding, audit_files
from skill_gate.docker_runner import read_repository


def main():
    parser = argparse.ArgumentParser(description="Audit a public GitHub skill repository.")
    parser.add_argument("repository")
    args = parser.parse_args()
    try:
        verdict, findings = audit_files(read_repository(args.repository))
    except (ValueError, OSError, subprocess.SubprocessError):
        verdict, findings = "BLOCKED", [Finding("", 0, "repository audit did not complete")]
    print(json.dumps({
        "verdict": verdict,
        "findings": [{"path": item.path, "line": item.line, "reason": item.reason}
                     for item in findings],
    }))
    return {"APPROVED": 0, "WARNING": 1, "BLOCKED": 2}[verdict]


if __name__ == "__main__":
    raise SystemExit(main())
