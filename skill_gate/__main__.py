import argparse
import json
import subprocess

from skill_gate.audit import Finding, audit_files
from skill_gate.docker_runner import read_repository


_VERDICTS = {
    "APPROVED": (0, "The audit found no issues."),
    "WARNING": (1, "Review the findings before installing."),
    "BLOCKED": (2, "The repository did not pass the audit."),
}


def main():
    parser = argparse.ArgumentParser(description="Audit a public GitHub skill repository.")
    parser.add_argument("repository")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON.")
    args = parser.parse_args()
    try:
        verdict, findings = audit_files(read_repository(args.repository))
    except (ValueError, OSError, subprocess.SubprocessError):
        verdict, findings = "BLOCKED", [Finding("", 0, "repository audit did not complete")]
    exit_code, summary = _VERDICTS[verdict]
    if args.json:
        print(json.dumps({
            "verdict": verdict,
            "findings": [{"path": item.path, "line": item.line, "reason": item.reason}
                         for item in findings],
        }))
    else:
        print(f"{verdict}: {summary}")
        for item in findings:
            if item.path == "" and item.line == 0:
                print(f"- {item.reason}")
            else:
                print(f"- {item.path}:{item.line} [{item.severity}] {item.reason}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
