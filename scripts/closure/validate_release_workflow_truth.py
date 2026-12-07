#!/usr/bin/env python3
"""Fail-closed contract for the canonical RawrXD release workflow.

This is *source policy evidence*, not a successful release or runtime seal.
"""
from pathlib import Path
import argparse
import re
import sys

FORBIDDEN = (
    "✅ Latest tests passed",
    "Staging deployment complete",
    "Production Deployment Complete",
    "All quality gates passed",
    "Ready for production deployment",
    "draft: false",
)
REQUIRED = (
    "head_sha: sha",
    "run.status === 'completed'",
    "run.conclusion === 'success'",
    "RELEASE_CTEST=FAIL",
    "ctest --test-dir build_release -C Release --output-on-failure",
    "RELEASE_BUILD=FAIL",
    "RELEASE_CONFIGURE=FAIL",
    "RELEASE_PACKAGE=FAIL: a native IDE binary was not built",
    "RELEASE_PACKAGE=FAIL: installed shader/runtime registry assets missing or empty",
    "draft: true",
    "if: startsWith(github.ref, 'refs/tags/v')",
    "STAGING_DEPLOYMENT=NOT_CONFIGURED",
    "PRODUCTION_DEPLOYMENT=NOT_CONFIGURED",
    "POST_DEPLOYMENT_VERIFICATION=NOT_IMPLEMENTED",
    "platform: [x64]",
)

def verify(text: str):
    errors = []
    for token in FORBIDDEN:
        if token in text:
            errors.append("false-success or unsupported promotion: " + token)
    for token in REQUIRED:
        if token not in text:
            errors.append("missing mandatory release gate: " + token)
    for job in ("pre-release-checks", "build-release",
                "create-github-release", "deploy-staging",
                "deploy-production", "post-deployment-verify"):
        if not re.search(r"^  " + re.escape(job) + r":", text, re.M):
            errors.append("missing workflow job: " + job)
    for job in ("deploy-staging", "deploy-production", "post-deployment-verify"):
        start = text.find("  " + job + ":")
        if start == -1:
            continue
        following = re.search(r"^  [\w-]+:", text[start + 2:], re.M)
        end = start + 2 + following.start() if following else len(text)
        section = text[start:end]
        if "exit 1" not in section:
            errors.append(job + " has no fail-closed placeholder")
    # Executable smoke-test binaries cannot stand in for the actual IDE.
    if "quant_scalar_smoke.exe" in text:
        errors.append("smoke-only executable still packaged")
    return errors

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workflow", type=Path, required=True)
    args = parser.parse_args()
    try:
        text = args.workflow.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print("INVALID:", exc, file=sys.stderr)
        return 2
    errors = verify(text)
    for error in errors:
        print("INVALID:", error, file=sys.stderr)
    if errors:
        return 1
    print("RELEASE_WORKFLOW_TRUTH=PASS (source contract only, CERTIFIED=0)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
