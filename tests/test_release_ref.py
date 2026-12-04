"""Guard the release invariant behind every reusable workflow's `secinfra_ref`.

Each reusable workflow checks out this repo's own scripts/config at
`inputs.secinfra_ref`, whose default must be the tag the workflow ships in.
v1.1.1 shipped with the gitleaks/semgrep fix on main but the default still at
the old tag, so consumers kept running the broken scanners. These checks keep
the three defaults in lockstep and, on a tag push, equal to the tag.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
REUSABLE_WORKFLOWS = ("security-scan.yml", "bumblebee-scan.yml", "license-tracker.yml")
RELEASE_TAG = re.compile(r"^v\d+\.\d+\.\d+$")


def _default_ref(workflow_file: str) -> str:
    workflow = yaml.safe_load((WORKFLOWS_DIR / workflow_file).read_text())
    # PyYAML parses the bare `on:` key as boolean True.
    trigger = workflow.get("on", workflow.get(True))
    return trigger["workflow_call"]["inputs"]["secinfra_ref"]["default"]


def _all_default_refs() -> dict[str, str]:
    return {name: _default_ref(name) for name in REUSABLE_WORKFLOWS}


def test_every_reusable_workflow_defaults_to_an_exact_release_tag():
    refs = _all_default_refs()

    assert all(RELEASE_TAG.match(ref) for ref in refs.values()), refs


def test_reusable_workflows_share_one_secinfra_ref_default():
    refs = _all_default_refs()

    assert len(set(refs.values())) == 1, refs


@pytest.mark.skipif(
    not RELEASE_TAG.match(os.environ.get("RELEASE_TAG", "")),
    reason="only checked when CI runs on a release tag push",
)
def test_secinfra_ref_default_matches_the_tag_being_released():
    refs = _all_default_refs()

    assert set(refs.values()) == {os.environ["RELEASE_TAG"]}, refs
