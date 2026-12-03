"""`host-setup`: the GitHub settings of docs/ci.md (section 4), applied with `gh api`; a dry run without --apply.

Rulesets are matched by name, so a second run updates them instead of adding copies. The answers recorded by
Copier say which repository, its description, and whether a single maintainer may merge their own pull
requests. The visibility of the repository and the plan of its owner say which settings GitHub accepts: the
others are skipped with their reason, and every setting is listed in a final summary.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

import checks
from checks import MarketplaceError

GITHUB_REPO = re.compile(r"(?:https://github\.com/|git@github\.com:)([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?/?")
ADMIN_ROLE = 5  # repository role "admin"
ACTIONS_APP = 15368  # GitHub Actions, which reports the `ci` check

UPGRADE = "GitHub Team (organisation) or Pro (personal account), or a public repository"
NO_RULES = (
    "Without branch rules nothing blocks a direct push to the default branch, and CODEOWNERS and the `ci` check\n"
    "are advisory only: merge through pull requests after a green `ci` (docs/ci.md, section 4)."
)

Call = Callable[[str, str, "dict | None"], object]
Step = tuple[str, str, str, str, "dict | None"]  # kind, label, method, path, body


def target(root: Path) -> tuple[str, bool]:
    """The `owner/name` repository on github.com, and whether the marketplace has a single maintainer."""
    answers = checks.copier_answers(root)
    if answers.get("ci") != "github":
        raise MarketplaceError("host-setup only automates GitHub; follow docs/ci.md, section 4")
    found = GITHUB_REPO.fullmatch(str(answers.get("repository_url") or ""))
    if not found:
        raise MarketplaceError(f"repository_url of {checks.ANSWERS} is not a github.com repository")
    return found[1], bool(answers.get("solo_maintainer"))


def rulesets(solo: bool) -> list[dict]:
    """Default branch: a reviewed pull request and a green `ci`; a single maintainer may merge without approval,
    through a pull request only. Release tags: administrators only."""
    review = {
        "required_approving_review_count": 1,
        "require_code_owner_review": True,
        "dismiss_stale_reviews_on_push": True,
        "require_last_push_approval": not solo,
        "required_review_thread_resolution": False,
    }
    checks_rule = {
        "strict_required_status_checks_policy": False,
        "required_status_checks": [{"context": "ci", "integration_id": ACTIONS_APP}],
    }
    branch = {
        "name": "default-branch",
        "target": "branch",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {"type": "pull_request", "parameters": review},
            {"type": "required_status_checks", "parameters": checks_rule},
        ],
        "bypass_actors": [{"actor_id": ADMIN_ROLE, "actor_type": "RepositoryRole", "bypass_mode": "pull_request"}]
        if solo
        else [],
    }
    tags = {
        "name": "release-tags",
        "target": "tag",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
        "bypass_actors": [{"actor_id": ADMIN_ROLE, "actor_type": "RepositoryRole", "bypass_mode": "always"}],
    }
    return [branch, tags]


def settings(repo: str, description: str) -> list[Step]:
    """Repository settings that a repeated call leaves unchanged; the description is the one of the index."""
    return [
        (
            "description",
            "repository description",
            "PATCH",
            f"repos/{repo}",
            {"description": " ".join(description.split())},
        ),
        (
            "workflow-token",
            "read-only workflow token",
            "PUT",
            f"repos/{repo}/actions/permissions/workflow",
            {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
        ),
        (
            "fork-approval",
            "approval of workflows from forks",
            "PUT",
            f"repos/{repo}/actions/permissions/fork-pr-contributor-approval",
            {"approval_policy": "all_external_contributors"},
        ),
        (
            "vulnerability-reporting",
            "private vulnerability reporting",
            "PUT",
            f"repos/{repo}/private-vulnerability-reporting",
            None,
        ),
        (
            "push-protection",
            "push protection against secrets",
            "PATCH",
            f"repos/{repo}",
            {"security_and_analysis": {"secret_scanning_push_protection": {"status": "enabled"}}},
        ),
    ]


def gh(method: str, path: str, body: dict | None = None) -> object:
    command = ["gh", "api", "-X", method, path] + (["--input", "-"] if body is not None else [])
    stdin = json.dumps(body) if body is not None else None
    try:
        result = subprocess.run(command, input=stdin, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        raise MarketplaceError("gh is not installed: https://cli.github.com") from None
    if result.returncode:
        raise MarketplaceError(f"gh api -X {method} {path}: {(result.stderr or result.stdout).strip()}")
    return json.loads(result.stdout) if result.stdout.strip() else None


def calls(repo: str, solo: bool, existing: dict[str, int], description: str) -> list[Step]:
    """Every call, a ruleset being updated when this repository already has one of that name."""
    labels = {"default-branch": "default branch rules", "release-tags": "release tag rules"}
    found: list[Step] = []
    for ruleset in rulesets(solo):
        known = existing.get(ruleset["name"])
        method, path = ("PUT", f"repos/{repo}/rulesets/{known}") if known else ("POST", f"repos/{repo}/rulesets")
        found.append(("rulesets", labels[ruleset["name"]], method, path, ruleset))
    return found + settings(repo, description)


def context(repo: str, call: Call) -> tuple[str | None, str | None, str]:
    """Visibility of the repository, plan of its owner (None when unknown), and a line describing them."""
    try:
        info = call("GET", f"repos/{repo}", None) or {}
    except MarketplaceError as error:
        return None, None, f"visibility and plan unknown, settings not checked ({error})"
    visibility = info.get("visibility")
    owner = info.get("owner") or {}
    plan = None
    try:
        account = call(
            "GET", f"{'orgs' if owner.get('type') == 'Organization' else 'users'}/{owner.get('login')}", None
        )
        plan = ((account or {}).get("plan") or {}).get("name")
    except MarketplaceError:
        pass
    return visibility, plan, f"{visibility or 'unknown'} repository, plan {plan or 'unknown (admin only)'}"


def unavailable(kind: str, visibility: str | None, plan: str | None) -> str | None:
    """Why GitHub refuses a setting for this repository, when the visibility and plan already tell."""
    if visibility in (None, "public"):
        return None
    if kind in ("fork-approval", "vulnerability-reporting"):
        return "public repositories only"
    if kind == "rulesets" and plan == "free":
        return f"no rules for a private repository on the free plan: needs {UPGRADE}"
    if kind == "push-protection" and plan == "free":
        return "needs GitHub Secret Protection, not sold on the free plan"
    return None


def limitation(error: str) -> str | None:
    """The reason of a refusal that comes from the plan or the visibility, not from a mistake."""
    if "Upgrade to GitHub Pro" in error or "make this repository public" in error:
        return f"not in this plan: needs {UPGRADE}"
    if "not allowed for private repositories" in error:
        return "public repositories only"
    return None


def push_protection_on(repo: str, call: Call) -> bool:
    """GitHub accepts the request on a private repository without Secret Protection but changes nothing."""
    info = call("GET", f"repos/{repo}", None) or {}
    status = ((info.get("security_and_analysis") or {}).get("secret_scanning_push_protection") or {}).get("status")
    return status == "enabled"


def run(repo: str, steps: list[Step], skipped: dict[str, str], broken: dict[str, str], call: Call) -> tuple:
    """Apply each step that GitHub accepts; a refusal or a failure does not stop the others."""
    applied, refused, failed = [], [], []
    for kind, label, method, path, body in steps:
        reason, error = skipped.get(kind), broken.get(kind)
        if not reason and not error:
            try:
                call(method, path, body)
                if kind == "push-protection" and not push_protection_on(repo, call):
                    reason = "accepted but still disabled: needs GitHub Secret Protection"
            except MarketplaceError as refusal:
                reason, error = limitation(str(refusal)), str(refusal)
        if reason:
            print(f"SKIP {label}: {reason}")
            refused.append((kind, label, reason))
        elif error:
            print(f"FAIL {label}: {error}")
            failed.append((kind, label, error))
        else:
            print(f"OK   {label}")
            applied.append(label)
    return applied, refused, failed


def show(steps: list[Step], skipped: dict[str, str]) -> None:
    for kind, label, method, path, body in steps:
        print(f"# {label}" + (f" -- will be skipped: {skipped[kind]}" if kind in skipped else ""))
        print(f"gh api -X {method} {path}" + (f" --input - <<'EOF'\n{json.dumps(body, indent=1)}\nEOF" if body else ""))
    print("(--apply updates a ruleset with PUT .../rulesets/ID when one of the same name exists.)")
    if "rulesets" in skipped:
        print(NO_RULES)
    print("Dry run: nothing changed. Run again with --apply (admin account, `gh` signed in).")


def existing_rulesets(repo: str, skipped: dict[str, str], call: Call) -> tuple[dict[str, int], dict[str, str]]:
    """Rulesets of this repository by name, and the error that prevents reading them, if any."""
    if "rulesets" in skipped:
        return {}, {}
    try:
        listed = call("GET", f"repos/{repo}/rulesets?includes_parents=false", None) or []
    except MarketplaceError as error:
        if reason := limitation(str(error)):
            skipped["rulesets"] = reason
            return {}, {}
        return {}, {"rulesets": str(error)}
    return {r["name"]: r["id"] for r in listed if isinstance(r, dict) and r.get("source_type") == "Repository"}, {}


def setup(root: Path, apply: bool = False, call: Call = gh) -> None:
    repo, solo = target(root)
    visibility, plan, described = context(repo, call)
    maintainers = "single maintainer" if solo else "several maintainers"
    print(f"Repository {repo}: {described}; {maintainers} (solo_maintainer).")
    description = str(checks.copier_answers(root).get("description") or "")
    kinds = {kind for kind, *_ in calls(repo, solo, {}, description)}
    skipped = {k: reason for k in kinds if (reason := unavailable(k, visibility, plan))}
    if not apply:
        show(calls(repo, solo, {}, description), skipped)
        return
    existing, broken = existing_rulesets(repo, skipped, call)
    applied, refused, failed = run(repo, calls(repo, solo, existing, description), skipped, broken, call)
    total = len(applied) + len(refused) + len(failed)
    if not refused and not failed:
        print(f"Applied: all {total} settings of docs/ci.md, section 4.")
        return
    print(f"Applied {len(applied)} of {total} settings: {len(refused)} refused by GitHub (SKIP), {len(failed)} failed.")
    if any(kind == "rulesets" for kind, *_ in refused + failed):
        print(NO_RULES)
    if failed:
        raise MarketplaceError(f"{len(failed)} setting(s) failed: fix the cause above, then run again with --apply")
