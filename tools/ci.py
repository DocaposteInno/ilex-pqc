"""Controls run by `ci` besides `check` (plugin versions, secrets scan, workflow linters), and the pins of the tools
they download."""

from __future__ import annotations

import atexit
import contextlib
import functools
import hashlib
import http.client
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NamedTuple

from checks import SEMVER, MarketplaceError, git_files, read

TOOLS = Path(__file__).resolve().parent
SCRIPT = TOOLS / "marketplace.py"
LOCK = TOOLS / "marketplace.py.lock"
PINS = TOOLS / "pins.toml"
GITLEAKS_CONFIG = TOOLS / "gitleaks.toml"
COOLDOWN = timedelta(days=7)
FINAL = re.compile(r"\d+(?:\.\d+)*")
SHA256 = re.compile(r"[0-9a-f]{64}")
SCRIPT_BLOCK = re.compile(r"(?m)^# /// script$\s(?P<content>(^#(| .*)$\s)+)^# ///$")
PACKAGE_PIN = re.compile(r'"([A-Za-z0-9._-]+)==([^"\s;]+)"')
SCANNER_SETTINGS = ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")
# The target branch of a pull request (GitHub, Jenkins) or the merge base of a merge request (GitLab).
TARGET_BRANCH = ("GITHUB_BASE_REF", "CHANGE_TARGET")
MERGE_BASE_SHA = "CI_MERGE_REQUEST_DIFF_BASE_SHA"
PINS_HEADER = """\
# Release archives that `ci` downloads, used only if their SHA-256 matches. Never edit by hand:
# `uv run tools/marketplace.py pins --update` rewrites this file from each release's checksums.txt.
"""


class Archive(NamedTuple):
    tool: str
    repository: str
    version: str
    platform: str
    suffix: str
    sha256: str

    @property
    def name(self) -> str:
        return f"{self.tool}_{self.version}_{self.suffix}.tar.gz"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.repository}/releases/download/v{self.version}/{self.name}"


class Update(NamedTuple):
    name: str
    pinned: str
    latest: str

    def __str__(self) -> str:
        return f"{self.name} {self.pinned} -> {self.latest}"


def read_tool(path: Path) -> str:
    try:
        return read(path)
    except MarketplaceError as exc:
        raise MarketplaceError(f"tools/{path.name}: {exc}") from exc


def load_pins() -> list[Archive]:
    try:
        data = tomllib.loads(read_tool(PINS))
        return [
            Archive(tool, spec["repository"], spec["version"], key, archive["suffix"], archive["sha256"])
            for tool, spec in data.items()
            for key, archive in spec["archives"].items()
        ]
    except (tomllib.TOMLDecodeError, KeyError, TypeError, AttributeError) as exc:
        raise MarketplaceError(f"tools/pins.toml is malformed ({exc!r}); restore it from Git") from exc


def render_pins(archives: list[Archive]) -> str:
    lines = [PINS_HEADER]
    for tool in dict.fromkeys(a.tool for a in archives):
        group = [a for a in archives if a.tool == tool]
        lines += [f"[{tool}]", f'repository = "{group[0].repository}"', f'version = "{group[0].version}"', ""]
        lines += [f"[{tool}.archives]"]
        lines += [f'{a.platform} = {{ suffix = "{a.suffix}", sha256 = "{a.sha256}" }}' for a in group] + [""]
    return "\n".join(lines)


def fetch(url: str, headers: dict[str, str] | None = None) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "marketplace-tools", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except (OSError, http.client.HTTPException) as exc:  # HTTPException: truncated or malformed answer
        raise MarketplaceError(f"{url}: download failed ({getattr(exc, 'reason', None) or exc})") from exc


def github_token() -> str | None:
    """A token, when the CI provides one, avoids the low anonymous rate limit of the GitHub API."""
    return os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")


def release_dates(url: str, dates: Callable[[object], dict[str, datetime]], headers: dict | None = None) -> dict:
    """Version -> publication date, read from a JSON API answer by `dates`; a clear error on any other answer."""
    try:
        return dates(json.loads(fetch(url, headers)))
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise MarketplaceError(f"{url}: unexpected answer") from exc


def github_releases(repository: str) -> dict[str, datetime]:
    """Published releases (no draft, no pre-release) and their publication date."""
    token = github_token()
    headers = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})}
    return release_dates(
        f"https://api.github.com/repos/{repository}/releases?per_page=30",
        lambda answer: {
            r["tag_name"].removeprefix("v"): datetime.fromisoformat(r["published_at"])
            for r in answer
            if not r["draft"] and not r["prerelease"]
        },
        headers,
    )


def pypi_releases(name: str) -> dict[str, datetime]:
    """Releases with at least one file not yanked, and the date of their first upload."""
    return release_dates(
        f"https://pypi.org/pypi/{name}/json",
        lambda answer: {
            version: min(datetime.fromisoformat(f["upload_time_iso_8601"]) for f in files)
            for version, files in answer["releases"].items()
            if files and not all(f.get("yanked") for f in files)
        },
    )


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def newer(pinned: str, releases: dict[str, datetime]) -> str | None:
    """The newest final release published at least COOLDOWN ago, when it is newer than the pin."""
    limit = datetime.now(UTC) - COOLDOWN
    ready = [version for version, date in releases.items() if FINAL.fullmatch(version) and date <= limit]
    latest = max(ready, key=version_key, default=None)
    if latest and FINAL.fullmatch(pinned) and version_key(latest) > version_key(pinned):
        return latest
    return None


def script_block(script: str) -> re.Match[str]:
    if match := SCRIPT_BLOCK.search(script):
        return match
    raise MarketplaceError("tools/marketplace.py: the `# /// script` metadata block is missing")


def script_pins(script: str) -> dict[str, str]:
    """Exact `"name==version"` dependencies of the script metadata (PEP 723)."""
    return dict(PACKAGE_PIN.findall(script_block(script)["content"]))


def tool_updates(archives: list[Archive]) -> list[Update]:
    current = {a.tool: a for a in archives}
    found = [Update(a.tool, a.version, newer(a.version, github_releases(a.repository)) or "") for a in current.values()]
    return [update for update in found if update.latest]


def package_updates(script: str) -> list[Update]:
    found = [Update(name, pin, newer(pin, pypi_releases(name)) or "") for name, pin in script_pins(script).items()]
    return [update for update in found if update.latest]


def report_outdated() -> bool:
    """Print the pins that have a newer release at least 7 days old; false when one is late."""
    updates = tool_updates(load_pins()) + package_updates(read_tool(SCRIPT))
    print("\n".join(map(str, updates)) or "pins are up to date")
    return not updates


def published_digests(archive: Archive, version: str) -> dict[str, str]:
    """File name -> SHA-256 from the release's official checksums.txt."""
    base = f"https://github.com/{archive.repository}/releases/download/v{version}"
    url = f"{base}/{archive.tool}_{version}_checksums.txt"
    lines = [line.split() for line in fetch(url).decode("utf-8", "replace").splitlines() if line.strip()]
    if bad := next((parts for parts in lines if len(parts) != 2 or not SHA256.fullmatch(parts[0])), None):
        raise MarketplaceError(f"{url}: malformed line {' '.join(bad)!r}")
    return {name.lstrip("*"): digest for digest, name in lines}


def moved_archives(archives: list[Archive], updates: list[Update]) -> list[Archive]:
    """Archives of the updated tools moved to their new version, with the published digests."""
    latest = {u.name: u.latest for u in updates}
    digests = {tool: published_digests(next(a for a in archives if a.tool == tool), v) for tool, v in latest.items()}
    moved = [a._replace(version=latest[a.tool]) if a.tool in latest else a for a in archives]
    if missing := [a for a in moved if a.tool in latest and a.name not in digests[a.tool]]:
        raise MarketplaceError(f"{missing[0].tool} {missing[0].version}: no SHA-256 for {missing[0].suffix}")
    return [a._replace(sha256=digests[a.tool][a.name]) if a.tool in latest else a for a in moved]


def with_packages(script: str, updates: list[Update]) -> str:
    match = script_block(script)
    block = match[0]
    for update in updates:
        block = block.replace(f'"{update.name}=={update.pinned}"', f'"{update.name}=={update.latest}"')
    return script[: match.start()] + block + script[match.end() :]


def relocked(script: str, updates: list[Update]) -> str:
    """The lock of the updated script, computed in a scratch folder so that a failure changes nothing."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / SCRIPT.name
        copy.write_text(script, encoding="utf-8")
        if LOCK.is_file():
            shutil.copyfile(LOCK, Path(folder) / LOCK.name)
        upgrades = [option for u in updates for option in ("--upgrade-package", u.name)]
        try:
            command = ["uv", "lock", "--script", copy, *upgrades]
            result = subprocess.run(command, capture_output=True, text=True, check=False)
        except OSError as exc:
            raise MarketplaceError("uv is required to lock the script packages: install uv") from exc
        if result.returncode:
            raise MarketplaceError(f"`uv lock` failed; nothing was changed:\n{result.stderr.strip()}")
        return (Path(folder) / LOCK.name).read_text(encoding="utf-8")


def update_pins() -> None:
    """Move the pins to the newest releases at least 7 days old; nothing is written unless every step succeeds."""
    archives, script = load_pins(), read_tool(SCRIPT)
    tools, packages = tool_updates(archives), package_updates(script)
    pins = render_pins(moved_archives(archives, tools)) if tools else None
    new_script = with_packages(script, packages)
    lock = relocked(new_script, packages) if packages else None
    if pins is not None:
        PINS.write_text(pins, encoding="utf-8")
    if lock is not None:
        SCRIPT.write_text(new_script, encoding="utf-8")
        LOCK.write_text(lock, encoding="utf-8")
    print("\n".join(map(str, tools + packages)) or "pins are up to date")


def verified_archive(archive: Archive) -> bytes:
    """The release archive, checked against its pinned SHA-256 on every call: a cached copy that does not match
    (left by another job on a shared runner, for instance) is downloaded again."""
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "marketplace-tools"
    cached = cache / archive.sha256
    with contextlib.suppress(OSError):
        if hashlib.sha256(data := cached.read_bytes()).hexdigest() == archive.sha256:
            return data
    data = fetch(archive.url)
    if hashlib.sha256(data).hexdigest() != archive.sha256:
        raise MarketplaceError(f"{archive.url}: SHA-256 does not match the pinned digest")
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as handle:
        handle.write(data)
    os.replace(handle.name, cached)
    return data


@functools.cache
def run_folder() -> Path:
    """A private folder for the binaries of this run, removed at exit."""
    folder = tempfile.mkdtemp(prefix="marketplace-tools-")
    atexit.register(shutil.rmtree, folder, True)
    return Path(folder)


def pinned_tool(name: str) -> Path:
    """The binary of a pinned release, extracted for this run from the verified archive."""
    key = f"{platform.system().lower()}-{platform.machine()}"
    archive = next((a for a in load_pins() if a.tool == name and a.platform == key), None)
    if archive is None:
        raise MarketplaceError(f"{name}: no pinned release for {key}")
    try:
        with tarfile.open(fileobj=io.BytesIO(verified_archive(archive)), mode="r:gz") as tar:
            content = tar.extractfile(name).read()  # None, without `read`, for a folder or a link
    except (AttributeError, KeyError, tarfile.TarError) as exc:
        raise MarketplaceError(f"{archive.url}: {name} not found in the archive") from exc
    binary = run_folder() / name
    binary.write_bytes(content)
    binary.chmod(0o755)
    return binary


def sh(command: list[str | Path], root: Path, env: dict[str, str] | None = None) -> bool:
    return subprocess.run(command, cwd=root, env=env, check=False).returncode == 0


def git_state(root: Path) -> tuple[str, bool]:
    """The Git folder and whether the clone is shallow; gitleaks scans the history, so a repository is required."""
    command = ["git", "rev-parse", "--absolute-git-dir", "--is-shallow-repository"]
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    if result.returncode:
        raise MarketplaceError(f"gitleaks scans the Git history, run ci in a repository: {result.stderr.strip()}")
    git_dir, shallow = result.stdout.splitlines()
    return git_dir, shallow == "true"


def copy_working_tree(root: Path, dest: Path) -> int:
    """Copy the files Git tracks or would add, as they are on disk, uncommitted changes included."""
    files = [path for path in git_files(root) if path.is_file() and not path.is_symlink()]
    for path in files:
        (dest / path.relative_to(root)).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest / path.relative_to(root))
    return len(files)


def git_output(root: Path, *args: str) -> str | None:
    result = subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    return None if result.returncode else os.fsdecode(result.stdout)


def version_base(root: Path) -> tuple[str, str] | None:
    """The commit the plugin versions are compared with, and its name: the merge base with the target of the pull
    request, else with the remote default branch (a local run, a push). None when no such branch is fetched."""
    target = next((os.environ[name] for name in TARGET_BRANCH if os.environ.get(name)), None)
    explicit = os.environ.get(MERGE_BASE_SHA) or (f"origin/{target}" if target else None)
    default = f"origin/{os.environ.get('CI_DEFAULT_BRANCH') or 'main'}"
    for ref in [explicit] if explicit else ["origin/HEAD", default]:
        if base := git_output(root, "merge-base", "HEAD", ref):
            return base.strip(), ref
    if explicit:
        raise MarketplaceError(f"{explicit} not found: fetch the target branch with its full history")
    return None


def semver_key(version: str) -> tuple:
    """Semantic Versioning precedence: 1.0.0-beta.2 < 1.0.0-beta.10 < 1.0.0-rc.1 < 1.0.0."""
    core, _, pre = version.partition("-")
    numbers = tuple(int(part) for part in core.split("."))
    if not pre:
        return numbers, (1,)
    return numbers, (0, *((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")))


def manifest_version(text: str | None) -> str | None:
    try:
        version = json.loads(text).get("version") if text else None
    except (ValueError, AttributeError):
        return None
    return version if isinstance(version, str) and SEMVER.fullmatch(version) else None


def plugin_versions(root: Path) -> bool:
    """A plugin changed since the base must raise its version: clients update a plugin only when its version
    changes. A new or removed plugin, or an invalid manifest (reported by `check`), is not compared."""
    found = version_base(root)
    if found is None:
        print("no remote default branch fetched (origin/HEAD, origin/main): plugin versions not compared")
        return True
    base, ref = found
    changed = (git_output(root, "diff", "--name-only", "-z", "--no-renames", base, "--", "plugins") or "").split("\0")
    changed += (git_output(root, "ls-files", "-z", "--others", "--exclude-standard", "--", "plugins") or "").split("\0")
    names = sorted({parts[1] for parts in (name.split("/") for name in changed) if len(parts) > 2})
    problems = []
    for name in names:
        manifest = f"plugins/{name}/.claude-plugin/plugin.json"
        before = manifest_version(git_output(root, "show", f"{base}:{manifest}"))
        path = root / manifest
        after = manifest_version(path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None)
        if before and after and semver_key(after) <= semver_key(before):
            state = f"is still {before}" if after == before else f"went down from {before} to {after}"
            problems.append(f"{manifest}: plugins/{name} changed since {ref} but its version {state}")
    for problem in problems:
        print(f"ERROR: {problem}")
    if problems:
        print("Raise the version of each changed plugin (CONTRIBUTING.md, section 3), then run build.")
    else:
        print(f"{len(names)} plugin(s) changed since {ref}: versions checked")
    return not problems


def gitleaks(root: Path) -> bool:
    """The whole history, then a copy of the working tree. The configuration is frozen: no .gitleaks.toml,
    .gitleaksignore (read at the root of what is scanned, hence the Git folder and a copy) or gitleaks:allow
    comment can disable a rule."""
    git_dir, shallow = git_state(root)
    if shallow:
        print("gitleaks needs the full history: fetch with depth 0 (git fetch --unshallow)")
        return False
    binary = pinned_tool("gitleaks")
    env = {key: value for key, value in os.environ.items() if key not in SCANNER_SETTINGS}
    with tempfile.TemporaryDirectory() as scratch:
        no_ignore, copy = Path(scratch, "no-ignore"), Path(scratch, "copy")
        no_ignore.mkdir()

        def scan(mode: str, target: str, cwd: Path) -> bool:
            options = ("--config", GITLEAKS_CONFIG, "--gitleaks-ignore-path", no_ignore, "--ignore-gitleaks-allow")
            return sh([binary, mode, target, *options, "--redact", "--verbose", "--no-banner"], cwd, env)

        history = scan("git", git_dir, root)
        print(f"gitleaks: scanning {copy_working_tree(root, copy / 'working-tree')} working tree file(s)", flush=True)
        return scan("dir", ".", copy) and history


def lint_workflows(root: Path) -> bool:
    """actionlint from its pinned release; zizmor from the locked script environment, online with a GitHub token."""
    installed = Path(sys.executable).parent / "zizmor"
    zizmor = installed if installed.is_file() else shutil.which("zizmor")
    if not zizmor:
        raise MarketplaceError("zizmor not found: run this tool with `uv run tools/marketplace.py ci`")
    token = github_token()
    files = sorted((root / ".github/workflows").glob("*.y*ml")) + sorted(root.glob(".github/actions/*/action.y*ml"))
    actionlint = sh([pinned_tool("actionlint"), *(f.relative_to(root) for f in files)], root)
    options = ["--strict-collection", "--no-progress", *([] if token else ["--offline"])]
    audit = sh([zizmor, *options, ".github"], root, {**os.environ, "GH_TOKEN": token} if token else None)
    return actionlint and audit


def control_steps(root: Path) -> dict[str, Callable[[], bool]]:
    steps: dict[str, Callable[[], bool]] = {
        "plugin versions": lambda: plugin_versions(root),
        "secrets (gitleaks)": lambda: gitleaks(root),
    }
    if (root / ".github/workflows").is_dir():
        steps["workflows (actionlint, zizmor)"] = lambda: lint_workflows(root)
    return steps


def run_steps(steps: dict[str, Callable[[], bool]]) -> bool:
    """Run every step even if one fails or raises, then report."""
    failures = []
    for name, step in steps.items():
        print(f"== {name}", flush=True)
        try:
            ok = step()
        except Exception as exc:  # report the step as failed and keep going
            print(f"ERROR: {name}: {exc}")
            ok = False
        if not ok:
            failures.append(name)
    print("FAILED: " + ", ".join(failures) if failures else "OK: all controls passed.")
    return not failures


def run(root: Path, check: Callable[[], bool]) -> bool:
    if os.name == "nt":
        raise MarketplaceError("ci is not supported on Windows; use WSL or a Linux container (docs/ci.md)")
    return run_steps({"check": check, **control_steps(root)})
