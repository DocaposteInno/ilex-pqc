"""Source checks. Every function returns `Problem`s: errors block, warnings are for human review."""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import unquote

import yaml

ADMIN = frozenset({"ajouter-capacite"})
ADMIN_SKILLS = ".claude/skills/"
# Marketplace names Claude Code refuses besides those containing "claude" or "anthropic", which `valid_name` refuses,
# and those Claude Desktop rejects (org, org-provisioned, unknown):
# https://code.claude.com/docs/en/plugins/marketplace-reference#reserved-names and #validation-messages
RESERVED = frozenset(
    "agent-skills life-sciences knowledge-work-plugins financial-services-plugins first-party-plugins healthcare "
    "inline builtin skills-dir synced npm pip uv cargo github gh constructor org org-provisioned unknown".split()
)
INDEX = ".claude-plugin/marketplace.json"
SKIP_DIRS = frozenset({".git", ".venv", "__pycache__", "node_modules", ".cache", ".local", "apm_modules"})
TEXT_SUFFIXES = frozenset({".md", ".json", ".yml", ".yaml", ".toml", ".txt"})
DESCRIPTION_RULE = "description required (1..1024 characters)"
PLACEHOLDER = "Décrire ici, en étapes numérotées, comment appliquer cette skill :"
PLACEHOLDER_URL = "<URL-git-du-dépôt>"
# Reporting channel of a SECURITY.md generated without security_contact.
PLACEHOLDER_SECURITY = "canal à compléter avant la première release"
ANSWERS = ".copier-answers.yml"
# GitHub reads the first of .github/, root, docs/; GitLab the first of root, docs/, .gitlab/.
# Only the root one is generated.
OTHER_CODEOWNERS = frozenset({".github/CODEOWNERS", ".gitlab/CODEOWNERS", "docs/CODEOWNERS"})
# Owner written in the commented-out rules of a CODEOWNERS generated without review_owners.
OWNERS_PLACEHOLDER = "@REVIEW-OWNERS"
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
SEMVER = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
SHA1 = re.compile(r"[0-9a-f]{40}")
XML_TAG = re.compile(r"</?[A-Za-z][^<>]*>")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})[^\n]*\n.*?(?:^ {0,3}\1[`~]*[ \t]*$|\Z)", re.M | re.S)
INLINE_CODE = re.compile(r"`[^`\n]*`")
LINK = re.compile(r"\]\(\s*(?:<([^<>\n]*)>|([^)\s]+))")
URL_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*:")

Severity = Literal["error", "warning"]


class MarketplaceError(Exception):
    """A failure to report to the user as is."""


@dataclass(frozen=True)
class Problem:
    path: str
    message: str
    severity: Severity = "error"

    def __str__(self) -> str:
        return f"{self.severity.upper()}: {self.path}: {self.message}"


@dataclass
class Sources:
    files: list[Path] = field(default_factory=list)
    texts: dict[Path, str] = field(default_factory=dict)
    problems: list[Problem] = field(default_factory=list)


class UniqueLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys and ignores custom tags such as GitLab's `!reference`."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        keys = [self.construct_object(k, deep=True) for k, _ in node.value if k.tag != "tag:yaml.org,2002:merge"]
        if duplicates := sorted({str(key) for key in keys if keys.count(key) > 1}):
            raise yaml.YAMLError(f"duplicate YAML key {duplicates}")
        return super().construct_mapping(node, deep)


UniqueLoader.add_multi_constructor("!", lambda loader, suffix, node: None)


def decode(data: bytes) -> str:
    """UTF-8 text; a leading byte order mark (saved by some Windows editors) is dropped."""
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise MarketplaceError(f"not valid UTF-8 (byte {exc.start}); save the file as UTF-8") from exc


def read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise MarketplaceError(f"cannot read the file ({exc.strerror or exc})") from exc


def read(path: Path) -> str:
    """The UTF-8 text of a file; a `MarketplaceError` that says why otherwise."""
    return decode(read_bytes(path))


def normalized(text: str) -> str:
    """Windows line endings read as Unix ones."""
    return text.replace("\r\n", "\n")


def rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def failed(where: str, rules: list[tuple[object, str]]) -> list[Problem]:
    """A `Problem` for every rule whose condition is false."""
    return [Problem(where, message) for ok, message in rules if not ok]


def valid_name(name: object) -> bool:
    return (
        isinstance(name, str)
        and len(name) <= 64
        and bool(SLUG.fullmatch(name))
        and not re.search("anthropic|claude", name)
    )


def valid_plugin_name(name: object) -> bool:
    """`claude plugin validate` also refuses the `cc-plugin-` prefix, kept for Anthropic's own plugins."""
    return valid_name(name) and not str(name).startswith("cc-plugin-")


def valid_description(value: object) -> bool:
    return isinstance(value, str) and len(value.strip()) > 0 and len(value) <= 1024


# Delimiters may carry trailing blanks, as Claude Code accepts them.
FRONTMATTER_BLOCK = re.compile(r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|$)", re.S)


def frontmatter(text: str) -> dict:
    match = FRONTMATTER_BLOCK.match(normalized(text))
    if not match:
        raise MarketplaceError("missing or unterminated frontmatter")
    try:
        meta = yaml.load(match[1], Loader=UniqueLoader)
    except yaml.YAMLError as exc:
        raise MarketplaceError(f"invalid frontmatter: {exc}") from exc
    if not isinstance(meta, dict):
        raise MarketplaceError("frontmatter must be a mapping")
    return meta


def load_yaml(text: str) -> object:
    """The parsed document, or None when it is invalid (`scan_text` reports why)."""
    try:
        return yaml.load(text, Loader=UniqueLoader)
    except yaml.YAMLError:
        return None


def git_files(root: Path) -> list[Path]:
    """Files Git tracks or would add, even under `node_modules/`; submodules and nested repositories are folders."""
    command = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    try:
        listed = subprocess.run(command, cwd=root, capture_output=True, check=False)
    except OSError as exc:
        raise MarketplaceError("Git is required to list the files of this repository: install Git") from exc
    if listed.returncode:
        reason = (os.fsdecode(listed.stderr).strip().splitlines() or ["unknown error"])[0]
        raise MarketplaceError(f"`git ls-files` failed, so the sources cannot be listed: {reason}")
    names = sorted(set(os.fsdecode(listed.stdout).split("\0")) - {""})
    return [root / name for name in names if os.path.lexists(root / name)]


def walked_files(root: Path) -> list[Path]:
    """Every file and symlink outside the usual tool and cache folders, for a folder that is not a repository."""
    found = []
    for directory, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        found += [Path(directory) / name for name in [*dirs, *sorted(files)]]
    return [path for path in found if path.is_symlink() or path.is_file()]


def source_files(root: Path) -> list[Path]:
    return git_files(root) if (root / ".git").exists() else walked_files(root)


def emoji_joiner(line: str, index: int) -> bool:
    """A zero-width joiner between two emoji, as in a family emoji."""

    def symbol(char: str) -> bool:
        return bool(char) and unicodedata.category(char) in {"So", "Sk"}

    before, after = line[index - 1 : index] if index else "", line[index + 1 : index + 2]
    return (symbol(before) or before == "\ufe0f") and symbol(after)


def hidden_character(line: str) -> str | None:
    """First control, format or variation-selector character that can hide text; emoji presentation is allowed.

    A carriage return left after `normalized` is a lone one, which hides the start of a line in a terminal."""
    for index, char in enumerate(line):
        if char in "\t\ufe0e\ufe0f" or (char == "\u200d" and emoji_joiner(line, index)):
            continue
        variation = "\ufe00" <= char <= "\ufe0d" or "\U000e0100" <= char <= "\U000e01ef"
        if variation or unicodedata.category(char) in {"Cf", "Cc"}:
            return char
    return None


def scan_text(where: str, text: str) -> list[Problem]:
    problems = []
    for number, line in enumerate(text.split("\n"), 1):
        if char := hidden_character(line):
            problems.append(Problem(f"{where}:{number}", f"hidden or control Unicode U+{ord(char):04X}"))
    if re.search(r"^(?:<{7}|>{7})(?: |$)", text, re.M):  # a lone `=======` is a Markdown setext underline
        problems.append(Problem(where, "merge conflict marker"))
    if where.endswith((".yml", ".yaml")):
        try:
            yaml.load(text, Loader=UniqueLoader)
        except yaml.YAMLError as exc:
            problems.append(Problem(where, f"invalid YAML: {exc}"))
    return problems


def scan_file(sources: Sources, where: str, path: Path) -> None:
    """Decode a regular file as text; binary files (with a NUL byte) are skipped unless their name says text."""
    try:
        data = read_bytes(path)
        if b"\0" in data:
            if path.suffix in TEXT_SUFFIXES:
                sources.problems.append(Problem(where, "NUL byte in a text file; save it as UTF-8"))
            return
        sources.texts[path] = text = normalized(decode(data))
    except MarketplaceError as exc:
        sources.problems.append(Problem(where, str(exc)))
        return
    sources.problems += scan_text(where, text)


def scan_sources(root: Path) -> Sources:
    """Read every source once: symlinks, submodules, `.rej` rejects, invalid UTF-8, hidden Unicode, conflicts."""
    sources = Sources()
    for path in source_files(root):
        where = rel(root, path)
        if path.is_dir() and not path.is_symlink():
            message = "submodule or nested repository: its files are not checked"
            sources.problems.append(Problem(where, message, "warning"))
            continue
        sources.files.append(path)
        if path.is_symlink():
            sources.problems.append(Problem(where, "symlink not supported"))
        elif path.suffix == ".rej":
            sources.problems.append(Problem(where, "unresolved Copier patch reject"))
        else:
            scan_file(sources, where, path)
    return sources


def load_manifest(root: Path, folder: Path) -> tuple[dict | None, list[Problem]]:
    where = rel(root, folder / ".claude-plugin/plugin.json")
    try:
        meta = json.loads(read(folder / ".claude-plugin/plugin.json"))
    except (MarketplaceError, ValueError) as exc:
        return None, [Problem(where, f"unreadable manifest: {exc}")]
    if not isinstance(meta, dict):
        return None, [Problem(where, "object required")]
    keywords = meta.get("keywords", [])
    name_ok = valid_plugin_name(folder.name) and folder.name not in ADMIN
    problems = failed(
        where,
        [
            (meta.get("name") == folder.name, "name must equal the folder name"),
            (name_ok, "folder name must be a lowercase slug, not reserved"),
            (valid_description(meta.get("description")), DESCRIPTION_RULE),
            (SEMVER.fullmatch(str(meta.get("version"))), "version must be semantic: X.Y.Z or X.Y.Z-pre.1"),
            (isinstance(keywords, list) and all(isinstance(k, str) for k in keywords), "keywords must be strings"),
        ],
    )
    return (None if problems else meta), problems


def invalid_json(root: Path, texts: dict[Path, str]) -> list[Problem]:
    """JSON files of the plugins; unreadable files and the manifests are reported elsewhere."""
    problems = []
    for path, text in texts.items():
        parts = path.relative_to(root).parts
        if path.suffix == ".json" and parts[0] == "plugins" and parts[2:] != (".claude-plugin", "plugin.json"):
            try:
                json.loads(text)
            except ValueError as exc:
                problems.append(Problem(rel(root, path), f"invalid JSON: {exc}"))
    return problems


def source_folders(root: Path, files: list[Path], *prefix: str) -> list[Path]:
    """Folders right under `prefix` that hold a source file: a folder of ignored files only is not a source."""
    found = set()
    for path in files:
        parts = path.relative_to(root).parts
        if len(parts) > len(prefix) + 1 and parts[: len(prefix)] == prefix:
            found.add(root.joinpath(*parts[: len(prefix) + 1]))
    return sorted(found)


def load_plugins(root: Path, files: list[Path]) -> tuple[list[dict], list[Problem]]:
    """Manifests and skill folders of every plugin, found among the source `files`."""
    if not (root / "plugins").is_dir():
        return [], [Problem("plugins", "directory missing")]
    metas, problems, names = [], [], set(files)
    for folder in source_folders(root, files, "plugins"):
        meta, found = load_manifest(root, folder)
        problems += found
        metas += [meta] if meta else []
        for skill in source_folders(root, files, "plugins", folder.name, "skills"):
            if skill / "SKILL.md" not in names:
                problems.append(Problem(rel(root, skill), "each skill folder needs a SKILL.md"))
    return metas, problems


def skill_rules(meta: dict, folder: str, text: str) -> list[tuple[object, str]]:
    """agentskills.io constraints on a SKILL.md."""
    tools, compatibility = meta.get("allowed-tools"), meta.get("compatibility")
    description = meta.get("description")
    return [
        (meta.get("name") == folder and valid_name(folder), "name must equal the folder name (lowercase slug, 1-64)"),
        (valid_description(description), DESCRIPTION_RULE),
        (not XML_TAG.search(str(description)), "description must not contain XML tags"),
        (
            compatibility is None or isinstance(compatibility, str) and 0 < len(compatibility.strip()) <= 500,
            "compatibility is a string of 1-500 characters",
        ),
        (len(text.splitlines()) < 500, "SKILL.md must stay under 500 lines"),
        (tools is None or isinstance(tools, str) and "," not in tools, "allowed-tools is a space-separated string"),
    ]


def check_skills(root: Path, texts: dict[Path, str]) -> list[Problem]:
    problems = []
    for path, text in texts.items():
        where = rel(root, path)
        if path.name != "SKILL.md" or not where.startswith(("plugins/", ADMIN_SKILLS)):
            continue
        try:
            problems += failed(where, skill_rules(frontmatter(text), path.parent.name, text))
        except MarketplaceError as exc:
            problems.append(Problem(where, str(exc)))
        if PLACEHOLDER in text:
            problems.append(Problem(where, "placeholder text left by `add skill`: write the steps", "warning"))
    missing = [f"{ADMIN_SKILLS}{name}" for name in ADMIN if not (root / ADMIN_SKILLS / name / "SKILL.md").is_file()]
    return problems + [Problem(path, "administration skill missing") for path in missing]


def local_links(text: str) -> list[str]:
    """Link targets of a Markdown text that are neither URLs nor anchors, outside code."""
    prose = INLINE_CODE.sub("", FENCE.sub("", text))
    targets = [angle or bare for angle, bare in LINK.findall(prose)]
    return [t for t in targets if t.split("#", 1)[0] and not URL_SCHEME.match(t)]


def link_resolves(root: Path, path: Path, link: str, boundary: Path) -> bool:
    """Whether a local link of `path` names an existing file inside `boundary`; a malformed name does not."""
    target = unquote(link.split("#", 1)[0])
    try:
        dest = (root / target.lstrip("/") if target.startswith("/") else path.parent / target).resolve()
        return dest.is_relative_to(boundary) and dest.exists()
    except (OSError, ValueError):  # NUL byte, name too long
        return False


def check_links(root: Path, texts: dict[Path, str]) -> list[Problem]:
    """Local Markdown links must resolve inside the root, and inside the plugin for plugin files."""
    problems = []
    for path, text in texts.items():
        parts = path.relative_to(root).parts
        boundary = (root / "plugins" / parts[1] if parts[0] == "plugins" and len(parts) > 2 else root).resolve()
        for link in local_links(text) if path.suffix == ".md" else []:
            if not link_resolves(root, path, link, boundary):
                problems.append(Problem(rel(root, path), f"broken or non-autonomous local link {link}"))
    return problems


def placeholder_urls(root: Path, texts: dict[Path, str]) -> list[Problem]:
    """The install commands keep a placeholder when Copier had no repository URL."""
    message = f"replace {PLACEHOLDER_URL} with the Git URL of this repository"
    found = [path for path, text in texts.items() if path.suffix == ".md" and PLACEHOLDER_URL in text]
    return [Problem(rel(root, path), message, "warning") for path in found]


def placeholder_security(texts: dict[Path, str], root: Path) -> list[Problem]:
    """SECURITY.md keeps a placeholder when Copier had no security_contact."""
    if PLACEHOLDER_SECURITY not in texts.get(root / "SECURITY.md", ""):
        return []
    message = "write the private reporting channel: `copier update -d security_contact=...`, or by hand"
    return [Problem("SECURITY.md", message, "warning")]


def copier_answers(root: Path) -> dict:
    """The answers recorded by Copier; empty when the file is missing or unreadable (`check` reports the latter)."""
    try:
        answers = yaml.safe_load(read(root / ANSWERS))
    except (MarketplaceError, yaml.YAMLError):
        return {}
    return answers if isinstance(answers, dict) else {}


def codeowners_rules(text: str) -> list[str]:
    """The rules; `[Section]` headers (GitLab) and comments are not rules."""
    lines = (line.split("#", 1)[0].strip() for line in text.splitlines())
    return [line for line in lines if line and not line.startswith(("[", "^["))]


def check_codeowners(root: Path, sources: Sources) -> list[Problem]:
    """The root CODEOWNERS is required with a hosted CI; another one may be read instead; without a rule, nobody
    is asked to review."""
    names = {rel(root, path) for path in sources.files}
    message = "the host may read this file instead of the root CODEOWNERS; merge it into the root one and delete it"
    problems = [Problem(name, message, "warning") for name in sorted(names & OTHER_CODEOWNERS)]
    if "CODEOWNERS" not in names:
        hosted = ".gitlab-ci.yml" in names or any(name.startswith(".github/workflows/") for name in names)
        missing = Problem("CODEOWNERS", "missing at the root; sensitive paths need a code-owner review")
        return problems + ([missing] if hosted else [])
    rules = codeowners_rules(sources.texts.get(root / "CODEOWNERS", ""))
    if any(OWNERS_PLACEHOLDER in rule.split() for rule in rules):
        problems.append(Problem("CODEOWNERS", f"replace {OWNERS_PLACEHOLDER} with the review owners (docs/ci.md)"))
    elif not rules:
        message = "no rule, so nobody reviews the sensitive paths: set the review owners (docs/ci.md, section 4)"
        problems.append(Problem("CODEOWNERS", message, "warning"))
    return problems


# Pinning: what the CI fetches cannot change without a commit.
WORKFLOW_FILE = re.compile(r"\.github/(?:workflows/[^/]+|actions/[^/]+/action)\.ya?ml")
GITLAB_FILE = re.compile(r"\.gitlab-ci\.ya?ml|\.gitlab/.+\.ya?ml")
ACTION_PIN = re.compile(r"@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})\Z")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\Z")
COMMIT_PIN = re.compile(r"@[0-9a-f]{40}\Z")
# `image '…'`, `docker.image('…')`, `containerTemplate(image: '…')`, and `image: …` lines of an inline pod YAML.
JENKINS_IMAGE = re.compile(r"""\bimage\s*[(:]?\s*['"]([^'"]+)['"]|^\s*(?:-\s*)?image:\s*([^\s'"#]+)""", re.M)
JENKINS_LIBRARY = re.compile(r"""@Library\s*\(([^)]*)\)|\blibrary\s*\(?\s*(?:identifier\s*:\s*)?(['"][^'"]+['"])""")
QUOTED = re.compile(r"""['"]([^'"]+)['"]""")
# The SRI digest GitLab checks before using a remote include: https://docs.gitlab.com/ci/yaml/#includeintegrity
INTEGRITY = re.compile(r"sha256-[A-Za-z0-9+/]{43}=")
IMAGE_UNPINNED, NO_COMMIT = "image not pinned by digest: ", " not pinned to a commit SHA: "
NO_INTEGRITY = " not pinned by `integrity: sha256-…` (its URL can serve new content without a commit): "


def mappings(node: object) -> Iterator[dict]:
    """Every mapping inside a parsed YAML or JSON document."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from mappings(value)
    elif isinstance(node, list):
        for value in node:
            yield from mappings(value)


def unpinned_images(values: list[object]) -> list[str]:
    """`image: x`, `image: {name: x}` (GitLab) or `container: {image: x}` (GitHub), each by digest."""
    names = [v.get("name", v.get("image")) if isinstance(v, dict) else v for v in values]
    return [IMAGE_UNPINNED + name for name in names if isinstance(name, str) and not DIGEST.search(name)]


def workflow_refs(document: object) -> list[str]:
    """Actions and reusable workflows by commit SHA; job containers, services and Docker actions by digest."""
    found, images = [], []
    for node in mappings(document):
        uses = node.get("uses")
        if isinstance(uses, str) and not uses.startswith("./") and not ACTION_PIN.search(uses):
            found.append(f"action{NO_COMMIT}{uses}")
        images += [node["container"]] if "container" in node else []
        services = node.get("services")
        images += list(services.values()) if isinstance(services, dict) else []
        image = node.get("image")
        images += [image] if isinstance(image, str) and image.startswith("docker://") else []
    return found + unpinned_images(images)


def include_pinned(item: dict) -> bool:
    """A project or component include names a commit; a remote one, whatever its URL, its `integrity` digest. Local
    files and GitLab templates need not."""
    if "project" in item:
        return bool(SHA1.fullmatch(str(item.get("ref", ""))))
    if "remote" in item:
        return bool(INTEGRITY.fullmatch(str(item.get("integrity", ""))))
    return "component" not in item or bool(COMMIT_PIN.search(str(item["component"])))


def gitlab_refs(document: object) -> list[str]:
    """Images and services by digest; project and component includes by commit SHA, remote ones by integrity."""
    found, images = [], []
    for node in mappings(document):
        images += [node["image"]] if "image" in node else []
        services = node.get("services")
        images += services if isinstance(services, list) else []
        includes = node.get("include", [])
        for item in includes if isinstance(includes, list) else [includes]:
            item = {"remote": item} if isinstance(item, str) and URL_SCHEME.match(item) else item
            if isinstance(item, dict) and not include_pinned(item):
                found.append(f"include{NO_INTEGRITY if 'remote' in item else NO_COMMIT}{next(iter(item.values()))}")
    return found + unpinned_images(images)


def jenkins_refs(text: str) -> list[str]:
    """Agent images by digest; shared libraries by commit SHA."""
    images = [quoted or bare for quoted, bare in JENKINS_IMAGE.findall(text)]
    libraries = [name for block, one in JENKINS_LIBRARY.findall(text) for name in QUOTED.findall(block or one)]
    unpinned = [f"library{NO_COMMIT}{name}" for name in libraries if not COMMIT_PIN.search(name)]
    return unpinned_images(images) + unpinned


def ci_refs(where: str, text: str) -> list[str]:
    if WORKFLOW_FILE.fullmatch(where):
        return workflow_refs(load_yaml(text))
    if GITLAB_FILE.fullmatch(where):
        return gitlab_refs(load_yaml(text))
    return jenkins_refs(text) if where.rsplit("/", 1)[-1] == "Jenkinsfile" else []


def unpinned_refs(root: Path, texts: dict[Path, str]) -> list[Problem]:
    """Every dependency of a CI file is pinned: actions, includes and libraries by commit, images by digest."""
    return [Problem(rel(root, path), found) for path, text in texts.items() for found in ci_refs(rel(root, path), text)]


# Exposure: a file is inert only when known to be; any other file of a plugin, an administration skill or a client
# folder, whatever its format, is listed for a human review.
INERT_SUFFIXES = frozenset(".png .jpg .jpeg .gif .webp .avif .svg .ico".split())
# Inert only at the root of a plugin or skill: elsewhere, such a name could hide a script (bin/README).
INERT_NAMES = frozenset({"README", "LICENSE", "CHANGELOG"})
SAFE_MANIFEST_KEYS = frozenset(
    "$schema name version description author homepage repository license keywords displayName".split()
)
SAFE_FRONTMATTER_KEYS = frozenset(
    "name description license compatibility metadata argument-hint when_to_use model color version".split()
)
# A superset of what Claude Code runs: inline commands across lines, ```! fences anywhere on a line.
COMMAND_SYNTAX = re.compile(r"!`[^`]+`|```!")
CLIENT_DIRS = (
    *".claude/ .claude-plugin/ .agents/ .codex/ .codex-plugin/ .opencode/ .cursor/ .gemini/ .plugin/ .vscode/".split(),
    *".github/agents/ .github/hooks/ .github/plugin/ .github/skills/".split(),
)
CLIENT_FILES = frozenset({".mcp.json", "marketplace.json"})
# Copilot CLI, Codex and other clients may read these indexes before (or instead of) ours.
OTHER_INDEXES = (
    ".github/plugin/marketplace.json",
    "marketplace.json",
    ".plugin/marketplace.json",
    ".agents/plugins/marketplace.json",
)
REVIEW_FILE = "review this file: only text, images and plugin metadata are known to be inert"
REVIEW_CLIENT = "review this client configuration: it changes what the contributors' agents load or run"
GITLEAKS_NOTE = "ignored by `ci`, which scans with tools/gitleaks.toml only; an owner reviews why this file exists"
UV_NOTE = "changes the uv settings or the Python version that run tools/; an owner reviews it"
ROOT_SETTINGS = {
    ".gitleaks.toml": GITLEAKS_NOTE,
    ".gitleaksignore": GITLEAKS_NOTE,
    "uv.toml": UV_NOTE,
    "pyproject.toml": UV_NOTE,
    ".python-version": UV_NOTE,
}


def unit_inside(parts: tuple[str, ...]) -> tuple[str, ...]:
    """The path inside a plugin or an administration skill, or right under plugins/ or .claude/skills/; empty
    elsewhere."""
    if parts[0] == "plugins":
        return parts[2:] or parts[1:]
    return (parts[3:] or parts[2:]) if parts[:2] == (".claude", "skills") else ()


def parsed_json(text: str | None) -> object:
    with contextlib.suppress(ValueError):
        return json.loads(text or "")
    return None


def frontmatter_review(text: str) -> list[str]:
    """Frontmatter keys beyond the descriptive ones (tools, hooks, servers, permissions...). A frontmatter that
    PyYAML cannot read as a mapping is reviewed as a whole: clients may parse it more leniently."""
    block = FRONTMATTER_BLOCK.match(normalized(text))
    if not block:
        return []
    with contextlib.suppress(yaml.YAMLError):
        meta = yaml.load(block[1], Loader=UniqueLoader) or {}
        if isinstance(meta, dict):
            return sorted(map(str, meta.keys() - SAFE_FRONTMATTER_KEYS))
    return ["unreadable frontmatter"]


def text_review(text: str) -> str | None:
    """Frontmatter beyond the descriptive keys and `!` commands."""
    reasons = frontmatter_review(text) + (["!`command`"] if COMMAND_SYNTAX.search(text) else [])
    return f"review {', '.join(reasons)}: only descriptive frontmatter and plain text are inert" if reasons else None


def unit_review(path: Path, inside: tuple[str, ...], text: str | None) -> str | None:
    """Why a file of a plugin or administration skill needs a review; None when it is known to be inert."""
    if inside == (".claude-plugin", "plugin.json"):
        meta = parsed_json(text)  # an unreadable manifest is an error reported elsewhere
        keys = sorted(meta.keys() - SAFE_MANIFEST_KEYS) if isinstance(meta, dict) else []
        return f"review {', '.join(keys)}: only metadata keys of a manifest are inert" if keys else None
    if path.suffix in (".md", ".txt") and text is not None:
        return text_review(text)
    inert_name = (path.name in INERT_NAMES and len(inside) == 1) or (path.name == ".gitkeep" and text == "")
    return None if path.suffix.lower() in INERT_SUFFIXES or inert_name else REVIEW_FILE


def client_folder(name: str) -> str | None:
    """The client folder or file at the root that holds `name`, whatever its case (macOS and Windows ignore it);
    administration skills are units instead."""
    lower = name.lower()
    if lower in CLIENT_FILES:
        return name
    if name == INDEX or name.startswith(ADMIN_SKILLS):
        return None
    return next((name[: len(folder)] for folder in CLIENT_DIRS if lower.startswith(folder)), None)


def competing_indexes(root: Path, names: set[str], texts: dict[Path, str]) -> list[Problem]:
    """An index that a client reads before ours must be an exact copy of it: never other or unpinned sources."""
    ours = parsed_json(texts.get(root / INDEX))
    found = [name for name in OTHER_INDEXES if name in names]
    differs = [name for name in found if ours is None or parsed_json(texts.get(root / name)) != ours]
    message = f"differs from {INDEX}, and some clients read it first: make it an exact copy or delete it"
    return [Problem(name, message) for name in differs]


def exposure(root: Path, sources: Sources) -> list[Problem]:
    """Sources not known to be inert, for a human review: plugin and administration skill files one by one, client
    folders as a whole; settings that change how `ci` runs; competing marketplace indexes."""
    problems, folders, names = [], set(), set()
    for path in sources.files:
        names.add(where := rel(root, path))
        if inside := unit_inside(path.relative_to(root).parts):
            message = unit_review(path, inside, sources.texts.get(path))
            problems += [Problem(where, message, "warning")] if message else []
        elif folder := client_folder(where):
            folders.add(folder)
        elif where in ROOT_SETTINGS:
            problems.append(Problem(where, ROOT_SETTINGS[where], "warning"))
    problems += [Problem(folder, REVIEW_CLIENT, "warning") for folder in sorted(folders)]
    return problems + competing_indexes(root, names, sources.texts)


def check_sources(root: Path) -> tuple[list[Problem], list[dict] | None]:
    """Every source control except the index and the README table; returns the problems and the plugin manifests,
    or None when a plugin cannot be loaded (the index and the README table cannot be compared then)."""
    sources = scan_sources(root)
    metas, found = load_plugins(root, sources.files)
    reported = {problem.path for problem in sources.problems}  # an unreadable manifest is reported once
    problems = [problem for problem in found if problem.path not in reported]
    problems += invalid_json(root, sources.texts) + sources.problems + check_skills(root, sources.texts)
    problems += check_codeowners(root, sources) + unpinned_refs(root, sources.texts)
    problems += check_links(root, sources.texts) + placeholder_urls(root, sources.texts)
    problems += placeholder_security(sources.texts, root)
    if not (root / "AGENTS.md").is_file():
        problems.append(Problem("AGENTS.md", "required"))
    return problems + exposure(root, sources), None if found else metas
