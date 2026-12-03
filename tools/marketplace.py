#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml==6.0.4", "zizmor==1.33.1"]
# ///
"""Marketplace tool: `check` sources, `build` the index and README table, `add` skills, run every `ci` control.

uv run tools/marketplace.py check | build | ci
uv run tools/marketplace.py pins --check | --update
uv run tools/marketplace.py add skill NAME --description "..." [--plugin PLUGIN]
uv run tools/marketplace.py add plugin NAME --description "..."
uv run tools/marketplace.py host-setup [--apply]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

import checks
import ci
import host
from checks import INDEX, MarketplaceError, Problem

ROOT = Path(__file__).resolve().parents[1]
GIT_SOURCES = ("github", "url", "git-subdir")
START, END = "<!-- plugins:start -->", "<!-- plugins:end -->"
EXTERNAL = "review this external plugin at its pinned commit: its code lives outside this repository"
CODEX_GITHUB = 'source "github" is ignored by Codex: prefer "git-subdir", or "url" with "sha"'


def write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def read_file(root: Path, relative: str) -> str:
    try:
        return checks.read(root / relative)
    except MarketplaceError as exc:
        raise MarketplaceError(f"{relative}: {exc}") from exc


def blocking(problems: list[Problem]) -> list[Problem]:
    return [p for p in problems if p.severity == "error"]


def load_index(root: Path) -> tuple[dict | None, list[Problem]]:
    try:
        config = json.loads(checks.read(root / INDEX))
    except (MarketplaceError, ValueError) as exc:
        return None, [Problem(INDEX, f"unreadable index: {exc}")]
    if not isinstance(config, dict):
        return None, [Problem(INDEX, "object required")]
    owner = config.get("owner")
    owner_name = owner.get("name") if isinstance(owner, dict) else None
    name = config.get("name")
    problems = checks.failed(
        INDEX,
        [
            (checks.valid_name(name) and name not in checks.RESERVED, "invalid or reserved marketplace name"),
            (isinstance(owner_name, str) and owner_name.strip(), "owner.name required"),
            (isinstance(config.get("plugins", []), list), "plugins must be a list"),
        ],
    )
    return (None if problems else config), problems


def local_entries(metas: list[dict]) -> list[dict]:
    entries = []
    for meta in metas:
        entry = {"name": meta["name"], "source": f"./plugins/{meta['name']}", "description": meta["description"]}
        entries.append({**entry, "tags": meta["keywords"]} if meta.get("keywords") else entry)
    return entries


def is_local(entry: object) -> bool:
    source = entry.get("source") if isinstance(entry, dict) else None
    return isinstance(source, str) and source.startswith("./plugins/")


def external_rules(entry: object, seen: set[str]) -> list[tuple[object, str]]:
    """An external entry names a unique plugin and an immutable commit of a Git repository."""
    source = entry.get("source") if isinstance(entry, dict) else None
    if not isinstance(source, dict):
        return [(False, "entry must have a ./plugins/ source or an external git source object")]
    name = entry.get("name")
    values = [v for v in source.values() if isinstance(v, str)]
    return [
        (checks.valid_name(name) and name not in seen, "external plugin name must be a unique valid slug"),
        (source.get("source") in GIT_SOURCES, "external source must be github, url or git-subdir"),
        (
            checks.SHA1.fullmatch(str(source.get("sha", ""))),
            'external git source requires "sha" (full 40-character commit)',
        ),
        (not any(".." in re.split(r"[\\/]", v) for v in values), 'source must not contain ".."'),
    ]


def external_entries(plugins: list, local_names: set[str]) -> tuple[list[dict], list[Problem]]:
    """Plugins hosted elsewhere are kept by `build` if they name an immutable commit; each one needs a review."""
    kept, problems, seen = [], [], set(local_names)
    for entry in plugins:
        if is_local(entry):
            continue  # regenerated from plugins/
        where = f"{INDEX} ({entry.get('name') if isinstance(entry, dict) else None})"
        found = checks.failed(where, external_rules(entry, seen))
        problems += found or [Problem(where, EXTERNAL, "warning")]
        if not found:
            kept.append(entry)
            seen.add(entry["name"])
            if entry["source"]["source"] == "github":
                problems.append(Problem(where, CODEX_GITHUB, "warning"))
    return kept, problems


def plugin_table(entries: list[dict], versions: dict[str, str]) -> str:
    def cell(text: object) -> str:
        return " ".join(str(text).split()).replace("|", "\\|")

    rows = [f"| `{e['name']}` | {cell(e.get('description', ''))} | {versions.get(e['name'], '—')} |" for e in entries]
    return "\n".join([START, "| Plugin | Description | Version |", "| --- | --- | --- |", *rows, END])


def synced_readme(text: str, table: str) -> str:
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        raise MarketplaceError(f"README.md needs exactly one {START} ... {END} block")
    return re.sub(f"{re.escape(START)}.*?{re.escape(END)}", lambda _: table, text, count=1, flags=re.S)


def readme_with(text: str, table: str) -> str:
    """The README with this table, in its own line endings: a CRLF checkout (Git for Windows) stays CRLF."""
    synced = synced_readme(checks.normalized(text), table)
    return synced.replace("\n", "\r\n") if "\r\n" in text else synced


def with_description(config: dict, description: object) -> dict:
    """The index with the description answered to Copier: `copier update -d description=...` never rewrites the
    index, which belongs to the team, so `build` carries the new answer over."""
    metadata = config.get("metadata")
    if not isinstance(description, str) or not description.strip() or not isinstance(metadata, dict):
        return config
    return {**config, "metadata": {**metadata, "description": " ".join(description.split())}}


def render(config: dict, metas: list[dict], description: object = None) -> tuple[dict, str, list[Problem]]:
    """The expected index and README table, and the problems of the external entries; local plugins by name."""
    externals, problems = external_entries(config.get("plugins", []), {m["name"] for m in metas})
    entries = local_entries(sorted(metas, key=lambda meta: meta["name"])) + externals
    table = plugin_table(entries, {m["name"]: m["version"] for m in metas})
    return {**with_description(config, description), "plugins": entries}, table, problems


def drift(root: Path, config: dict, index: dict, table: str) -> list[Problem]:
    """The index and the README table differ from what `build` writes."""
    problems = []
    if config.get("metadata") != index.get("metadata"):
        message = f"metadata.description differs from {checks.ANSWERS}; run `uv run tools/marketplace.py build`"
        problems.append(Problem(INDEX, message))
    elif config != index:
        problems.append(Problem(INDEX, "index drift; run `uv run tools/marketplace.py build`"))
    try:
        readme = checks.normalized(checks.read(root / "README.md"))
        if readme != synced_readme(readme, table):
            problems.append(Problem("README.md", "plugin table out of date; run `uv run tools/marketplace.py build`"))
    except MarketplaceError as exc:
        problems.append(Problem("README.md", str(exc)))
    return problems


def check(root: Path) -> list[Problem]:
    problems, metas = checks.check_sources(root)
    config, found = load_index(root)
    problems += found
    if config:
        index, table, more = render(config, metas or [], checks.copier_answers(root).get("description"))
        problems += more
        if metas is not None:  # a plugin that cannot be loaded is reported above, and `build` would fail too
            problems += [p for p in drift(root, config, index, table) if p not in problems]  # README read errors
    return problems


def plan(root: Path, new_plugins: list[dict]) -> tuple[str, str, int]:
    """The index and README that `build` writes once `new_plugins` exist; nothing is written here."""
    config, problems = load_index(root)
    sources = checks.scan_sources(root)
    metas, loaded = checks.load_plugins(root, sources.files)
    problems += loaded + checks.invalid_json(root, sources.texts)
    if config is not None and not blocking(problems):
        index, table, more = render(config, metas + new_plugins, checks.copier_answers(root).get("description"))
        if not blocking(more):
            readme = readme_with(read_file(root, "README.md"), table)
            return json.dumps(index, indent=2, ensure_ascii=False) + "\n", readme, len(metas) + len(new_plugins)
        problems += more
    raise MarketplaceError("\n".join(f"{p.path}: {p.message}" for p in blocking(problems)))


def planned_unchanged(root: Path, new_plugins: list[dict]) -> tuple[str, str, int]:
    """`plan` before any write of `add`: its errors also say that nothing was changed."""
    try:
        return plan(root, new_plugins)
    except MarketplaceError as exc:
        raise MarketplaceError(f"{exc}\nNothing was changed.") from exc


def build(root: Path) -> None:
    index, readme, count = plan(root, [])
    write(root / INDEX, index)
    write(root / "README.md", readme)
    print(f"Built the index and the README plugin table: {count} plugins.")


def clean_description(description: str) -> str:
    description = " ".join(description.split())
    if not checks.valid_description(description):
        raise MarketplaceError(checks.DESCRIPTION_RULE)
    return description


def new_name(name: str, kind: str) -> None:
    valid = checks.valid_plugin_name if kind == "plugin" else checks.valid_name
    if not valid(name) or name in checks.ADMIN:
        raise MarketplaceError(
            f"{kind} name must be a lowercase slug (a-z, 0-9, hyphens), not reserved nor an administration skill"
        )


def new_manifest(name: str, description: str) -> dict:
    return {"name": name, "description": description, "version": "0.1.0"}


def write_plugin(folder: Path, manifest: dict) -> None:
    (folder / ".claude-plugin").mkdir(parents=True)
    write(folder / ".claude-plugin/plugin.json", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    (folder / "skills").mkdir()


def write_outputs(root: Path, index: str, readme: str) -> None:
    write(root / INDEX, index)
    write(root / "README.md", readme)


def add_plugin(root: Path, name: str, description: str) -> None:
    """Create an empty plugin; capabilities are added with `add skill --plugin`."""
    description = clean_description(description)
    new_name(name, "plugin")
    folder = root / "plugins" / name
    if folder.exists():
        raise MarketplaceError(f"plugins/{name} already exists; nothing was changed")
    manifest = new_manifest(name, description)
    index, readme, _ = planned_unchanged(root, [manifest])
    write_plugin(folder, manifest)
    write(folder / "skills/.gitkeep", "")
    write_outputs(root, index, readme)
    print(f'Created plugins/{name}. Next: add skill NAME --plugin {name} --description "..."')


def skill_text(name: str, description: str) -> str:
    header = yaml.safe_dump({"name": name, "description": description}, allow_unicode=True, sort_keys=False, width=1000)
    return f"---\n{header}---\n# {name}\n\n{checks.PLACEHOLDER}\n\n1. Première étape.\n2. Deuxième étape.\n"


def add_skill(root: Path, name: str, description: str, plugin: str | None = None) -> None:
    """Create a published skill; the plugin defaults to one named like the skill."""
    description = clean_description(description)
    new_name(name, "skill")
    plugin = plugin or name
    new_name(plugin, "plugin")
    folder = root / "plugins" / plugin
    skill_folder = folder / "skills" / name
    if skill_folder.exists():
        raise MarketplaceError(f"{checks.rel(root, skill_folder)} already exists; nothing was changed")
    if folder.exists() and not (folder / ".claude-plugin/plugin.json").is_file():
        raise MarketplaceError(f"plugins/{plugin}: missing plugin.json; nothing was changed")
    manifest = None if folder.exists() else new_manifest(plugin, description)
    index, readme, _ = planned_unchanged(root, [manifest] if manifest else [])
    if manifest:
        write_plugin(folder, manifest)
    skill_folder.mkdir(parents=True)
    write(skill_folder / "SKILL.md", skill_text(name, description))
    (folder / "skills/.gitkeep").unlink(missing_ok=True)
    write_outputs(root, index, readme)
    print(f"Created plugins/{plugin}/skills/{name}. Edit SKILL.md, then run: uv run tools/marketplace.py check")


def report(problems: list[Problem]) -> bool:
    for problem in problems:
        print(problem)
    return not blocking(problems)


def cmd_check() -> int:
    ok = report(check(ROOT))
    print("OK: sources, plugins, index and README table are consistent." if ok else "FAILED: see the errors above.")
    return 0 if ok else 1


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").set_defaults(func=lambda _: cmd_check())
    commands.add_parser("build").set_defaults(func=lambda _: build(ROOT))
    commands.add_parser("ci").set_defaults(func=lambda _: int(not ci.run(ROOT, lambda: report(check(ROOT)))))
    pins = commands.add_parser("pins", help="Report (--check) or refresh (--update) the pinned tools and packages")
    mode = pins.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_const", dest="pins", const=lambda: int(not ci.report_outdated()))
    mode.add_argument("--update", action="store_const", dest="pins", const=ci.update_pins)
    pins.set_defaults(func=lambda args: args.pins())
    kinds = commands.add_parser("add", help="Scaffold a skill or a plugin").add_subparsers(dest="kind", required=True)
    skill = kinds.add_parser("skill")
    skill.add_argument("--plugin", help="Plugin that receives the skill (default: the skill name)")
    skill.set_defaults(func=lambda a: add_skill(ROOT, a.name, a.description, a.plugin))
    plugin = kinds.add_parser("plugin")
    plugin.set_defaults(func=lambda a: add_plugin(ROOT, a.name, a.description))
    for sub in (skill, plugin):
        sub.add_argument("name")
        sub.add_argument("--description", required=True)
    setup = commands.add_parser("host-setup", help="Show (default) or --apply the GitHub settings of docs/ci.md")
    setup.add_argument("--apply", action="store_true", help="Create or update them with `gh api`")
    setup.set_defaults(func=lambda a: host.setup(ROOT, a.apply))
    return parser


def main(argv: list[str] | None = None) -> int:
    """Exit code 0 on success, 1 on a failed control or a usage error, reported without a traceback."""
    args = make_parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except (MarketplaceError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
