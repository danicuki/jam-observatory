#!/usr/bin/env python3
"""Extract the JAM conformance data of a jam-fuzzing clone into JSON files for the site.

The clone must have its full commit history: the team timeline comes from the history of
scripts/targets.json and the activity from the history of reports/ and benchmarks/. A partial
clone (--filter=blob:none) is enough; git fetches the few blobs it needs.

Usage:
    extract.py --repo ../jam-fuzzing --out site/data [--teams teams.toml]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import tarfile
import threading
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

TARGETS_PATH = "scripts/targets.json"
REPORTS_README = "reports/README.md"
# The reports folder was called fuzz-reports before.
REPORT_ROOTS = ("reports", "fuzz-reports")
BENCHMARK_ROOT = "benchmarks"
# The benchmarks folder was called fuzz-perf before.
BENCHMARK_ROOTS = (BENCHMARK_ROOT, "fuzz-perf")
DEFAULT_SOURCE_URL = "https://github.com/jam-conformance/jam-fuzzing"

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
ARCHIVE_RE = re.compile(r"^(\d+\.\d+\.\d+)\.tar\.zst$")
# Any archive of a version folder, also older formats such as 0.7.0.tar.gz.
ARCHIVE_PREFIX_RE = re.compile(r"^(\d+\.\d+\.\d+)\.(?:tar|zip|tgz)")
SUMMARY_LINE_RE = re.compile(r"^(🟢|🔴)\s+(\S+)\s*$")
README_TEAM_RE = re.compile(r"^\*\s+([A-Za-z0-9_.-]+)\s+\(([^)]+)\)")
# Trace ids start with the unix time of their creation, e.g. 1796655877 or 1796655877_4021.
TRACE_TIME_RE = re.compile(r"^(\d{10})(?:_\d+)?$")

LANGUAGE_NAMES = {
    "c++": "C++",
    "elixir": "Elixir",
    "go": "Go",
    "java": "Java",
    "ocaml": "OCaml",
    "python": "Python",
    "rust": "Rust",
    "scala": "Scala",
    "swift": "Swift",
    "ts": "TypeScript",
    "typescript": "TypeScript",
    "zig": "Zig",
}


def log(message: str) -> None:
    print(message, file=sys.stderr)


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def language_name(raw: str) -> str:
    raw = raw.strip()
    return LANGUAGE_NAMES.get(raw.lower(), raw)


def trace_date(trace_id: str) -> str | None:
    match = TRACE_TIME_RE.match(trace_id)
    if not match:
        return None
    return dt.datetime.fromtimestamp(int(match.group(1)), dt.UTC).date().isoformat()


# ---------------------------------------------------------------------------------------------
# Configuration


@dataclass
class TeamConfig:
    """Manual team metadata from teams.toml."""

    aliases: dict[str, str] = field(default_factory=dict)
    ignore: set[str] = field(default_factory=set)
    teams: dict[str, dict] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None) -> TeamConfig:
        if path is None or not path.exists():
            return cls()
        with path.open("rb") as f:
            data = tomllib.load(f)
        return cls(
            aliases=dict(data.get("aliases", {})),
            ignore=set(data.get("ignore", [])),
            teams=dict(data.get("team", {})),
        )

    def canonical(self, name: str) -> str:
        return self.aliases.get(name, name)

    def is_ignored(self, name: str) -> bool:
        return name in self.ignore or self.canonical(name) in self.ignore


# ---------------------------------------------------------------------------------------------
# Git


class Git:
    def __init__(self, repo: Path):
        self.repo = repo

    def run(self, *args: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        return result.stdout

    def show(self, commit: str, path: str) -> str | None:
        try:
            return self.run("show", f"{commit}:{path}")
        except subprocess.CalledProcessError:
            return None

    def head(self) -> tuple[str, str]:
        sha, date = self.run("log", "-1", "--format=%H %cI").split()
        return sha, date


# ---------------------------------------------------------------------------------------------
# Team timeline, from the history of targets.json


@dataclass
class Snapshot:
    commit: str
    date: str
    targets: dict[str, dict]


def targets_snapshots(git: Git) -> list[Snapshot]:
    """Each version of targets.json, oldest first. Several commits on one day keep the last."""
    by_date: dict[str, Snapshot] = {}
    for line in git.run("log", "--reverse", "--format=%H %cs", "--", TARGETS_PATH).splitlines():
        commit, date = line.split()
        text = git.show(commit, TARGETS_PATH)
        if text is None:
            targets: dict[str, dict] = {}
        else:
            try:
                targets = json.loads(text)
            except json.JSONDecodeError as err:
                log(f"warning: {TARGETS_PATH} at {commit[:10]} is not valid JSON ({err}), skipped")
                continue
        by_date[date] = Snapshot(commit, date, targets)
    return sorted(by_date.values(), key=lambda s: s.date)


def snapshot_state(snapshot: Snapshot, config: TeamConfig) -> dict[str, str | None]:
    """Map each team of a snapshot to its GP version (None when the entry declares none)."""
    state: dict[str, str | None] = {}
    for raw_name, entry in snapshot.targets.items():
        if config.is_ignored(raw_name) or not isinstance(entry, dict):
            continue
        team = config.canonical(raw_name)
        gp = entry.get("gp_version")
        gp = gp if isinstance(gp, str) and VERSION_RE.match(gp) else None
        # On the day of a rename both names can be present: keep the declared version.
        if team not in state or state[team] is None:
            state[team] = gp
    return state


def build_segments(snapshots: list[Snapshot], config: TeamConfig) -> dict[str, list[dict]]:
    """Per team, the periods it was in targets.json and the GP version it declared.

    A segment is {"gp", "start", "end"}; "end" is None while the period continues.
    """
    segments: dict[str, list[dict]] = defaultdict(list)
    open_segments: dict[str, dict] = {}
    for snapshot in snapshots:
        state = snapshot_state(snapshot, config)
        for team in list(open_segments):
            if team not in state:
                open_segments.pop(team)["end"] = snapshot.date
        for team, gp in state.items():
            current = open_segments.get(team)
            if current is not None and current["gp"] == gp:
                continue
            if current is not None:
                current["end"] = snapshot.date
            segment = {"gp": gp, "start": snapshot.date, "end": None}
            segments[team].append(segment)
            open_segments[team] = segment
    return {team: [s for s in segs if s["start"] != s["end"]] for team, segs in segments.items()}


def target_kind(entry: dict) -> dict:
    if "image" in entry:
        return {"kind": "docker", "image": entry["image"]}
    if "repo" in entry and entry["repo"] not in (None, "", "none"):
        return {"kind": "binary", "repo": entry["repo"]}
    return {"kind": "local"}


# ---------------------------------------------------------------------------------------------
# Conformance results, from reports/<gp>/ and reports/<gp>.tar.zst/


@dataclass
class VersionData:
    gp: str
    archived: bool
    traces: set[str] = field(default_factory=set)
    failed_reports: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    summaries: dict[str, dict[str, bool]] = field(default_factory=dict)


def parse_summary(text: str) -> dict[str, bool]:
    results: dict[str, bool] = {}
    for line in text.splitlines():
        match = SUMMARY_LINE_RE.match(line.strip())
        if match:
            results[match.group(2)] = match.group(1) == "🟢"
    return results


def add_member(data: VersionData, parts: list[str], read, config: TeamConfig) -> None:
    """Record one file of a version folder. parts is its path inside the folder."""
    if len(parts) >= 2 and parts[0] == "traces":
        data.traces.add(parts[1])
    elif len(parts) >= 3 and parts[0] == "reports":
        if not config.is_ignored(parts[1]):
            data.failed_reports[config.canonical(parts[1])].add(parts[2])
    elif len(parts) == 2 and parts[0] == "summaries" and parts[1].endswith(".txt"):
        team = parts[1][: -len(".txt")]
        if not config.is_ignored(team):
            data.summaries[config.canonical(team)] = parse_summary(read())


def scan_folder(path: Path, gp: str, config: TeamConfig) -> VersionData:
    data = VersionData(gp, archived=False)
    for sub in ("traces", "reports", "summaries"):
        root = path / sub
        if not root.is_dir():
            continue
        for child in sorted(root.iterdir()):
            if sub == "traces":
                add_member(data, ["traces", child.name], None, config)
            elif sub == "reports" and child.is_dir():
                for trace in child.iterdir():
                    add_member(data, ["reports", child.name, trace.name], None, config)
            elif sub == "summaries" and child.is_file():
                add_member(
                    data,
                    ["summaries", child.name],
                    lambda c=child: c.read_text(encoding="utf-8"),
                    config,
                )
    return data


def scan_archive(path: Path, gp: str, config: TeamConfig) -> VersionData:
    """Read a folder that scripts/archive.sh split into zstd parts, in one streaming pass."""
    data = VersionData(gp, archived=True)
    parts = sorted(p for p in path.iterdir() if p.is_file())
    proc = subprocess.Popen(["zstd", "-dcq"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def feed() -> None:
        try:
            for part in parts:
                with part.open("rb") as f:
                    while chunk := f.read(1 << 20):
                        proc.stdin.write(chunk)
        except BrokenPipeError:
            pass
        finally:
            proc.stdin.close()

    feeder = threading.Thread(target=feed, daemon=True)
    feeder.start()
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for member in tar:
                # Members are "<gp>/<sub>/...": drop the top folder.
                member_parts = [p for p in member.name.split("/") if p][1:]
                if member.isfile() and member_parts[:1] == ["summaries"]:
                    content = tar.extractfile(member).read().decode("utf-8")
                    add_member(data, member_parts, lambda c=content: c, config)
                else:
                    add_member(data, member_parts, None, config)
    finally:
        feeder.join()
        proc.stdout.close()
        if proc.wait() != 0:
            raise RuntimeError(f"zstd failed to decompress {path}")
    return data


def scan_versions(repo: Path, config: TeamConfig) -> dict[str, VersionData]:
    reports = repo / "reports"
    versions: dict[str, VersionData] = {}
    if not reports.is_dir():
        return versions
    for child in sorted(reports.iterdir()):
        if not child.is_dir():
            continue
        if VERSION_RE.match(child.name):
            log(f"reading {child.relative_to(repo)}")
            versions[child.name] = scan_folder(child, child.name, config)
        elif match := ARCHIVE_RE.match(child.name):
            gp = match.group(1)
            if gp in versions:
                continue  # the folder was restored next to its archive: it wins
            log(f"reading {child.relative_to(repo)}")
            versions[gp] = scan_archive(child, gp, config)
    return versions


def version_results(data: VersionData) -> dict:
    """The JSON of one version: the trace list and the result of each team for each trace.

    A result is 1 (pass), 0 (fail) or null (unknown: the team has no summary, and no failure
    report for the trace).
    """
    traces = set(data.traces)
    for results in data.summaries.values():
        traces.update(results)
    for failed in data.failed_reports.values():
        traces.update(failed)
    trace_ids = sorted(traces)
    teams = sorted(set(data.summaries) | set(data.failed_reports))
    results: dict[str, list[int | None]] = {}
    for team in teams:
        summary = data.summaries.get(team)
        failed = data.failed_reports.get(team, set())
        row: list[int | None] = []
        for trace in trace_ids:
            if summary is not None and trace in summary:
                row.append(1 if summary[trace] else 0)
            elif trace in failed:
                row.append(0)
            else:
                row.append(None)
        results[team] = row
    return {
        "gp": data.gp,
        "archived": data.archived,
        "traces": [{"id": t, "date": trace_date(t), "published": t in data.traces} for t in trace_ids],
        "teams": teams,
        "results": results,
    }


def version_team_stats(data: VersionData) -> dict[str, dict]:
    stats: dict[str, dict] = {}
    for team in set(data.summaries) | set(data.failed_reports):
        summary = data.summaries.get(team)
        if summary is not None:
            passed = sum(1 for ok in summary.values() if ok)
            stats[team] = {
                "summary": True,
                "passed": passed,
                "failed": len(summary) - passed,
                "total": len(summary),
            }
        else:
            stats[team] = {
                "summary": False,
                "passed": None,
                "failed": len(data.failed_reports[team]),
                "total": None,
            }
    return stats


# ---------------------------------------------------------------------------------------------
# Benchmarks


def scan_benchmarks(repo: Path, config: TeamConfig) -> list[dict]:
    root = repo / BENCHMARK_ROOT
    records: list[dict] = []
    if not root.is_dir():
        return records
    for gp_dir in sorted(root.iterdir()):
        if not gp_dir.is_dir() or not VERSION_RE.match(gp_dir.name):
            continue
        for team_dir in sorted(gp_dir.iterdir()):
            if not team_dir.is_dir() or config.is_ignored(team_dir.name):
                continue
            for file in sorted(team_dir.glob("*.json")):
                try:
                    report = json.loads(file.read_text(encoding="utf-8"))
                except json.JSONDecodeError as err:
                    log(f"warning: {file.relative_to(repo)} is not valid JSON ({err}), skipped")
                    continue
                info = report.get("info", {})
                app = info.get("app_version") or {}
                records.append(
                    {
                        "gp": gp_dir.name,
                        "team": config.canonical(team_dir.name),
                        "workload": file.stem,
                        "app_name": info.get("app_name"),
                        "app_version": ".".join(
                            str(app.get(k, 0)) for k in ("major", "minor", "patch")
                        )
                        if app
                        else None,
                        "stats": report.get("stats", {}),
                    }
                )
    return records


# ---------------------------------------------------------------------------------------------
# Activity, from the history of the report and benchmark folders


def path_team(path: str) -> str | None:
    """The team a changed file belongs to, or None."""
    parts = path.split("/")
    if parts[0] in REPORT_ROOTS and len(parts) >= 4 and VERSION_RE.match(parts[1]):
        if parts[2] == "reports":
            return parts[3]
        if parts[2] == "summaries" and len(parts) == 4 and parts[3].endswith(".txt"):
            return parts[3][: -len(".txt")]
    # Before the GP version folders, reports were in fuzz-reports/<team>/.
    if parts[0] in REPORT_ROOTS and len(parts) >= 3 and "." not in parts[1]:
        return parts[1]
    if parts[0] in BENCHMARK_ROOTS and len(parts) >= 4 and VERSION_RE.match(parts[1]):
        return parts[2]
    return None


def commit_changes(changes: list[tuple[str, str]]) -> list[str]:
    """The paths of one commit that are new material, not housekeeping.

    A deletion is not new material. An addition is not either when the same commit deletes the
    same file under another root folder (a move) or touches the archive of the same GP version,
    reports/<gp>.tar.zst (a compression or a restore). The root folder of a path is its first
    folder, so a move between fuzz-reports/ and reports/ keeps the rest of the path.
    """
    deleted = {path.split("/", 1)[-1] for status, path in changes if status == "D"}
    archived = set()
    for _, path in changes:
        parts = path.split("/")
        if parts[0] in REPORT_ROOTS and len(parts) >= 2 and (m := ARCHIVE_PREFIX_RE.match(parts[1])):
            archived.add((parts[0], m.group(1)))
    kept = []
    for status, path in changes:
        if status == "D":
            continue
        parts = path.split("/")
        if status == "A" and path.split("/", 1)[-1] in deleted:
            continue
        if status == "A" and len(parts) >= 2 and (parts[0], parts[1]) in archived:
            continue
        kept.append(path)
    return kept


def scan_activity(git: Git, config: TeamConfig) -> dict[str, list[str]]:
    """Per team, the dates of the commits that changed its reports, summaries or benchmarks.

    Renames are not detected: with them, a partial clone downloads every blob of the history.
    commit_changes() filters the moves and archive commits out instead. The log has no
    pathspec, so that a move from any folder is seen with its deletions.
    """
    output = git.run("log", "--no-renames", "--name-status", "--format=@%H %cs")
    dates: dict[str, dict[str, str]] = defaultdict(dict)

    def flush(commit: str, date: str, changes: list[tuple[str, str]]) -> None:
        for path in commit_changes(changes):
            team = path_team(path)
            if team and not config.is_ignored(team):
                dates[config.canonical(team)][commit] = date

    commit = date = ""
    changes: list[tuple[str, str]] = []
    for line in output.splitlines():
        if line.startswith("@"):
            flush(commit, date, changes)
            commit, date = line[1:].split()
            changes = []
        elif line:
            status, _, path = line.partition("\t")
            changes.append((status[:1], path))
    flush(commit, date, changes)
    return {team: sorted(commits.values()) for team, commits in dates.items()}


def monthly(dates: list[str]) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for date in dates:
        counts[date[:7]] += 1
    return dict(sorted(counts.items()))


# ---------------------------------------------------------------------------------------------
# Languages


def readme_languages(repo: Path, config: TeamConfig) -> dict[str, str]:
    path = repo / REPORTS_README
    languages: dict[str, str] = {}
    if not path.exists():
        return languages
    for line in path.read_text(encoding="utf-8").splitlines():
        match = README_TEAM_RE.match(line.strip())
        if match:
            languages[config.canonical(match.group(1))] = language_name(match.group(2))
    return languages


# ---------------------------------------------------------------------------------------------
# Assembly


def extract(repo: Path, out: Path, config: TeamConfig, source_url: str) -> dict:
    git = Git(repo)
    head, head_date = git.head()

    log("reading the history of targets.json")
    snapshots = targets_snapshots(git)
    segments = build_segments(snapshots, config)
    latest_entries: dict[str, dict] = {}
    for snapshot in snapshots:
        for raw_name, entry in snapshot.targets.items():
            if isinstance(entry, dict) and not config.is_ignored(raw_name):
                latest_entries[config.canonical(raw_name)] = entry

    versions = scan_versions(repo, config)
    log("reading benchmarks")
    benchmarks = scan_benchmarks(repo, config)
    log("reading the history of reports and benchmarks")
    activity = scan_activity(git, config)
    languages = readme_languages(repo, config)

    team_names = set(segments) | set(languages)
    for data in versions.values():
        team_names |= set(data.summaries) | set(data.failed_reports)
    team_names |= {record["team"] for record in benchmarks}
    team_names -= config.ignore

    version_stats = {gp: version_team_stats(data) for gp, data in versions.items()}

    teams = []
    for name in sorted(team_names):
        manual = config.teams.get(name, {})
        team_segments = segments.get(name, [])
        active = bool(team_segments) and team_segments[-1]["end"] is None
        dates = activity.get(name, [])
        team = {
            "id": name,
            "language": language_name(manual["language"]) if "language" in manual
            else languages.get(name),
            "variant_of": manual.get("variant_of"),
            "url": manual.get("url"),
            "active": active,
            "first_seen": team_segments[0]["start"] if team_segments else None,
            "removed": None if active or not team_segments else team_segments[-1]["end"],
            "current_gp": team_segments[-1]["gp"] if active else None,
            "segments": team_segments,
            "target": target_kind(latest_entries[name]) if name in latest_entries else None,
            "conformance": {
                gp: stats[name]
                for gp, stats in sorted(version_stats.items(), key=lambda i: version_key(i[0]))
                if name in stats
            },
            "benchmarked": sorted(
                {r["gp"] for r in benchmarks if r["team"] == name}, key=version_key
            ),
            "last_activity": dates[-1] if dates else None,
            "activity": monthly(dates),
        }
        teams.append(team)

    declared = {s["gp"] for segs in segments.values() for s in segs if s["gp"]}
    all_versions = sorted(
        set(versions) | declared | {r["gp"] for r in benchmarks}, key=version_key
    )
    version_list = []
    for gp in all_versions:
        data = versions.get(gp)
        dates = sorted(filter(None, (trace_date(t) for t in data.traces))) if data else []
        version_list.append(
            {
                "gp": gp,
                "reports": data is not None,
                "archived": data.archived if data else None,
                "traces": len(data.traces) if data else 0,
                "first_trace": dates[0] if dates else None,
                "last_trace": dates[-1] if dates else None,
                "teams_with_summary": len(data.summaries) if data else 0,
                "teams_with_reports": len(set(data.summaries) | set(data.failed_reports))
                if data
                else 0,
                "teams_declaring": sorted(
                    t for t, segs in segments.items() if any(s["gp"] == gp for s in segs)
                ),
                "benchmarks": sorted({r["workload"] for r in benchmarks if r["gp"] == gp}),
            }
        )

    observatory = {
        "meta": {
            "generated_at": dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat(),
            "source_url": source_url,
            "source_commit": head,
            "source_date": head_date,
            "targets_first_commit": snapshots[0].date if snapshots else None,
        },
        "versions": version_list,
        "teams": teams,
        "benchmarks": benchmarks,
    }

    out.mkdir(parents=True, exist_ok=True)
    conformance_dir = out / "conformance"
    conformance_dir.mkdir(exist_ok=True)
    for gp, data in versions.items():
        write_json(conformance_dir / f"{gp}.json", version_results(data))
    write_json(out / "observatory.json", observatory)
    log(
        f"wrote {len(teams)} teams, {len(version_list)} GP versions and "
        f"{len(benchmarks)} benchmark reports to {out}"
    )
    return observatory


def write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, required=True, help="jam-fuzzing clone with full history")
    parser.add_argument("--out", type=Path, required=True, help="output folder, e.g. site/data")
    parser.add_argument(
        "--teams",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "teams.toml",
        help="manual team metadata (default: teams.toml at the repository root)",
    )
    parser.add_argument("--source-url", default=DEFAULT_SOURCE_URL, help="web URL of the source repository")
    args = parser.parse_args(argv)
    extract(args.repo.resolve(), args.out, TeamConfig.load(args.teams), args.source_url.rstrip("/"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
