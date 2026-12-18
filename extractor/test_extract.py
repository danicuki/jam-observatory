"""Tests of extract.py against a small jam-fuzzing repository made in a temporary folder.

Run: python -m unittest discover -s extractor
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

import extract

HAVE_ZSTD = shutil.which("zstd") is not None


class Repo:
    """A git repository whose commits get the dates we choose."""

    def __init__(self, path: Path):
        self.path = path
        path.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.path), *args], check=True, capture_output=True, text=True
        ).stdout

    def write(self, rel: str, content: str | bytes) -> None:
        path = self.path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")

    def remove(self, rel: str) -> None:
        self.git("rm", "-rq", rel)

    def commit(self, date: str, message: str = "change") -> None:
        env = {
            **os.environ,
            "GIT_AUTHOR_DATE": f"{date}T12:00:00+00:00",
            "GIT_COMMITTER_DATE": f"{date}T12:00:00+00:00",
            "GIT_AUTHOR_NAME": "test",
            "GIT_AUTHOR_EMAIL": "test@example.org",
            "GIT_COMMITTER_NAME": "test",
            "GIT_COMMITTER_EMAIL": "test@example.org",
        }
        self.git("add", "-A")
        subprocess.run(
            ["git", "-C", str(self.path), "commit", "-q", "-m", message],
            check=True,
            env=env,
            capture_output=True,
        )


def summary(team: str, results: dict[str, bool]) -> str:
    lines = [f"Summary of results for {team}", "=" * 50]
    lines += [f"{'🟢' if ok else '🔴'} {trace}" for trace, ok in results.items()]
    return "\n".join(lines) + "\n"


def make_archive(folder_name: str, files: dict[str, str], part_size: int) -> list[bytes]:
    """A tar of files under folder_name/, compressed with zstd and cut into parts."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for rel, content in sorted(files.items()):
            data = content.encode("utf-8")
            info = tarfile.TarInfo(f"{folder_name}/{rel}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    compressed = subprocess.run(
        ["zstd", "-q", "-c"], input=buffer.getvalue(), check=True, capture_output=True
    ).stdout
    return [compressed[i : i + part_size] for i in range(0, len(compressed), part_size)]


T1, T2, T3 = "1796655877_4021", "1796667316_2387", "1796667738_3068"


@unittest.skipUnless(HAVE_ZSTD, "zstd is not installed")
class ExtractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp())
        repo = Repo(cls.tmp / "jam-fuzzing")
        cls.repo = repo

        # Early history: reports before targets.json, in the old root folder.
        repo.write("fuzz-reports/0.9.0/reports/alpha/1700000000/report.json", "{}")
        repo.write("fuzz-reports/0.9.0/summaries/alpha.txt", summary("alpha", {"1700000000": False}))
        repo.commit("2025-08-01", "first reports")

        # targets.json without gp_version, with an old team name.
        repo.write(
            "scripts/targets.json",
            json.dumps({"alpha": {"image": "a"}, "old_beta": {"repo": "x/beta"}}),
        )
        repo.commit("2025-09-10", "targets")

        # Two commits on one day: only the last counts. gp_version appears; beta is renamed.
        repo.write(
            "scripts/targets.json",
            json.dumps({"alpha": {"image": "a", "gp_version": "0.9.0"}}),
        )
        repo.commit("2025-11-23", "versions")
        repo.write(
            "scripts/targets.json",
            # A duplicate key, as in the real file.
            '{"alpha": {"image": "a", "gp_version": "0.9.0"},'
            ' "beta": {"repo": "x/beta", "gp_version": "0.9.0"},'
            ' "beta": {"repo": "x/beta", "gp_version": "0.9.0"}}',
        )
        repo.commit("2025-11-23", "rename beta")

        # A broken file is skipped.
        repo.write("scripts/targets.json", "{ not json")
        repo.commit("2025-12-01", "broken")

        # alpha moves to 0.10.0, gamma joins, beta leaves.
        repo.write(
            "scripts/targets.json",
            json.dumps(
                {
                    "alpha": {"image": "a", "gp_version": "0.10.0"},
                    "gamma": {"image": "g", "gp_version": "0.10.0"},
                }
            ),
        )
        repo.write(
            "fuzz-reports/0.10.0/summaries/alpha.txt", summary("alpha", {T1: True, T2: True, T3: False})
        )
        repo.write("fuzz-reports/0.10.0/reports/alpha/" + T3 + "/report.json", "{}")
        repo.write("fuzz-reports/0.10.0/traces/" + T1 + "/00000001.bin", "x")
        repo.write("fuzz-reports/0.10.0/traces/" + T2 + "/00000001.bin", "x")
        repo.write("fuzz-reports/0.10.0/traces/" + T3 + "/00000001.bin", "x")
        repo.write("fuzz-reports/0.10.0/summaries/gamma.txt", summary("gamma", {T1: True, T2: False}))
        repo.write("fuzz-reports/0.10.0/reports/perf/" + T1 + "/report.json", "{}")
        repo.write(
            "fuzz-perf/0.10.0/gamma/safrole.json",
            json.dumps(
                {
                    "info": {"app_name": "gamma", "app_version": {"major": 1, "minor": 2, "patch": 3}},
                    "stats": {"steps": 10, "import_mean": 2.5, "import_p50": 2.0, "import_p99": 9.0},
                }
            ),
        )
        repo.commit("2026-01-05", "0.10.0 campaign")

        # A reorganisation moves every folder: no activity.
        repo.git("mv", "fuzz-reports", "reports")
        repo.git("mv", "fuzz-perf", "benchmarks")
        repo.commit("2026-02-01", "reorg")

        # The 0.9.0 folder is archived: no activity.
        files = {
            "summaries/alpha.txt": summary("alpha", {"1700000000": False}),
            "reports/alpha/1700000000/report.json": "{}",
            "reports/beta/1700000001/report.json": "{}",
            "traces/1700000000/00000001.bin": "x",
        }
        repo.remove("reports/0.9.0")
        for i, part in enumerate(make_archive("0.9.0", files, part_size=64)):
            repo.write(f"reports/0.9.0.tar.zst/{i:03d}", part)
        repo.commit("2026-03-01", "archive 0.9.0")

        repo.write("benchmarks/0.10.0/summary/safrole.md", "# not a team")
        repo.write(
            "benchmarks/0.10.0/bench-env.md",
            "# Benchmark environment\n\n## Summary\n\n- CPU: Test CPU\n- Memory: 15.5 GiB\n",
        )
        # targets.json moves to registry/ and gets the team metadata. beta comes back as a
        # removed entry: it stays removed. teams.toml wins over the registry.
        repo.remove("scripts/targets.json")
        repo.write(
            "registry/targets.json",
            json.dumps(
                {
                    "alpha": {
                        "image": "a",
                        "gp_version": "0.10.0",
                        "language": "rust",
                        "homepage": "https://alpha.example.org",
                    },
                    "beta": {
                        "gp_version": "0.9.0",
                        "removed": True,
                        "language": "ts",
                        "formerly": ["old_beta"],
                    },
                    "gamma": {
                        "image": "g",
                        "gp_version": "0.10.0",
                        "language": "go",
                        "variant_of": "alpha",
                        "color": "red",
                    },
                }
            ),
        )
        repo.write(
            "registry/gp-versions.json",
            json.dumps(
                {
                    "0.10.0": {"status": "current", "spec": "fuzz", "conformance": True,
                               "fuzzer": "fuzzer-gp-0.10.0", "jam_types_py": None},
                    "0.9.0": {"status": "archived", "spec": "tiny", "conformance": False,
                              "fuzzer": None, "jam_types_py": None},
                    "latest": {"status": "current"},
                }
            ),
        )
        # A summary with the newer markers: 💀 is a fail, ⚪ is no result.
        repo.write(
            "reports/0.10.0/summaries/gamma.txt",
            f"Summary of results for gamma\n{'=' * 50}\n🟢 {T1}\n💀 {T2}\n⚪ {T3}\n",
        )
        repo.commit("2026-03-02", "registry")

        teams_toml = cls.tmp / "teams.toml"
        teams_toml.write_text(
            'ignore = ["perf"]\n\n[team.gamma]\nlanguage = "zig"\n',
            encoding="utf-8",
        )
        cls.out = cls.tmp / "out"
        cls.data = extract.extract(
            repo.path, cls.out, extract.TeamConfig.load(teams_toml), "https://example.org/repo"
        )
        cls.teams = {t["id"]: t for t in cls.data["teams"]}

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp)

    def test_team_list_merges_aliases_and_skips_ignored(self) -> None:
        self.assertEqual(sorted(self.teams), ["alpha", "beta", "gamma"])

    def test_segments_follow_targets_history(self) -> None:
        self.assertEqual(
            self.teams["alpha"]["segments"],
            [
                {"gp": None, "start": "2025-09-10", "end": "2025-11-23"},
                {"gp": "0.9.0", "start": "2025-11-23", "end": "2026-01-05"},
                {"gp": "0.10.0", "start": "2026-01-05", "end": None},
            ],
        )
        self.assertTrue(self.teams["alpha"]["active"])
        self.assertEqual(self.teams["alpha"]["current_gp"], "0.10.0")

    def test_renamed_team_is_one_team_and_removal_is_recorded(self) -> None:
        beta = self.teams["beta"]
        self.assertEqual(beta["first_seen"], "2025-09-10")
        self.assertEqual(
            beta["segments"],
            [
                {"gp": None, "start": "2025-09-10", "end": "2025-11-23"},
                {"gp": "0.9.0", "start": "2025-11-23", "end": "2026-01-05"},
            ],
        )
        self.assertFalse(beta["active"])
        self.assertEqual(beta["removed"], "2026-01-05")
        self.assertEqual(beta["target"], {"kind": "binary", "repo": "x/beta"})

    def test_team_metadata_precedence(self) -> None:
        self.assertEqual(self.teams["alpha"]["language"], "Rust")
        self.assertEqual(self.teams["alpha"]["url"], "https://alpha.example.org")
        # A removed entry still gives the metadata.
        self.assertEqual(self.teams["beta"]["language"], "TypeScript")
        # teams.toml over registry; the other registry fields stay.
        self.assertEqual(self.teams["gamma"]["language"], "Zig")
        self.assertEqual(self.teams["gamma"]["variant_of"], "alpha")
        self.assertIsNone(self.teams["beta"]["url"])

    def test_conformance_from_folder(self) -> None:
        self.assertEqual(
            self.teams["alpha"]["conformance"]["0.10.0"],
            {"summary": True, "passed": 2, "failed": 1, "total": 3, "no_result": 0},
        )
        self.assertEqual(
            self.teams["gamma"]["conformance"]["0.10.0"],
            {"summary": True, "passed": 1, "failed": 1, "total": 2, "no_result": 1},
        )
        results = json.loads((self.out / "conformance" / "0.10.0.json").read_text())
        self.assertEqual([t["id"] for t in results["traces"]], [T1, T2, T3])
        self.assertEqual(results["traces"][0]["date"], "2026-12-07")
        self.assertEqual(results["teams"], ["alpha", "gamma"])
        self.assertEqual(results["results"]["alpha"], [1, 1, 0])
        self.assertEqual(results["results"]["gamma"], [1, 0, None])
        self.assertFalse(results["archived"])

    def test_conformance_from_archive(self) -> None:
        self.assertEqual(
            self.teams["alpha"]["conformance"]["0.9.0"],
            {"summary": True, "passed": 0, "failed": 1, "total": 1, "no_result": 0},
        )
        # beta has failure reports but no summary: the pass count is unknown.
        self.assertEqual(
            self.teams["beta"]["conformance"]["0.9.0"],
            {"summary": False, "passed": None, "failed": 1, "total": None, "no_result": None},
        )
        results = json.loads((self.out / "conformance" / "0.9.0.json").read_text())
        self.assertTrue(results["archived"])
        self.assertEqual(results["results"]["beta"], [None, 0])

    def test_versions(self) -> None:
        versions = {v["gp"]: v for v in self.data["versions"]}
        self.assertEqual(list(versions), ["0.9.0", "0.10.0"])
        self.assertEqual(versions["0.10.0"]["traces"], 3)
        self.assertEqual(versions["0.10.0"]["teams_declaring"], ["alpha", "gamma"])
        self.assertEqual(versions["0.10.0"]["benchmarks"], ["safrole"])
        self.assertEqual(
            versions["0.10.0"]["bench_env"],
            {
                "path": "benchmarks/0.10.0/bench-env.md",
                "facts": [
                    {"label": "CPU", "value": "Test CPU"},
                    {"label": "Memory", "value": "15.5 GiB"},
                ],
            },
        )
        self.assertIsNone(versions["0.9.0"]["bench_env"])
        self.assertEqual(versions["0.9.0"]["teams_declaring"], ["alpha", "beta"])
        # From registry/gp-versions.json; the invalid key "latest" is ignored.
        self.assertEqual(versions["0.10.0"]["status"], "current")
        self.assertEqual(versions["0.10.0"]["conformance"], True)
        self.assertEqual(versions["0.10.0"]["spec"], "fuzz")
        self.assertEqual(versions["0.10.0"]["fuzzer"], "fuzzer-gp-0.10.0")
        self.assertEqual(versions["0.9.0"]["status"], "archived")

    def test_benchmarks(self) -> None:
        self.assertEqual(len(self.data["benchmarks"]), 1)
        record = self.data["benchmarks"][0]
        self.assertEqual(record["team"], "gamma")
        self.assertEqual(record["workload"], "safrole")
        self.assertEqual(record["app_version"], "1.2.3")
        self.assertEqual(record["stats"]["import_p99"], 9.0)

    def test_activity_skips_moves_and_archives(self) -> None:
        self.assertEqual(self.teams["alpha"]["activity"], {"2025-08": 1, "2026-01": 1})
        self.assertEqual(self.teams["alpha"]["last_activity"], "2026-01-05")
        self.assertEqual(self.teams["gamma"]["activity"], {"2026-01": 1, "2026-03": 1})

    def test_meta(self) -> None:
        meta = self.data["meta"]
        self.assertEqual(meta["source_url"], "https://example.org/repo")
        self.assertEqual(meta["targets_first_commit"], "2025-09-10")
        self.assertEqual(len(meta["source_commit"]), 40)


class UnitTest(unittest.TestCase):
    def test_with_registry(self) -> None:
        config = extract.TeamConfig(
            aliases={"old": "manual"}, teams={"a": {"language": "zig"}}
        ).with_registry(
            {
                "a": {"language": "rust", "homepage": "https://a.example.org"},
                "b": {"language": "go", "formerly": ["old", "older"]},
            }
        )
        self.assertEqual(config.canonical("old"), "manual")  # teams.toml wins
        self.assertEqual(config.canonical("older"), "b")
        self.assertEqual(config.teams["a"], {"language": "zig", "url": "https://a.example.org"})
        self.assertEqual(config.teams["b"], {"language": "go"})

    def test_language_name(self) -> None:
        self.assertEqual(extract.language_name("ts"), "TypeScript")
        self.assertEqual(extract.language_name("lisp"), "Lisp")
        self.assertEqual(extract.language_name("haskell"), "Haskell")
        self.assertEqual(extract.language_name("OCaml"), "OCaml")

    def test_trace_date(self) -> None:
        self.assertEqual(extract.trace_date("1796655877_4021"), "2026-12-07")
        self.assertEqual(extract.trace_date("1754982630"), "2025-08-12")
        self.assertIsNone(extract.trace_date("traces.md"))

    def test_parse_summary_skips_other_lines(self) -> None:
        text = "Summary of results for x\n=====\n🟢 1\n🔴 2\n💀 3\n⚪ 4\n\nnoise\n"
        self.assertEqual(
            extract.parse_summary(text), {"1": True, "2": False, "3": False, "4": None}
        )

    def test_path_team(self) -> None:
        self.assertEqual(extract.path_team("reports/0.8.1/reports/jam-lean/1/report.bin"), "jam-lean")
        self.assertEqual(extract.path_team("fuzz-reports/0.7.0/summaries/jamzig.txt"), "jamzig")
        self.assertEqual(extract.path_team("fuzz-perf/0.7.2/boka/safrole.json"), "boka")
        self.assertEqual(extract.path_team("reports/0.8.1/lanes/jamzig.txt"), "jamzig")
        self.assertEqual(extract.path_team("fuzz-reports/boka/x/report.json"), "boka")
        self.assertIsNone(extract.path_team("reports/0.8.1/summaries/summary-table.md"))
        self.assertIsNone(extract.path_team("reports/0.7.2.tar.zst/000"))
        self.assertIsNone(extract.path_team("reports/README.md"))
        self.assertIsNone(extract.path_team("benchmarks/0.8.1/bench-env.md"))

    def test_parse_bench_env(self) -> None:
        text = "\n".join(
            [
                "# Benchmark environment",
                "",
                "## Summary",
                "",
                "- CPU: AMD Ryzen 5 PRO 3600 6-Core Processor",
                "- OS: Debian GNU/Linux 13 (trixie)",
                "",
                "## Memory and storage",
                "",
                "- Disk: not a fact of the summary",
                "```",
                "$ free -h",
                "- Mem: 15Gi",
                "```",
                "",
                "## Run conditions (fill in by hand)",
                "- Date of the run: 2026-12-18",
                "- CPUs of jam-replay (taskset -c):",
                "- Other work on the machine during the run: none",
            ]
        )
        self.assertEqual(
            extract.parse_bench_env(text),
            [
                {"label": "CPU", "value": "AMD Ryzen 5 PRO 3600 6-Core Processor"},
                {"label": "OS", "value": "Debian GNU/Linux 13 (trixie)"},
                {"label": "Date of the run", "value": "2026-12-18"},
                {"label": "Other work on the machine during the run", "value": "none"},
            ],
        )

    def test_commit_changes(self) -> None:
        changes = [
            ("D", "fuzz-reports/0.7.2/reports/a/1/report.json"),
            ("A", "reports/0.7.2/reports/a/1/report.json"),
            ("A", "reports/0.7.2/reports/a/2/report.json"),
            ("D", "reports/0.8.0.tar.zst/000"),
            ("A", "reports/0.8.0/summaries/b.txt"),
            ("M", "reports/0.8.1/summaries/c.txt"),
        ]
        self.assertEqual(
            extract.commit_changes(changes),
            ["reports/0.7.2/reports/a/2/report.json", "reports/0.8.1/summaries/c.txt"],
        )


if __name__ == "__main__":
    unittest.main()
