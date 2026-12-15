# JAM Observatory

A static page that summarizes the data of
[jam-conformance/jam-fuzzing](https://github.com/jam-conformance/jam-fuzzing): which teams take
part in the conformance tests and since when, which Gray Paper (GP) versions they declare, their
pass rates on the published traces, their block import times and their languages.

The fuzzer results are not the official audit process.

## Layout

| Path | Content |
|---|---|
| `extractor/extract.py` | Reads a jam-fuzzing clone and writes the JSON data of the page |
| `extractor/test_extract.py` | Tests of the extractor, against a small repository made on the fly |
| `teams.toml` | Team metadata that jam-fuzzing does not hold: old names, languages, variants |
| `site/` | The page: plain HTML, CSS and JavaScript with [Observable Plot](https://observablehq.com/plot/), no build step |
| `.github/workflows/pages.yml` | Builds the data and deploys `site/` to GitHub Pages |

## Data sources

All data comes from jam-fuzzing:

| Page section | Source |
|---|---|
| Team timeline, declared GP versions | The git history of `scripts/targets.json`. A team appears with its first entry in the file. Entries have a `gp_version` since 2025-11-23; before, the version shows as "not declared". |
| Version support, conformance results | `reports/<gp>/summaries/*.txt` and `reports/<gp>/reports/<team>/`, also inside the `reports/<gp>.tar.zst/` archives |
| Performance | `benchmarks/<gp>/<team>/<workload>.json` |
| Languages | The team list in `reports/README.md`, plus `teams.toml` |
| Report activity | The git history of `reports/` and `benchmarks/` (and their old names `fuzz-reports/` and `fuzz-perf/`). Moves, compressions and restores of folders do not count. |

The extractor writes `site/data/observatory.json` and one `site/data/conformance/<gp>.json` per
GP version. Git ignores `site/data/`: CI makes it again for each deployment.

## Local use

Requirements: Python 3.11 or later, git and `zstd`.

```sh
git clone --filter=blob:none https://github.com/jam-conformance/jam-fuzzing ../jam-fuzzing
python3 extractor/extract.py --repo ../jam-fuzzing --out site/data
python3 -m http.server 8000 -d site      # then open http://localhost:8000
```

The clone needs its full history; `--filter=blob:none` is enough, git downloads the old blobs
it needs.

Tests:

```sh
python3 -m unittest discover -s extractor
```

## Deployment

1. In the repository settings, under **Pages**, set **Source** to **GitHub Actions**.
2. The workflow runs on each push to `main`, every day at 05:17 UTC, and on demand from the
   **Actions** tab.

To rebuild the page right after a push to jam-fuzzing, a workflow in jam-fuzzing can send a
`repository_dispatch` event of type `jam-fuzzing-updated` to this repository. It needs a token
with access to this repository:

```sh
gh api repos/<owner>/jam-observatory/dispatches -f event_type=jam-fuzzing-updated
```

## Team metadata

When a target is renamed in `targets.json`, add the old name under `[aliases]` in `teams.toml`,
so that the history stays on one row. Add the language of a team that `reports/README.md` does
not list under `[team.<name>]`.
