"""Validate documentation, claims, report consistency and publication artifacts."""
import argparse
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import struct
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree
from zipfile import ZipFile

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from defensive_lab.report_html import render

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "evidence/demo"
BASE = ROOT / "evidence/test-reports"
PRESENTATION = ROOT / "education/presentation"
PRIVATE = re.compile(rb"(?i)(?:[a-z]:[/\\]+Users[/\\]+|/(?:home|Users)/[^/\s]+/|\\\\[^/\s]+\\Users\\)")
LINK = re.compile(r"(?<!!)\[[^\]\n]*\]\(([^()\n]+)\)|!\[[^\]\n]*\]\(([^()\n]+)\)")


def load(path):
    return json.loads(path.read_bytes())


def check_links(destination):
    files = sorted({ROOT / "README.md", ROOT / "SECURITY.md",
                    *(p for p in [ROOT / "AGENTS.md"] if p.exists() or p.is_symlink()),
                    *(ROOT / "docs").rglob("*.md"), *(ROOT / "examples").rglob("*.md"),
                    *(ROOT / "evidence").rglob("*.md"), *(ROOT / "education").rglob("*.md")})
    inventory, issues, count, fragments = [], [], 0, 0
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        raw = path.read_text(encoding="utf-8-sig")
        heading = next((s[2:] for s in raw.splitlines() if s.startswith("# ")), path.stem)
        content = re.sub(r"(?ms)^\s*```.*?^\s*```[^\n]*", "", raw)
        cited = set()
        for match in LINK.finditer(content):
            target = (match.group(1) or match.group(2)).strip().strip("<>")
            if urlsplit(target).scheme:
                continue
            reference = unquote(urlsplit(target).path)
            resolved = (path.parent / reference).resolve() if reference else path
            count += 1
            if not resolved.is_relative_to(ROOT) or not resolved.exists():
                issues.append(f"{relative}: {target}")
            else:
                cited.add(resolved.relative_to(ROOT).as_posix())
                fragment = unquote(urlsplit(target).fragment)
                if fragment and resolved.suffix.lower() == ".md":
                    fragments += 1
                    source = resolved.read_text(encoding="utf-8-sig")
                    headings = re.findall(r"(?m)^#{1,6} +(.+?) *#* *$", source)
                    anchors = {re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-") for heading in headings}
                    if fragment not in anchors and f'id="{fragment}"' not in source:
                        issues.append(f"{relative}: missing fragment {target}")

        versions = sorted(set(re.findall(r"(?<![\w.])\d+\.\d+\.\d+(?![\w.])", raw)))
        commands = sorted(set(re.findall(r"(?m)(?:defensive-lab|python(?:\.exe)? -B -m defensive_lab)\s+([a-z-]+)", raw)))
        archived = "decision" in relative or path.name in ("requirements.md", "test-report.md")
        inventory.append({"path": relative, "purpose": heading, "relevance": "historical or mixed" if archived else "current reference",
                          "cli_references": commands, "version_references": versions,
                          "schema_references": sorted(x for x in cited if x.startswith("schemas/")),
                          "test_evidence": sorted(x for x in cited if x.startswith("evidence/")),
                          "outdated_or_missing": "Use Part 11 guides for current behavior" if archived else
                                                 "See Part 11 audit notes for scoped exceptions",
                          "required_update": "Retain prior decisions" if archived else "Update when contract or observed status changes"})
        if relative.startswith(("docs/", "examples/", "education/presentation/", "evidence/demo/")):
            assert not PRIVATE.search(path.read_bytes()), f"Personal path in {relative}"
    destination.write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if issues:
        raise ValueError("Broken internal links:\n" + "\n".join(issues))
    return {"markdown_files": len(files), "internal_links": count, "markdown_fragments": fragments}


class Tables(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables, self.resources = [], []
        self.stack = []
        self.cell = None

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "img", "iframe", "link", "object", "embed", "form"}:
            self.resources.append(tag)
        if any(name.startswith("on") or name in {"src", "href", "srcset"} for name, _ in attrs):
            self.resources.append(tag)
        if tag == "table":
            self.stack.append([])
        if self.stack and tag == "tr":
            self.stack[-1].append([])
        if self.stack and tag in {"th", "td"}:
            self.cell = []

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag in {"th", "td"} and self.cell is not None:
            self.stack[-1][-1].append("".join(self.cell))
            self.cell = None
        if tag == "table":
            self.tables.append(self.stack.pop())


def verify_case():
    def by_first(tables, first):
        return next(table for table in tables if table[0][0] == first)
    report = load(DEMO / "report.json")
    html = (DEMO / "report.html").read_bytes()
    parsed = Tables()
    parsed.feed(html.decode())
    data = report["canonical"]
    assert render(report, 4 * 1024**2) == html and not parsed.resources
    assert b"worksheet &lt;review&gt;" in html
    heading, *rows = by_first(parsed.tables, "Finding ID")
    expected = [[x["finding"]["finding_id"], x["finding"]["severity"], str(x["finding"]["confidence"])]
                for x in data["findings"]]
    assert [[row[0], row[heading.index("Severity")], row[heading.index("Confidence")]] for row in rows] == expected
    assert [row[0] for row in by_first(parsed.tables, "Evidence ID")[1:]] == [x["evidence_id"] for x in data["case"]["evidence"]]
    utc = by_first(parsed.tables, "Time (UTC)")
    assert [(r[0], r[2]) for r in utc[1:]] == [
        (r["timestamp_utc"] or "Untimed", r["description"]) for r in data["timeline"]["records"] + data["timeline"]["untimed"]]
    assert [r[0] for r in by_first(parsed.tables, "Technique")[1:]] == [
        r["technique_id"] + " " + r["technique_name"] for r in data["attack"]]
    assert by_first(parsed.tables, "Synthetic tables")[1] == [
        str(data["memory_education"][key]) for key in ("synthetic", "advanced_volatility", "actual_execution")]
    historic = ROOT / "evidence/forensics"
    assert render(load(historic / "report.json"), 4 * 1024**2, confidence=False) == (historic / "report.html").read_bytes()
    integrity = load(DEMO / "demo-manifest.json")
    for name, expected_hash in integrity.items():
        assert sha256((DEMO / name).read_bytes()).hexdigest() == expected_hash
    return {"matching_findings": len(expected), "matching_evidence": len(data["case"]["evidence"]),
            "timed": len(data["timeline"]["records"]), "untimed": len(data["timeline"]["untimed"]),
            "historic_html_legacy_render": "PASS", "matching_memory_status": "PASS"}


def verify_examples():
    folder = ROOT / "examples/demo-case"
    records = load(folder / "contracts.json")
    schemas = {p.name.removesuffix(".schema.json"): load(p) for p in (ROOT / "schemas").glob("*.schema.json")}
    registry = Registry().with_resources((value["$id"], Resource.from_contents(value)) for value in schemas.values()).crawl()
    for key, descriptor in records.items():
        schema = schemas[descriptor["file"]]
        for item in descriptor["selector"].split(".") if descriptor["selector"] else ():
            schema = schema[item] if item in schema else schema["properties"][item]
        actual = schema["properties"].get("schema_version", {}).get("const", "parent manifest 0.1.0")
        assert actual == descriptor["version"]
        validator = Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
        sample = load(folder / (key + ".json"))
        validator.validate(sample)
        del sample[descriptor["negative_remove"]]
        assert not validator.is_valid(sample), key
    commands = load(DEMO / "demo-validation.json")["commands"]
    successful = {"defensive-lab " + " ".join(row["arguments"]) for row in commands if row["exit_code"] == 0}
    examples = re.findall(r"(?m)^defensive-lab (.+)$", (ROOT / "docs/usage.md").read_text(encoding="utf-8"))
    assert len(examples) == 24 and all("defensive-lab " + cmd in successful for cmd in examples)
    assert len(commands) == 31 and sum(row["exit_code"] == 3 for row in commands) == 5
    return {"contract_examples": len(records), "executed_documentation_examples": len(examples),
            "cli_invocations": len(commands), "negative_cli_invocations": 5}


def verify_history(recovery):
    initial = load(ROOT / "build/part10/initial-integrity.json")
    earlier = {path: value[0] for path, value in initial.items()
               if path.startswith(("evidence/re/", "evidence/forensics/", "build/part08/sample/"))}
    assert earlier
    for path, expected in earlier.items():
        assert sha256((ROOT / path).read_bytes()).hexdigest() == expected, path
    manifest = load(BASE / "evidence-sha256.json")
    for path, expected in manifest.items():
        assert sha256((BASE / path).read_bytes()).hexdigest() == expected
    frozen = load(ROOT / "fixtures/holdout/protocol.json")
    changes = []
    for path, expected in frozen["fingerprints"].items():
        if sha256((ROOT / path).read_bytes()).hexdigest() == expected:
            continue
        assert path in {"src/defensive_lab/report_html.py", "src/defensive_lab/reporting.py"}
        assert sha256((recovery / path.removeprefix("src/")).read_bytes()).hexdigest() == expected
        changes.append(path)
    observed = load(BASE / "holdout-results.json")
    assert observed["protocol_sha256"] == sha256((ROOT / "fixtures/holdout/protocol.json").read_bytes()).hexdigest()
    for name, expected in {"file": (12, 6, 6, 0), "event": (18, 6, 6, 6), "correlation-case": (9, 3, 3, 3)}.items():
        group = observed["metrics"][name]
        assert tuple(group[key] for key in ("cases", "tp", "tn", "expected_ambiguous")) == expected
        assert all(group[key] == 0 for key in ("fp", "fn", "error", "timeout", "unexpected_ambiguous"))
    part10 = load(BASE / "validation-matrix.json")
    assert part10["V01"]["pytest"]["distinct_tests"] == 117 and part10["V01"]["pytest"]["subtests"] == 139
    assert part10["V01"]["windows_debug"]["passed"] == part10["V01"]["windows_release"]["passed"] == 22
    assert round(part10["V01"]["coverage"]["percent_statements_covered"], 2) == 68.47
    assert round(part10["V01"]["coverage"]["percent_branches_covered"], 2) == 58.04
    assert part10["V01"]["cmake_minimum"]["passed"] == 24 and part10["V01"]["cmake_minimum"]["skipped"] == 1
    assert part10["V01"]["msvc_asan"]["passed"] == 22 and part10["V01"]["msvc_asan"]["skipped"] == 3
    assert part10["V01"]["schemas"] == {"active_examples": 27, "meta": 32}
    assert load(BASE / "local-artifacts.json")["wheel_archives"] == 72
    assert load(BASE / "content-audit.json")["publication_candidates"] == 289
    assert (part10["V01"]["status"], part10["V02"]["status"], part10["V03"]["status"]) == ("BLOCKED", "BLOCKED", "PASS")
    assert part10["release_gate"] == "CLOSED"
    assert len(load(BASE / "performance.json")["samples"]) == 12
    native = load(BASE / "native-coverage.json")
    assert (native["line_hits"], native["line_total"]) == (476, 547)
    assert len(load(BASE / "dependency-inventory.json")) == len(load(BASE / "sbom.cdx.json")["components"]) == 53
    assert len(load(BASE / "workflow-static.json")["matrix"]) == 7
    for filename, expected in (("worksheet-debug.json", (304, 131, 37, 51)), ("worksheet-release.json", (106, 80, 25, 30))):
        item = load(ROOT / "evidence/re" / filename)["ghidra"]
        functions = item["functions"]
        measured = (item["function_count"], sum(len(v["instructions"]) for v in functions),
                    sum(len(v["cfg"]["nodes"]) for v in functions), sum(len(v["cfg"]["edges"]) for v in functions))
        assert measured == expected
    return {"part10_evidence_digests": len(manifest), "frozen_fingerprints": len(frozen["fingerprints"]), "part08_part09_inputs": len(earlier),
            "reviewed_report_only_changes": sorted(changes), "holdout_reexecuted": False}


def png(path):
    raw = path.read_bytes()
    assert raw.startswith(b"\x89PNG\r\n\x1a\n") and len(raw) < 2 * 1024**2
    offset, width, height = 8, 0, 0
    while offset + 12 <= len(raw):
        length, kind = struct.unpack_from(">I4s", raw, offset)
        assert offset + length + 12 <= len(raw)
        assert kind not in {b"tEXt", b"zTXt", b"iTXt", b"eXIf"}
        if kind == b"IHDR":
            width, height = struct.unpack_from(">II", raw, offset + 8)
        offset += length + 12
    assert offset == len(raw) and (width, height) == (1440, 1080)


def verify_deck(rendered):
    deck = PRESENTATION / "defensive-rootkit-lab.pptx"
    plan = load(PRESENTATION / "slide-data.json")
    with ZipFile(deck) as pptx:
        assert pptx.testzip() is None and len(pptx.namelist()) < 200
        files = pptx.namelist()
        assert not any(name.startswith("/") or ".." in Path(name).parts for name in files)
        for name in files:
            content = pptx.read(name)
            assert len(content) < 2 * 1024**2
            if name.endswith((".xml", ".rels")):
                xml = ElementTree.fromstring(content)
                assert not PRIVATE.search(content)
                assert all(x.attrib.get("TargetMode") != "External" for x in xml.iter())
                assert not any(word in name.lower() for word in ("activex", "macro", "vba", "embeddings", "oleobject"))
            else:
                assert name.startswith("ppt/media/") and name.endswith(".png") and content.startswith(b"\x89PNG")
        assert len([name for name in files if re.fullmatch(r"ppt/slides/slide\d+.xml", name)]) == 18
        for index, (title, _, _, note, source, *_) in enumerate(plan, 1):
            elements = ElementTree.fromstring(pptx.read(f"ppt/slides/slide{index}.xml"))
            text = "\n".join(x.text or "" for x in elements.iter() if x.tag.endswith("}t"))
            assert title.replace("\n", " ") in " ".join(text.split()), index
            elements = ElementTree.fromstring(pptx.read(f"ppt/notesSlides/notesSlide{index}.xml"))
            notes = " ".join(x.text or "" for x in elements.iter() if x.tag.endswith("}t"))
            assert note in notes and source in notes, index
    png(DEMO / "screenshots/report-overview.png")
    assert len(list(rendered.glob("slide-*.png"))) == len(plan) == 18
    return {"pptx_slides": len(plan), "speaker_notes": len(plan), "rendered_previews": len(plan),
            "browser_screenshots": 1, "external_pptx_relationships": 0,
            "pptx_sha256": sha256(deck.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--frozen-source", type=Path, required=True)
    parser.add_argument("--rendered", type=Path, required=True)
    args = parser.parse_args()
    output = ROOT / "evidence/demo"
    inventory = ROOT / "docs/documentation-inventory.json"
    results = {"status": "PASS", "links": check_links(inventory), "contracts_and_cli": verify_examples(),
               "report": verify_case(), "historical_inputs": verify_history(args.frozen_source),
               "presentation": verify_deck(args.rendered)}
    (output / "documentation-validation.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

