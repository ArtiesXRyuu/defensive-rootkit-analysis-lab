"""Revalidate the Windows candidate environment against the declared locks and verified SBOM."""

import argparse
from hashlib import sha256
from importlib import metadata
import json
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

BASE = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads(path.read_bytes())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    evidence = BASE / "evidence/test-reports"
    bom = load(evidence / "sbom.cdx.json")
    inventory = {row["name"]: row for row in load(evidence / "dependency-inventory.json")}
    locked = {}
    for filename in ("part06-windows-py312.lock", "part10-validation-windows-py312.lock"):
        for line in (BASE / "requirements" / filename).read_text().splitlines():
            fields = line.split()
            if not fields or fields[0].startswith("#"):
                continue
            name, version = fields[0].split("==")
            locked[canonicalize_name(name)] = (version, fields[1].removeprefix("--hash=sha256:"))
    installed = {canonicalize_name(d.metadata["Name"]): d for d in metadata.distributions()}
    installed.pop("defensive-rootkit-analysis-lab", None)
    components = {row["name"]: row for row in bom["components"]}
    assert installed.keys() == components.keys() == inventory.keys() == locked.keys()
    relationships = {row["ref"]: row["dependsOn"] for row in bom["dependencies"]}
    for name, (version, digest) in locked.items():
        record, dist, component = inventory[name], installed[name], components[name]
        assert version == dist.version == record["version"] == component["version"]
        assert digest == record["archive_sha256"] == component["hashes"][0]["content"]
        assert component["purl"] == f"pkg:pypi/{name}@{version}"
        assert record["license"] == component["licenses"][0]["license"]["name"]
        expected = set()
        for entry in dist.requires or ():
            requirement = Requirement(entry)
            dep = canonicalize_name(requirement.name)
            if dep in installed and (requirement.marker is None or requirement.marker.evaluate({"extra": ""})):
                expected.add(dep)
        assert sorted(expected) == relationships[name] == record["requires"], name
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    if error:
        raise ValueError(str(error))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    result = {"status": "PASS", "scope": "Windows exact installed distributions, published lock hashes and retained BOM",
              "components": len(components), "format": "CycloneDX 1.6",
              "runtime": sum(row["scope"] == "runtime" for row in inventory.values()),
              "validation_or_build": sum(row["scope"] == "validation" for row in inventory.values()),
              "source_sbom_sha256": sha256((evidence / "sbom.cdx.json").read_bytes()).hexdigest()}
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Validated {len(components)} exact distributions and the CycloneDX 1.6 schema.")


if __name__ == "__main__":
    main()

