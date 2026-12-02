"""Inventory installed distributions and create a locally schema-validated CycloneDX SBOM."""

from datetime import datetime, timezone
from importlib import metadata
import json
from pathlib import Path
from uuid import uuid4

from cyclonedx.schema import SchemaVersion
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from cyclonedx.validation.json import JsonStrictValidator


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"
RUNTIME_LOCK = ROOT / "requirements/part06-windows-py312.lock"


def load(path):
    return json.loads(path.read_bytes())


def actual():
    prior = load(ROOT / "build/part06/distribution-evidence.json")
    new = load(BUILD / "wheel-evidence.json")
    known = {}
    for row in prior:
        name = row.get("name", row.get("package"))
        if name:
            known[canonicalize_name(name), row["version"]] = row
    for row in new:
        if row["scope"] == "wheels":
            known[canonicalize_name(row["name"]), row["version"]] = row
    installed = {canonicalize_name(item.metadata["Name"]): item for item in metadata.distributions()}
    runtime = {canonicalize_name(line.split("==")[0]) for line in RUNTIME_LOCK.read_text().splitlines()
               if "==" in line and not line.startswith("#")}
    components, relations, inventory = [], [], []
    for name, item in sorted(installed.items()):
        row = known.get((name, item.version))
        if row is None:
            raise ValueError(f"Missing verified wheel for {name}")
        published = item.metadata.get("License-Expression")
        if not published:
            hints = [hint for hint in (item.metadata.get("License"), row.get("license"))
                     if isinstance(hint, str) and "\n" not in hint and 0 < len(hint) < 100]
            published = hints[0] if hints else None
        basis = "wheel or PyPI metadata" if published else None
        if not published:
            classifiers = [value.rsplit(" :: ", 1)[-1] for value in item.metadata.get_all("Classifier", [])
                           if value.startswith("License ::")]
            for label in ("MIT License", "Apache Software License"):
                if label in classifiers:
                    published = {"MIT License": "MIT", "Apache Software License": "Apache-2.0"}[label]
                    basis = "installed license classifier and wheel notice"
                    break
            if "BSD License" in classifiers:
                notices = " ".join(
                    item.locate_file(path).read_text(encoding="utf-8", errors="replace").lower()
                    for path in item.files or () if path.name.lower() in ("license", "license.txt")
                )
                if "may be used to endorse or promote" in notices or "may not be used to endorse or promote" in notices:
                    published, basis = "BSD-3-Clause", "installed wheel license notice"
                elif name == "yara-x" and item.version == "1.25.0":
                    published, basis = "BSD-3-Clause", "https://github.com/VirusTotal/yara-x/blob/v1.25.0/LICENSE"
                else:
                    published, basis = "BSD License", "installed license classifier"
        dependencies = set()
        for value in item.requires or ():
            req = Requirement(value)
            dependency = canonicalize_name(req.name)
            if dependency in installed and (req.marker is None or req.marker.evaluate({"extra": ""})):
                dependencies.add(dependency)
        component = {"type": "library", "bom-ref": name, "name": name, "version": item.version,
                     "scope": "required" if name in runtime else "optional",
                     "purl": f"pkg:pypi/{name}@{item.version}",
                     "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
                     "properties": [{"name": "lab:hash.kind", "value": "official-PyPI-wheel-archive"},
                                    {"name": "lab:inventory.scope", "value": "runtime" if name in runtime else "validation"}]}
        if published:
            component["licenses"] = [{"license": {"name": published}}]
        components.append(component)
        relations.append({"ref": name, "dependsOn": sorted(dependencies)})
        inventory.append({"name": name, "version": item.version, "scope": "runtime" if name in runtime else "validation",
                          "archive_sha256": row["sha256"], "license": published, "license_basis": basis, "requires": sorted(dependencies)})
    app = {"type": "application", "bom-ref": "defensive-lab", "name": "defensive-rootkit-analysis-lab",
           "version": "0.1.0", "purl": "pkg:pypi/defensive-rootkit-analysis-lab@0.1.0"}
    relations.append({"ref": "defensive-lab", "dependsOn": sorted(runtime & installed.keys())})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid4()}",
           "version": 1, "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(), "component": app},
           "components": components, "dependencies": relations}
    validation_error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    if validation_error is not None:
        raise ValueError(str(validation_error))
    (BUILD / "sbom.cdx.json").write_text(json.dumps(bom, indent=2), encoding="utf-8")
    (BUILD / "dependency-inventory.json").write_text(json.dumps(inventory, indent=2), encoding="utf-8")
    print(f"Validated CycloneDX 1.6 SBOM with {len(components)} installed distributions.")


if __name__ == "__main__":
    actual()
