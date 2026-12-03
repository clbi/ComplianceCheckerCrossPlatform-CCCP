"""Validates SBOM files against the official JSON schemas (CycloneDX 1.6, SPDX 2.3).

Used by CI only (python3 -m pip install jsonschema referencing); the tool itself needs no Python.
    python3 tests/sbom/validate.py SCHEMA_DIR file.cdx.json file.spdx.json ...
SCHEMA_DIR holds bom-1.6.schema.json, spdx.schema.json, jsf-0.82.schema.json (CycloneDX) and spdx-2.3.schema.json.
"""
import json
import os
import sys

from jsonschema import Draft7Validator
from referencing import Registry, Resource

schemas = sys.argv[1]
registry = Registry()
for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
    with open(os.path.join(schemas, name), encoding="utf-8") as f:
        registry = registry.with_resource("http://cyclonedx.org/schema/" + name, Resource.from_contents(json.load(f)))
with open(os.path.join(schemas, "bom-1.6.schema.json"), encoding="utf-8") as f:
    cyclonedx = Draft7Validator(json.load(f), registry=registry)
with open(os.path.join(schemas, "spdx-2.3.schema.json"), encoding="utf-8") as f:
    spdx = Draft7Validator(json.load(f))

failed = 0
for path in sys.argv[2:]:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    validator = cyclonedx if path.endswith(".cdx.json") else spdx
    errors = list(validator.iter_errors(doc))
    count = len(doc.get("components", doc.get("packages", [])))
    print(f"{path}: {'valid' if not errors else str(len(errors)) + ' schema errors'} ({count} components)")
    for e in errors[:10]:
        print("   ", "/".join(str(p) for p in e.path), e.message[:300])
    if errors or count < 2:
        failed = 1
sys.exit(failed)
