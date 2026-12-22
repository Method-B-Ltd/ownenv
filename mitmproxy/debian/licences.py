"""List every bundled distribution with its licence, from its own metadata.

Tries, in order: the SPDX License-Expression, the trove classifiers, and the
licence file itself -- the Rust-built packages declare nothing but the file.
The free-text License field comes last, because some packages put a copyright
line there rather than a licence.
"""
import email.parser
import pathlib
import sys

KNOWN_TEXTS = {
    "Permission is hereby granted, free of charge": "MIT",
    "Apache License": "Apache-2.0",
}


def licence(dist: pathlib.Path, meta) -> str:
    if expr := meta.get("License-Expression"):
        return expr
    classifiers = [c.split(" :: ")[-1] for c in meta.get_all("Classifier", [])
                   if c.startswith("License ::")]
    if classifiers:
        return ", ".join(classifiers)
    for f in sorted(dist.rglob("*")):
        if f.is_file() and "licen" in f.name.lower():
            text = f.read_text(errors="replace")
            for marker, name in KNOWN_TEXTS.items():
                if marker in text:
                    return f"{name} (from {f.relative_to(dist.parent)})"
    return (meta.get("License") or "").splitlines()[0] if meta.get("License") else "unknown"


site = pathlib.Path(sys.argv[1])
for metafile in sorted(site.glob("*.dist-info/METADATA")):
    meta = email.parser.Parser().parsestr(metafile.read_text(errors="replace"), headersonly=True)
    print(f"{meta['Name']} {meta['Version']}: {licence(metafile.parent, meta)}")
