#!/usr/bin/env python3
"""Write the license texts of every crate linked into the `authproxy` binary.

Usage: python3 scripts/third_party_licenses.py <rust-target-triple> <output-file>

Walks `cargo metadata --filter-platform <target>` from the root package, following only
normal (runtime) dependencies: build-only crates such as `cc` are not shipped in the binary.
For each crate it copies the LICENSE*/COPYING*/NOTICE* files from the crate's source.
The release workflow puts the result in every release archive.
"""

import json
import pathlib
import subprocess
import sys

LICENSE_PREFIXES = ("license", "licence", "copying", "notice")


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    target, out_path = sys.argv[1], pathlib.Path(sys.argv[2])
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]

    seen, stack = set(), [root]
    while stack:
        node = nodes[stack.pop()]
        for dep in node["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]) and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                stack.append(dep["pkg"])

    parts = [
        "Third-party software in the authproxy binary for " + target + "\n",
        "Generated from Cargo.lock by scripts/third_party_licenses.py.\n",
    ]
    missing = []
    for pkg in sorted((packages[i] for i in seen), key=lambda p: (p["name"], p["version"])):
        crate_dir = pathlib.Path(pkg["manifest_path"]).parent
        files = sorted(
            f for f in crate_dir.iterdir()
            if f.is_file() and f.name.lower().startswith(LICENSE_PREFIXES)
        )
        parts.append("=" * 78)
        parts.append(f"{pkg['name']} {pkg['version']} ({pkg.get('license') or 'see below'})")
        if pkg.get("repository"):
            parts.append(pkg["repository"])
        parts.append("=" * 78 + "\n")
        if not files:
            missing.append(pkg["name"])
            parts.append("(no license file in the crate source; license: " + str(pkg.get("license")) + ")\n")
        for f in files:
            parts.append(f"--- {f.name} ---\n")
            parts.append(f.read_text(encoding="utf-8", errors="replace").rstrip() + "\n")

    out_path.write_text("\n".join(parts), encoding="utf-8")
    print(f"wrote {out_path}: {len(seen)} crates", file=sys.stderr)
    if missing:
        print("crates without a license file: " + ", ".join(missing), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
