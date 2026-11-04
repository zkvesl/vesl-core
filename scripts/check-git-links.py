#!/usr/bin/env python3
"""Check that the workspace takes nockchain and vesl-wallet only by git at their pins.

Usage: scripts/check-git-links.py <repo-root> <NOCK_PIN> <VESL_WALLET_PIN>

Reads the manifests and Cargo.lock as TOML (not line by line), so a link
spelled as an inline table, a [dependencies.<name>] table, a target-specific
table or a workspace dependency is read the same way Cargo reads it.

Refused:
  - a git dependency on any repository other than nockchain or vesl-wallet;
  - a nockchain or vesl-wallet git dependency without `rev`, with `branch` or
    `tag`, or at a rev other than its pin;
  - a path dependency that leaves the repository;
  - a [patch] or [replace] table in any manifest, or a tracked
    .cargo/config(.toml);
  - in Cargo.lock: a nockchain or vesl-wallet package at any other commit, a
    git source other than those two and nockchain's own rust-libp2p, or a
    registry other than crates.io.
Prints one line per finding and exits nonzero if there is any.
"""

import glob
import subprocess
import sys
import tomllib
from pathlib import Path

DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# nockchain's own git dependency, pinned by nockchain's lock, never linked here.
TRANSITIVE_GIT = {"github.com/libp2p/rust-libp2p"}


def canon(url):
    """github.com/<owner>/<repo>, the way Cargo treats two spellings as one source."""
    u = url.strip().lower()
    for prefix in ("git+", "https://", "http://", "ssh://", "git://"):
        if u.startswith(prefix):
            u = u[len(prefix):]
    if u.startswith("git@"):
        u = u[len("git@"):].replace(":", "/", 1)
    u = u.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    if u.endswith(".git"):
        u = u[: -len(".git")]
    return u


def main():
    root = Path(sys.argv[1]).resolve()
    pins = {
        "github.com/nockchain/nockchain": ("NOCK_PIN", sys.argv[2]),
        "github.com/zkvesl/vesl-wallet": ("VESL_WALLET_PIN", sys.argv[3]),
    }
    errors = []
    counts = {k: 0 for k in pins}

    root_manifest = tomllib.loads((root / "Cargo.toml").read_text())
    manifests = [root / "Cargo.toml"]
    for member in root_manifest.get("workspace", {}).get("members", []):
        for d in sorted(glob.glob(str(root / member))):
            manifests.append(Path(d) / "Cargo.toml")

    def check_dep(where, name, spec, base):
        if not isinstance(spec, dict):
            return
        if "git" in spec:
            src = canon(spec["git"])
            if src not in pins:
                errors.append(f"{where}: {name} links git {spec['git']}; only nockchain and vesl-wallet")
                return
            label, pin = pins[src]
            counts[src] += 1
            for key in ("branch", "tag"):
                if key in spec:
                    errors.append(f"{where}: {name} names a {key}; link {src} by rev = {label}")
            if spec.get("rev") != pin:
                errors.append(f"{where}: {name} links {src} at {spec.get('rev')!r}, not {label} {pin}")
        if "path" in spec:
            target = (base / spec["path"]).resolve()
            if target != root and root not in target.parents:
                errors.append(f"{where}: {name} links a folder outside the repository ({spec['path']})")

    def check_tables(where, table, base):
        for t in DEP_TABLES:
            for name, spec in table.get(t, {}).items():
                check_dep(f"{where} [{t}]", name, spec, base)

    for m in manifests:
        rel = m.relative_to(root)
        doc = tomllib.loads(m.read_text())
        check_tables(rel, doc, m.parent)
        for cfg, table in doc.get("target", {}).items():
            check_tables(f"{rel} [target.{cfg}]", table, m.parent)
        for name, spec in doc.get("workspace", {}).get("dependencies", {}).items():
            check_dep(f"{rel} [workspace.dependencies]", name, spec, m.parent)
        for key in ("patch", "replace"):
            if key in doc:
                errors.append(f"{rel}: a [{key}] table; link the shared libraries by git at their pins")

    tracked = subprocess.run(
        ["git", "-C", str(root), "ls-files", ".cargo/config", ".cargo/config.toml"],
        capture_output=True, text=True, check=False,
    ).stdout.split()
    for f in tracked:
        errors.append(f"{f} is tracked; a local override belongs in an untracked file")

    lock = tomllib.loads((root / "Cargo.lock").read_text())
    for pkg in lock.get("package", []):
        source = pkg.get("source")
        if source is None:
            continue
        who = f"Cargo.lock: {pkg['name']} {pkg['version']}"
        if source.startswith("registry+"):
            if source != CRATES_IO:
                errors.append(f"{who} comes from registry {source}")
            continue
        if not source.startswith("git+"):
            errors.append(f"{who} has source {source}")
            continue
        src = canon(source)
        commit = source.rsplit("#", 1)[-1] if "#" in source else ""
        if src in pins:
            label, pin = pins[src]
            if commit != pin:
                errors.append(f"{who} is at {src} {commit!r}, not {label} {pin}")
        elif src not in TRANSITIVE_GIT:
            errors.append(f"{who} comes from git {source}")

    for src, n in counts.items():
        if n == 0:
            errors.append(f"no manifest links {src} by git")

    for e in errors:
        print(f"FAIL: {e}", file=sys.stderr)
    if errors:
        return 1
    for src, n in counts.items():
        print(f"ok   {pins[src][0]}: {n} git link(s), each at {pins[src][1]}; Cargo.lock agrees")
    return 0


if __name__ == "__main__":
    sys.exit(main())
