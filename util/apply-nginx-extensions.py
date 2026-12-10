#!/usr/bin/env python3
"""Apply the official-tree extension delta to nginx as patched by OpenResty."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile


def git(*args, cwd, **kwargs):
    return subprocess.run(["git", *args], cwd=cwd, check=True, **kwargs)


def paths(patch, cwd):
    stats = git("apply", "--numstat", "-z", patch, cwd=cwd, capture_output=True).stdout
    files = [Path(line.split(b"\t", 2)[2].decode()) for line in stats.split(b"\0") if line]
    if any(not p.parts or p.is_absolute() or ".." in p.parts for p in files):
        raise ValueError(f"invalid path in {patch}")
    return files


def check_vendor_source(source, checksum):
    # OpenResty removes patch backups and dot files when packing the bundle.
    # Check the contents of the actual configure and compiler inputs, including
    # files untouched by the extension patch.
    files = [source / "configure"] if (source / "configure").is_file() else []
    for directory in ("auto", "src"):
        for path in (source / directory).rglob("*"):
            if path.is_file() and not path.name.endswith((".orig", "~")):
                if not any(part.startswith(".") for part in path.relative_to(source).parts):
                    files.append(path)
    digest = hashlib.sha256()
    for path in sorted(files, key=lambda f: f.relative_to(source).as_posix()):
        digest.update(path.relative_to(source).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    expected = checksum.read_text(encoding="ascii").strip()
    if digest.hexdigest() != expected:
        raise ValueError(f"unexpected OpenResty-patched nginx source: expected {expected}, "
                         f"got {digest.hexdigest()}")


def compose(source, archive, patch, adapter, checksum=None):
    source, archive, patch, adapter = (p.resolve() for p in (source, archive, patch, adapter))
    if checksum is not None:
        check_vendor_source(source, checksum)
    with tempfile.TemporaryDirectory() as tmp:
        base, ext, merged = (Path(tmp) / name for name in ("nginx", "nginx-ext", "openresty"))
        base.mkdir()
        merged.mkdir()
        files = paths(patch, base)
        if not files:
            raise ValueError(f"empty extension patch: {patch}")
        if adapter.stat().st_size and not set(paths(adapter, base)).issubset(files):
            raise ValueError(f"compatibility patch modifies paths outside the extension: {adapter}")
        subprocess.run(["tar", "xzf", archive, "--strip-components=1", "-C", base], check=True)
        shutil.copytree(base, ext)
        git("apply", "--whitespace=nowarn", patch, cwd=ext)
        conflicts = []
        for f in files:
            before, after, vendor, dest = base / f, ext / f, source / f, merged / f
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not before.exists():
                if vendor.exists():
                    raise ValueError(f"unexpected OpenResty addition: {f}")
                shutil.copy2(after, dest)
            elif not after.exists():
                if not vendor.exists() or before.read_bytes() != vendor.read_bytes():
                    raise ValueError(f"cannot delete modified OpenResty source: {f}")
            elif not vendor.exists():
                raise ValueError(f"missing OpenResty source: {f}")
            elif before.read_bytes() == vendor.read_bytes():
                shutil.copy2(after, dest)
            else:
                result = subprocess.run(["git", "merge-file", "--stdout", "--marker-size=9",
                                         "-L", "openresty", "-L", "nginx", "-L", "nginx-ext",
                                         vendor, before, after], capture_output=True)
                if not 0 <= result.returncode < 128:
                    raise RuntimeError(f"cannot merge {f}: {result.stderr.decode()}")
                if result.returncode:
                    conflicts.append(f)
                dest.write_bytes(result.stdout)
                shutil.copymode(after, dest)

        if conflicts:
            print("Overlapping nginx/OpenResty edits:", *(str(f) for f in conflicts), sep="\n  ", flush=True)
        if adapter.stat().st_size:
            git("apply", "--whitespace=nowarn", adapter, cwd=merged)
        for f in conflicts:
            dest = merged / f
            if dest.exists() and (b"<<<<<<<<< openresty" in dest.read_bytes()
                                  or b">>>>>>>>> nginx-ext" in dest.read_bytes()):
                raise ValueError(f"unresolved OpenResty integration: {f}")

        # Leave the original source intact if any hunk fails verification.
        for f in files:
            dest = source / f
            if (merged / f).exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(merged / f, dest)
            else:
                dest.unlink()
        print(f"Integrated {len(files)} extension paths; {len(conflicts)} required conflict resolution.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "archive", "patch", "adapter"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--source-checksum", type=Path)
    args = parser.parse_args()
    compose(args.source, args.archive, args.patch, args.adapter, args.source_checksum)
