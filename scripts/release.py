#!/usr/bin/env python3
"""Build and verify native release artifacts from one target inventory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TARGETS = json.loads((ROOT / "scripts/release-targets.json").read_text())


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def version():
    value = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError("release version must be a stable major.minor.patch")
    ref = os.environ.get("GITHUB_REF", "")
    if ref.startswith("refs/tags/") and ref != f"refs/tags/v{value}":
        raise ValueError("tag does not match Cargo version")
    return value


def source_commit():
    return run("git", "rev-parse", "HEAD", capture_output=True).stdout.strip()


def names(target, release_version):
    base = f"keymaker-{release_version}-{target['target']}"
    assets = [f"{base}.{target['extension']}"]
    if target["system"] == "Linux":
        assets.extend([
            f"keymaker_{release_version}_{target['deb_arch']}.deb",
            f"keymaker-{release_version}-1.{target['rpm_arch']}.rpm",
        ])
    return assets


def smoke(binary, release_version):
    output = run(str(binary.resolve()), "--version", capture_output=True).stdout.strip()
    if output != f"keymaker {release_version}":
        raise ValueError(f"unexpected binary version: {output}")
    run(str(binary.resolve()), "--help", stdout=subprocess.DEVNULL)


def check_windows_imports(imports):
    libraries = re.findall(r"(?im)^\s*DLL Name:\s*(\S+)", imports)
    if not libraries:
        raise ValueError("could not inspect Windows PE imports")
    if any(name.upper().startswith(("VCRUNTIME", "MSVCP")) for name in libraries):
        raise ValueError("Windows binary requires the Visual C++ redistributable")


def check_archive(archive, target, release_version, binary_sha256):
    binary_name = "keymaker.exe" if target["system"] == "Windows" else "keymaker"
    expected = {binary_name, "LICENSE", "README.md"}
    with tempfile.TemporaryDirectory(prefix="keymaker-archive-") as directory:
        binary = Path(directory) / binary_name
        if target["extension"] == "zip":
            with zipfile.ZipFile(archive) as packed:
                if len(packed.namelist()) != len(expected) or set(packed.namelist()) != expected:
                    raise ValueError("ZIP inventory mismatch")
                binary.write_bytes(packed.read(binary_name))
        else:
            with tarfile.open(archive, "r:gz") as packed:
                members = packed.getmembers()
                if len(members) != len(expected) or {m.name for m in members} != expected:
                    raise ValueError("tar inventory mismatch")
                if not all(m.isfile() for m in members):
                    raise ValueError("archive contains a non-regular file")
                member = packed.getmember(binary_name)
                if member.mode & 0o777 != 0o755:
                    raise ValueError("archive binary must be executable with mode 0755")
                binary.write_bytes(packed.extractfile(member).read())
                binary.chmod(0o755)
        if digest(binary) != binary_sha256:
            raise ValueError("archive binary digest mismatch")
        smoke(binary, release_version)


def build(target, output):
    if (platform.system(), platform.machine()) != (target["system"], target["machine"]):
        raise ValueError("release builds must use the matching native runner")
    release_version = version()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("artifact output must be empty")
    build_env = os.environ.copy()
    if target["system"] == "Windows":
        build_env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"] = "-C target-feature=+crt-static"
    run("cargo", "build", "--locked", "--release", "--target", target["target"], env=build_env)
    binary_name = "keymaker.exe" if target["system"] == "Windows" else "keymaker"
    binary = ROOT / "target" / target["target"] / "release" / binary_name
    smoke(binary, release_version)
    if target["system"] == "Windows":
        objdump = shutil.which("llvm-objdump") or str(
            Path(os.environ["ProgramFiles"]) / "LLVM/bin/llvm-objdump.exe")
        check_windows_imports(run(objdump, "-p", str(binary), capture_output=True).stdout)
    binary_sha256 = digest(binary)
    assets = names(target, release_version)
    archive = output / assets[0]
    if target["extension"] == "zip":
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as packed:
            for path in [binary, ROOT / "LICENSE", ROOT / "README.md"]:
                packed.write(path, path.name)
    else:
        with tarfile.open(archive, "w:gz") as packed:
            for path in [binary, ROOT / "LICENSE", ROOT / "README.md"]:
                info = packed.gettarinfo(str(path), path.name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o755 if path == binary else 0o644
                with path.open("rb") as source:
                    packed.addfile(info, source)
    check_archive(archive, target, release_version, binary_sha256)
    if target["system"] == "Linux":
        headers = run("readelf", "--program-headers", str(binary), capture_output=True).stdout
        dynamic = run("readelf", "--dynamic", str(binary), capture_output=True).stdout
        if "INTERP" in headers or "NEEDED" in dynamic:
            raise ValueError("Linux release binary is not statically linked")
        config = {
            "name": "keymaker", "arch": target["deb_arch"], "platform": "linux",
            "version": release_version, "release": "1", "section": "utils",
            "priority": "optional", "maintainer": "Keymaker contributors <noreply@github.com>",
            "description": "Scoped credentials and temporary SSH agents for commands",
            "homepage": "https://github.com/vincentkoc/keymaker", "license": "MIT",
            "contents": [
                {"src": str(binary), "dst": "/usr/bin/keymaker", "file_info": {"mode": 0o755}},
                {"src": str(ROOT / "LICENSE"), "dst": "/usr/share/licenses/keymaker/LICENSE"},
            ],
        }
        with tempfile.TemporaryDirectory(prefix="keymaker-nfpm-") as directory:
            config_path = Path(directory) / "nfpm.json"
            config_path.write_text(json.dumps(config))
            for packager, name in zip(["deb", "rpm"], assets[1:]):
                run("nfpm", "package", "--config", str(config_path), "--packager", packager,
                    "--target", str(output / name))
    manifest = {
        "version": release_version, "commit": source_commit(), "target": target["target"],
        "binary_sha256": binary_sha256,
        "assets": {name: digest(output / name) for name in assets},
    }
    (output / "build.json").write_text(json.dumps(manifest, indent=2) + "\n")


def verify_packages(target, output):
    release_version = version()
    manifest = json.loads((output / "build.json").read_text())
    deb, rpm = names(target, release_version)[1:]
    common = ["docker", "run", "--rm", "--network=none", "--mount",
              f"type=bind,src={output.resolve()},dst=/packages,readonly"]
    # Pull first; the installation itself has no network access or dependencies.
    for image in ["ubuntu:22.04", "rockylinux:9"]:
        run("docker", "pull", image)
    expected_sha = manifest["binary_sha256"]
    command = f'''set -eu
dpkg -i /packages/{deb}
test "$(dpkg-query -W -f='${{Version}}' keymaker)" = '{release_version}-1'
test "$(dpkg-query -W -f='${{Architecture}}' keymaker)" = '{target['deb_arch']}'
test "$(/usr/bin/keymaker --version)" = 'keymaker {release_version}'
/usr/bin/keymaker --help >/dev/null
printf '%s  /usr/bin/keymaker\n' '{expected_sha}' | sha256sum --check
test -x /usr/bin/keymaker
'''
    run(*common, "ubuntu:22.04", "sh", "-ec", command)
    command = f'''set -eu
rpm -i /packages/{rpm}
test "$(rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' keymaker)" = '{release_version}-1'
test "$(rpm -q --qf '%{{ARCH}}' keymaker)" = '{target['rpm_arch']}'
test "$(/usr/bin/keymaker --version)" = 'keymaker {release_version}'
/usr/bin/keymaker --help >/dev/null
printf '%s  /usr/bin/keymaker\n' '{expected_sha}' | sha256sum --check
test -x /usr/bin/keymaker
'''
    run(*common, "rockylinux:9", "sh", "-ec", command)


def assemble(incoming, output):
    release_version = version()
    expected_dirs = {f"release-{target['target']}" for target in TARGETS}
    if {p.name for p in incoming.iterdir()} != expected_dirs:
        raise ValueError("missing or unexpected target artifacts")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("assembled output must be empty")
    manifests = []
    hashes = {}
    for target in TARGETS:
        directory = incoming / f"release-{target['target']}"
        expected = set(names(target, release_version))
        if {p.name for p in directory.iterdir()} != expected | {"build.json"}:
            raise ValueError("missing or unexpected files in target artifact")
        manifest = json.loads((directory / "build.json").read_text())
        if (manifest["version"], manifest["commit"], manifest["target"]) != (
                release_version, source_commit(), target["target"]):
            raise ValueError("artifact source identity mismatch")
        if set(manifest["assets"]) != expected:
            raise ValueError("manifest asset inventory mismatch")
        for name, expected_digest in manifest["assets"].items():
            if name in hashes:
                raise ValueError("duplicate release asset")
            if digest(directory / name) != expected_digest:
                raise ValueError("artifact digest mismatch")
            hashes[name] = expected_digest
            shutil.copyfile(directory / name, output / name)
        manifests.append(manifest)
    manifest_path = output / "release-manifest.json"
    manifest_path.write_text(json.dumps({"version": release_version, "commit": source_commit(),
                                        "builds": manifests}, indent=2) + "\n")
    hashes[manifest_path.name] = digest(manifest_path)
    (output / "sha256sums.txt").write_text("".join(f"{sha}  {name}\n" for name, sha in sorted(hashes.items())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["matrix", "version", "build", "verify-packages", "assemble"])
    parser.add_argument("--target")
    parser.add_argument("--output", type=Path, default=Path("release"))
    parser.add_argument("--incoming", type=Path, default=Path("incoming"))
    args = parser.parse_args()
    if args.command == "matrix":
        print(json.dumps({"include": TARGETS}, separators=(",", ":")))
    elif args.command == "version":
        print(version())
    elif args.command == "assemble":
        assemble(args.incoming, args.output)
    else:
        target = next(t for t in TARGETS if t["target"] == args.target)
        if args.command == "build":
            build(target, args.output)
        else:
            verify_packages(target, args.output)


if __name__ == "__main__":
    main()
