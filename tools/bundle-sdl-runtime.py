#!/usr/bin/env python3
"""Build/cache hardened SDL3 + sdl2-compat runtimes and bundle them on macOS."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE_ROOT = REPO_ROOT / "build/sdl-hardened"

SDL3_VERSION = "3.4.22"
SDL3_URL = "https://github.com/libsdl-org/SDL/releases/download/release-3.4.22/SDL3-3.4.22.tar.gz"
SDL3_SHA256 = "60311d7eb782ba4db8dcf29c01c25e04071973a464a31dd96016dcdbe3ec9427"

SDL2_COMPAT_VERSION = "2.32.74"
SDL2_COMPAT_URL = "https://github.com/libsdl-org/sdl2-compat/releases/download/release-2.32.74/sdl2-compat-2.32.74.tar.gz"
SDL2_COMPAT_SHA256 = "ec68abde77e2e459c8abc4f9587b8976b5d2a657b2bfda2fb3a079b0f8924588"

PATCH_SPEC_VERSION = "hardened-sdl-v1"
APPLE_LOADER_REPLACEMENT = """#elif defined(__APPLE__)
    #include <dlfcn.h>
    #define SDL3_LIBNAME "@loader_path/libSDL3.dylib"
    static void *Loaded_SDL3 = NULL;
    #define LookupSDL3Sym(sym) dlsym(Loaded_SDL3, sym)
    #define CloseSDL3Library() { if (Loaded_SDL3) { dlclose(Loaded_SDL3); Loaded_SDL3 = NULL; } }
    static bool LoadSDL3Library(void) {
        Loaded_SDL3 = dlopen(SDL3_LIBNAME, RTLD_LOCAL|RTLD_NOW);
        return Loaded_SDL3 != NULL;
    }
"""

MACHO_THIN_MAGICS = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"}
MACHO_FAT_MAGICS = {
    b"\xca\xfe\xba\xbe": "big",
    b"\xbe\xba\xfe\xca": "little",
    b"\xca\xfe\xba\xbf": "big",
    b"\xbf\xba\xfe\xca": "little",
}


def compute_patch_sha256() -> str:
    payload = json.dumps(
        {
            "version": PATCH_SPEC_VERSION,
            "sdl3_version": SDL3_VERSION,
            "sdl3_sha256": SDL3_SHA256,
            "sdl2_compat_version": SDL2_COMPAT_VERSION,
            "sdl2_compat_sha256": SDL2_COMPAT_SHA256,
            "apple_loader": APPLE_LOADER_REPLACEMENT,
            "sdl_dynamic_api": 0,
            "cmake_flags": ["-O3", "-DNDEBUG"],
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


PATCH_SHA256 = compute_patch_sha256()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_macho(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as file:
        header = file.read(8)
    if len(header) < 4:
        return False
    magic = header[:4]
    if magic in MACHO_THIN_MAGICS:
        return True
    endian = MACHO_FAT_MAGICS.get(magic)
    if endian and len(header) == 8:
        nfat = int.from_bytes(header[4:8], endian)
        return 0 < nfat < 20
    return False


def parse_load_dependencies(path: Path) -> list[str]:
    """Return unique LC_LOAD_* / LC_REEXPORT_DYLIB names across all Mach-O slices."""
    output = subprocess.check_output(["otool", "-l", "-arch", "all", str(path)], text=True)
    lines = output.splitlines()
    dependencies: list[str] = []
    seen: set[str] = set()
    load_cmds = {"cmd LC_LOAD_DYLIB", "cmd LC_LOAD_WEAK_DYLIB", "cmd LC_REEXPORT_DYLIB"}
    i = 0
    while i < len(lines):
        if lines[i].strip() in load_cmds:
            for j in range(i + 1, min(i + 12, len(lines))):
                entry = lines[j].strip()
                if entry.startswith(("cmd ", "Load command ", "Mach header")):
                    break
                if entry.startswith("name "):
                    dep = entry[5:].rsplit(" (offset ", 1)[0]
                    if dep not in seen:
                        seen.add(dep)
                        dependencies.append(dep)
                    break
        i += 1
    return dependencies


def resolve_tool(name: str, env_var: str | None = None) -> str:
    if env_var and os.environ.get(env_var):
        return os.environ[env_var]
    found = shutil.which(name)
    if found:
        return found
    for directory in ("/opt/homebrew/bin", "/usr/local/bin"):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise RuntimeError(f"Required build tool not found: {name}")


def detect_deployment_target(bundle: Path | None = None, explicit: str | None = None) -> str:
    if explicit:
        target = explicit
    elif os.environ.get("SDS_MACOSX_DEPLOYMENT_TARGET"):
        target = os.environ["SDS_MACOSX_DEPLOYMENT_TARGET"]
    elif bundle is not None and (bundle / "Contents/MacOS/Moonlight").is_file():
        output = subprocess.check_output(["vtool", "-show-build", str(bundle / "Contents/MacOS/Moonlight")], text=True)
        versions = re.findall(r"\bminos\s+([\d.]+)", output)
        if versions:
            target = versions[0]
        else:
            major = subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip().split(".")[0]
            target = f"{major}.0"
    else:
        major = subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip().split(".")[0]
        target = f"{major}.0"
    if not re.fullmatch(r"\d+(?:\.\d+){1,2}", target):
        raise RuntimeError(f"Invalid macOS deployment target: {target!r}")
    return target


def extract_strings(path: Path) -> list[str]:
    output = subprocess.check_output(["strings", "-a", str(path)], text=True, errors="surrogateescape")
    return output.splitlines()


def verify_hardened_dylibs(lib_sdl3: Path, lib_sdl2: Path) -> dict:
    """Fail closed if any compiled-in dynamic API or external SDL3 path check fails."""
    if not lib_sdl3.is_file() or not lib_sdl2.is_file():
        raise RuntimeError("Missing SDL3 or sdl2-compat dylib for hardening verification")

    sdl3_lines = extract_strings(lib_sdl3)
    if any(line == "SDL3_DYNAMIC_API" for line in sdl3_lines):
        raise RuntimeError(f"{lib_sdl3} still contains SDL3_DYNAMIC_API")

    sdl2_lines = extract_strings(lib_sdl2)
    if any(line == "SDL_DYNAMIC_API" for line in sdl2_lines):
        raise RuntimeError(f"{lib_sdl2} still contains SDL_DYNAMIC_API")

    sdl3_refs = sorted({line for line in sdl2_lines if re.search(r"libSDL3|SDL3\.framework", line)})
    if sdl3_refs != ["@loader_path/libSDL3.dylib"]:
        raise RuntimeError(
            f"{lib_sdl2} has unexpected SDL3 loader strings: {sdl3_refs!r} "
            "(expected strictly ['@loader_path/libSDL3.dylib'])"
        )

    for lib in (lib_sdl3, lib_sdl2):
        for dependency in parse_load_dependencies(lib):
            if not dependency.startswith(("/usr/lib/", "/System/Library/")):
                raise RuntimeError(f"{lib.name} has non-system Mach-O dependency: {dependency}")

    return {
        "sdl3_dynamic_api_absent": True,
        "sdl2_dynamic_api_absent": True,
        "sdl2_sdl3_paths": sdl3_refs,
    }


def ensure_verified_tarball(downloads_dir: Path, filename: str, url: str, expected_sha256: str) -> Path:
    downloads_dir.mkdir(parents=True, exist_ok=True)
    target = downloads_dir / filename
    if target.is_symlink():
        raise RuntimeError(f"Refusing symlink in downloads cache: {target}")
    if target.is_file():
        actual = sha256_file(target)
        if actual == expected_sha256:
            return target
        target.unlink()

    curl = resolve_tool("curl")
    tmp_path = downloads_dir / f".{filename}.tmp.{os.getpid()}"
    if tmp_path.exists():
        tmp_path.unlink()
    try:
        subprocess.run(
            [
                curl,
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--retry",
                "3",
                "-o",
                str(tmp_path),
                url,
            ],
            check=True,
        )
        actual = sha256_file(tmp_path)
        if actual != expected_sha256:
            raise RuntimeError(
                f"SHA-256 mismatch for {filename}: expected {expected_sha256}, got {actual}"
            )
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()
    return target


def safe_extract_tar(archive: Path, dest_dir: Path) -> None:
    """Safely extract a gzip tarball into dest_dir without allowing path escapes."""
    dest_real = dest_dir.resolve()
    with tarfile.open(archive, "r:gz") as tf:
        supports_filter = "filter" in inspect.signature(tf.extractall).parameters
        members = tf.getmembers()
        for member in members:
            if not member.name or "\\" in member.name or member.name.startswith("/"):
                raise RuntimeError(f"Unsafe tar member path: {member.name!r}")
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise RuntimeError(f"Unsafe tar member path: {member.name!r}")
            if len(member.name) >= 2 and member.name[0].isalpha() and member.name[1] == ":":
                raise RuntimeError(f"Unsafe tar member path: {member.name!r}")
            resolved = (dest_real / member_path).resolve()
            if resolved != dest_real and not resolved.is_relative_to(dest_real):
                raise RuntimeError(f"Tar member escapes destination: {member.name!r}")
            if supports_filter:
                if member.issym():
                    link_target = (resolved.parent / member.linkname).resolve()
                    if link_target != dest_real and not link_target.is_relative_to(dest_real):
                        raise RuntimeError(f"Tar symlink escapes destination: {member.name!r} -> {member.linkname!r}")
                elif member.islnk():
                    link_target = (dest_real / member.linkname).resolve()
                    if link_target != dest_real and not link_target.is_relative_to(dest_real):
                        raise RuntimeError(f"Tar hardlink escapes destination: {member.name!r} -> {member.linkname!r}")
                elif not (member.isdir() or member.isreg()):
                    raise RuntimeError(f"Unsupported special tar entry: {member.name!r}")
            else:
                # Python < 3.12 lacks extractall(filter="tar"); refuse symlinks, hardlinks, and special files.
                if member.issym() or member.islnk() or not (member.isdir() or member.isreg()):
                    raise RuntimeError(f"Unsupported or link tar entry on Python without tar filter: {member.name!r}")
        if supports_filter:
            tf.extractall(dest_real, members=members, filter="tar")
        else:
            tf.extractall(dest_real, members=members)


def patch_sdl3_source(src_dir: Path) -> None:
    dynapi_h = src_dir / "src/dynapi/SDL_dynapi.h"
    original = dynapi_h.read_text(encoding="utf-8")
    pattern = re.compile(r"(#ifndef SDL_DYNAMIC_API\s*\n)#define SDL_DYNAMIC_API 1(\s*\n#endif)")
    updated, count = pattern.subn(r"\g<1>#define SDL_DYNAMIC_API 0\g<2>", original)
    if count != 1:
        raise RuntimeError(f"Failed to patch SDL_DYNAMIC_API in {dynapi_h} (matches={count})")
    dynapi_h.write_text(updated, encoding="utf-8")


def patch_sdl2_compat_source(src_dir: Path) -> None:
    dynapi_h = src_dir / "src/dynapi/SDL_dynapi.h"
    original_h = dynapi_h.read_text(encoding="utf-8")
    pattern_h = re.compile(r"(#ifndef SDL_DYNAMIC_API\s*\n)#define SDL_DYNAMIC_API 1(\s*\n#endif)")
    updated_h, count_h = pattern_h.subn(r"\g<1>#define SDL_DYNAMIC_API 0\g<2>", original_h)
    if count_h != 1:
        raise RuntimeError(f"Failed to patch SDL_DYNAMIC_API in {dynapi_h} (matches={count_h})")
    dynapi_h.write_text(updated_h, encoding="utf-8")

    compat_c = src_dir / "src/sdl2_compat.c"
    original_c = compat_c.read_text(encoding="utf-8")
    apple_block_re = re.compile(
        r"#elif defined\(__APPLE__\)\n.*?(?=#elif defined\(SDL_PLATFORM_UNIX\))",
        re.DOTALL,
    )
    match = apple_block_re.search(original_c)
    if not match:
        raise RuntimeError(f"Failed to locate Apple SDL3 loader block in {compat_c}")
    old_block = match.group(0)
    if "SDL3_FRAMEWORK" not in old_block or "dylib_locations" not in old_block:
        raise RuntimeError(f"Unexpected Apple SDL3 loader block in {compat_c}")
    updated_c, count_c = apple_block_re.subn(lambda _m: APPLE_LOADER_REPLACEMENT, original_c, count=1)
    if count_c != 1:
        raise RuntimeError(f"Failed to replace Apple SDL3 loader block in {compat_c}")
    if "SDL3.framework" in updated_c or "dylib_locations" in updated_c or "Library/Frameworks" in updated_c:
        raise RuntimeError(f"Residual external SDL3 search strings remain in {compat_c}")
    compat_c.write_text(updated_c, encoding="utf-8")


def cache_dir_for(cache_root: Path, architectures: list[str], deployment_target: str) -> Path:
    arch_tag = "-".join(sorted(architectures))
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", arch_tag):
        raise RuntimeError(f"Invalid architecture tag: {arch_tag!r}")
    name = f"sdl3-{SDL3_VERSION}-sdl2compat-{SDL2_COMPAT_VERSION}-{arch_tag}-macos{deployment_target}"
    return cache_root / name


def load_valid_cache(cache_dir: Path, architectures: list[str], deployment_target: str) -> dict | None:
    manifest_path = cache_dir / "manifest.json"
    lib_sdl3 = cache_dir / "lib/libSDL3.dylib"
    lib_sdl2 = cache_dir / "lib/libSDL2-2.0.0.dylib"
    if not (manifest_path.is_file() and lib_sdl3.is_file() and lib_sdl2.is_file()):
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    expected_arch = sorted(architectures)
    if (
        manifest.get("sdl3_version") != SDL3_VERSION
        or manifest.get("sdl3_tarball_sha256") != SDL3_SHA256
        or manifest.get("sdl2_compat_version") != SDL2_COMPAT_VERSION
        or manifest.get("sdl2_compat_tarball_sha256") != SDL2_COMPAT_SHA256
        or manifest.get("patch_sha256") != PATCH_SHA256
        or sorted(manifest.get("architectures", [])) != expected_arch
        or manifest.get("deployment_target") != deployment_target
    ):
        return None
    if (
        sha256_file(lib_sdl3) != manifest.get("libSDL3_sha256")
        or sha256_file(lib_sdl2) != manifest.get("libSDL2_sha256")
    ):
        return None
    built_archs = subprocess.check_output(["lipo", "-archs", str(lib_sdl3)], text=True).split()
    built_sdl2_archs = subprocess.check_output(["lipo", "-archs", str(lib_sdl2)], text=True).split()
    if not set(expected_arch).issubset(built_archs) or not set(expected_arch).issubset(built_sdl2_archs):
        return None
    verify_hardened_dylibs(lib_sdl3, lib_sdl2)
    return manifest


def ensure_hardened_cache(
    architectures: list[str],
    deployment_target: str,
    cache_root: Path | None = None,
) -> tuple[Path, dict]:
    """Return (cache_dir, manifest), building hardened SDL3 + sdl2-compat only on cache miss."""
    if not architectures:
        raise RuntimeError("At least one target architecture is required")
    root = (cache_root or DEFAULT_CACHE_ROOT).resolve()
    root.mkdir(parents=True, exist_ok=True)
    cache_dir = cache_dir_for(root, architectures, deployment_target)

    lock_path = root / ".lock"
    with lock_path.open("a+") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        cached = load_valid_cache(cache_dir, architectures, deployment_target)
        if cached is not None:
            return cache_dir, cached

        downloads_dir = root / "downloads"
        sdl3_tar = ensure_verified_tarball(downloads_dir, f"SDL3-{SDL3_VERSION}.tar.gz", SDL3_URL, SDL3_SHA256)
        sdl2_tar = ensure_verified_tarball(
            downloads_dir,
            f"sdl2-compat-{SDL2_COMPAT_VERSION}.tar.gz",
            SDL2_COMPAT_URL,
            SDL2_COMPAT_SHA256,
        )

        cmake = resolve_tool("cmake", "CMAKE")
        sdk_path = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
        jobs = str(max(1, int(os.environ.get("MAKE_JOBS", min(os.cpu_count() or 4, 6)))))
        osx_archs = ";".join(sorted(architectures))

        stage_cache = root / f".staging-{cache_dir.name}.{os.getpid()}"
        if stage_cache.exists():
            shutil.rmtree(stage_cache)
        stage_cache.mkdir(parents=True)

        try:
            with tempfile.TemporaryDirectory(prefix="sds-sdl-build-") as tmp_work:
                work = Path(tmp_work)
                src_root = work / "src"
                prefix = work / "prefix"
                sdl3_build = work / "build-sdl3"
                sdl2_build = work / "build-sdl2"
                src_root.mkdir(parents=True)

                safe_extract_tar(sdl3_tar, src_root)
                safe_extract_tar(sdl2_tar, src_root)
                sdl3_src = src_root / f"SDL3-{SDL3_VERSION}"
                sdl2_src = src_root / f"sdl2-compat-{SDL2_COMPAT_VERSION}"
                patch_sdl3_source(sdl3_src)
                patch_sdl2_compat_source(sdl2_src)

                common_cmake = [
                    "-DCMAKE_BUILD_TYPE=Release",
                    "-DCMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG",
                    "-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG",
                    f"-DCMAKE_OSX_ARCHITECTURES={osx_archs}",
                    f"-DCMAKE_OSX_DEPLOYMENT_TARGET={deployment_target}",
                    f"-DCMAKE_OSX_SYSROOT={sdk_path}",
                    "-DCMAKE_INSTALL_NAME_DIR=@rpath",
                    f"-DCMAKE_INSTALL_PREFIX={prefix}",
                ]

                subprocess.run(
                    [
                        cmake,
                        "-S",
                        str(sdl3_src),
                        "-B",
                        str(sdl3_build),
                        *common_cmake,
                        "-DSDL_SHARED=ON",
                        "-DSDL_STATIC=OFF",
                        "-DSDL_TEST_LIBRARY=OFF",
                        "-DSDL_TESTS=OFF",
                        "-DSDL_EXAMPLES=OFF",
                        "-DSDL_FRAMEWORK=OFF",
                        "-DSDL_INSTALL=ON",
                        "-DSDL_INSTALL_CPACK=OFF",
                        "-DSDL_INSTALL_DOCS=OFF",
                    ],
                    check=True,
                )
                subprocess.run([cmake, "--build", str(sdl3_build), "--parallel", jobs], check=True)
                subprocess.run([cmake, "--install", str(sdl3_build)], check=True)

                subprocess.run(
                    [
                        cmake,
                        "-S",
                        str(sdl2_src),
                        "-B",
                        str(sdl2_build),
                        *common_cmake,
                        f"-DCMAKE_PREFIX_PATH={prefix}",
                        "-DSDL2COMPAT_TESTS=OFF",
                        "-DSDL2COMPAT_STATIC=OFF",
                        "-DSDL2COMPAT_INSTALL=OFF",
                    ],
                    check=True,
                )
                subprocess.run([cmake, "--build", str(sdl2_build), "--target", "SDL2", "--parallel", jobs], check=True)

                out_lib_dir = stage_cache / "lib"
                out_lib_dir.mkdir(parents=True)
                built_sdl3 = (prefix / "lib/libSDL3.0.dylib").resolve(strict=True)
                built_sdl2_cand = sdl2_build / "libSDL2-2.0.0.dylib"
                if not built_sdl2_cand.exists():
                    built_sdl2_cand = sdl2_build / "libSDL2-2.0.dylib"
                built_sdl2 = built_sdl2_cand.resolve(strict=True)
                cached_sdl3 = out_lib_dir / "libSDL3.dylib"
                cached_sdl2 = out_lib_dir / "libSDL2-2.0.0.dylib"
                shutil.copyfile(built_sdl3, cached_sdl3)
                shutil.copyfile(built_sdl2, cached_sdl2)
                os.chmod(cached_sdl3, 0o755)
                os.chmod(cached_sdl2, 0o755)
                subprocess.run(["install_name_tool", "-id", "@rpath/libSDL3.dylib", str(cached_sdl3)], check=True)
                subprocess.run(["install_name_tool", "-id", "@rpath/libSDL2-2.0.0.dylib", str(cached_sdl2)], check=True)

                checks = verify_hardened_dylibs(cached_sdl3, cached_sdl2)
                sdl3_archs = subprocess.check_output(["lipo", "-archs", str(cached_sdl3)], text=True).split()
                sdl2_archs = subprocess.check_output(["lipo", "-archs", str(cached_sdl2)], text=True).split()
                if not set(architectures).issubset(sdl3_archs) or not set(architectures).issubset(sdl2_archs):
                    raise RuntimeError("Hardened SDL build does not match every requested architecture")

                manifest = {
                    "built_from_source": True,
                    "poured_from_bottle": False,
                    "sdl3_version": SDL3_VERSION,
                    "sdl3_url": SDL3_URL,
                    "sdl3_tarball_sha256": SDL3_SHA256,
                    "sdl2_compat_version": SDL2_COMPAT_VERSION,
                    "sdl2_compat_url": SDL2_COMPAT_URL,
                    "sdl2_compat_tarball_sha256": SDL2_COMPAT_SHA256,
                    "patch_sha256": PATCH_SHA256,
                    "architectures": sorted(architectures),
                    "deployment_target": deployment_target,
                    "libSDL3_sha256": sha256_file(cached_sdl3),
                    "libSDL2_sha256": sha256_file(cached_sdl2),
                    "hardening_checks": checks,
                }
                (stage_cache / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

            if cache_dir.exists():
                shutil.rmtree(cache_dir)
            os.replace(stage_cache, cache_dir)
            return cache_dir, manifest
        finally:
            if stage_cache.exists():
                shutil.rmtree(stage_cache, ignore_errors=True)


def install_dylib(src: Path, dst: Path, install_name: str) -> bytes:
    if dst.exists() or dst.is_symlink():
        if not dst.is_symlink() and not os.access(dst, os.W_OK):
            os.chmod(dst, dst.stat().st_mode | 0o200)
        dst.unlink()
    data = src.read_bytes()
    dst.write_bytes(data)
    os.chmod(dst, 0o755)
    subprocess.run(["install_name_tool", "-id", install_name, str(dst)], check=True)
    return dst.read_bytes()


def inspect_unhardened_sdl2_shim(shim: Path) -> None:
    """Fail closed if libSDL2-2.0.0.dylib relies on dynamic SDL3 loading or unexpected paths."""
    hits: list[str] = []
    if is_macho(shim):
        for dep in parse_load_dependencies(shim):
            if not dep.startswith(("/usr/lib/", "/System/Library/")):
                hits.append(f"load:{dep}")
    suspicious_tokens = (
        "sdl2_compat",
        "sdl2-compat",
        "SDL2COMPAT_",
        "libSDL3",
        "SDL3.framework",
        "SDL3_DYNAMIC_API",
        "LoadSDL3Library",
        "/opt/homebrew/",
        "/usr/local/",
        "/Library/Frameworks/",
        "@loader_path/",
    )
    for line in extract_strings(shim):
        for token in suspicious_tokens:
            if token in line:
                hits.append(f"str:{token}")
                break
    if hits:
        sample = ", ".join(list(dict.fromkeys(hits))[:6])
        raise RuntimeError(
            f"{shim} cannot be hardened via exact pattern and relies on dynamic SDL3 loading "
            f"or unexpected non-system paths ({sample})"
        )


def bundle_runtime(bundle: Path, deployment_target: str | None = None, cache_root: Path | None = None) -> dict | None:
    frameworks = bundle / "Contents/Frameworks"
    shim = frameworks / "libSDL2-2.0.0.dylib"
    if not shim.is_file():
        return None
    if b"@loader_path/libSDL3.dylib" not in shim.read_bytes():
        inspect_unhardened_sdl2_shim(shim)
        return None

    client_binary = bundle / "Contents/MacOS/Moonlight"
    client_architectures = subprocess.check_output(["lipo", "-archs", str(client_binary)], text=True).split()
    deploy_target = detect_deployment_target(bundle=bundle, explicit=deployment_target)

    cache_dir, manifest = ensure_hardened_cache(
        client_architectures,
        deploy_target,
        cache_root=cache_root,
    )

    cached_sdl3 = cache_dir / "lib/libSDL3.dylib"
    cached_sdl2 = cache_dir / "lib/libSDL2-2.0.0.dylib"
    staged_sdl3 = frameworks / "libSDL3.dylib"
    staged_sdl2 = frameworks / "libSDL2-2.0.0.dylib"

    sdl3_data = install_dylib(cached_sdl3, staged_sdl3, "@rpath/libSDL3.dylib")
    sdl2_data = install_dylib(cached_sdl2, staged_sdl2, "@rpath/libSDL2-2.0.0.dylib")
    checks = verify_hardened_dylibs(staged_sdl3, staged_sdl2)

    rewritten = []
    # Homebrew's sdl2 alias and sdl2-compat prefix can differ. macdeployqt can leave
    # SDL2_ttf pointing at that absolute alias, loading a second SDL/SDL3 instance.
    names = {
        "libSDL2-2.0.0.dylib": "libSDL2-2.0.0.dylib",
        "libSDL2-2.0.dylib": "libSDL2-2.0.0.dylib",
        "libSDL2.dylib": "libSDL2-2.0.0.dylib",
        "libSDL3.0.dylib": "libSDL3.dylib",
        "libSDL3.dylib": "libSDL3.dylib",
    }
    for image in sorted(bundle.rglob("*")):
        if not is_macho(image):
            continue
        for dependency in parse_load_dependencies(image):
            filename = Path(dependency).name
            if dependency.startswith(("/opt/homebrew/", "/usr/local/")) and filename in names:
                if not os.access(image, os.W_OK):
                    os.chmod(image, image.stat().st_mode | 0o200)
                replacement = "@executable_path/../Frameworks/" + names[filename]
                subprocess.run(["install_name_tool", "-change", dependency, replacement, str(image)], check=True)
                rewritten.append(
                    {
                        "image": str(image.relative_to(bundle)),
                        "dependency": dependency,
                        "replacement": replacement,
                    }
                )

    provenance = {
        "package": "sdl3+sdl2-compat",
        "built_from_source": True,
        "poured_from_bottle": False,
        "sdl3_version": manifest["sdl3_version"],
        "sdl3_url": manifest["sdl3_url"],
        "sdl3_tarball_sha256": manifest["sdl3_tarball_sha256"],
        "sdl3_sha256": hashlib.sha256(sdl3_data).hexdigest(),
        "sdl2_compat_version": manifest["sdl2_compat_version"],
        "sdl2_compat_url": manifest["sdl2_compat_url"],
        "sdl2_compat_tarball_sha256": manifest["sdl2_compat_tarball_sha256"],
        "sdl2_compat_sha256": hashlib.sha256(sdl2_data).hexdigest(),
        "patch_sha256": manifest["patch_sha256"],
        "architectures": manifest["architectures"],
        "deployment_target": manifest["deployment_target"],
        "hardening_checks": checks,
        "bundled_names": [
            "Contents/Frameworks/libSDL3.dylib",
            "Contents/Frameworks/libSDL2-2.0.0.dylib",
        ],
        "rewritten_dependencies": rewritten,
    }
    resources = bundle / "Contents/Resources"
    resources.mkdir(parents=True, exist_ok=True)
    (resources / "sds-sdl-runtime.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    return provenance


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", nargs="?", type=Path, help="Path to Moonlight.app")
    parser.add_argument("--deployment-target", help="macOS deployment target (e.g. 27.0)")
    parser.add_argument("--cache-root", type=Path, help="Hardened SDL cache directory")
    parser.add_argument(
        "--prepare-cache",
        action="store_true",
        help="Build/verify the hardened SDL cache without modifying an app bundle",
    )
    parser.add_argument("--arch", action="append", help="Target architecture for --prepare-cache (default: host arch)")
    arguments = parser.parse_args()

    if arguments.prepare_cache:
        archs = arguments.arch or [os.uname().machine]
        deploy_target = detect_deployment_target(explicit=arguments.deployment_target)
        cache_dir, manifest = ensure_hardened_cache(
            archs,
            deploy_target,
            cache_root=arguments.cache_root,
        )
        print(json.dumps({"cache_dir": str(cache_dir), **manifest}, sort_keys=True))
        return 0

    if arguments.bundle is None:
        parser.error("bundle path is required unless --prepare-cache is specified")

    result = bundle_runtime(
        arguments.bundle.resolve(strict=True),
        deployment_target=arguments.deployment_target,
        cache_root=arguments.cache_root,
    )
    print(json.dumps(result if result is not None else {"sdl2_compat": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
