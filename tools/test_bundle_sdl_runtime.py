#!/usr/bin/env python3
"""Unit tests for tools/bundle-sdl-runtime.py."""

import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE_PATH = Path(__file__).resolve().parent / "bundle-sdl-runtime.py"
SPEC = importlib.util.spec_from_file_location("bundle_sdl_runtime", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
bundle_sdl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle_sdl)


class BundleSdlRuntimeTest(unittest.TestCase):
    def test_patch_sdl3_and_sdl2_compat_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdl3_src = root / "SDL3"
            (sdl3_src / "src/dynapi").mkdir(parents=True)
            (sdl3_src / "src/dynapi/SDL_dynapi.h").write_text(
                "#ifndef SDL_DYNAMIC_API\n#define SDL_DYNAMIC_API 1\n#endif\n",
                encoding="utf-8",
            )
            bundle_sdl.patch_sdl3_source(sdl3_src)
            self.assertIn("#define SDL_DYNAMIC_API 0", (sdl3_src / "src/dynapi/SDL_dynapi.h").read_text())

            sdl2_src = root / "sdl2-compat"
            (sdl2_src / "src/dynapi").mkdir(parents=True)
            (sdl2_src / "src/dynapi/SDL_dynapi.h").write_text(
                "#ifndef SDL_DYNAMIC_API\n#define SDL_DYNAMIC_API 1\n#endif\n",
                encoding="utf-8",
            )
            (sdl2_src / "src/sdl2_compat.c").write_text(
                "#if defined(_WIN32)\n#elif defined(__APPLE__)\n"
                "    #define SDL3_FRAMEWORK \"SDL3.framework/Versions/A/SDL3\"\n"
                "    static const char * const dylib_locations[] = { \"/Library/Frameworks/\" SDL3_FRAMEWORK };\n"
                "#elif defined(SDL_PLATFORM_UNIX)\n",
                encoding="utf-8",
            )
            bundle_sdl.patch_sdl2_compat_source(sdl2_src)
            patched_c = (sdl2_src / "src/sdl2_compat.c").read_text()
            self.assertIn('@loader_path/libSDL3.dylib', patched_c)
            self.assertNotIn("SDL3.framework", patched_c)
            self.assertNotIn("dylib_locations", patched_c)
            self.assertNotIn("Library/Frameworks", patched_c)

    def test_patch_fails_closed_when_upstream_pattern_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/dynapi").mkdir(parents=True)
            (root / "src/dynapi/SDL_dynapi.h").write_text("/* changed */\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                bundle_sdl.patch_sdl3_source(root)

    def test_safe_extract_tar_rejects_traversal_and_escaping_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_tar = root / "bad.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                info = tarfile.TarInfo("../evil.txt")
                data = b"nope"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            dest = root / "out"
            dest.mkdir()
            with self.assertRaises(RuntimeError):
                bundle_sdl.safe_extract_tar(bad_tar, dest)

            bad_sym_tar = root / "bad_sym.tar.gz"
            with tarfile.open(bad_sym_tar, "w:gz") as tf:
                info = tarfile.TarInfo("pkg/link")
                info.type = tarfile.SYMTYPE
                info.linkname = "../../etc/passwd"
                tf.addfile(info)
            with self.assertRaises(RuntimeError):
                bundle_sdl.safe_extract_tar(bad_sym_tar, dest)

    def test_safe_extract_tar_without_filter_param_validates_and_extracts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good_tar = root / "good.tar.gz"
            with tarfile.open(good_tar, "w:gz") as tf:
                info = tarfile.TarInfo("pkg/hello.txt")
                data = b"hello"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

            link_tar = root / "link.tar.gz"
            with tarfile.open(link_tar, "w:gz") as tf:
                info = tarfile.TarInfo("pkg/sym")
                info.type = tarfile.SYMTYPE
                info.linkname = "hello.txt"
                tf.addfile(info)

            dest = root / "out"
            dest.mkdir()

            orig_open = tarfile.open

            class LegacyTarFile:
                def __init__(self, inner):
                    self._inner = inner

                def __enter__(self):
                    self._inner.__enter__()
                    return self

                def __exit__(self, exc_type, exc_val, exc_tb):
                    return self._inner.__exit__(exc_type, exc_val, exc_tb)

                def getmembers(self):
                    return self._inner.getmembers()

                def extractall(self, path=".", members=None):
                    return self._inner.extractall(path, members=members)

            with mock.patch.object(bundle_sdl.tarfile, "open", side_effect=lambda *a, **kw: LegacyTarFile(orig_open(*a, **kw))):
                bundle_sdl.safe_extract_tar(good_tar, dest)
                self.assertEqual((dest / "pkg/hello.txt").read_text(), "hello")
                with self.assertRaises(RuntimeError):
                    bundle_sdl.safe_extract_tar(link_tar, dest)

    def test_verify_hardened_dylibs_checks_strings_and_rejects_leaks(self):
        if sys.platform != "darwin":
            self.skipTest("macOS toolchain test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdl3_c = root / "sdl3.c"
            sdl2_c = root / "sdl2.c"
            sdl3_dylib = root / "libSDL3.dylib"
            sdl2_dylib = root / "libSDL2-2.0.0.dylib"

            sdl3_c.write_text('const char *ok(void) { return "sdl3_ok"; }\n', encoding="utf-8")
            sdl2_c.write_text('const char *sdl3_path(void) { return "@loader_path/libSDL3.dylib"; }\n', encoding="utf-8")
            subprocess.run(["clang", "-dynamiclib", "-o", str(sdl3_dylib), str(sdl3_c)], check=True)
            subprocess.run(["clang", "-dynamiclib", "-o", str(sdl2_dylib), str(sdl2_c)], check=True)

            checks = bundle_sdl.verify_hardened_dylibs(sdl3_dylib, sdl2_dylib)
            self.assertEqual(checks["sdl2_sdl3_paths"], ["@loader_path/libSDL3.dylib"])

            # Leak SDL3_DYNAMIC_API into SDL3
            sdl3_c.write_text('const char *bad(void) { return "SDL3_DYNAMIC_API"; }\n', encoding="utf-8")
            subprocess.run(["clang", "-dynamiclib", "-o", str(sdl3_dylib), str(sdl3_c)], check=True)
            with self.assertRaisesRegex(RuntimeError, "SDL3_DYNAMIC_API"):
                bundle_sdl.verify_hardened_dylibs(sdl3_dylib, sdl2_dylib)

            # Restore clean SDL3, leak SDL_DYNAMIC_API into SDL2
            sdl3_c.write_text('const char *ok(void) { return "sdl3_ok"; }\n', encoding="utf-8")
            subprocess.run(["clang", "-dynamiclib", "-o", str(sdl3_dylib), str(sdl3_c)], check=True)
            sdl2_c.write_text('const char *bad2(void) { return "SDL_DYNAMIC_API"; }\n', encoding="utf-8")
            subprocess.run(["clang", "-dynamiclib", "-o", str(sdl2_dylib), str(sdl2_c)], check=True)
            with self.assertRaisesRegex(RuntimeError, "SDL_DYNAMIC_API"):
                bundle_sdl.verify_hardened_dylibs(sdl3_dylib, sdl2_dylib)

            # Leak external SDL3.framework path into SDL2
            sdl2_c.write_text(
                'const char *a(void) { return "@loader_path/libSDL3.dylib"; }\n'
                'const char *b(void) { return "/Library/Frameworks/SDL3.framework/Versions/A/SDL3"; }\n',
                encoding="utf-8",
            )
            subprocess.run(["clang", "-dynamiclib", "-o", str(sdl2_dylib), str(sdl2_c)], check=True)
            with self.assertRaisesRegex(RuntimeError, "unexpected SDL3 loader strings"):
                bundle_sdl.verify_hardened_dylibs(sdl3_dylib, sdl2_dylib)

    def test_bundle_runtime_stages_hardened_dylibs_and_rewrites_homebrew_deps(self):
        if sys.platform != "darwin":
            self.skipTest("macOS toolchain test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_root = root / "cache"
            cache_dir = bundle_sdl.cache_dir_for(cache_root, ["arm64"], "26.0")
            (cache_dir / "lib").mkdir(parents=True)

            # Build tiny hardened dummy dylibs matching the host arch
            host_arch = subprocess.check_output(["uname", "-m"], text=True).strip()
            cache_dir = bundle_sdl.cache_dir_for(cache_root, [host_arch], "26.0")
            (cache_dir / "lib").mkdir(parents=True, exist_ok=True)
            sdl3_c = root / "sdl3.c"
            sdl2_c = root / "sdl2.c"
            sdl3_c.write_text('int sdl3_dummy(void) { return 3; }\n', encoding="utf-8")
            sdl2_c.write_text('const char *sdl2_dummy(void) { return "@loader_path/libSDL3.dylib"; }\n', encoding="utf-8")
            cached_sdl3 = cache_dir / "lib/libSDL3.dylib"
            cached_sdl2 = cache_dir / "lib/libSDL2-2.0.0.dylib"
            subprocess.run(["clang", "-dynamiclib", "-install_name", "@rpath/libSDL3.dylib", "-o", str(cached_sdl3), str(sdl3_c)], check=True)
            subprocess.run(["clang", "-dynamiclib", "-install_name", "@rpath/libSDL2-2.0.0.dylib", "-o", str(cached_sdl2), str(sdl2_c)], check=True)

            manifest = {
                "built_from_source": True,
                "poured_from_bottle": False,
                "sdl3_version": bundle_sdl.SDL3_VERSION,
                "sdl3_url": bundle_sdl.SDL3_URL,
                "sdl3_tarball_sha256": bundle_sdl.SDL3_SHA256,
                "sdl2_compat_version": bundle_sdl.SDL2_COMPAT_VERSION,
                "sdl2_compat_url": bundle_sdl.SDL2_COMPAT_URL,
                "sdl2_compat_tarball_sha256": bundle_sdl.SDL2_COMPAT_SHA256,
                "patch_sha256": bundle_sdl.PATCH_SHA256,
                "architectures": [host_arch],
                "deployment_target": "26.0",
                "libSDL3_sha256": bundle_sdl.sha256_file(cached_sdl3),
                "libSDL2_sha256": bundle_sdl.sha256_file(cached_sdl2),
            }
            (cache_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            # Construct synthetic Moonlight.app bundle with a read-only Homebrew sdl2 shim and a binary
            # referencing /opt/homebrew/opt/sdl2/lib/libSDL2-2.0.0.dylib
            app = root / "Moonlight.app"
            (app / "Contents/MacOS").mkdir(parents=True)
            (app / "Contents/Frameworks").mkdir(parents=True)
            fake_brew_sdl2 = root / "brew_sdl2.dylib"
            subprocess.run(
                ["clang", "-dynamiclib", "-install_name", "/opt/homebrew/opt/sdl2/lib/libSDL2-2.0.0.dylib", "-o", str(fake_brew_sdl2), str(sdl2_c)],
                check=True,
            )
            main_c = root / "main.c"
            main_c.write_text("extern const char *sdl2_dummy(void); int main(void) { return sdl2_dummy()[0]; }\n", encoding="utf-8")
            main_bin = app / "Contents/MacOS/Moonlight"
            subprocess.run(["clang", "-o", str(main_bin), str(main_c), str(fake_brew_sdl2)], check=True)

            # Simulate read-only Homebrew shim copied by macdeployqt
            shim_dst = app / "Contents/Frameworks/libSDL2-2.0.0.dylib"
            shim_dst.write_bytes(fake_brew_sdl2.read_bytes())
            shim_dst.chmod(0o444)

            with mock.patch.object(bundle_sdl, "ensure_hardened_cache", return_value=(cache_dir, manifest)):
                provenance = bundle_sdl.bundle_runtime(app, deployment_target="26.0", cache_root=cache_root)

            self.assertIsNotNone(provenance)
            assert provenance is not None
            self.assertFalse(provenance["poured_from_bottle"])
            self.assertTrue(provenance["built_from_source"])
            self.assertEqual(
                provenance["rewritten_dependencies"],
                [
                    {
                        "image": "Contents/MacOS/Moonlight",
                        "dependency": "/opt/homebrew/opt/sdl2/lib/libSDL2-2.0.0.dylib",
                        "replacement": "@executable_path/../Frameworks/libSDL2-2.0.0.dylib",
                    }
                ],
            )
            deps = bundle_sdl.parse_load_dependencies(main_bin)
            self.assertIn("@executable_path/../Frameworks/libSDL2-2.0.0.dylib", deps)
            self.assertNotIn("/opt/homebrew/opt/sdl2/lib/libSDL2-2.0.0.dylib", deps)
            self.assertTrue((app / "Contents/Frameworks/libSDL3.dylib").is_file())
            self.assertTrue((app / "Contents/Resources/sds-sdl-runtime.json").is_file())

    def test_bundle_runtime_fails_closed_on_unhardened_sdl3_or_homebrew_shim(self):
        if sys.platform != "darwin":
            self.skipTest("macOS toolchain test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "Moonlight.app"
            (app / "Contents/MacOS").mkdir(parents=True)
            (app / "Contents/Frameworks").mkdir(parents=True)
            shim = app / "Contents/Frameworks/libSDL2-2.0.0.dylib"

            # 1. String referencing SDL3.framework or /opt/homebrew without @loader_path/libSDL3.dylib
            shim_c = root / "shim_str.c"
            shim_c.write_text(
                'const char *sdl3(void) { return "/Library/Frameworks/SDL3.framework/Versions/A/SDL3"; }\n',
                encoding="utf-8",
            )
            subprocess.run(["clang", "-dynamiclib", "-o", str(shim), str(shim_c)], check=True)
            with self.assertRaisesRegex(RuntimeError, "cannot be hardened via exact pattern"):
                bundle_sdl.bundle_runtime(app)

            # 2. Mach-O LC_LOAD_DYLIB referencing /opt/homebrew/.../libSDL3.0.dylib
            fake_sdl3_c = root / "fake_sdl3.c"
            fake_sdl3_c.write_text("int sdl3_sym(void) { return 1; }\n", encoding="utf-8")
            fake_sdl3 = root / "libSDL3.0.dylib"
            subprocess.run(
                [
                    "clang",
                    "-dynamiclib",
                    "-install_name",
                    "/opt/homebrew/opt/sdl3/lib/libSDL3.0.dylib",
                    "-o",
                    str(fake_sdl3),
                    str(fake_sdl3_c),
                ],
                check=True,
            )
            shim_link_c = root / "shim_link.c"
            shim_link_c.write_text("extern int sdl3_sym(void); int shim_fn(void) { return sdl3_sym(); }\n", encoding="utf-8")
            subprocess.run(["clang", "-dynamiclib", "-o", str(shim), str(shim_link_c), str(fake_sdl3)], check=True)
            with self.assertRaisesRegex(RuntimeError, "cannot be hardened via exact pattern"):
                bundle_sdl.bundle_runtime(app)

            # 3. Genuine standalone non-compat SDL2 (even with SDL_DYNAMIC_API in SDL_dynapi.c
            # and @rpath LC_ID_DYLIB) without SDL3 or non-system paths returns None cleanly
            clean_c = root / "clean_sdl2.c"
            clean_c.write_text(
                'const char *classic_sdl2_dynapi(void) { return "SDL_DYNAMIC_API"; }\n',
                encoding="utf-8",
            )
            subprocess.run(
                [
                    "clang",
                    "-dynamiclib",
                    "-install_name",
                    "@rpath/libSDL2-2.0.0.dylib",
                    "-o",
                    str(shim),
                    str(clean_c),
                ],
                check=True,
            )
            self.assertIsNone(bundle_sdl.bundle_runtime(app))

            # 4. Non-system Mach-O dependency outside /usr/lib and /System/Library (e.g. @rpath or /opt/local) fails closed
            non_sys_c = root / "non_sys.c"
            non_sys_c.write_text("int ext_dep(void) { return 7; }\n", encoding="utf-8")
            non_sys_dylib = root / "libext.dylib"
            subprocess.run(
                [
                    "clang",
                    "-dynamiclib",
                    "-install_name",
                    "/opt/local/lib/libext.dylib",
                    "-o",
                    str(non_sys_dylib),
                    str(non_sys_c),
                ],
                check=True,
            )
            shim_ext_c = root / "shim_ext.c"
            shim_ext_c.write_text("extern int ext_dep(void); int use_ext(void) { return ext_dep(); }\n", encoding="utf-8")
            subprocess.run(["clang", "-dynamiclib", "-o", str(shim), str(shim_ext_c), str(non_sys_dylib)], check=True)
            with self.assertRaisesRegex(RuntimeError, r"load:/opt/local/lib/libext\.dylib"):
                bundle_sdl.bundle_runtime(app)

            # 5. Unhardened sdl2-compat marker (SDL2COMPAT_ / sdl2_compat) fails closed even without libSDL3 string
            compat_marker_c = root / "compat_marker.c"
            compat_marker_c.write_text(
                'const char *marker(void) { return "SDL2COMPAT_DEBUG_LOGGING"; }\n',
                encoding="utf-8",
            )
            subprocess.run(["clang", "-dynamiclib", "-o", str(shim), str(compat_marker_c)], check=True)
            with self.assertRaisesRegex(RuntimeError, "str:SDL2COMPAT_"):
                bundle_sdl.bundle_runtime(app)

    def test_inspect_unhardened_sdl2_shim_deduplicates_before_slicing_and_allows_classic_sdl_dynamic_api(self):
        with mock.patch.object(bundle_sdl, "is_macho", return_value=False), mock.patch.object(
            bundle_sdl, "extract_strings", return_value=["SDL_DYNAMIC_API", "SDL_Init"]
        ):
            bundle_sdl.inspect_unhardened_sdl2_shim(Path("/tmp/classic-libSDL2.dylib"))

        fake_strings = [
            "/opt/homebrew/opt/sdl2/a",
            "/opt/homebrew/opt/sdl2/b",
            "/opt/homebrew/opt/sdl2/c",
            "/opt/homebrew/opt/sdl2/d",
            "/opt/homebrew/opt/sdl2/e",
            "/opt/homebrew/opt/sdl2/f",
            "/opt/homebrew/opt/sdl2/g",
            "sdl2_compat",
            "libSDL3.0.dylib",
            "SDL3.framework/Versions/A/SDL3",
            "SDL3_DYNAMIC_API",
            "SDL_DYNAMIC_API",
            "LoadSDL3Library",
            "/usr/local/lib/foo",
        ]
        with mock.patch.object(bundle_sdl, "is_macho", return_value=False), mock.patch.object(
            bundle_sdl, "extract_strings", return_value=fake_strings
        ):
            with self.assertRaises(RuntimeError) as ctx:
                bundle_sdl.inspect_unhardened_sdl2_shim(Path("/tmp/fake-libSDL2.dylib"))
        msg = str(ctx.exception)
        self.assertIn("str:/opt/homebrew/", msg)
        self.assertIn("str:sdl2_compat", msg)
        self.assertIn("str:libSDL3", msg)
        self.assertIn("str:SDL3.framework", msg)
        self.assertIn("str:SDL3_DYNAMIC_API", msg)
        self.assertIn("str:LoadSDL3Library", msg)
        self.assertNotIn("str:SDL_DYNAMIC_API", msg)
        self.assertNotIn("str:/usr/local/", msg)


if __name__ == "__main__":
    unittest.main()
