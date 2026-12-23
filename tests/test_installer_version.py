"""Every default version in the release files equals the version of the sds-installer crate."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = r"(\d+\.\d+\.\d+)"
REFERENCES = {
    "installer/Cargo.lock": [r'name = "sds-installer"\nversion = "' + VERSION + '"'],
    "installer/bootstrap/install-linux.sh": [r"\$\{ver:-" + VERSION + r"\}"],
    "installer/bootstrap/install-macos.sh": [r"\$\{version:-" + VERSION + r"\}"],
    "installer/packaging/package-release.sh": [r"\$\{version:-" + VERSION + r"\}"],
    "installer/packaging/package-release.ps1": [r"else \{ '" + VERSION + r"' \}"],
    ".github/workflows/release.yml": [
        r"\(e\.g\. v" + VERSION + r"\)",
        r"default: 'v" + VERSION + "'",
        r"\$\{ver:-" + VERSION + r"\}",
    ],
    "docs/ARCHITECTURE.md": [r"local `sds-installer` v" + VERSION + " binary"],
}


def crate_version():
    manifest = (ROOT / "installer/Cargo.toml").read_text(encoding="utf-8")
    return re.search(r'^version = "' + VERSION + '"$', manifest, re.MULTILINE).group(1)


class InstallerVersionTests(unittest.TestCase):
    def test_every_default_matches_the_crate(self):
        for path, patterns in REFERENCES.items():
            text = (ROOT / path).read_text(encoding="utf-8")
            for pattern in patterns:
                with self.subTest(path=path, pattern=pattern):
                    self.assertEqual(re.findall(pattern, text), [crate_version()])

    def test_signed_host_releases_name_a_version_that_has_the_command(self):
        text = (ROOT / "docs/SUNSHINE-HOST-RELEASE.md").read_text(encoding="utf-8")
        needed = re.findall(r"`sds-installer` " + VERSION + " or newer", text)
        self.assertEqual(needed, ["0.1.4"])
        self.assertGreaterEqual(
            tuple(map(int, crate_version().split("."))), tuple(map(int, needed[0].split(".")))
        )


if __name__ == "__main__":
    unittest.main()
