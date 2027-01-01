import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_index as b  # noqa: E402


class Matching(unittest.TestCase):
    def test_semver_ranges(self):
        r = [{"type": "SEMVER", "events": [{"introduced": "8.3.0"}, {"fixed": "8.14.4"}, {"introduced": "8.15.0"}, {"fixed": "8.16.3"}]}]
        self.assertTrue(b.semver_affected("8.10.0", r))
        self.assertFalse(b.semver_affected("8.14.4", r))
        self.assertTrue(b.semver_affected("8.16.0", r))
        self.assertFalse(b.semver_affected("8.2.9", r))
        self.assertTrue(b.semver_affected("9.0.0", [{"type": "SEMVER", "events": [{"introduced": "8.0.0"}]}]))
        self.assertFalse(b.semver_affected("9.0.0", [{"type": "GIT", "events": [{"introduced": "0"}]}]))

    def test_letter_versions(self):
        self.assertLess(b.key("1.1.1w"), b.key("1.1.1x"))
        self.assertLess(b.key("1.1.1"), b.key("1.1.1a"))
        self.assertLess(b.key("1.1.1w"), b.key("3.0.0"))
        self.assertEqual(b.key("1.4"), b.key("1.4.0"))
        self.assertLess(b.key("1.1.1z"), b.key("1.1.1za"))
        self.assertLess(b.key("1.1.1za"), b.key("1.1.1zb"))
        self.assertLess(b.key("3.0.0-alpha1"), b.key("3.0.0"))
        self.assertLess(b.key("6.9.4rc1"), b.key("6.9.4"))
        self.assertLess(b.key("1.2.11"), b.key("1.2.11.1"))
        self.assertLess(b.key("1.11.1"), b.key("1.11.2_DEV"))
        self.assertLess(b.key("1.11.2_DEV"), b.key("1.11.2"))
        # CVE-2024-5535: 1.1.1 up to (excluding) 1.1.1za affects 1.1.1w
        m = {"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.1.1", "versionEndExcluding": "1.1.1za"}
        self.assertTrue(b._cpe_version_in(m, "1.1.1w"))
        self.assertFalse(b._cpe_version_in({"criteria": "cpe:2.3:a:x:y:6.9.4:rc1:*:*:*:*:*:*"}, "6.9.4"))
        self.assertTrue(b._cpe_version_in({"criteria": "cpe:2.3:a:x:y:1.3:*:*:*:*:*:*:*"}, "1.3.0"))

    def test_nvd_version_bounds(self):
        m = {"criteria": "cpe:2.3:a:libexpat:expat:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.4.5"}
        self.assertTrue(b._cpe_version_in(m, "2.1.0"))
        self.assertFalse(b._cpe_version_in(m, "2.4.5"))
        self.assertTrue(b._cpe_version_in({"criteria": "cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*"}, "1.2.11"))
        self.assertFalse(b._cpe_version_in({"criteria": "cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*"}, "1.2.12"))
        m2 = {"criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0", "versionEndIncluding": "1.5"}
        self.assertTrue(b._cpe_version_in(m2, "1.5"))
        self.assertFalse(b._cpe_version_in(m2, "0.9"))

    def test_only_vulnerable_matches_of_the_library_itself(self):
        import time
        cache = {"libexpat:expat": {"fetched": time.time(), "vulnerabilities": [], }, "libexpat_project:libexpat": {"fetched": time.time(), "vulnerabilities": [
            {"cve": {"id": "CVE-A", "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:libexpat_project:libexpat:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.2.0"}]}]}]}},
            {"cve": {"id": "CVE-B", "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:other:app:1.0:*:*:*:*:*:*:*"},
                {"vulnerable": False, "criteria": "cpe:2.3:a:libexpat:expat:*:*:*:*:*:*:*:*"}]}]}]}},
        ]}}
        self.assertEqual(b.nvd_advisories("expat", "2.1.0", cache, pause=0), ["CVE-A"])



def _crate(path, files):
    """A synthetic .crate (gzip tar) with the given name -> bytes members."""
    import io
    import tarfile
    with tarfile.open(path, "w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))


class CrateFiles(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()

    def test_header_tarball_and_not_bundled(self):
        import io
        import tarfile
        _crate(os.path.join(self.dir, "x-sys-1.0.0.crate"), {"x-sys-1.0.0/src/zlib/zlib.h": b'#define ZLIB_VERSION "1.3.1"\n', "x-sys-1.0.0/src/zlib/inflate.c": b""})
        self.assertEqual(b.bundled_from_header("x-sys", "1.0.0", r'src/zlib(?:-[\d.]+)?/zlib\.h$ #define ZLIB_VERSION\s+"(\d+\.\d+(?:\.\d+)*)"', self.dir), "1.3.1")
        # Sources as a tarball inside the crate.
        inner = io.BytesIO()
        with tarfile.open(fileobj=inner, mode="w:gz") as t:
            data = b"#define LIBUSB_MAJOR 1\n#define LIBUSB_MINOR 0\n#define LIBUSB_MICRO 22\n"
            info = tarfile.TarInfo("libusb-1.0.22/libusb/version.h")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        _crate(os.path.join(self.dir, "u-sys-0.3.0.crate"), {"u-sys-0.3.0/libusb/libusb-1.0.22.tar.gz": inner.getvalue()})
        arg = r"libusb/libusb/version\.h$ #define LIBUSB_MAJOR\s+(\d+)[\s\S]*?#define LIBUSB_MINOR\s+(\d+)[\s\S]*?#define LIBUSB_MICRO\s+(\d+)"
        self.assertEqual(b.bundled_from_header("u-sys", "0.3.0", arg, self.dir), "1.0.22")
        # No C sources and no tarball: not bundled.
        _crate(os.path.join(self.dir, "n-sys-0.1.0.crate"), {"n-sys-0.1.0/src/lib.rs": b""})
        self.assertEqual(b.bundled_from_header("n-sys", "0.1.0", arg, self.dir), b.NOT_BUNDLED)

    def test_versions_side_by_side(self):
        _crate(os.path.join(self.dir, "lua-src-550.0.0.crate"), {"lua-src-550.0.0/lua-5.4.8/lua.h": b"", "lua-src-550.0.0/lua-5.1.5/lua.h": b"", "lua-src-550.0.0/src/lib.rs": b""})
        self.assertEqual(b.bundled_dirs("lua-src", "550.0.0", r"^[^/]+/lua-(\d+\.\d+\.\d+)/", self.dir), ["5.1.5", "5.4.8"])


if __name__ == "__main__":
    unittest.main()
