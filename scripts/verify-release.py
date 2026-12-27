#!/usr/bin/env python3
"""Inspect locally built release assets without installing or executing their payloads (macOS, Python 3)."""
import hashlib
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "dist/release"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def embedded_plist(path):
    """Read __TEXT,__info_plist from a thin, little-endian 64-bit Mach-O, without running the helper."""
    data = path.read_bytes()
    require(data[:4] == b"\xcf\xfa\xed\xfe", "expected a thin 64-bit helper")
    offset = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        command, size = struct.unpack_from("<II", data, offset)
        require(size >= 8 and offset + size <= len(data), "invalid Mach-O load command")
        if command == 0x19:  # LC_SEGMENT_64
            count = struct.unpack_from("<I", data, offset + 64)[0]
            require(72 + count * 80 <= size, "invalid Mach-O section list")
            for i in range(count):
                section = offset + 72 + i * 80
                name, segment = struct.unpack_from("<16s16s", data, section)
                if (name.rstrip(b"\0"), segment.rstrip(b"\0")) == (b"__info_plist", b"__TEXT"):
                    length = struct.unpack_from("<Q", data, section + 40)[0]
                    start = struct.unpack_from("<I", data, section + 48)[0]
                    return plistlib.loads(data[start:start + length])
        offset += size
    raise RuntimeError("helper has no embedded Info.plist")


def main():
    require(os.geteuid() != 0, "run as your user, not root")
    version = (REPO / "VERSION").read_text().strip()
    major, minor, patch = map(int, version.split("."))
    build = str(major * 10000 + minor * 100 + patch)
    pkg = "VPN-Guardian-" + version + ".pkg"
    zipname = "VPN-Guardian-" + version + ".zip"
    names = set()
    for line in (OUT / "SHA256SUMS").read_text().splitlines():
        sha, name = line.split()
        require(name in (pkg, zipname) and name not in names, "unexpected checksum entry")
        require(digest(OUT / name) == sha, "checksum mismatch: " + name)
        names.add(name)
    require(names == {pkg, zipname}, "missing checksum entry")

    with tempfile.TemporaryDirectory(prefix="vpng-release-inspect.") as td:
        work = Path(td)
        run("pkgutil", "--expand-full", str(OUT / pkg), str(work / "pkg"))
        component = work / "pkg/VPN-Guardian-component.pkg"
        payload = component / "Payload"
        app = payload / "Applications/VPN Guardian.app"
        require((app / "Contents/Resources/LICENSE").read_bytes() == (REPO / "LICENSE").read_bytes(),
                "full app license differs from source")
        helper = payload / "Library/PrivilegedHelperTools/local.vpnguardian.helper"
        maintenance = helper.with_name("local.vpnguardian.maintenance")
        require(maintenance.read_bytes() == (REPO / "packaging/maintenance" / maintenance.name).read_bytes(),
                "maintenance payload differs from source")
        require(not any(p.is_symlink() for p in payload.rglob("*")), "payload contains links")
        for binary in (app, helper):
            run("codesign", "--verify", "--strict", str(binary))
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        require((info["CFBundleIdentifier"], info["CFBundleShortVersionString"], info["CFBundleVersion"]) ==
                ("local.vpnguardian", version, build), "full app metadata mismatch")
        require(not info.get("GuardianMonitorOnly", False), "full app marked monitor-only")
        hi = embedded_plist(helper)
        require((hi["CFBundleIdentifier"], hi["CFBundleShortVersionString"], hi["CFBundleVersion"]) ==
                ("local.vpnguardian.helper", version, build), "helper metadata mismatch")
        architecture = run("lipo", "-archs", str(helper))
        require(architecture in ("x86_64", "arm64"), "expected host-only helper")
        require(run("lipo", "-archs", str(app / "Contents/MacOS/VPNGuardian")) == architecture,
                "app/helper architecture mismatch")
        for name in ("preinstall", "postinstall"):
            expected = (REPO / "packaging/scripts" / name).read_text()
            for key, value in (("@BUILD@", build), ("@HELPER_SHA256@", digest(helper)),
                               ("@MAINT_SHA256@", digest(maintenance))):
                expected = expected.replace(key, value)
            script = component / "Scripts" / name
            require(script.read_text() == expected, name + " differs from source")
            run("/bin/bash", "-n", str(script))
        pi = ET.parse(component / "PackageInfo").getroot()
        require(pi.attrib["identifier"] == "local.vpnguardian.pkg" and pi.attrib["version"] == version,
                "package receipt metadata mismatch")
        distribution = ET.parse(work / "pkg/Distribution").getroot()
        require(distribution.find("license").attrib["file"] == "License.txt", "installer license missing")
        require((work / "pkg/Resources/License.txt").read_bytes() == (REPO / "LICENSE").read_bytes(),
                "installer license differs from source")
        require(distribution.find("options").attrib["hostArchitectures"] == architecture,
                "distribution architecture mismatch")
        run("ditto", "-x", "-k", str(OUT / zipname), str(work / "zip"))
        monitor = work / "zip/VPN Guardian.app"
        require((monitor / "Contents/Resources/LICENSE").read_bytes() == (REPO / "LICENSE").read_bytes(),
                "monitor app license differs from source")
        mi = plistlib.loads((monitor / "Contents/Info.plist").read_bytes())
        require(mi["CFBundleIdentifier"] == "local.vpnguardian.monitor" and mi["GuardianMonitorOnly"] is True,
                "ZIP is not the monitor-only edition")
        require(mi["CFBundleVersion"] == build and mi["CFBundleShortVersionString"] == version,
                "monitor version mismatch")
        run("codesign", "--verify", "--strict", str(monitor))
        print("PASS: checksums, payload/scripts, edition identities, helper version, " + architecture +
              " and signatures. Nothing installed or executed.")


if __name__ == "__main__":
    main()
