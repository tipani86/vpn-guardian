#!/usr/bin/env python3
"""Offline, non-root fixture tests for packaging/maintenance/local.vpnguardian.maintenance.

Usage: python3 scripts/test-packaging.py      (as your user; it refuses to run as root or under sudo)

THIS IS NOT A PRIVILEGED INSTALLER OR UNINSTALLER INTEGRATION TEST. Nothing here runs Installer, sudo, the package's
preinstall/postinstall, the real launchctl, pkgutil or codesign, the network or Tailscale, or touches a real system
path. Each test runs a *transformed copy* of the utility against a fresh tempfile folder tree, removed afterwards:

  1. Every /Library, /Applications and /private path in the copy is prefixed with "<tempdir>/sys".
  2. The copy's fixed `export PATH=/usr/bin:/bin:/usr/sbin:/sbin` gets "<tempdir>/mockbin" first, so these are fakes
     that log every call: id (-u prints 0), chown (no-op), launchctl, pkgutil and codesign (driven by flag files in
     "<tempdir>/mockstate"), and sudo (always fails; never called).
  3. Root-ownership checks `$(stat -f %u ...) == 0` compare against your UID instead, because the fixture files are
     yours. Everything else is real: macOS stat (modes, link counts, devices, inodes), plutil, find, mv, rm, mktemp.

transform() refuses, and nothing runs, if any fixed system path or the original PATH line survives. The shipped
utility has no test hooks, flags or path overrides; all of this happens to the temporary copy only.
"""
import os
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SOURCE = REPO / "packaging" / "maintenance" / "local.vpnguardian.maintenance"
LABEL = "local.vpnguardian.helper"
PKGID = "local.vpnguardian.pkg"
SETTING = "TS_BIND_TO_INTERFACE_BY_ROUTE=true"
ENV_DIR = "private/var/root/Library/Containers/io.tailscale.ipn.macsys.network-extension/Data"
HELPER_MARK = "#vpnguardian-helper-fixture"  # the fake codesign reports the helper's identifier only for this content
COMMANDS = ("binding-status", "binding-enable", "binding-revert", "uninstall", "uninstall-revert")

# ---- The fixture transformation (the only difference between the shipped utility and what runs here) ----------
REAL_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
PATH_LINE = "export PATH=" + REAL_PATH
SYSTEM_PATH = re.compile(r"(?<![\w.$/-])/(?:Library|Applications|private)(?![\w-])")
ROOT_OWNER = re.compile(r'(\$\(stat -f %u "[^"]+"\)) == 0(?!\d)')
LEFTOVER = re.compile(r"(?<![\w.$/-])/(?:Library|Applications|private|System|Users|Volumes|var|etc|tmp|opt|cores)(?![\w-])")


def transform(source, sysroot, mockbin, uid):
    """Returns the sandboxed copy, or raises so that no copy that could reach a real path is ever written or run."""
    if source.count(PATH_LINE) != 1:
        raise RuntimeError("refusing: the utility's fixed PATH line was not found exactly once")
    text = SYSTEM_PATH.sub(lambda m: sysroot + m.group(0), source)
    text = text.replace(PATH_LINE, "export PATH=%s:%s" % (mockbin, REAL_PATH))
    text, owners = ROOT_OWNER.subn(lambda m: "%s == %d" % (m.group(1), uid), text)
    if owners == 0 or ROOT_OWNER.search(text):
        raise RuntimeError("refusing: not every root-ownership check was adapted")
    left = LEFTOVER.findall(text.replace(sysroot, "SANDBOX").replace(mockbin, "MOCKBIN"))
    if left or PATH_LINE in text:
        raise RuntimeError("refusing to run: fixed system paths remain: %s" % sorted(set(left)))
    return text


def mock_scripts(log, state):
    L, S = shlex.quote(str(log)), shlex.quote(str(state))
    record = 'echo "${0##*/} $*" >> %s\n' % L
    odd = 'echo "UNEXPECTED ${0##*/} $*" >> %s; exit 64' % L
    job = "system/" + LABEL
    return {
        "id": record + 'if [[ $# -eq 1 && $1 == -u ]]; then echo 0; else exec /usr/bin/id "$@"; fi\n',
        "chown": record + "exit 0\n",  # root ownership cannot be given without root; see ROOT_OWNER
        "sudo": record + 'echo "test-packaging: sudo is never run" >&2\nexit 97\n',
        "launchctl": record + (
            'case "$*" in\n'
            '"print %s") [[ -e %s/loaded ]] ;;\n'
            '"bootout %s") [[ ! -e %s/bootout-fails ]] && rm -f %s/loaded ;;\n'
            '*) %s ;;\nesac\n') % (job, S, job, S, S, odd),
        "pkgutil": record + (
            'case "$*" in\n'
            '"--pkg-info %s") [[ -e %s/receipt ]] && echo "package-id: %s" ;;\n'
            '"--forget %s") [[ -e %s/receipt ]] && rm %s/receipt && echo "Forgot package %s" ;;\n'
            '*) %s ;;\nesac\n') % (PKGID, S, PKGID, PKGID, S, S, PKGID, odd),
        "codesign": record + (
            'if [[ $# -eq 3 && $1 == --display && $2 == --verbose=2 ]]; then\n'
            '  if [[ $(head -n 1 "$3") == "%s" ]]; then echo "Identifier=%s" >&2\n'
            '  else echo "Identifier=com.example.other" >&2; fi\n'
            'else %s; fi\n') % (HELPER_MARK, LABEL, odd),
    }


def exists(path):
    return os.path.lexists(str(path))


class Fixture:
    """A disposable stand-in for "/" plus mocks and the transformed utility, all inside one TemporaryDirectory."""

    def __init__(self):
        if os.geteuid() == 0:
            raise RuntimeError("refusing to run as root")
        self._tmp = tempfile.TemporaryDirectory(prefix="vpng-packaging-test.")
        try:
            self._build()
        except BaseException:
            self._tmp.cleanup()
            raise

    def _build(self):
        self.root = Path(os.path.realpath(self._tmp.name))
        self.sys = self.root / "sys"
        self.mockbin = self.root / "mockbin"
        self.mockstate = self.root / "mockstate"
        self.log = self.root / "mock.log"
        for d in ("Applications", "Library/LaunchDaemons", "Library/PrivilegedHelperTools", "private/var/db", ENV_DIR):
            self.mkdirs(d)
        self.app = self.sys / "Applications" / "VPN Guardian.app"
        self.bin = self.sys / "Library/PrivilegedHelperTools" / LABEL
        self.maint = self.sys / "Library/PrivilegedHelperTools/local.vpnguardian.maintenance"
        self.plist = self.sys / "Library/LaunchDaemons" / (LABEL + ".plist")
        self.state = self.sys / "private/var/db/local.vpnguardian"
        self.uid_file = self.sys / "private/var/db" / (LABEL + ".console-uid")
        self.env_dir = self.sys / ENV_DIR
        self.env = self.env_dir / "tailscaled-env.txt"
        self.mark = self.state / "binding-created"

        self.mockbin.mkdir()
        self.mockstate.mkdir()
        self.log.touch()
        for name, body in mock_scripts(self.log, self.mockstate).items():
            (self.mockbin / name).write_text("#!/bin/bash\n" + body)
            os.chmod(str(self.mockbin / name), 0o755)
        text = transform(SOURCE.read_text(encoding="utf-8"), str(self.sys), str(self.mockbin), os.getuid())
        self.tool = self.root / "tool" / "local.vpnguardian.maintenance"
        self.tool.parent.mkdir()
        self.tool.write_text(text, encoding="utf-8")
        os.chmod(str(self.tool), 0o555)

    def close(self):
        self._tmp.cleanup()

    def mkdirs(self, rel, mode=0o755):
        parts = Path(rel).parts
        for i in range(len(parts) + 1):  # the sandbox "/" itself first
            p = self.sys.joinpath(*parts[:i])
            if not p.exists():
                p.mkdir()
                os.chmod(str(p), mode)
        return p

    def install(self, bundle_id="local.vpnguardian"):
        """What a finished package install leaves: app, helper, loaded job, utility, state folder, receipt."""
        macos = self.mkdirs("Applications/VPN Guardian.app/Contents/MacOS")
        with open(str(self.app / "Contents/Info.plist"), "wb") as fh:
            plistlib.dump({"CFBundleIdentifier": bundle_id, "CFBundleVersion": "10000"}, fh)
        (macos / "VPNGuardian").write_text("fixture executable\n")
        self.bin.write_text(HELPER_MARK + "\n")
        with open(str(self.plist), "wb") as fh:
            plistlib.dump({"Label": LABEL, "ProgramArguments": [str(self.bin), "--owner-uid", "501"],
                           "MachServices": {LABEL: True}}, fh)
        shutil.copyfile(str(self.tool), str(self.maint))
        for path, mode in ((self.bin, 0o555), (self.maint, 0o555), (self.plist, 0o644)):
            os.chmod(str(path), mode)
        self.state.mkdir()
        os.chmod(str(self.state), 0o700)
        self.uid_file.write_text("501\n")
        (self.mockstate / "receipt").touch()
        (self.mockstate / "loaded").touch()

    def run(self, *args):
        script = self.maint if self.maint.is_file() else self.tool  # the installed copy, as `sudo <utility>` would
        return subprocess.run(["/bin/bash", str(script)] + list(args), cwd=str(self.root),
                              env={"PATH": "%s:%s" % (self.mockbin, REAL_PATH), "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=20)

    def calls(self):
        return self.log.read_text().splitlines()

    def snapshot(self):
        """Every path, mode, inode and content under the sandbox and the mock state."""
        items = []
        for base in (self.sys, self.mockstate):
            for top, dirs, files in os.walk(str(base)):
                dirs.sort()
                for name in sorted(dirs + files):
                    p = os.path.join(top, name)
                    st = os.lstat(p)
                    if stat.S_ISLNK(st.st_mode):
                        data = os.readlink(p)
                    elif stat.S_ISREG(st.st_mode):
                        with open(p, "rb") as fh:
                            data = fh.read()
                    else:
                        data = None
                    items.append((p, st.st_mode, st.st_ino, data))
        return items


class Case(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)

    def reply(self, command):
        p = self.f.run(command)
        detail = "%s: exit %d, stdout %r, stderr %r" % (command, p.returncode, p.stdout, p.stderr)
        self.assertEqual(p.returncode, 0, detail)
        self.assertRegex(p.stdout, r"\A[a-z]+\n\Z", detail)
        self.assertEqual([c for c in self.f.calls() if c.startswith(("UNEXPECTED", "sudo"))], [], detail)
        return p.stdout.strip()

    def write_exact(self, path):
        path.write_text(SETTING + "\n")
        return os.lstat(str(path)).st_ino


class TransformGuardTests(unittest.TestCase):
    ARGS = ("/tmp/vpng/sys", "/tmp/vpng/mockbin", 501)

    def test_copy_is_sandboxed(self):
        f = Fixture()
        try:
            text = f.tool.read_text(encoding="utf-8")
            self.assertIn('APP="%s/Applications/VPN Guardian.app"' % f.sys, text)
            self.assertIn("ENV_DIR=%s/private/var/root/Library/Containers/" % f.sys, text)
            self.assertIn("export PATH=%s:%s" % (f.mockbin, REAL_PATH), text)
            self.assertNotIn(PATH_LINE, text)
        finally:
            f.close()

    def test_refuses_a_copy_with_fixed_system_paths_left(self):
        source = SOURCE.read_text(encoding="utf-8")
        for extra in ("rm -f /var/db/x", "ls /System/Library", "cat /Users/x/y", "touch /etc/z"):
            with self.assertRaises(RuntimeError, msg=extra):
                transform(source + "\n" + extra + "\n", *self.ARGS)

    def test_refuses_without_the_fixed_path_line(self):
        with self.assertRaises(RuntimeError):
            transform(SOURCE.read_text(encoding="utf-8").replace(PATH_LINE, "export PATH=/usr/bin"), *self.ARGS)


class BindingTests(Case):
    def test_status_absent_changes_nothing(self):
        before = self.f.snapshot()
        self.assertEqual(self.reply("binding-status"), "absent")
        self.assertEqual(self.f.snapshot(), before)

    def test_unavailable_without_a_root_only_data_folder(self):
        os.chmod(str(self.f.sys / "private/var/root"), 0o775)
        self.assertEqual(self.reply("binding-status"), "unavailable")
        self.assertEqual(self.reply("binding-enable"), "unavailable")
        self.assertFalse(exists(self.f.env))
        os.chmod(str(self.f.sys / "private/var/root"), 0o755)
        shutil.rmtree(str(self.f.env_dir))
        self.assertEqual(self.reply("binding-enable"), "unavailable")
        self.assertFalse(exists(self.f.env))

    def test_enable_creates_once_then_reports_enabled(self):
        self.assertEqual(self.reply("binding-enable"), "changed")
        self.assertEqual(self.f.env.read_text(), SETTING + "\n")
        st = os.lstat(str(self.f.env))
        self.assertEqual(st.st_mode & 0o777, 0o600)
        self.assertEqual(os.lstat(str(self.f.state)).st_mode & 0o777, 0o700)
        self.assertEqual(self.f.mark.read_text(), "%d %d\n" % (st.st_dev, st.st_ino))
        self.assertEqual(self.reply("binding-status"), "enabled")
        mark = self.f.mark.read_text()
        self.assertEqual(self.reply("binding-enable"), "enabled")
        self.assertEqual(self.f.mark.read_text(), mark)
        self.assertEqual(os.lstat(str(self.f.env)).st_ino, st.st_ino)

    def test_revert_removes_only_its_own_unchanged_file(self):
        self.assertEqual(self.reply("binding-enable"), "changed")
        self.assertEqual(self.reply("binding-revert"), "reverted")
        self.assertFalse(exists(self.f.env))
        self.assertFalse(exists(self.f.mark))
        self.assertEqual(self.reply("binding-revert"), "absent")

    def test_preexisting_exact_file_is_reported_never_claimed(self):
        ino = self.write_exact(self.f.env)
        self.assertEqual(self.reply("binding-status"), "enabled")
        self.assertEqual(self.reply("binding-enable"), "enabled")
        self.assertFalse(exists(self.f.mark))
        self.assertEqual(self.reply("binding-revert"), "kept")
        self.assertEqual(self.f.env.read_text(), SETTING + "\n")
        self.assertEqual(os.lstat(str(self.f.env)).st_ino, ino)

    def test_conflicting_content_is_left_alone(self):
        for content in ("TS_BIND_TO_INTERFACE_BY_ROUTE=false\n", "export TS_BIND_TO_INTERFACE_BY_ROUTE=true\n"):
            self.f.env.write_text(content)
            self.assertEqual(self.reply("binding-status"), "conflict", content)
            self.assertEqual(self.reply("binding-enable"), "conflict", content)
            self.assertEqual(self.reply("binding-revert"), "kept", content)
            self.assertEqual(self.f.env.read_text(), content)
            self.assertFalse(exists(self.f.mark))

    def test_file_modified_after_enable_is_kept_and_unclaimed(self):
        same_size = "TS_BIND_TO_INTERFACE_BY_ROUTE=TRUE\n"  # same inode and size, different bytes
        for change in ("append", "in place"):
            self.assertEqual(self.reply("binding-enable"), "changed", change)
            if change == "append":
                with open(str(self.f.env), "a") as fh:
                    fh.write("TS_DEBUG_MTU=1350\n")
                expected = SETTING + "\nTS_DEBUG_MTU=1350\n"
            else:
                with open(str(self.f.env), "r+") as fh:
                    fh.write(same_size)
                expected = same_size
            self.assertEqual(self.reply("binding-revert"), "kept", change)
            self.assertEqual(self.f.env.read_text(), expected)
            self.assertFalse(exists(self.f.mark))
            self.assertEqual(self.reply("binding-revert"), "kept", change)
            self.f.env.unlink()

    def test_file_replaced_after_enable_is_kept(self):
        self.assertEqual(self.reply("binding-enable"), "changed")
        old = os.lstat(str(self.f.env)).st_ino
        replacement = self.f.env_dir / "replacement"
        self.write_exact(replacement)
        os.chmod(str(replacement), 0o600)
        os.replace(str(replacement), str(self.f.env))  # identical bytes, different file
        self.assertNotEqual(os.lstat(str(self.f.env)).st_ino, old)
        self.assertEqual(self.reply("binding-revert"), "kept")
        self.assertEqual(self.f.env.read_text(), SETTING + "\n")
        self.assertFalse(exists(self.f.mark))

    def test_symlinked_file_is_never_followed(self):
        target = self.f.root / "elsewhere.txt"
        self.write_exact(target)
        os.symlink(str(target), str(self.f.env))
        self.assertEqual(self.reply("binding-status"), "conflict")
        self.assertEqual(self.reply("binding-enable"), "conflict")
        self.assertEqual(self.reply("binding-revert"), "kept")
        self.assertTrue(os.path.islink(str(self.f.env)))
        self.assertEqual(target.read_text(), SETTING + "\n")

    def test_symlink_swapped_in_after_enable_is_kept(self):
        self.assertEqual(self.reply("binding-enable"), "changed")
        target = self.f.root / "elsewhere.txt"
        self.write_exact(target)
        self.f.env.unlink()
        os.symlink(str(target), str(self.f.env))
        self.assertEqual(self.reply("binding-revert"), "kept")
        self.assertTrue(os.path.islink(str(self.f.env)))
        self.assertEqual(target.read_text(), SETTING + "\n")
        self.assertFalse(exists(self.f.mark))


class RefusalTests(Case):
    def test_unfinished_upgrade_backup_blocks_every_command(self):
        self.f.install()
        self.write_exact(self.f.env)
        backup = self.f.state / "upgrade"
        backup.mkdir()
        os.chmod(str(backup), 0o700)
        (backup / "helper").write_text("saved copy\n")
        before, seen = self.f.snapshot(), len(self.f.calls())
        for command in COMMANDS:
            self.assertEqual(self.reply(command), "unavailable", command)
        self.assertEqual(self.f.snapshot(), before)
        self.assertEqual([c for c in self.f.calls()[seen:] if not c.startswith("id ")], [])

    def test_state_folder_that_is_not_root_only_blocks_every_command(self):
        self.f.state.mkdir()
        os.chmod(str(self.f.state), 0o755)
        before = self.f.snapshot()
        for command in COMMANDS:
            self.assertEqual(self.reply(command), "unavailable", command)
        self.assertEqual(self.f.snapshot(), before)

    def test_usage_errors_exit_2_without_a_reply(self):
        for args in ((), ("bogus",), ("binding-status", "extra")):
            p = self.f.run(*args)
            self.assertEqual((p.returncode, p.stdout), (2, ""), args)


class UninstallTests(Case):
    def assert_removed(self):
        f = self.f
        for path in (f.app, f.bin, f.plist, f.maint, f.state, f.uid_file,
                     f.mockstate / "receipt", f.mockstate / "loaded"):
            self.assertFalse(exists(path), path)
        for d in ("Applications", "Library/LaunchDaemons", "Library/PrivilegedHelperTools", "private/var/db", ENV_DIR):
            self.assertTrue((f.sys / d).is_dir(), d)

    def test_uninstall_removes_guardian_files_and_keeps_preexisting_binding(self):
        self.f.install()
        ino = self.write_exact(self.f.env)
        self.assertEqual(self.reply("uninstall"), "removed")
        self.assert_removed()
        self.assertEqual(self.f.env.read_text(), SETTING + "\n")
        self.assertEqual(os.lstat(str(self.f.env)).st_ino, ino)
        self.assertIn("launchctl bootout system/" + LABEL, self.f.calls())
        self.assertIn("pkgutil --forget " + PKGID, self.f.calls())

    def test_plain_uninstall_keeps_guardian_binding_but_forgets_it(self):
        self.f.install()
        self.assertEqual(self.reply("binding-enable"), "changed")
        self.assertEqual(self.reply("uninstall"), "removed")
        self.assert_removed()  # including the state folder, and with it the ownership record
        self.assertEqual(self.f.env.read_text(), SETTING + "\n")

    def test_uninstall_revert_removes_owned_unchanged_binding(self):
        self.f.install()
        self.assertEqual(self.reply("binding-enable"), "changed")
        self.assertEqual(self.reply("uninstall-revert"), "removed")
        self.assert_removed()
        self.assertFalse(exists(self.f.env))

    def test_uninstall_revert_keeps_preexisting_binding(self):
        self.f.install()
        ino = self.write_exact(self.f.env)
        self.assertEqual(self.reply("uninstall-revert"), "kept")
        self.assert_removed()
        self.assertEqual(os.lstat(str(self.f.env)).st_ino, ino)

    def test_uninstall_revert_stops_if_owned_binding_cannot_be_verified(self):
        self.f.install()
        self.assertEqual(self.reply("binding-enable"), "changed")
        os.chmod(str(self.f.env_dir), 0o775)
        before = self.f.snapshot()
        self.assertEqual(self.reply("uninstall-revert"), "unavailable")
        self.assertEqual(self.f.snapshot(), before)

    def test_foreign_app_gives_partial_and_keeps_utility_for_a_rerun(self):
        self.f.install(bundle_id="com.example.other")
        info = (self.f.app / "Contents/Info.plist").read_bytes()
        self.assertEqual(self.reply("uninstall"), "partial")
        self.assertEqual((self.f.app / "Contents/Info.plist").read_bytes(), info)
        self.assertTrue(self.f.maint.is_file())
        self.assertTrue(self.f.state.is_dir())
        for path in (self.f.bin, self.f.plist, self.f.mockstate / "receipt"):
            self.assertFalse(exists(path), path)
        aside = self.f.root / "Other.app"  # the person moves the other app away, then runs the kept utility again
        os.rename(str(self.f.app), str(aside))
        self.assertEqual(self.reply("uninstall"), "removed")
        self.assert_removed()
        self.assertTrue(aside.is_dir())

    def test_job_that_will_not_unload_keeps_helper_and_job(self):
        self.f.install()
        (self.f.mockstate / "bootout-fails").touch()
        self.assertEqual(self.reply("uninstall"), "partial")
        for path in (self.f.plist, self.f.bin, self.f.maint, self.f.mockstate / "loaded"):
            self.assertTrue(exists(path), path)
        self.assertFalse(exists(self.f.app))


def main():
    if os.geteuid() == 0 or os.getuid() == 0 or "SUDO_UID" in os.environ:
        sys.exit("test-packaging: refusing to run as root or under sudo; run it as your user")
    if sys.platform != "darwin" or not all(os.access(t, os.X_OK) for t in ("/usr/bin/stat", "/usr/bin/plutil", "/bin/bash")):
        sys.exit("test-packaging: needs macOS (BSD stat, plutil, /bin/bash)")
    print("Offline fixture tests: a transformed, sandboxed copy of the maintenance utility with mocked system tools.\n"
          "This is NOT a privileged installer or uninstaller integration test.\n", file=sys.stderr)
    unittest.main(verbosity=2)


if __name__ == "__main__":
    main()
