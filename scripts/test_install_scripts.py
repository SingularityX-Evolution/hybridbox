"""Exercise the public installers against a local release with inert binaries."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import threading
import unittest


DIST = Path(__file__).resolve().parents[1] / "sites/landing/dist"
SH = DIST / "install.sh"
PS = DIST / "install.ps1"
PWSH = shutil.which("pwsh")
TAG = "v0.1.0"
DOWNLOAD = f"/releases/download/{TAG}/"
CLIENT = b'#!/bin/sh\n[ "$1" = version ] || exit 2\necho "hbx mock version"\n'
WINDOWS = "hbx-windows-amd64.exe"
ASSETS = ["hbx-linux-amd64", "hbx-linux-arm64", "hbx-darwin-arm64", WINDOWS]
DIGEST = hashlib.sha256(CLIENT).hexdigest()
SUMS = "".join(f"{DIGEST}  {name}\n" for name in ASSETS)


class ReleaseVersion(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        # Do not discover a parent repository or inherit a caller's Git worktree.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CEILING_DIRECTORIES=str(self.root.parent),
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
            cwd=self.root, env=self.env, text=True,
        ).strip()

    def assert_cli_version(self, expected):
        for script in ("build.sh", "verify.sh"):
            with self.subTest(script=script, expected=expected):
                lines = Path(__file__).with_name(script).read_text().splitlines()
                (assignment,) = [line for line in lines if line.strip().startswith("hbx_version=")]
                version = subprocess.check_output(
                    ["sh", "-ec", assignment + '\necho "$hbx_version"'],
                    cwd=self.root, env=self.env, text=True,
                ).strip()
                self.assertEqual(version, expected)

    def init_image_release(self):
        self.git("init", "-q")
        (self.root / "tracked").touch()
        self.git("add", "tracked")
        self.git("commit", "-qm", "Release")
        self.git("tag", "node-images-debian-slim-20270102")

    def assert_clean_and_dirty_versions(self, version):
        self.assert_cli_version(version)
        (self.root / "tracked").write_text("changed\n")
        try:
            self.assert_cli_version(version + "-dirty")
        finally:
            self.git("restore", "--", "tracked")
        self.assert_cli_version(version)

    def test_cli_version_ignores_image_tag_on_same_commit(self):
        # A checkout by commit can leave both refs as lightweight tags.
        self.init_image_release()
        self.git("tag", "v0.3.11")
        self.assert_clean_and_dirty_versions("v0.3.11")

    def test_annotated_cli_tag_and_image_tag(self):
        self.init_image_release()
        self.git("tag", "-a", "v0.3.11", "-m", "CLI release")
        self.assert_clean_and_dirty_versions("v0.3.11")

    def test_only_image_tag_uses_short_sha(self):
        self.init_image_release()
        self.assert_clean_and_dirty_versions(self.git("rev-parse", "--short", "HEAD"))

    def test_outside_repository_uses_dev(self):
        self.assert_cli_version("dev")


class Release(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.calls.append(self.path)
        if self.path == "/releases/latest" and self.server.redirect:
            self.send_response(302)
            self.send_header("Location", self.server.redirect)
        elif self.path in (f"/releases/tag/{TAG}", "/releases"):
            self.send_response(200)
        else:
            self.send_response(404)
        self.end_headers()

    def do_GET(self):
        self.server.calls.append(self.path)
        if self.path not in [DOWNLOAD + name for name in ASSETS + ["SHA256SUMS"]]:
            self.send_error(404)
            return
        data = self.server.sums.encode() if self.path.endswith("SHA256SUMS") else self.server.client
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Installer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Release)
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.server.shutdown)

    def setUp(self):
        self.server.redirect = f"/releases/tag/{TAG}"
        self.server.calls = []
        self.server.client = CLIENT
        self.server.sums = SUMS
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.directory = self.home / "local bin"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("HBX_")}
        self.env.update(HOME=str(self.home), HBX_INSTALL_DIR=str(self.directory),
                        HBX_RELEASE_BASE_URL=f"http://127.0.0.1:{self.server.server_port}/releases",
                        HBX_NO_MODIFY_PATH="1", NO_PROXY="*", no_proxy="*")

    def invoke(self, *args, ok=True, stdin=None):
        result = subprocess.run(args, env=self.env, capture_output=True, text=True,
                                input=stdin, timeout=20)
        self.assertEqual(result.returncode == 0, ok, result)
        return result.stdout if ok else result.stderr

    def shell(self, *args, **kwargs):
        return self.invoke("/bin/sh", SH, *args, **kwargs)

    def test_syntax_and_help(self):
        self.invoke("/bin/sh", "-n", SH)
        self.assertIn("--tlsv1.2", SH.read_text())
        self.assertIn("--version", self.shell("--help"))
        self.assertFalse(self.server.calls)

    def test_binary_progress_on_stderr(self):
        source = SH.read_text()
        self.assertIn("--connect-timeout 15 --speed-limit 1024 --speed-time 60", source)
        self.assertIn("--retry 3 --retry-delay 2", source)
        self.assertNotIn("--max-time 300", source)
        outputs = []
        for mode in ("", "0", "1"):
            result = subprocess.run(["/bin/sh"], input=source, text=True, capture_output=True,
                                    env=dict(self.env, HBX_PROGRESS=mode), timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Downloading hbx-", result.stderr)
            self.assertIn("Verifying SHA-256 checksum...", result.stderr)
            self.assertEqual("Dload" in result.stderr, mode == "1", result.stderr)
            self.assertNotIn("Downloading", result.stdout)
            self.assertNotIn("Verifying", result.stdout)
            outputs.append(result.stdout)
        self.assertEqual(len(set(outputs)), 1)

    def test_pipe_latest_and_default_dir(self):
        del self.env["HBX_INSTALL_DIR"]
        output = self.invoke("/bin/sh", stdin=SH.read_text())
        binary = self.home / ".local/bin/hbx"
        self.assertEqual(binary.read_bytes(), CLIENT)
        self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
        self.assertIn("hbx mock version", output)
        self.assertIn(f"Installed hbx {TAG} to {binary}", output)
        self.assertIn(f'export PATH="{binary.parent}:$PATH"', output)
        self.assertEqual(self.server.calls[:3], ["/releases/latest", self.server.redirect, DOWNLOAD + "SHA256SUMS"])
        self.assertIn(self.server.calls[3], [DOWNLOAD + asset for asset in ASSETS[:-1]])

    def test_pinned_custom_dir(self):
        self.env["HBX_VERSION"] = "invalid"
        dest = self.home / 'my "$bin"'
        output = self.invoke("/bin/sh", "-s", "--", "--version", TAG, "--dir", dest,
                             stdin=SH.read_text())
        self.assertIn(r'my \"\$bin\"', output)
        self.assertIn("mock version", self.invoke(dest / "hbx", "version"))
        self.assertNotIn("/releases/latest", self.server.calls)
        self.assertFalse(self.directory.exists())

    def test_targets(self):
        self.env.update(PATH=str(self.home) + ":" + self.env["PATH"], HBX_VERSION=TAG)
        uname = self.home / "uname"
        uname.write_text('#!/bin/sh\nif [ "$1" = -s ]; then echo "$OS_NAME"; else echo "$CPU"; fi\n')
        uname.chmod(0o755)
        for system, cpu, expected in [("Linux", "x86_64", 0), ("Linux", "amd64", 0),
                                      ("Linux", "arm64", 1), ("Linux", "aarch64", 1),
                                      ("Darwin", "arm64", 2)]:
            self.env.update(OS_NAME=system, CPU=cpu)
            self.assertNotIn("mock version", self.shell("--no-verify-exec"))
            self.assertEqual(self.server.calls[-1], DOWNLOAD + ASSETS[expected])
        for system, message in [("Darwin", "Go 1.27.2"), ("MINGW64_NT", "install.ps1")]:
            self.env.update(OS_NAME=system, CPU="x86_64")
            self.assertIn(message, self.shell(ok=False))
        self.assertNotIn("/releases/latest", self.server.calls)

    def test_missing_hash_tool_and_fallback(self):
        for tool in ("uname", "curl", "grep", "mkdir", "mktemp", "awk", "chmod", "mv", "rm", "sed"):
            (self.home / tool).symlink_to(shutil.which(tool))
        self.env["PATH"] = str(self.home)
        self.assertIn("Install sha256sum or shasum", self.shell(ok=False))
        self.assertFalse(self.server.calls)
        if shutil.which("shasum"):
            if shutil.which("perl"):
                (self.home / "perl").symlink_to(shutil.which("perl"))
            (self.home / "shasum").symlink_to(shutil.which("shasum"))
            self.assertIn("mock version", self.shell())

    def test_other_shells(self):
        for shell in ("dash", "bash", "ash"):
            if shutil.which(shell):
                with self.subTest(shell=shell):
                    self.assertIn("mock version", self.invoke(shell, SH))

    def test_tampered_and_existing_install(self):
        self.server.client += b"# changed\n"
        self.assertIn("SHA-256 mismatch", self.shell(ok=False))
        self.assertEqual(list(self.directory.iterdir()), [])
        old = self.directory / "hbx"
        old.write_bytes(b"previous")
        self.env["HBX_SKIP_EXEC_CHECK"] = "1"
        self.assertIn("SHA-256 mismatch", self.shell(ok=False))
        self.assertEqual(old.read_bytes(), b"previous")

    def test_exact_checksum(self):
        for sums in (SUMS * 2, SUMS.replace("\n", ".other\n"), SUMS.replace("  ", " "),
                     SUMS.replace(DIGEST, DIGEST[:-1]), SUMS.replace(DIGEST, "z" * 64)):
            self.server.sums = sums
            self.assertIn("SHA256SUMS", self.shell(ok=False))
            self.assertEqual(list(self.directory.iterdir()), [])

    def test_reject_untrusted_input_before_network(self):
        for tag in ["../v0.1.0", "v0.1.0?x", "v01.1.0", "v0.1.0\nabc", "v0.1.0;echo", "V1.0.2"]:
            self.assertIn("Invalid version", self.shell("--version", tag, ok=False))
        for base in ["http://example.test", "http://localhost:80@example.test", "http://127.0.0.1.example", "file:///tmp"]:
            self.env["HBX_RELEASE_BASE_URL"] = base
            self.shell(ok=False)
        self.assertFalse(self.server.calls)
        self.assertFalse(self.directory.exists())

    def test_missing_release(self):
        for self.server.redirect in (None, "/releases"):
            self.assertIn("latest release", self.shell(ok=False))
        self.assertFalse(self.directory.exists())

    def test_windows_contract(self):
        source = PS.read_text(encoding="ascii")
        for token in ("$ErrorActionPreference = 'Stop'", "[Net.SecurityProtocolType]::Tls12",
                      "RuntimeInformation]::OSArchitecture", "$env:PROCESSOR_ARCHITEW6432", "$env:PROCESSOR_ARCHITECTURE",
                      "[int]$previousTls -ne 0", "$previousTls -bor [Net.SecurityProtocolType]::Tls12",
                      "HBX_RELEASE_BASE_URL", "HBX_VERSION", "HBX_INSTALL_DIR", "HBX_NO_MODIFY_PATH",
                      "127\\.0\\.0\\.1|localhost", "https://", "AllowAutoRedirect = $false",
                      '"$base/latest"', '"$base/download/$tag"', WINDOWS, "SHA256SUMS",
                      r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$",
                      r"^[0-9a-fA-F]{64}  hbx-windows-amd64\.exe$", "$entries.Count -ne 1",
                      "$stream.ReadTimeout = 60000", "[byte[]]::new(65536)", "[Diagnostics.Stopwatch]::StartNew()",
                      "$env:HBX_PROGRESS -ne '0'", "ETA $etaStr", "elapsed $(Format-Duration",
                      '-Activity "Downloading $leaf" -Completed', '"$url/$asset" $binary -ShowProgress',
                      "Get-FileHash -Algorithm SHA256", "$hash -ine", "[IO.File]::Replace",
                      "$env:LOCALAPPDATA", "$NoModifyPath", "-ieq $Directory", "& $targetExe version",
                      "GetEnvironmentVariable('Path', 'User')", "finally", "Remove-Item -LiteralPath"):
            self.assertIn(token, source)
        self.assertLess(source.index("$hash -ine"), source.index("[IO.File]::Move"))
        self.assertRegex(source, r"SetEnvironmentVariable\('Path', .*?, 'User'\)")
        self.assertNotRegex(source.lower(), r"runas|requires -runasadministrator|'machine'|setx ")

    def test_windows_path_contract(self):
        source = PS.read_text(encoding="ascii")
        expandable = source.split("if ($expandable) {")[-1].split("} else {", 1)[0]
        write = expandable.index("[Microsoft.Win32.Registry]::SetValue")
        notify = expandable.index("try { [Environment]::SetEnvironmentVariable('HBX_PATH_REFRESH', '1', 'User')")
        cleanup = expandable.index("finally { [Environment]::SetEnvironmentVariable('HBX_PATH_REFRESH', $null, 'User')")
        self.assertLess(write, notify)
        self.assertLess(notify, cleanup)
        guard = "if (!$NoModifyPath -and $env:HBX_NO_MODIFY_PATH -ne '1') {"
        enabled = source.split(guard, 1)[1].split("} else {", 1)[0]
        for update in ("Add-UserPath $dir", "$env:Path = Get-UpdatedPath $env:Path $dir"):
            self.assertIn(update, enabled)
            self.assertEqual(source.count(update), 1)
        self.assertIn("Get-UpdatedPath $current $Directory", source)
        self.assertIn("if ($Current -and !$Current.EndsWith(';'))", source)
        self.assertNotIn("add-type", source.lower())

    @unittest.skipUnless(PWSH, "pwsh unavailable")
    def test_powershell(self):
        self.env["INSTALLER"] = str(PS)
        command = [PWSH, "-NoProfile", "-NonInteractive", "-Command"]
        self.invoke(*command, "[void][scriptblock]::Create([IO.File]::ReadAllText($env:INSTALLER))")
        # Exercise path joining without writing the host user's registry.
        source = PS.read_text()
        helper = source[source.index("function Get-UpdatedPath"):source.index("function Add-UserPath")]
        paths = self.invoke(*command, helper + r"""
            Get-UpdatedPath '' 'C:\bin'
            Get-UpdatedPath 'D:\Other;' 'C:\bin'
            Get-UpdatedPath 'D:\Other' 'C:\bin'
            Get-UpdatedPath 'D:\Other;"c:/BIN/"' 'C:\bin'
        """)
        self.assertEqual(paths.splitlines(), [r"C:\bin", r"D:\Other;C:\bin", r"D:\Other;C:\bin",
                                              r'D:\Other;"c:/BIN/"'])
        if os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64"):
            self.assertIn("Unsupported architecture", self.invoke(*command, "& $env:INSTALLER", ok=False))
            # Exercise the wire protocol on non-x64 hosts using a fixture copy.
            fixture = self.home / "installer.ps1"
            fixture.write_text(PS.read_text().replace(
                "[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()", "'X64'"))
            self.env.update(INSTALLER=str(fixture), OS="Windows_NT")
        self.server.client += b"tampered"
        self.assertIn("SHA-256 mismatch", self.invoke(*command, "Get-Content -Raw $env:INSTALLER | iex", ok=False))
        self.assertEqual(self.server.calls[-1], DOWNLOAD + WINDOWS)
        self.assertEqual(list(self.directory.iterdir()), [])
        self.server.calls.clear()
        self.server.sums = SUMS * 2
        self.assertIn("SHA256SUMS", self.invoke(*command, "& $env:INSTALLER -Version v0.1.0 -NoModifyPath", ok=False))
        self.assertEqual(self.server.calls, [DOWNLOAD + "SHA256SUMS"])
        if os.name == "nt":
            # where.exe version succeeds on our PATH fixture without executing it.
            self.server.client = (Path(os.environ["SystemRoot"]) / "System32/where.exe").read_bytes()
            (self.home / "version.cmd").touch()
            self.env["PATH"] = str(self.home) + ";" + self.env["PATH"]
            setup = ""
        else:
            self.server.client = CLIENT
            # An executable bit is needed only on Unix.
            setup = (r"function Get-FileHash { param($Algorithm,$LiteralPath) "
                     r"chmod +x $LiteralPath; Microsoft.PowerShell.Utility\Get-FileHash "
                     r"-Algorithm $Algorithm -LiteralPath $LiteralPath }; ")
        self.server.sums = SUMS.replace(DIGEST, hashlib.sha256(self.server.client).hexdigest())
        for invocation in ("Get-Content -Raw $env:INSTALLER | iex", "& $env:INSTALLER -Version v0.1.0 -NoModifyPath"):
            if "-NoModifyPath" in invocation:
                self.env.pop("HBX_NO_MODIFY_PATH")
            script = (setup + "$before = $env:Path; " + invocation +
                      "; if ($env:Path -cne $before) { throw 'Changed session PATH' }")
            output = self.invoke(*command, script)
            self.assertIn("Installed hbx", output)
            self.assertIn("PATH unchanged", output)
            self.assertEqual((self.directory / "hbx.exe").read_bytes(), self.server.client)
