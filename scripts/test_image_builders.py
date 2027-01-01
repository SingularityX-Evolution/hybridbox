"""Exercise image contracts without Docker, root, mounts or large files."""
from pathlib import Path
import subprocess
import unittest


IMAGES = Path(__file__).with_name('images')


class ImageBuilders(unittest.TestCase):
    def test_syntax_and_native_plans(self):
        for path in [*IMAGES.glob('*.sh'), IMAGES / 'hbx-seed-init']:
            subprocess.run(['sh', '-n', path], check=True)
        for arch in ('arm64', 'amd64'):
            for builder, output, args in (
                ('debian-slim-macvz', 'debian-slim-arm64.img', []),
                ('debian-slim-firecracker', f'rootfs-linux-{arch}.ext4', ['helper']),
                ('toolchains-layer', f'toolchains-linux-{arch}.ext4', []),
            ):
                result = subprocess.run([IMAGES / f'build-{builder}.sh', '--dry-run', arch, 'out', *args],
                                        capture_output=True, text=True)
                if builder.endswith('macvz') and arch == 'amd64':
                    self.assertNotEqual(result.returncode, 0)
                else:
                    self.assertEqual(result.returncode, 0)
                    self.assertIn(output + '.zst', result.stdout)

    def test_base_and_cleanup(self):
        base = (IMAGES / 'Dockerfile').read_text().split('FROM debian AS toolchain-pack')[0]
        kernel = (IMAGES / 'kernel.sh').read_text()
        self.assertNotIn('cloud-init', base + kernel)
        for package in ('debian:bookworm-slim', 'systemd-sysv', 'openssh-server', 'curl', 'git',
                        'ca-certificates', 'ripgrep', 'jq', 'iproute2', 'iputils-ping', 'procps',
                        'linux-image-cloud-arm64', 'systemd-boot-efi'):
            self.assertIn(package, base + kernel)
        cleanup = (IMAGES / 'cleanup.sh').read_text()
        for path in ('/var/lib/apt/lists', '/var/cache', '/usr/share/doc', '/usr/share/man',
                     '/usr/share/info', '/usr/share/locale', '/etc/machine-id', '/etc/ssh/ssh_host_'):
            self.assertIn(path, cleanup)
        builder = (IMAGES / 'build.sh').read_text()
        for step in ('mkfs.ext4', '-d "$root"', 'BOOTAA64.EFI', 'label: gpt', 'zstd -19 -T0', '104857600'):
            self.assertIn(step, builder)

    def test_seed_and_read_only_toolchains(self):
        seed = (IMAGES / 'hbx-seed-init').read_text()
        for step in ('hybridbox-seed', 'authorized_keys', 'cidata', 'virtiofs', 'local-hostname',
                     'blockdev --getro', 'ro,noload,nodev,nosuid', '/opt/toolchains', '/etc/environment'):
            self.assertIn(step, seed)
        self.assertIn('ro,nodev,nosuid', (IMAGES / 'hbx-toolchains.sh').read_text())
        tools = (IMAGES / 'prepare-tools.sh').read_text() + (IMAGES / 'Dockerfile').read_text()
        for package in ('node:22.', 'astral-sh/uv', 'python3', 'golang-go', 'rustc', 'cargo',
                        'build-essential', 'gcc', 'pkg-config', 'libssl-dev'):
            self.assertIn(package, tools)


if __name__ == '__main__':
    unittest.main()
