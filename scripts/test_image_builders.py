"""Exercise image contracts without Docker, root, mounts or large files."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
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

    def test_failed_stream_check_leaves_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / 'new output'
            tools = root / 'bin'
            tools.mkdir()
            # Reach the final validation without Docker, root or disk images.
            stubs = {
                'uname': 'if [ "$1" = -s ]; then echo Linux; else echo x86_64; fi',
                'id': 'echo 0',
                'hostname': 'echo builder',
                'docker': """
case "$1" in
    build)
        while [ "$1" != --iidfile ]; do shift; done
        echo image > "$2" ;;
    create) echo container ;;
    export) : > "$3" ;;
    rm) exit 0 ;;
    *) exit 1 ;;
esac""",
                'tar': 'mkdir -p "$5/opt/toolchains"; : > "$5/packages.lock"',
                'find': 'exit 0',
                'truncate': ': > "$3"',
                'mkfs.ext4': 'exit 0',
                'e2fsck': 'exit 0',
                'sha256sum': 'echo checksum',
                'zstd': """
if [ "$1" = -t ]; then
    test -f "$2"
    echo "invalid stream" >&2
    exit 23
fi
echo compressed > "$5" """,
            }
            for name, script in stubs.items():
                path = tools / name
                path.write_text('#!/bin/sh\nset -eu\n' + script + '\n')
                path.chmod(0o755)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'])

            def build():
                return subprocess.run([IMAGES / 'build-toolchains-layer.sh', 'amd64', out],
                                      env=env, capture_output=True, text=True)

            for _ in range(2):
                result = build()
                self.assertEqual(result.returncode, 23, result.stderr)
                self.assertIn('invalid stream', result.stderr)
                self.assertFalse(out.exists())
                self.assertEqual(list(root.glob('.stage.*')), [])
            out.mkdir()
            result = build()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Output already exists', result.stderr)
            self.assertEqual(list(out.iterdir()), [])

    def test_native_workflow_and_publication(self):
        workflow = IMAGES.parents[1] / '.github/workflows/node-images.yml'
        try:
            import yaml
        except ImportError:
            plan = json.loads(subprocess.check_output([
                'ruby', '-ryaml', '-rjson', '-e', 'puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))',
                workflow]))
        else:
            plan = yaml.safe_load(workflow.read_text())
        triggers = plan.get('on') or plan.get(True) or plan.get('true')
        self.assertEqual(triggers['workflow_dispatch']['inputs']['publish_tag']['type'], 'string')
        self.assertRegex((IMAGES / 'Dockerfile').read_text(),
                         r'(?m)^ARG UV=ghcr\.io/astral-sh/uv:[0-9.]+@sha256:[a-f0-9]{64}$')
        self.assertTrue({'cmd/sbx-guest-helper/**', 'internal/guest/**',
                         'scripts/images/**', 'scripts/package-node-release.py', 'scripts/test_image_builders.py',
                         'scripts/test_package_node_release.py', '.github/workflows/node-images.yml'}
                        <= set(triggers['pull_request']['paths']))
        jobs = plan['jobs']
        native = jobs['native']
        self.assertEqual(native['runs-on'], '${{ matrix.runner }}')
        self.assertEqual({v['arch']: v['runner'] for v in native['strategy']['matrix']['include']},
                         {'amd64': 'ubuntu-24.04', 'arm64': 'ubuntu-24.04-arm'})
        self.assertEqual(plan['permissions'], {'contents': 'read'})
        self.assertEqual(jobs['finalize']['needs'], 'native')
        self.assertIn('--verify-node-images', str(jobs['finalize']))
        self.assertIn('verify-native.sh', str(native))
        publish = jobs['publish']
        self.assertEqual(publish['needs'], 'finalize')
        self.assertEqual(publish['if'], "github.event_name == 'workflow_dispatch' && inputs.publish_tag != '' && github.ref == 'refs/heads/main'")
        script = publish['steps'][-1]['run']
        for verb in ('create', 'edit'):
            commands = [s for s in script.splitlines() if 'gh release ' + verb in s]
            self.assertEqual(len(commands), 1)
            self.assertIn('--latest=false', commands[0])
        for tag in ('v0.3.10', 'V1', '--latest', 'x; exit 0'):
            result = subprocess.run(['bash', '-c', script.split('git check-ref-format')[0]],
                                    env=dict(os.environ, TAG=tag), capture_output=True)
            self.assertNotEqual(result.returncode, 0, tag)

    def test_boot_and_disk_contract(self):
        modules = (IMAGES / 'vz-modules').read_text().splitlines()
        required = {'virtio_pci', 'virtio_mmio', 'virtio_blk', 'virtio_net', 'virtiofs',
                    'isofs', 'vfat', 'ext4', 'loop', 'virtio_console', 'virtio_rng'}
        self.assertTrue(required <= {line.split()[1] for line in modules})
        self.assertIn('ISO9660_FS isofs', modules)
        kernel = (IMAGES / 'kernel.sh').read_text()
        self.assertIn('vz-modules', kernel)
        self.assertIn('/etc/initramfs-tools/modules', kernel)
        self.assertIn('modprobe -S', kernel)
        verify = (IMAGES / 'verify-native.sh').read_text()
        for expected in ('104857600', 'EFI/BOOT/BOOTAA64.EFI', 'lsinitramfs', 'modinfo', 'vz-modules',
                         'hbx-lima.service', 'hbx-seed-init.service', 'ldd --version', 'cloud-init',
                         '/usr/bin/python3', 'smoke-tools.sh', 'loop,ro,noload,nodev,nosuid'):
            self.assertIn(expected, verify)
        self.assertEqual(verify.count('test "$bytes" -lt "$budget"'), 2)
        self.assertIn('$fc.zst', verify)
        self.assertIn('$kernel.zst', verify)
        fc = (IMAGES / 'build-firecracker-kernel.sh').read_text()
        self.assertIn('unset ARCH', fc.split('make olddefconfig')[0])
        for option in ('EXT4_FS', 'BLK_DEV_LOOP', 'VIRTIO_MMIO', 'VIRTIO_NET', 'VIRTIO_BLK'):
            self.assertIn(option, fc)
            self.assertIn(option, verify)
        self.assertRegex((IMAGES / 'Dockerfile').read_text(), r'bookworm-slim@sha256:[a-f0-9]{64}')
        self.assertIn('20260101T000000Z', (IMAGES / 'build.sh').read_text())

    def test_base_and_cleanup(self):
        base = (IMAGES / 'Dockerfile').read_text().split('FROM debian AS toolchain-pack')[0]
        kernel = (IMAGES / 'kernel.sh').read_text()
        self.assertNotIn('cloud-init', base + kernel)
        self.assertNotIn('python3', base + kernel)
        for package in ('debian:bookworm-slim', 'systemd-sysv', 'openssh-server', 'curl', 'git',
                        'ca-certificates', 'ripgrep', 'jq', 'iproute2', 'iputils-ping', 'procps',
                        'linux-image-cloud-arm64', 'systemd-boot-efi', 'tzdata', 'libc-bin', 'diffutils'):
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
