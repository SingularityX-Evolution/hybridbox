package guest

// InstallEgressEnvironment configures the guest loopback proxy.
// No secrets or caller-controlled shell fragments. Preserve unrelated global
// environment entries; write owned files atomically without following symlinks.
// The fixed loopback endpoint remains unusable while the agent is disconnected.
const InstallEgressEnvironment = `import os, pathlib, tempfile
values = {k: 'http://127.0.0.1:3128' for k in ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY')}
values.update({k: 'socks5h://127.0.0.1:3128' for k in ('ALL_PROXY', 'all_proxy')})
values['NODE_USE_ENV_PROXY'] = '1'
values.update({k: 'localhost,127.0.0.1,::1' for k in ('no_proxy', 'NO_PROXY')})
def write(path, text):
    p = pathlib.Path(path)
    if p.is_symlink() or p.parent.is_symlink():
        raise RuntimeError('refusing symlink in proxy configuration')
    fd, name = tempfile.mkstemp(prefix='.sbx-egress-', dir=str(p.parent))
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text); f.flush(); os.fsync(f.fileno())
        os.chmod(name, 0o644)
        os.replace(name, p)
    finally:
        if os.path.exists(name): os.unlink(name)
env = pathlib.Path('/etc/environment')
if env.is_symlink(): raise RuntimeError('environment is a symlink')
lines = env.read_text().splitlines() if env.exists() else []
lines = [v for v in lines if v.split('=',1)[0].strip() not in values]
write(str(env), '\n'.join(lines + [k+'="'+v+'"' for k,v in values.items()])+'\n')
write('/etc/profile.d/sbx-egress.sh', '# Managed by hybridbox\n' + '\n'.join('export '+k+'="'+v+'"' for k,v in values.items())+'\n')
write('/etc/apt/apt.conf.d/90-sbx-egress', 'Acquire::http::Proxy "http://127.0.0.1:3128";\nAcquire::https::Proxy "http://127.0.0.1:3128";\n')
`
