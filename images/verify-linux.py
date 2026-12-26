#!/usr/bin/env python3
"""Real KVM lifecycle acceptance; production execution requires Linux.
Usage: images/verify-linux.py sandbox.json new-evidence-directory
The sandbox JSON must use an ID beginning sb-smoke- and an installed pinned image.
Only that sandbox is stopped/deleted. Post-delete workspace retention is not
directly verified by this helper-only entrypoint.
"""
import argparse, hashlib, json, pathlib, platform, struct, subprocess, time
p=argparse.ArgumentParser();p.add_argument('sandbox',type=pathlib.Path);p.add_argument('evidence',type=pathlib.Path)
a=p.parse_args()
if platform.system()!='Linux': raise SystemExit('This acceptance requires a real Linux KVM host')
s=json.loads(a.sandbox.read_text());assert s['id'].startswith('sb-smoke-'),'dedicated smoke ID required'
assert s['resources']['vcpu']<=2 and s['resources']['memory_mib']<=2048
helper_path=pathlib.Path(s['environment']['helper_path'])
assert helper_path.is_absolute() and helper_path.is_file() and helper_path.stat().st_size<=64*1024**2
helper_bytes=helper_path.read_bytes()
assert len(helper_bytes)<=64*1024**2 and helper_bytes[:7]==b'\x7fELF\x02\x01\x01','native 64-bit Linux ELF required'
assert struct.unpack_from('<H',helper_bytes,18)[0]=={'arm64':183,'amd64':62}[s['environment']['arch']]
helper_sha=hashlib.sha256(helper_bytes).hexdigest()
assert not a.evidence.exists(),'evidence directory must be new'
a.evidence.mkdir(parents=True); events=[];attempted=False

def call(action,**kw):
    q={'action':action,**kw}
    if action in ('create','start'): q['helper_sha256']=helper_sha
    r=subprocess.run(['sudo','-n','/usr/local/libexec/sbx-host-helper'],input=json.dumps(q),text=True,capture_output=True,timeout=610)
    if r.returncode: raise RuntimeError(f'helper {action}: {r.stderr.strip()}')
    result=json.loads(r.stdout);events.append({'action':action,'time':time.time(),'state':result.get('state'),'error':result.get('error')})
    (a.evidence/'operations.json').write_text(json.dumps(events,indent=2)+'\n')
    if result.get('error'): raise RuntimeError(result['error'])
    return result

def ssh(endpoint,command,input=None):
    host,port=endpoint['address'].rsplit(':',1)
    r=subprocess.run(['ssh','-F','/dev/null','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','ForwardAgent=no','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+endpoint['known_hosts_path'],'-i',endpoint['private_key_path'],'-p',port,endpoint['user']+'@'+host,command],input=input,capture_output=True,timeout=30)
    if r.returncode: raise RuntimeError('guest verification failed: '+r.stderr.decode().strip())
    return r.stdout.decode().strip()

def install_helper(endpoint):
    # The root host helper receives the digest, never opens this agent-owned file.
    command="""set -e; sudo -n sh -c 'set -eu; umask 022; p=$(mktemp -p /usr/local/bin); trap '\\''rm -f "$p"'\\'' EXIT; cat > "$p"; chmod 755 "$p"; mv -f "$p" /usr/local/bin/sbx-guest-helper'; /usr/bin/sha256sum /usr/local/bin/sbx-guest-helper"""
    digest=ssh(endpoint,command,helper_bytes).split()
    assert digest==[helper_sha,'/usr/local/bin/sbx-guest-helper'],'guest helper checksum mismatch'
    state=call('inspect',id=s['id'])['state']
    assert state['ready'] and state['boot_id']
    return state

result={'status':'running','layer':'real-linux-kvm','sandbox_id':s['id']}
primary_error=None
workflow_complete=False
try:
    cap=call('probe')['capability'];assert cap['available'] and cap['network_isolation']
    attempted=True
    call('create',sandbox=s)
    endpoint=call('endpoint',id=s['id'])['endpoint']
    first=install_helper(endpoint)
    ssh(endpoint, "command -v rsync >/dev/null && test -x /usr/sbin/sshd")
    ssh(endpoint,"printf '%s\\n' runtime-smoke-retained > /workspace/runtime-smoke-marker")
    call('stop',id=s['id'],force=False)
    call('start',id=s['id'],sandbox=s)
    second=install_helper(endpoint);assert second['boot_id']!=first['boot_id']
    assert ssh(endpoint,'cat /workspace/runtime-smoke-marker')=='runtime-smoke-retained'
    call('stop',id=s['id'],force=False)
    call('delete',id=s['id'])
    assert call('inspect',id=s['id'])['state']['state']=='deleted'
    result.update({
        'first_boot_id':first['boot_id'],'second_boot_id':second['boot_id'],
        'workspace_persistence':{'status':'passed','evidence':'Guest marker survived normal stop/start'},
        'workspace_retention_after_delete':{
            'status':'not_run',
            'reason':'Host helper API does not expose retained workdisk inspection; deleted compute alone does not prove retention'
        }
    })
    workflow_complete=True
except BaseException as e:
    primary_error=e
    result.update({'error':str(e),'error_type':type(e).__name__})
    raise
finally:
    cleanup_error=None
    result['cleanup']={'status':'not_run','reason':'No compute creation attempted'}
    if attempted:
        try:
            state=call('inspect',id=s['id'])['state']['state']
            forced=False
            if state not in ('stopped','deleted','absent'):
                call('stop',id=s['id'],force=True)
                forced=True
                state=call('inspect',id=s['id'])['state']['state']
            if state not in ('stopped','deleted','absent'):
                raise RuntimeError('cleanup not confirmed stopped: '+state)
            result['cleanup']={'status':'passed','state':state,'forced':forced}
        except Exception as e:
            cleanup_error=e
            result['cleanup']={'status':'failed'}
            result['cleanup_error']=str(e)
            if primary_error is None:
                result.update({'error':str(e),'error_type':type(e).__name__})
    # No success report is published until cleanup has confirmed the final
    # owned state. Keep the original failure active if cleanup also fails.
    result['status']='passed' if workflow_complete and cleanup_error is None else 'failed'
    try:
        temporary=a.evidence/'result.json.tmp'
        temporary.write_text(json.dumps(result,indent=2)+'\n')
        temporary.replace(a.evidence/'result.json')
    except Exception as e:
        if primary_error is not None:
            primary_error.add_note('Could not persist final acceptance report: '+str(e))
        elif cleanup_error is not None:
            cleanup_error.add_note('Could not persist final acceptance report: '+str(e))
            raise cleanup_error
        else:
            raise
    if cleanup_error is not None and primary_error is None:
        raise cleanup_error
