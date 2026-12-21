
import codecs, datetime, json, os, stat, sys
roots=('/workspace','/data')
path, action = sys.argv[1:3]
root=next((r for r in roots if path==r or path.startswith(r+'/')),None)
if root is None or '..' in path.split('/') or '\x00' in path:
 print(json.dumps({'error':'path_denied'})); sys.exit(0)
fd=None
try:
 flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
 fd=os.open(root,flags|os.O_DIRECTORY)
 parts=[p for p in path[len(root):].split('/') if p and p!='.']
 for i,part in enumerate(parts):
  nxt=os.open(part,flags|(os.O_DIRECTORY if i<len(parts)-1 or action=='list' else 0),dir_fd=fd)
  os.close(fd); fd=nxt
 info=os.fstat(fd)
 result={'path':root+('/'+'/'.join(parts) if parts else ''),'root':root,'roots':list(roots),'size':info.st_size,'modified':datetime.datetime.fromtimestamp(info.st_mtime,datetime.timezone.utc).isoformat()}
 if action=='list':
  if not stat.S_ISDIR(info.st_mode): raise NotADirectoryError()
  entries=[]; truncated=False; encoded_size=len(json.dumps(result))+100
  with os.scandir(fd) as scan:
   for entry in scan:
    if len(entries)>=200: truncated=True; break
    try:
     s=entry.stat(follow_symlinks=False)
     kind='directory' if stat.S_ISDIR(s.st_mode) else 'file' if stat.S_ISREG(s.st_mode) else 'symlink' if stat.S_ISLNK(s.st_mode) else 'special'
     item={'name':entry.name,'path':result['path']+'/'+entry.name,'type':kind,'size':s.st_size,'modified':datetime.datetime.fromtimestamp(s.st_mtime,datetime.timezone.utc).isoformat()}
     encoded_size+=len(json.dumps(item,ensure_ascii=True))+2
     if encoded_size>48000: truncated=True; break
     entries.append(item)
    except OSError: continue
  entries.sort(key=lambda e:(e['type']!='directory',e['name']))
  result.update(entries=entries,truncated=truncated)
 elif action=='read':
  if not stat.S_ISREG(info.st_mode): raise ValueError()
  raw=os.read(fd,8193); truncated=len(raw)>8192; raw=raw[:8192]
  try: text=codecs.getincrementaldecoder('utf-8')().decode(raw, final=not truncated); binary='\x00' in text
  except UnicodeDecodeError: text=''; binary=True
  result.update(text='' if binary else text,binary=binary,truncated=truncated)
 else: raise ValueError()
 print(json.dumps(result,ensure_ascii=True))
except FileNotFoundError: print(json.dumps({'error':'not_found'}))
except NotADirectoryError: print(json.dumps({'error':'not_directory'}))
except PermissionError: print(json.dumps({'error':'permission_denied'}))
except (OSError,ValueError): print(json.dumps({'error':'unsafe_or_unsupported_path'}))
finally:
 if fd is not None: os.close(fd)
