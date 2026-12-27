"""All client paths are virtual. No checkout, staging area, shell or user-specified ref."""
import threading
import fcntl, hashlib, json, os, re, stat, subprocess, time
from pathlib import Path
from upstream import bridge

HERE=Path(__file__).resolve().parent
PIN='e4dd3eb43bd408635a628198eafbb481d6e77c8897bc67b41d44bb2ddc730883'
REF='refs/heads/review'
def sha(data): return hashlib.sha256(data).hexdigest()
class Rejected(Exception): pass
def require(ok,msg='invalid request'):
    if not ok: raise Rejected(msg)
def path_ok(path,edit=False):
    parts=path.split('/')
    require(2<=len(parts)<=10 and len(path)<=220)
    require(parts[0] in ('research','experiments','components') or (not edit and parts[0]=='baseline'),'protected or unknown root')
    for x in parts:
        require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,79}',x) and not x.endswith('.') and '..' not in x)
        require(x.lower() not in {'node_modules','data','weights','models','compiler','private','credentials','secrets','labels.json','private.json'})
    require(parts[-1].endswith(('.blood','.js','.mjs','.ts','.py','.css','.html','.md','.json','.txt','.in','.sh','.toml','-LICENSE')))
def validate(files):
    require(len(files)<=256 and sum(map(len,files.values()))<=2**21,'size limit')
    seen={}
    for path,data in files.items():
        path_ok(path)
        require(len(data)<=65536 and b'\0' not in data)
        data.decode('utf8')
        pieces=path.split('/')
        for i in range(1,len(pieces)+1):
            prefix='/'.join(pieces[:i])
            entry=(prefix,i==len(pieces))
            require(seen.setdefault(prefix.lower(),entry)==entry,'path collision')
def seed():
    manifest=(HERE/'seed.sha256').read_bytes()
    require(sha(manifest)==PIN)
    out={}
    for line in manifest.decode().splitlines():
        h,p=line.split('  ./')
        path_ok(p)
        f=HERE/'seed'/p
        require(f.resolve()==f and f.is_file() and f.stat().st_nlink==1)
        data=f.read_bytes()
        require(sha(data)==h)
        out[p]=data
    validate(out)
    return out

class Workspace:
    def __init__(self,state,init=False):
        self.lock=threading.Lock()
        self.root=Path(state).absolute()
        require(self.root.resolve()==self.root)
        if init:self.root.mkdir(mode=0o700)
        st=self.root.stat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077)
        self.repo=self.root/'review.git'
        self.fd=os.open(self.root,os.O_DIRECTORY|os.O_NOFOLLOW)
        self.items=bridge.catalog(os.open(HERE/'upstream',os.O_DIRECTORY|os.O_NOFOLLOW))
        self.pending=bridge.queue(self.fd)
        self.log=os.open('audit.jsonl',os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600,dir_fd=self.fd)
        s=os.fstat(self.log)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and not s.st_mode&0o077)
        initial=seed()
        if init:
            self.git('init','--bare','--template=','--initial-branch=main')
            oid=self.commit(initial,None,'reviewed seed '+PIN)
            for ref in ['refs/heads/main',REF]: self.git('update-ref',ref,oid,'0'*40)
        require(self.repo.is_dir() and not self.repo.is_symlink())
        for base,dirs,files in os.walk(self.repo):
            for x in dirs+files:require(not (Path(base)/x).is_symlink())
        self.main=self.git('rev-parse','refs/heads/main').strip().decode()
        require(self.snapshot(self.main)==initial)
        self.history()
    def git(self,*args,data=b''):
        env=dict(PATH='/usr/bin:/bin',HOME='/nonexistent',GIT_CONFIG_GLOBAL='/dev/null',GIT_CONFIG_NOSYSTEM='1',
                 GIT_AUTHOR_NAME='ClientA Review',GIT_COMMITTER_NAME='ClientA Review',
                 GIT_AUTHOR_EMAIL='review@localhost',GIT_COMMITTER_EMAIL='review@localhost')
        return subprocess.run(['/usr/bin/git','--no-replace-objects','-c','core.hooksPath=/dev/null',
            '-c','gc.auto=0','--git-dir='+str(self.repo),*args],env=env,input=data,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,timeout=8,check=True).stdout
    def history(self):
        ids=self.git('rev-list','--first-parent',REF).decode().splitlines()
        require(ids[-1]==self.main and all(re.fullmatch('[0-9a-f]{40}',x) for x in ids))
        return ids
    def snapshot(self,oid):
        rows=self.git('ls-tree','-rz',oid).split(b'\0')[:-1]
        names=[]; ids=[]
        for row in rows:
            desc,p=row.split(b'\t',1)
            mode,kind,h=desc.split()
            require(mode==b'100644' and kind==b'blob')
            names.append(p.decode());ids.append(h)
        data=self.git('cat-file','--batch',data=b''.join(x+b'\n' for x in ids))
        out={}; pos=0
        for name,h in zip(names,ids):
            end=data.index(b'\n',pos)
            obj,kind,size=data[pos:end].split()
            require(obj==h and kind==b'blob')
            pos=end+1
            out[name]=data[pos:pos+int(size)]
            pos+=int(size)+1
        validate(out)
        return out
    def commit(self,files,parent,message):
        tree={}
        hashed={}
        for name,b in files.items():
            parts=name.split('/')
            node=tree
            for d in parts[:-1]:node=node.setdefault(d,{})
            if b not in hashed:hashed[b]=self.git('hash-object','-w','--stdin',data=b).strip()
            node[parts[-1]]=hashed[b]
        def make(t):
            buf=b''
            for name,v in t.items():
                rec=b'040000 tree '+make(v) if isinstance(v,dict) else b'100644 blob '+v
                buf+=rec+b'\t'+name.encode()+b'\0'
            return self.git('mktree','-z',data=buf).strip()
        return self.git('commit-tree',make(tree).decode(),*(['-p',parent] if parent else []),data=message.encode()).decode().strip()
    def audit(self,**row):
        raw=bridge.encode(dict(at=time.time_ns(),**row))+b'\n'
        require(os.write(self.log,raw)==len(raw));os.fsync(self.log)
    def run(self,actor,name,**args):
        with self.lock:return self._run(actor,name,**args)
    def _run(self,actor,name,**args):
        fcntl.flock(self.fd,fcntl.LOCK_EX)
        try:
            event=dict(actor=sha(actor.encode()),tool=name,request=sha(bridge.encode(args)))
            self.audit(**event,status='intent')
            try: result=self.dispatch(name,**args)
            except Exception as exc:
                self.audit(**event,status='rejected_or_uncertain')
                if isinstance(exc,Rejected): raise
                raise Rejected('invalid or unavailable, refresh history') from None
            self.audit(**event,status='ok',revision=result.get('revision'))
            return result
        finally:fcntl.flock(self.fd,fcntl.LOCK_UN)
    def dispatch(self,name,**a):
        if name in ('projects','read_artifact','propose'):return bridge.call(name,a,self.items,self.pending)
        ids=self.history()
        rev=a.get('revision') or ids[0]
        require(rev in ids,'unknown revision')
        info=dict(revision=rev,main=self.main,latest=ids[0])
        off=a.get('offset',0)
        require(off>=0)
        if name=='workspace_history':
            return dict(info,revisions=ids[off:off+50],total=len(ids))
        files=self.snapshot(rev)
        if name=='workspace_list':
            return dict(info,files=[dict(path=p,bytes=len(b),sha256=sha(b),editable=not p.startswith('baseline/')) for p,b in files.items()])
        if name=='workspace_read':
            b=files[a['path']];text=b.decode();require(off<=len(text))
            return dict(info,sha256=sha(b),text=text[off:off+12000],next_offset=off+12000 if off+12000<len(text) else None)
        if name=='workspace_search':
            q=a['query'];require(0<len(q)<=100 and '\n' not in q)
            hits=[]
            for p,b in files.items():
                for n,line in enumerate(b.decode().splitlines(),1):
                    i=line.find(q)
                    if i>=0:hits.append(dict(path=p,line=n,excerpt=line[max(0,i-60):i+140]))
                    if len(hits)==50:return dict(info,hits=hits,capped=True)
            return dict(info,hits=hits,capped=False)
        require(name=='workspace_apply' and a['revision']==ids[0],'revision conflict')
        ops=a['changes']
        require(1<=len(ops)<=24 and len(ids)<1001 and len(bridge.encode(ops))<=262144)
        touched=set()
        for op in ops:
            k=op['action'];p=op['path']
            path_ok(p,True)
            require(p not in touched); touched.add(p)
            fields={'action','path'}
            if k=='create':require(p not in files,'already exists')
            else:
                fields.add('sha256')
                require(p in files and sha(files[p])==op['sha256'],'file conflict')
            if k in ('create','write'):
                fields.add('text');files[p]=op['text'].encode()
            elif k=='delete':del files[p]
            elif k=='rename':
                fields.add('destination');dest=op['destination'];path_ok(dest,True)
                require(dest not in files and dest not in touched)
                touched.add(dest); files[dest]=files.pop(p)
            else:raise Rejected('unknown action')
            require(set(op)==fields)
        validate(files)
        new=self.commit(files,rev,'review batch '+sha(bridge.encode(ops)))
        self.git('update-ref','--create-reflog',REF,new,rev)
        return dict(revision=new,parent=rev,status='unmerged',changed=sorted(touched))
