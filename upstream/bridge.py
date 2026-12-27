"""Generic synthetic artifact compatibility layer; legacy tools retained."""
import os,json,stat,hashlib,fcntl,secrets,re,unicodedata
def check(v):
    if not v:raise ValueError('invalid request')
def digest(b):return hashlib.sha256(b).hexdigest()
def encode(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def fixedfile(root,name,size):
    fd=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=root)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(fd)
        check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=size)
        b=f.read(size+1);check(len(b)==s.st_size);return b
def catalog(root):
    items={'demo.placeholder':'Synthetic placeholder artifact. No real project data.'}
    return {k:dict(project='example',version='1.0.0',artifact=k,sha256=digest(v.encode()),bytes=len(v),text=v) for k,v in items.items()}
def queue(root):
    try:os.mkdir('pending',0o700,dir_fd=root)
    except FileExistsError:pass
    fd=os.open('pending',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
    s=os.fstat(fd);check(s.st_uid==os.getuid() and not s.st_mode&0o077)
    return fd
def submit(fd,data):
    b=encode(data);key=digest(b);name=key+'.json'
    fcntl.flock(fd,fcntl.LOCK_EX)
    try:
        files=os.listdir(fd)
        if name in files:check(fixedfile(fd,name,32768)==b)
        else:
            check(len(files)<128)
            tmp='.new-'+secrets.token_hex(16)
            with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd),'wb') as f:
                f.write(b);f.flush();os.fsync(f.fileno())
            os.link(tmp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
            os.unlink(tmp,dir_fd=fd);os.fsync(fd)
    finally:fcntl.flock(fd,fcntl.LOCK_UN)
    return dict(status='pending_review',receipt=key)
def call(n,a,items,fd):
    if n=='projects':
        check(not a)
        return dict(artifacts=[{k:v for k,v in x.items() if k!='text'} for x in items.values()])
    x=items[a['artifact']]
    if n=='read_artifact':
        check(set(a)=={'artifact','offset','limit'})
        i,l=a['offset'],a['limit'];check(type(i)==type(l)==int and 0<=i<=x['bytes'] and 1<=l<=1024)
        return dict(x,offset=i,text=x['text'][i:i+l],next_offset=i+l if i+l<x['bytes'] else None)
    check(n=='propose' and set(a)=={'artifact','base_sha256','suggestion'})
    s=a['suggestion'];check(a['base_sha256']==x['sha256'] and type(s)==str and 1<=len(s)<=2000 and s.strip())
    check(all(c=='\n' or unicodedata.category(c)[0]!='C' for c in s))
    return submit(fd,dict(a,project=x['project'],version=x['version']))
