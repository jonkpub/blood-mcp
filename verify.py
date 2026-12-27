import asyncio,sys,os,json,subprocess,tempfile,time,socket,concurrent.futures
from pathlib import Path
import httpx,jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization as ser
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from workspace import Workspace,Rejected,sha,HERE

async def invoke(s,tool,fail=False,**kw):
    r=await s.call_tool(tool,kw)
    assert bool(r.isError)==fail,(tool,str(r.content)[:150])
    return r.structuredContent
def edit(p,text):return dict(action='create',path=p,text=text)
async def test(root):
    def cmd(mode):return [sys.executable,'-B',str(HERE/'server.py'),mode,str(root)]
    main=subprocess.check_output(cmd('init'),text=True).strip()
    path='experiments/review.blood'
    async with stdio_client(StdioServerParameters(command=sys.executable,args=cmd('stdio')[1:]+['--allow-write'],env={'PYTHONPATH':os.getenv('PYTHONPATH','')})) as streams, ClientSession(*streams) as s:
        await s.initialize()
        assert len((await s.list_tools()).tools)==11
        a=(await invoke(s,'projects'))['artifacts'][0]
        assert (await invoke(s,'read_artifact',artifact=a['artifact'],offset=0,limit=30))['text']
        await invoke(s,'propose',artifact=a['artifact'],base_sha256=a['sha256'],suggestion='review')
        start=await invoke(s,'workspace_list')
        assert main==start['revision'] and len(start['files'])==2
        marker=root/'must-not-exist'
        out=await invoke(s,'workspace_apply',revision=main,changes=[edit(path,'test'),edit('research/check.py','open('+repr(str(marker))+',"w")')])
        rev=out['revision']
        await invoke(s,'workspace_apply',True,revision=main,changes=[edit('research/invalid.py','x')])
        assert (await invoke(s,'workspace_search',query='test'))['hits']
        assert (await invoke(s,'workspace_read',path=path))['text']=='test'
        assert not marker.exists()
        print('PASS stdio initialization, 11 tools (8 preserved), v1 read and proposal, create, search, read, stale revision')
    w=Workspace(root)
    def apply(*changes):
        return w.run('local','workspace_apply',revision=rev,changes=list(changes))
    first=edit('experiments/tmp.md','unpublished')
    for op in [edit(x,'x') for x in ['/etc/passwd','experiments/../x.py','research/.git/config','components/link.symlink',
           'research/evil\\x.py','research/%2e%2e/x.py','baseline/info.txt','research/weights/a.py','experiments/REVIEW.blood',
           'experiments/review.blood/x.py','research/.env','research/labels.json','research/é.js']]+[
           edit('experiments/new.txt','\0'),edit('experiments/new.md','x'*65537),
           dict(action='delete',path=path,sha256='0'*64),
           dict(action='rename',path=path,destination='baseline/test.md',sha256=sha(b'test'))]:
        try: apply(first,op)
        except Rejected:pass
        else:raise AssertionError('accepted invalid op')
        assert w.history()[0]==rev
    def race(i):
        try:return Workspace(root).run('local','workspace_apply',revision=rev,changes=[edit('experiments/race.txt',str(i))])
        except Rejected:return None
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        assert sum(bool(x) for x in pool.map(race,[1,2]))==1
    print('PASS 17 atomic rollbacks, CAS race between independent handles, restart and no execution')
    cfg=dict(resource='https://project.example.invalid/mcp',issuer='https://issuer.example.invalid/',client_id='test-client',subject='test-user',clients=[dict(label='ClientA',client_id='test-client',subject='test-user',scopes=['blood.read','blood.write'])])
    (root/'oauth.json').write_text(json.dumps(cfg))
    key=rsa.generate_private_key(65537,2048)
    (root/'public.pem').write_bytes(key.public_key().public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
    now=int(time.time())
    def signed(**kwargs):
        claims=dict(iss=cfg['issuer'],aud=cfg['resource'],client_id=cfg['client_id'],sub=cfg['subject'],jti='sample',iat=now,exp=now+300,scope='blood.read blood.write')
        claims.update(kwargs)
        return 'Bearer '+jwt.encode(claims,key,algorithm='RS256',headers={'typ':'at+jwt'})
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    url='http://127.0.0.1:'+str(port)
    proc=subprocess.Popen(cmd('http')+['--port',str(port)])
    try:
        async with httpx.AsyncClient(headers={'Host':'project.example.invalid'},trust_env=False,timeout=10) as h:
            for i in range(160):
                try:r=await h.post(url+'/mcp');break
                except httpx.ConnectError:
                    assert proc.poll() is None
                    await asyncio.sleep(.1)
            meta='/.well-known/oauth-protected-resource/mcp'
            assert r.status_code==401 and meta in r.headers['www-authenticate']
            metadata=(await h.get(url+meta)).json()
            assert metadata['resource']==cfg['resource'] and metadata['authorization_servers']==[cfg['issuer']]
            for token in ['Bearer malformed',signed(sub='x'),signed(client_id='x'),signed(scope='blood.write'),signed(aud='x'),signed(iss='x'),signed(exp=now-1),signed(exp=now+9999)]:
                assert (await h.post(url+'/mcp',headers={'Authorization':token})).status_code==401
            h.headers['Authorization']=signed()
            assert (await h.post(url+'/mcp',headers={'Origin':'https://wrong.invalid'},json={})).status_code==403
            assert (await h.post(url+'/mcp',headers={'Host':'wrong.invalid'},json={})).status_code==421
            print('PASS loopback discovery, challenge, malformed, identity, client, scope, audience, issuer, expiry, lifetime, origin and host checks')
            async with streamable_http_client(url+'/mcp',http_client=h,terminate_on_close=False) as (rstream,wstream,_), ClientSession(rstream,wstream) as s:
                await s.initialize()
                assert len((await s.list_tools()).tools)==11
                tip=(await invoke(s,'workspace_list'))['latest']
                assert (await invoke(s,'workspace_read',path=path))['text']=='test'
                for action,kw in [('write',dict(text='changed ✓')),('rename',dict(destination='research/next.blood')),('delete',{})]:
                    p=path if action!='delete' else 'research/next.blood'
                    hsh=(await invoke(s,'workspace_read',path=p))['sha256']
                    tip=(await invoke(s,'workspace_apply',revision=tip,changes=[dict(path=p,action=action,sha256=hsh,**kw)]))['revision']
                assert (await invoke(s,'workspace_history'))['total']==6
                assert (await invoke(s,'workspace_read',path=path,revision=rev))['text']=='test'
                assert (await invoke(s,'workspace_list',revision=main))['files']==start['files']
                await invoke(s,'workspace_read',True,path=path)
            (root/'revoked.txt').write_text(sha(b'sample'))
            assert (await h.post(url+'/mcp')).status_code==401
            print('PASS authenticated SDK HTTP edit, rename, delete, history, baseline integrity, token revocation')
    finally:proc.terminate();proc.wait(timeout=10)
    log=(root/'audit.jsonl').read_text()
    assert all('status' in json.loads(x) for x in log.splitlines()) and not any(x in log for x in ['changed','Bearer','test-user','unpublished'])
    assert not marker.exists()
    (root/'review.git'/'rogue').symlink_to(root/'audit.jsonl')
    try: Workspace(root)
    except Rejected:pass
    else:raise AssertionError('symlink accepted')
    print('PASS private redacted audit and repository symlink rejection')
if __name__=='__main__':
    if not __debug__:raise RuntimeError('run without optimization')
    with tempfile.TemporaryDirectory() as t:asyncio.run(test(Path(t)/'state'))
