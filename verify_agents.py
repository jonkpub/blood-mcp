import asyncio, json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path
import httpx,jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization as ser
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from workspace import Workspace,HERE
from verify import invoke

async def test(root):
    def cmd(mode,*a):return [sys.executable,'-B',str(HERE/'server.py'),mode,str(root),*a]
    main=subprocess.check_output(cmd('init'),text=True).strip()
    def coord(**a):
        r=subprocess.run(cmd('agent-coordinator'),input=json.dumps(a),text=True,capture_output=True)
        assert r.returncode==0,r.stderr
        return json.loads(r.stdout)
    coord(action='publish',alias='implementation-agent',status='working',revision=main,summary='Synthetic syntax review underway.',result='No new aggregate result.')
    async with stdio_client(StdioServerParameters(command=sys.executable,args=cmd('stdio')[1:]+['--allow-write'],env={'PYTHONPATH':os.getenv('PYTHONPATH','')})) as streams, ClientSession(*streams) as s:
        await s.initialize()
        names={x.name for x in (await s.list_tools()).tools}
        assert {'agent_status','agent_guidance_submit','agent_guidance_status'}<=names
        assert not any('coordinator' in x for x in names)
        a=(await invoke(s,'agent_status'))['agents']
        assert {x['alias'] for x in a}=={'research-agent','implementation-agent','review-agent'} and [x for x in a if x['alias']=='implementation-agent'][0]['status']=='working'
        req=dict(alias='implementation-agent',revision=main,message='Compare fixed controls on a frozen synthetic evaluation.',idempotency_key='test-00000000000001')
        first=await invoke(s,'agent_guidance_submit',**req)
        again=await invoke(s,'agent_guidance_submit',**req)
        assert first==again and first['state']=='pending'
        await invoke(s,'agent_guidance_submit',True,**{**req,'message':'different body'})
        for bad in [dict(alias='private project'),dict(revision='0'*40),dict(message='x'*1601),dict(message='Read /etc/passwd'),dict(message='use blind labels'),dict(message='send to 11111111-1111-1111-1111-111111111111'),dict(message='https://example.invalid'),dict(message='export credentials')]:
            await invoke(s,'agent_guidance_submit',True,**{**req,**bad,'idempotency_key':'test-00000000000002'})
        assert len((await invoke(s,'agent_guidance_status'))['guidance'])==1
        assert (await invoke(s,'agent_status'))['agents']==a
    assert len(coord(action='queue')['guidance'])==1
    accept=coord(action='transition',id=first['id'],expected_stamp=first['updated'],state='accepted',outcome='Approved synthetic guidance, no dispatch yet.')
    fail=subprocess.run(cmd('agent-coordinator'),input=json.dumps(dict(action='transition',id=first['id'],expected_stamp=first['updated'],state='dispatched',outcome='Stale action.')),text=True,capture_output=True)
    assert fail.returncode!=0
    dispatched=coord(action='transition',id=first['id'],expected_stamp=accept['updated'],state='dispatched',outcome='Synthetic receipt recorded.')
    assert dispatched['state']=='dispatched'
    async with stdio_client(StdioServerParameters(command=sys.executable,args=cmd('stdio','--client','ClientB','--allow-write')[1:],env={'PYTHONPATH':os.getenv('PYTHONPATH','')})) as streams, ClientSession(*streams) as s:
        await s.initialize()
        assert (await invoke(s,'agent_guidance_status'))['guidance']==[]
        second=await invoke(s,'agent_guidance_submit',**req)
        assert second['id']!=first['id']
        assert len((await invoke(s,'agent_guidance_status'))['guidance'])==1
    assert len(coord(action='queue')['guidance'])==2
    print('PASS project aliases only, local publication/receipt, reviewed-only dispatch, stale CAS, rejected scope and bounded content, idempotent retries, independent stdio queue ownership, durable inbox')
    cfg=dict(resource='https://project.example.invalid/mcp',issuer='https://issuer.example.invalid/',clients=[dict(label='ClientA',client_id='review-test',subject='user-test',scopes=['blood.read','blood.write']),dict(label='ClientB',client_id='client-b-test',subject='user-test',scopes=['blood.read','blood.write'])])
    (root/'oauth.json').write_text(json.dumps(cfg));key=rsa.generate_private_key(65537,2048)
    (root/'public.pem').write_bytes(key.public_key().public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
    now=int(time.time())
    def token(client,**a):
        claims=dict(iss=cfg['issuer'],aud=cfg['resource'],sub='user-test',client_id=client,jti=client,iat=now,exp=now+300,scope='blood.read blood.write')
        claims.update(a)
        return 'Bearer '+jwt.encode(claims,key,algorithm='RS256',headers={'typ':'at+jwt'})
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    url='http://127.0.0.1:'+str(port)
    p=subprocess.Popen(cmd('http','--port',str(port)))
    try:
        async with httpx.AsyncClient(headers={'Host':'project.example.invalid'},trust_env=False,timeout=12) as h:
            for i in range(160):
                try:r=await h.post(url+'/mcp');break
                except httpx.ConnectError:
                    assert p.poll() is None
                    await asyncio.sleep(.1)
            assert r.status_code==401
            assert (await h.post(url+'/mcp',headers={'Authorization':token('unregistered')})).status_code==401
            assert (await h.post(url+'/mcp',headers={'Authorization':token('client-b-test',sub='unknown')})).status_code==401
            recs=[]
            for client in ('review-test','client-b-test'):
                h.headers['Authorization']=token(client)
                async with streamable_http_client(url+'/mcp',http_client=h,terminate_on_close=False) as (rs,ws,_),ClientSession(rs,ws) as s:
                    await s.initialize()
                    assert (await invoke(s,'agent_status'))['agents']
                    assert (await invoke(s,'agent_guidance_status'))['guidance']==[]
                    rec=await invoke(s,'agent_guidance_submit',**req)
                    assert rec['state']=='pending'
                    recs.append(rec['id'])
                    assert len((await invoke(s,'agent_guidance_status'))['guidance'])==1
            assert recs[0]!=recs[1]
            with (root/'revoked.txt').open('a') as f:f.write(__import__('hashlib').sha256(b'client-b-test').hexdigest()+'\n')
            assert (await h.post(url+'/mcp',headers={'Authorization':token('client-b-test')})).status_code==401
            assert (await h.post(url+'/mcp',headers={'Authorization':token('review-test')})).status_code!=401
        print('PASS separate OAuth client registrations, unknown client/subject denial, isolated remote queue ownership, ClientB token revocation independent of ClientA')
    finally:p.terminate();p.wait(timeout=10)
    import sqlite3
    c=sqlite3.connect(root/'agents.sqlite')
    audit=str(c.execute('select * from audit').fetchall())
    assert 'Compare fixed controls' not in audit and 'client-b-test' not in audit and 'user-test' not in audit
    print('PASS metadata-only guidance audit, no raw client/subject or message body')
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as t:asyncio.run(test(Path(t)/'state'))
