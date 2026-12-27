"""Exercise the actual authenticated Blood MCP backend with synthetic temporary state."""
import asyncio,json,subprocess,sys,os,tempfile,time,pathlib,threading,queue,socket
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization as ser
import jwt,httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

def read_line(proc, seconds=15):
    q=queue.Queue()
    t=threading.Thread(target=lambda:q.put(proc.stdout.readline()),daemon=True);t.start()
    line=q.get(timeout=seconds)
    if not line:raise AssertionError("adapter startup failed")
    return line

async def test(binary,source,root):
    state=root/'state'
    env=os.environ.copy(); env['BLOOD_MCP_HOME']=str(source)
    main=subprocess.check_output([str(source/'blood-mcp'),'init',str(state)],text=True,env=env).strip()
    cfg=dict(resource='https://project.example.invalid/mcp',issuer='https://issuer.example.invalid/',clients=[dict(label='ClientA',client_id='client-a-test',subject='user-test',role='member'),dict(label='ClientB',client_id='client-b-test',subject='user-test',role='viewer')])
    (state/'oauth.json').write_text(json.dumps(cfg))
    key=rsa.generate_private_key(65537,2048)
    (state/'public.pem').write_bytes(key.public_key().public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
    now=int(time.time())
    def signed(scope='blood.read blood.write',aud=cfg['resource']):
        claims=dict(iss=cfg['issuer'],aud=aud,client_id='client-a-test',sub='user-test',jti='synthetic-jti',iat=now,exp=now+300,scope=scope)
        return jwt.encode(claims,key,algorithm='RS256',headers={'typ':'at+jwt'})
    def write_token(name,value):
        p=root/name;p.write_text(value);p.chmod(0o600);return p
    good=write_token('good.token',signed());bad=write_token('wrong.token',signed(aud='https://wrong.example.invalid/mcp'))
    server_key=root/'server.key';peer_key=root/'peer.key';rogue_key=root/'rogue.key'
    def keygen(p):return subprocess.check_output([str(binary),'keygen',str(p)],text=True).strip()
    server_id=keygen(server_key);peer_id=keygen(peer_key);keygen(rogue_key)
    allow=root/'allowed.txt';allow.write_text(peer_id+'\n');allow.chmod(0o600);addrfile=root/'server.json'
    with socket.socket() as sk:
        sk.bind(('127.0.0.1',8716)) # Stop if port already occupied; never touch existing service.
    backend=subprocess.Popen([str(source/'blood-mcp'),'http',str(state),'--port','8716'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
    relay=None
    try:
        for i in range(100):
            try:
                r=httpx.post('http://127.0.0.1:8716/mcp',headers={'Host':'project.example.invalid'},trust_env=False,timeout=.2)
                assert r.status_code==401
                break
            except httpx.TransportError:
                assert backend.poll() is None
                await asyncio.sleep(.1)
        else:raise AssertionError("backend did not start")
        relay=subprocess.Popen([str(binary),'serve',str(server_key),str(allow),'project.example.invalid','local'],stdout=subprocess.PIPE,stderr=None,text=True)
        address=json.loads(read_line(relay));addrfile.write_text(json.dumps(address));addrfile.chmod(0o600)
        # Avoid printing endpoint address; verify actual client-authored files and responses only.
        async def attempt(peer,token):
            proc=await asyncio.create_subprocess_exec(str(binary),'stdio',str(peer),str(addrfile),server_id,str(token),'local',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=None)
            try:
                line=json.dumps(dict(jsonrpc='2.0',id=1,method='initialize',params=dict(protocolVersion='2025-06-18',capabilities={},clientInfo=dict(name='test',version='1'))))
                proc.stdin.write((line+'\n').encode());await proc.stdin.drain()
                return json.loads(await asyncio.wait_for(proc.stdout.readline(),30))
            finally:
                proc.stdin.close()
                await asyncio.wait_for(proc.wait(),10)
        mismatched=await asyncio.create_subprocess_exec(str(binary),'stdio',str(peer_key),str(addrfile),peer_id,str(good),'local',stdin=asyncio.subprocess.DEVNULL,stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
        assert await asyncio.wait_for(mismatched.wait(),5)!=0
        rogue=await attempt(rogue_key,good)
        assert 'error' in rogue,'unknown peer admitted'
        wrong=await attempt(peer_key,bad)
        assert 'error' in wrong,'wrong application token admitted'
        wrong_path=await attempt(peer_key,good)
        assert 'result' in wrong_path,'valid handshake failed'
        print('PASS Iroh peer allowlist, independent server public-ID pin, wrong audience denied, successful local handshake')
        # Real official MCP SDK stdio client, through Iroh to stateless Streamable HTTP.
        params=StdioServerParameters(command=str(binary),args=['stdio',str(peer_key),str(addrfile),server_id,str(good),'local'])
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()
            assert len((await session.list_tools()).tools)>=17
            q=await session.call_tool('workspace_list',{})
            assert not q.isError
            body=q.structuredContent
            revision=body['latest']
            changed=await session.call_tool('workspace_apply',{'revision':revision,'changes':[{'action':'create','path':'experiments/iroh-proof.txt','text':'synthetic'}]})
            assert not changed.isError
            old=await session.call_tool('workspace_apply',{'revision':revision,'changes':[{'action':'create','path':'experiments/stale.txt','text':'synthetic'}]})
            assert old.isError
            r=await session.call_tool('workspace_read',{'path':'experiments/iroh-proof.txt'})
            assert r.structuredContent['text']=='synthetic'
            bad_target=await session.call_tool('workspace_read',{'path':'/etc/passwd'})
            assert bad_target.isError
            assert not (await session.call_tool('agent_status',{})).isError
        # Revocation on backend, no new agent endpoint or credentials.
        (state/'revoked.txt').write_text(__import__('hashlib').sha256(b'synthetic-jti').hexdigest())
        assert 'error' in await attempt(peer_key,good)
        print('PASS official MCP SDK initialize, notification, tools/list, read/write, stale CAS, forbidden path, status, disconnect; application revocation')
    finally:
        if relay is not None:relay.terminate();relay.wait(timeout=10)
        backend.terminate();backend.wait(timeout=10)
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as t:
        asyncio.run(test(pathlib.Path(sys.argv[1]).resolve(),pathlib.Path(sys.argv[2]).resolve(),pathlib.Path(t)))
