"""Built UI regression tests. No server, browser profile, SSH client or database required."""
from pathlib import Path
from urllib.parse import urlsplit
import json
import os
import time
from playwright.sync_api import sync_playwright, expect

DIST = Path(__file__).resolve().parent.parent / 'dist'
BASE = 'https://keydeck.invalid'
hosts = [
    dict(id=str(i), name=name, env=env, host=f'192.0.2.{i}', username='ops', port=2222,
         group_name=group, auth_type='password' if i==1 else 'key', has_password=i==1, is_pinned=i==1, note=note)
    for i, (name,env,group,note) in enumerate([
        ('API Gateway','prod','服务集群','应用入口'),
        ('API Worker','staging','服务集群','异步任务'),
        ('PostgreSQL','prod','数据服务','主数据库'),
        ('Redis Cache','dev','数据服务',''),
    ],1)
]
snippet = dict(id='s',name='检查服务',category='只读',command='status {{service}}', risk_level='safe')
requests = []
run = []
failures = []

def serve(route):
    request = route.request
    uri = urlsplit(request.url)
    if uri.netloc != 'keydeck.invalid':
        failures.append('blocked unknown request')
        return route.abort()
    path = uri.path
    if path.startswith('/api/v1/'):
        path = path[8:]
        requests.append(path)
        data = {'auth/me':{'user':{'id':1,'username':'tester'}},'servers':hosts,'keys':[],
                'local-keys':{'keys':[],'directory':'mock'},'snippets':[snippet],
                'files/roots':{'roots':[]},'command-history':[], 'audit-logs':[]}.get(path)
        if path.endswith('/ssh-config') and not uri.query:
            data = {'policy':{'auth_mode':'both','port':2222,'permit_root_login':'no'}}
        if path.endswith('/keys') and not uri.query:
            data = {'authorized_keys':[],'managed_keys':[]}
        if path.endswith('/key-audit'):
            assert request.method == 'POST'
            assert request.post_data_json['expected_target']=='ops@192.0.2.2:2222'
            data = dict(lines=2,limited=False,unmatched=0,keys={'SHA256:'+'A'*43:dict(
                last=int(time.time())-40*86400,count=2,address='192.0.2.87',sources={'192.0.2.87':2})})
        if path.endswith('/keys') and uri.query=='live=1':
            data = dict(authorized_keys=[dict(name='automation',status='active',algorithm='ssh-ed25519',
                fingerprint='SHA256:'+'A'*43,raw_line='mock')],managed_keys=[])
        if path == 'servers/1/host-keys':
            data = dict(host=hosts[0]['host'],port=2222,incomplete=False,records=[
                dict(marker='host', algorithm='ssh-ed25519', fingerprint=sample),
                dict(marker='revoked', algorithm='ssh-rsa', fingerprint='SHA256:'+'Q'*43)])
        if path.endswith('/remote-uploads'):
            data = []
        if path == 'snippets/s/run':
            run.append(request.post_data_json)
            data = {'command':'status nginx','ok':False,'exit_code':17,'duration_ms':23,'output':'mock failure','history_saved':True}
        if data is None:
            failures.append(path)
            return route.fulfill(status=404,json={'error':'offline'})
        return route.fulfill(json=data)
    if path=='/':
        return route.fulfill(path=DIST/'index.html')
    if path.startswith('/assets/') and Path(path).name==path[8:]:
        return route.fulfill(path=DIST/'assets'/Path(path).name)
    return route.abort()

with sync_playwright() as pw:
    browser = pw.chromium.launch(channel=os.getenv('KD_TEST_BROWSER','msedge'),headless=True,
        args=['--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND'])
    context = browser.new_context(service_workers='block', offline=True,viewport={'width':1280,'height':820})
    context.route('**/*', serve)
    context.add_init_script("""
      sessionStorage.setItem('kd_auth_token','fake');
      window.sockets=[];
    window.services=[];
    window.savedBytes=[];
    window.showSaveFilePicker=async()=>({createWritable:async()=>({
      write:async bytes=>savedBytes.push(...new Uint8Array(bytes)),
      close:async()=>window.finished=true,abort:async()=>window.finished=false
    })});
      window.WebSocket=class extends EventTarget {
        static OPEN=1;
        constructor(url,protocols){
          super();this.url=url;this.protocols=protocols;this.readyState=1;
          (url.includes("/services/")?services:sockets).push(this);
          setTimeout(()=>this.onopen?.({}),0);
        }
        sent=[];
        emit(frame){const data=frame instanceof ArrayBuffer?frame:JSON.stringify(frame);this.onmessage?.({data});}
      send(data) {
        if(!this.url.includes("/services/")){this.sent.push(JSON.parse(data));return;}
        if(data instanceof ArrayBuffer){
          this.bytes=(this.bytes||0)+data.byteLength;
          setTimeout(()=>this.emit({type:"progress",bytes:this.bytes}),180);
          return;
        }
        if(data==="stop"||data==="commit"){this.emit({type:"done"});return;}
        if(data==="next"){this.emit(Uint8Array.from([42,0,19,255]).buffer);this.emit({type:"done"});return;}
        const req=JSON.parse(data);
        this.sent.push(req);
        if(req.action==="list"){
          this.emit({type:"directory",path:"/srv/shared",omitted:0,entries:[
            {name:"archives",kind:"dir",size:0},{name:"deploy",kind:"dir",size:0},
            {name:"audit.txt",kind:"file",size:4},{name:"metrics.json",kind:"file",size:8074}]});
          this.emit({type:"done"});
        }else if(this.url.includes("/sftp/")){
          this.bytes=req.checkpoint.offset;
          this.emit({type:"ready",size:req.size,offset:req.checkpoint.offset,stage:req.action==="upload"?"/srv/shared/.keydeck-fixture.part":undefined});
        }
        else this.emit({type:"listening"});
      }
        close(){this.readyState=3;}
      };
    """)
    page=context.new_page()
    page.set_default_timeout(3500)
    page.on('pageerror', lambda exc: failures.append(str(exc)))
    page.goto(BASE)
    def button(text): return page.get_by_role('button',name=text,exact=True)
    def shot(name):
        if os.getenv('KD_TEST_SCREENSHOTS'):
            page.screenshot(path=str(Path(os.environ['KD_TEST_SCREENSHOTS'])/(name+'.png')))
    expect(page.locator('article')).to_have_count(4)
    shot('hosts')
    field=page.get_by_label('搜索主机', exact=True)
    field.fill('API')
    field.press('Enter')
    assert not page.evaluate('sockets.length')
    field.fill('no-match')
    expect(page.get_by_text('未找到匹配的主机')).to_be_visible()
    field.fill('')
    button('新增主机').click()
    shot('form')
    button('取消').click()
    page.get_by_title('列表视图').click()
    page.set_viewport_size({'width':960,'height':640})
    shot('list')
    page.get_by_title('卡片视图').click()
    page.set_viewport_size({'width':1280,'height':820})
    def open_host(name):
        page.locator('article').filter(has_text=name).get_by_text('连接',exact=True).click()
    open_host('API Gateway')
    page.wait_for_function('sockets.length===1')
    sample = 'SHA256:IZTPoekgZ6TjThYuv2hpGjRO0USI4Xd2pM0AMtCSo9Q'
    def ask_trust(n, timeout=90):
        frame = dict(type='host_key', id=f'{n:036x}', timeout=timeout, key=dict(
            host='[192.0.2.1]:2222',algorithm='ED25519',fingerprint=sample,other_keys=False))
        page.evaluate("frame => sockets.at(-1).onmessage({data:JSON.stringify(frame)})",frame)
    def decisions():
        return page.evaluate("sockets.at(-1).sent.filter(m=>m.type.startsWith('host_key_'))")
    page.evaluate("""sockets[0].onmessage({data:new TextEncoder().encode('{"type":"host_key"}\\r\\x1b[2K').buffer})""")
    expect(page.get_by_role('dialog', name='核对主机指纹')).to_have_count(0)
    ask_trust(1)
    trust_button = button('信任并继续')
    expect(trust_button).to_be_disabled()
    shot('trust')
    expected = page.get_by_label('预期主机指纹')
    expected.fill(sample.lower())
    expect(trust_button).to_be_disabled()
    expect(page.get_by_text('指纹不一致', exact=False)).to_be_visible()
    expected.fill(sample)
    expect(trust_button).to_be_enabled()
    assert not decisions()
    trust_button.click()
    assert decisions()==[dict(type='host_key_accept',data=f'{1:036x}')]
    page.get_by_title('左右分屏').click()
    shot('split')
    assert page.evaluate('sockets.length===1 && sockets[0].readyState===1')
    page.get_by_text('API Worker',exact=True).last.click()
    page.wait_for_function('sockets.length===2')
    page.get_by_title('多窗格输入').first.click()
    batch=page.get_by_role('dialog',name='多窗格输入')
    expect(batch.get_by_role('checkbox')).to_have_count(3)
    batch.get_by_role('checkbox').nth(0).check()
    batch.get_by_role('checkbox').nth(1).check()
    batch.get_by_label('同步输入').fill('status\nnext')
    expect(batch.get_by_text('核对目标',exact=False)).to_be_disabled()
    batch.get_by_label('同步输入').fill('status')
    batch.get_by_text('核对目标',exact=False).click()
    expect(batch.get_by_text('确认仅填入',exact=False)).to_be_disabled()
    batch.get_by_role('checkbox').check()
    shot('batch')
    batch.get_by_text('确认仅填入',exact=False).click()
    assert page.evaluate('sockets.every(s=>s.sent.filter(m=>m.type==="input"&&m.data==="status").length===1)')
    page.locator('.xterm').first.click()
    page.get_by_role('banner').get_by_text('SFTP').click()
    expect(page.get_by_text('API Gateway',exact=True).last).to_be_visible()
    expect(button('连接并读取远程目录')).to_be_visible()
    shot('files')
    button('Vaults').click()
    open_host('API Gateway')
    page.wait_for_function('sockets.length===3')
    expect(page.get_by_role('banner').get_by_text('#1', exact=True)).to_be_visible()
    expect(page.get_by_role('banner').get_by_text('#2', exact=True)).to_be_visible()
    assert page.evaluate("sockets.every(s=>!s.url.includes('token')&&s.protocols[1]==='kd.fake'&&s.readyState===1)")
    button('Vaults').click()
    button('常用命令').click()
    page.get_by_title('选择服务器运行').click()
    dialog=page.get_by_role('dialog',name='运行命令')
    dialog.get_by_text('API Worker').click()
    dialog.locator('input[type="text"]').fill('nginx')
    dialog.get_by_text('核对并执行').click()
    assert not run
    shot('confirm')
    button('确认执行').click()
    expect(page.get_by_text('mock failure')).to_be_visible()
    assert len(run)==1 and run[0]['confirmed'] and run[0]['expected_target']=='ops@192.0.2.2:2222'
    assert run[0]['variables']=={'service':'nginx'}
    dialog.get_by_title('关闭').click()
    button('Vaults').click()
    page.locator('aside').get_by_title('主机',exact=True).click()
    page.keyboard.press('Control+k')
    picker = page.get_by_role('dialog', name='新建会话')
    picker.locator('input').fill('ssh demo@192.0.2.55:2223')
    picker.get_by_text('临时 SSH 连接').click()
    assert page.evaluate('sockets.length===3')
    button('连接').last.click()
    page.wait_for_function('sockets.length===4')
    assert page.evaluate("""sockets.at(-1).url.includes('/quick-terminal/ws?') &&
        sockets.at(-1).url.includes('host=192.0.2.55') && sockets.at(-1).url.includes('port=2223')""")
    page.get_by_title('关闭标签').last.click()
    button('取消').click()
    assert page.evaluate('sockets.at(-1).readyState===1')
    page.get_by_title('关闭标签').last.click()
    button('断开并关闭').click()
    page.wait_for_function('sockets.at(-1).readyState===3')
    button('Vaults').click()
    for section, name in [('密钥','keys'), ('备份','backup'), ('日志','audit')]:
        button(section).click()
        shot(name)
    page.locator('aside').get_by_title('主机',exact=True).click()
    page.locator('article').first.get_by_title('管理主机').click()
    for action in ('内置终端', '外部终端', '检查 TCP 端口'):
        expect(button(action)).to_have_count(0)
    button('返回主机列表').click()
    expect(page.locator('article')).to_have_count(4)
    page.locator('article').first.get_by_title('管理主机').click()
    assert 'servers/1/host-keys' not in requests
    button('查看本机指纹').click()
    expect(page.get_by_role('region',name='服务器身份').get_by_text(sample,exact=True)).to_be_visible()
    expect(page.get_by_text('已撤销',exact=False).first).to_be_visible()
    assert requests.count('servers/1/host-keys')==1
    assert page.evaluate('sockets.length===4')
    shot('details')
    button('SSH 登录策略').click()
    shot('policy')
    page.get_by_role('banner').get_by_text('SFTP').click()
    button('切换目标主机 API Gateway').click()
    page.get_by_placeholder('按名称、账号、地址或分组筛选').fill('Worker')
    page.get_by_text('API Worker',exact=True).last.click()
    expect(page.get_by_text('ops@192.0.2.2:2222',exact=True).last).to_be_visible()
    button('Pubkeys').click()
    shot('pubkeys')
    page.get_by_text('公钥安全审计',exact=True).click()
    button('读取登录日志').click()
    button('取消').click()
    assert not any(p.endswith('/key-audit') for p in requests)
    button('读取登录日志').click()
    button('确认读取').click()
    expect(page.get_by_text('最近一次可见记录距今至少 30 天',exact=False)).to_be_visible()
    assert requests.count('servers/2/key-audit') == 1
    button('实时扫描服务器').click()
    expect(button('撤销')).to_be_visible()
    page.get_by_label('归属备注').fill('定时备份')
    button('保存备注').click()
    expect(page.get_by_text('已保存到本机',exact=True)).to_be_visible()
    page.get_by_label('筛选审计记录').fill('192.0.2.87')
    page.get_by_text('来源 IP（1）').click()
    expect(page.get_by_text('192.0.2.87 · 2 次')).to_be_visible()
    page.get_by_text('公钥安全审计',exact=True).evaluate("el=>el.scrollIntoView({block:'start'})")
    shot('key-audit')
    button('撤销').click()
    expect(page.get_by_text('归属备注：定时备份',exact=False)).to_be_visible()
    button('取消').click()
    assert not any(p.endswith('/revoke-key') for p in requests)
    page.get_by_text('公钥安全审计',exact=True).click()
    for old, new, note in [('API Worker','API Gateway',''), ('API Gateway','API Worker','定时备份')]:
        page.get_by_role('banner').get_by_text('SFTP').click()
        button('切换目标主机 '+old).click()
        page.get_by_placeholder('按名称、账号、地址或分组筛选').fill(new)
        page.get_by_text(new,exact=True).last.click()
        button('Pubkeys').click()
        button('实时扫描服务器').click()
        page.get_by_text('公钥安全审计',exact=True).click()
        expect(page.get_by_label('归属备注')).to_have_value(note)
        expect(page.get_by_text('尚无审计结果',exact=True)).to_be_visible()
        page.get_by_text('公钥安全审计',exact=True).click()
    assert requests.count('servers/2/key-audit') == 1 and 'servers/1/key-audit' not in requests
    button('手动粘贴公钥').click()
    key = page.get_by_placeholder('ssh-ed25519 AAAAC3')
    key.fill('-----BEGIN FAKE PRIVATE KEY-----')
    expect(key).to_have_value('')
    expect(button('部署公钥…')).to_be_disabled()
    expect(page.get_by_text('已拦截私钥', exact=False)).to_be_visible()
    key.fill('ssh-ed25519 NOT_A_REAL_KEY mock')
    button('部署公钥…').click()
    expect(page.get_by_text('授权登录 API Worker', exact=True)).to_be_visible()
    button('取消').click()
    assert not any(p.endswith('/deploy-key') for p in requests)
    button('Vaults').click()
    open_host('API Gateway')
    page.wait_for_function('sockets.length===5')
    ask_trust(2)
    button('取消连接').click()
    assert decisions()==[dict(type='host_key_reject',data=f'{2:036x}')]
    assert page.evaluate('sockets.at(-1).readyState===3 && sockets[0].readyState===1')
    page.get_by_title('重新连接', exact=True).last.click()
    page.wait_for_function('sockets.length===6')
    ask_trust(3,1)
    page.wait_for_function('sockets.at(-1).readyState===3')
    assert decisions()==[dict(type='host_key_reject',data=f'{3:036x}')]
    page.get_by_title('重新连接', exact=True).last.click()
    page.wait_for_function('sockets.length===7')
    page.evaluate("""sockets.at(-1).onmessage({data:JSON.stringify({type:'ssh_diagnostic',
        message:'服务器主机密钥与已有记录冲突。请通过独立渠道核对指纹和变更原因，保留原有记录。'})})""")
    expect(page.get_by_role('alert').get_by_text('服务器主机密钥',exact=False)).to_be_visible()
    assert not decisions()
    shot('conflict')
    button('Vaults').click()
    button('工作空间').click()
    page.get_by_label('工作空间名称').fill('服务巡检')
    button('保存布局').click()
    expect(button('恢复布局')).to_be_visible()
    shot('workspaces')
    button('恢复布局').click()
    expect(button('连接此主机')).to_have_count(2)
    assert page.evaluate('sockets.length===7 && !services.length')
    shot('restored')
    page.keyboard.press('Control+Alt+v')
    expect(page.get_by_role('separator',name='调整分屏比例')).to_have_count(2)
    page.keyboard.press('Control+Alt+w')
    button('端口转发').click()
    for n,(mode,name) in enumerate([('本地转发','数据库预览'),('远程转发','调试回调'),('动态代理','开发代理')]):
        button('新建规则').click()
        form=page.get_by_role('dialog',name='转发规则')
        form.get_by_role('button',name=mode).click()
        form.get_by_label('规则名称').fill(name)
        form.get_by_label('监听端口').fill(str([15432,19080,1080][n]))
        if not n:
            form.get_by_label('服务器侧目标地址').fill('db.invalid')
            form.get_by_label('目标端口').fill('5432')
            shot('forward-form')
        button('保存规则').click()
    assert page.evaluate('!services.length')
    button('启动').first.click()
    assert page.evaluate('!services.length')
    button('确认启动').click()
    expect(page.get_by_text('监听中',exact=True)).to_be_visible()
    assert page.evaluate('services.length===1 && services[0].sent[0].action==="local"')
    shot('forwards')
    button('工作空间').click()
    button('端口转发').click()
    button('停止').click()
    expect(button('启动')).to_have_count(3)
    assert page.evaluate('services[0].readyState===3')
    button('SFTP').click()
    button('API Gateway ops@192.0.2.1:2222').click()
    expect(button('连接并读取远程目录')).to_be_visible()
    assert page.evaluate('services.length===1')
    button('连接并读取远程目录').click()
    expect(page.get_by_title('下载 audit.txt')).to_be_visible()
    page.get_by_title('下载 audit.txt').click()
    page.wait_for_function('window.finished===true')
    assert page.evaluate('JSON.stringify(savedBytes)==="[42,0,19,255]"')
    page.locator('input[type="file"]').first.set_input_files([
        dict(name='report.csv',mimeType='text/csv',buffer=b'a,b,c'),
        dict(name='snapshot.bin',mimeType='application/octet-stream',buffer=b'z'*1100000)])
    button('上传当前列表 →').click()
    assert page.evaluate('services.length===3')
    button('加入传输队列').click()
    page.get_by_title('暂停传输（最多 10 分钟）').first.click()
    expect(page.get_by_text('已暂停',exact=True)).to_be_visible()
    shot('sftp')
    page.get_by_title('继续传输').click()
    expect(page.get_by_text('已完成',exact=True)).to_have_count(3)
    assert page.evaluate('services.slice(3).reduce((n,s)=>n+s.bytes,0)===1100005')
    assert page.evaluate('services.every(s=>s.protocols[1]==="kd.fake"&&s.readyState===3)')
    shot('sftp-done')
    button('上传当前列表 →').click()
    assert page.evaluate('services.length===5')
    page.locator('input[type="file"]').first.set_input_files(dict(name='later.txt',mimeType='text/plain',buffer=b'hello'))
    button('上传当前列表 →').click()
    button('取消').click()
    assert page.evaluate('services.length===5')
    page.evaluate("""() => {
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(new File([new Uint8Array(700000)],'example.bin'));
      document.querySelector('input[aria-label="远程目录"]').closest('section').dispatchEvent(new DragEvent('drop',{bubbles:true,dataTransfer}));
    }""")
    button('加入传输队列').click()
    page.wait_for_function('services.length===6')
    page.get_by_title('取消传输').click()
    expect(page.get_by_text('已取消',exact=True)).to_be_visible()
    assert page.evaluate('services[5].readyState===3')
    page.set_viewport_size({'width':960,'height':640})
    shot('sftp-small')
    button('Vaults').click()
    button('端口转发').click()
    for index,kind in [(1,'remote'),(2,'dynamic')]:
        button('启动').nth(index).click()
        button('确认启动').click()
        expect(page.get_by_text('监听中',exact=True)).to_be_visible()
        assert page.evaluate('services.at(-1).sent[0].action')==kind
        button('停止').click()
        expect(button('启动')).to_have_count(3)
    assert page.evaluate('services.every(s=>s.readyState===3)')
    page.reload()
    expect(page.locator('article')).to_have_count(4)
    button('端口转发').click()
    expect(button('启动')).to_have_count(3)
    button('工作空间').click()
    expect(button('恢复布局')).to_have_count(1)
    button('恢复布局').click()
    expect(button('连接此主机')).to_have_count(2)
    assert page.evaluate('!services.length && !sockets.length')
    from recovery_scenarios import run as run_recovery
    run_recovery(page,shot)
    updates = []
    def latest(route):
        updates.append(route.request.url)
        route.fulfill(json={'tag_name':'v0.2.0','assets':[{'name':'KeyDeck-v0.2.0-windows-x64-setup.exe'}]})
    page.route('https://api.github.com/repos/EchoRiver/keyDeck/releases/latest', latest)
    page.add_init_script("""
      window.__TAURI_INTERNALS__ = {invoke: async cmd => {
        if(cmd === 'plugin:app|version') return '0.1.0';
        if(cmd === 'get_api_base') return [location.origin, 'fake'];
        if(cmd === 'open_releases') window.releaseOpened = true;
        if(cmd === 'plugin:updater|check' || cmd === 'fetch_latest_release_checksums') throw new Error('offline');
      }};
    """)
    page.goto(BASE)
    expect(page.get_by_text('发现新版本 v0.2.0')).to_be_visible(timeout=10000)
    button('查看发布页').click()
    assert page.evaluate('window.releaseOpened')
    button('跳过此版本').click()
    assert page.evaluate("localStorage.getItem('kd.updates.skip')") == 'v0.2.0'
    page.reload()
    page.get_by_title('检查更新',exact=True).click()
    page.get_by_label('每天自动检查更新').uncheck()
    button('检查更新').click()
    expect(button('跳过此版本')).to_be_visible()
    assert len(updates) == 2
    assert not failures, failures
    browser.close()
    print('Offline UI regression passed')
