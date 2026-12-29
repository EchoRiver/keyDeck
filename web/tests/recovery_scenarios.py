from hashlib import sha256
from playwright.sync_api import expect

BLOCK=262144
FIXTURE=r"""
() => {
  window.block = 262144;
  window.total = block*2+13;
  window.fileBytes = (offset,count) => Uint8Array.from({length:count}, (_,i)=>(i+offset)%251);
  window.fileFixture = (selector,wrong=false)=>{
    const bytes=fileBytes(0,total);
    if(wrong)bytes[15]^=1;
    const file=new File([bytes],'snapshot.dat',{lastModified:1700000000000});
    const dt=new DataTransfer();
    dt.items.add(file);
    const input=document.querySelector(selector);
    input.files=dt.files;
    input.dispatchEvent(new Event("change",{bubbles:true}));
  };
  window.showSaveFilePicker=async()=>({
    createWritable:async()=>{
      const bytes=new Uint8Array(total);
      let pos=0;
      return {
        write:async data=>{
          if(window.failSave)throw new Error("模拟磁盘空间不足");
          bytes.set(new Uint8Array(data),pos);pos+=data.byteLength;
        },
        abort:async()=>window.didAbort=true,
        close:async()=>window.verified=pos===total&&bytes.every((b,i)=>b===i%251)
      };
    }
  });
  window.WebSocket.prototype.send=function(data){
    const disconnect=()=>{this.readyState=3;this.onclose?.({});};
    if(data instanceof ArrayBuffer){
      this.uploaded=(this.uploaded||0)+data.byteLength;
      if(this.offset===block&&!this.resume){disconnect();return;}
      if(!new Uint8Array(data).every((v,i)=>v===(this.offset+i)%251))throw new Error('incorrect upload');
      this.offset+=data.byteLength;
      this.emit({type:"progress",bytes:this.offset});
      return;
    }
    if(data==="commit"){this.emit({type:"done"});return;}
    if(data==="next"){
      if(!this.resume&&this.offset===block){disconnect();return;}
      const count=Math.min(total-this.offset,block);
      this.emit(fileBytes(this.offset,count).buffer);
      this.offset+=count;
      if(this.offset===total)this.emit({type:"done"});
      return;
    }
    const req=JSON.parse(data);
    this.sent.push(req);
    if(req.action==="list"){
      const entries=Array.from({length:19999},(_,i)=>({name:"trace-"+i+".log",kind:"file",size:i}));
      entries.push({name:"artifact.dat",kind:"file",modified:1700000000,size:total});
      this.emit({type:"directory",path:"/srv/exports",entries,omitted:0});
      this.emit({type:"done"});
      return;
    }
    this.offset=req.checkpoint.offset;
    this.resume=req.checkpoint.resume;
    this.emit({type:"ready",offset:this.offset,size:total,modified:req.action==="download"?1700000000:undefined,
      stage:req.action==="upload"?"/srv/exports/.keydeck-demo.part":undefined});
  };
  window.records=async(tamper=false)=>{
    const store=await new Promise((resolve,reject)=>{
      const request=indexedDB.open('keydeck-transfers-v1');
      request.onsuccess=()=>resolve(request.result);request.onerror=reject;
    });
    try{
      return await new Promise((resolve,reject)=>{
        const tx=store.transaction(['parts','records'],'readwrite');
        const result={};
        const list=tx.objectStore('records').getAll();
        list.onsuccess=()=>{
          result.meta=list.result.map(c=>({id:c.id,offset:c.offset,action:c.action,downloaded:c.downloaded,extractable:c.key?.extractable}));
        };
        const cursor=tx.objectStore('parts').openCursor();
        cursor.onsuccess=()=>{
          const c=cursor.result;
          if(!c)return;
          const bytes=new Uint8Array(c.value.data);
          result.length=bytes.length;
          if(tamper){
            bytes[21]^=42;c.update({...c.value,data:bytes.buffer});
          }
        };
        tx.oncomplete=()=>resolve(result);tx.onabort=reject;
      });
    } finally{store.close();}
  };
}
"""

def run(page,shot):
    def button(name):
        return page.get_by_role('button',name=name,exact=True)
    def restart():
        page.reload()
        page.set_viewport_size({'width':1280,'height':820})
        expect(page.locator('article')).to_have_count(4)
        page.evaluate(FIXTURE)
        assert page.evaluate("!services.length && !sockets.length")
    def browse():
        button('SFTP').click()
        button('API Gateway ops@192.0.2.1:2222').click()
        t=page.evaluate('performance.now()')
        button('连接并读取远程目录').click()
        expect(page.get_by_title('下载 artifact.dat')).to_be_visible()
        result=page.evaluate("""() => {
          const root=document.querySelector('[data-files=remote]');
          return {rows:root.querySelectorAll('button').length,height:root.scrollHeight,at:performance.now()};
        }""")
        assert result['height']==20000*36 and result['rows']<=50,result
        print('Directory 20000 entries, rendered',result['rows'],'rows, first visible after',round(result['at']-t),'ms')
        page.get_by_placeholder('筛选远程文件').fill('trace-19998.log')
        expect(page.get_by_title('下载 trace-19998.log')).to_be_visible()
        page.get_by_placeholder('筛选远程文件').fill('artifact.dat')
    def open_center():
        page.get_by_title('传输恢复中心').click()
        expect(page.get_by_role('dialog',name='传输恢复中心')).to_be_visible()

    restart()
    if page.evaluate('async()=> (await records()).meta.length'):
        open_center()
        button('清除本机记录').click()
        button('仅清除本机记录').click()
        expect(page.get_by_text('暂无待恢复任务')).to_be_visible()
        page.get_by_title('关闭恢复中心').click()
    browse()
    page.get_by_title('下载 artifact.dat').click()
    expect(page.get_by_text('失败',exact=True)).to_be_visible()
    page.evaluate("""fileFixture('input[type=file]')""")
    button('上传当前列表 →').click()
    button('加入传输队列').click()
    expect(page.get_by_text('失败',exact=True)).to_have_count(2)
    state=page.evaluate("records()")
    assert state['length']==BLOCK+16
    assert len(state['meta'])==2 and all(c['offset']==BLOCK for c in state['meta'])
    assert next(c for c in state['meta'] if c['action']=='download')['extractable']==False
    restart()
    open_center()
    shot('recovery')
    assert page.evaluate("!services.length && !sockets.length")
    button('继续下载').click()
    button('取消').click()
    assert page.evaluate("!services.length")
    page.evaluate('window.failSave=true')
    button('继续下载').click()
    button('校验并继续').click()
    expect(page.get_by_text('模拟磁盘空间不足',exact=False).first).to_be_visible()
    req=page.evaluate('services[0].sent[0].checkpoint')
    prefix=bytes(i%251 for i in range(BLOCK))
    starts=(0,(BLOCK-32768)//2,BLOCK-32768)
    assert req['resume'] and req['offset']==BLOCK
    assert req['digest']==sha256(bytes(32)+prefix).hexdigest()
    assert req['samples']==sha256(b''.join(prefix[j:j+32768] for j in starts)).hexdigest()
    assert page.evaluate('didAbort && !window.verified')
    restart()
    open_center()
    button('保存本机缓存').click()
    button('保存到本机').click()
    page.wait_for_function('window.verified===true')
    assert page.evaluate('!services.length')
    expect(button('断点 1')).to_be_visible()
    open_center()
    page.evaluate("""fileFixture('input[aria-label=选择原文件续传]',true)""")
    button('校验并继续').click()
    expect(page.get_by_text('本机文件内容已改变',exact=False).first).to_be_visible()
    assert page.evaluate('!services.length')
    open_center()
    page.evaluate("""fileFixture('input[aria-label=选择原文件续传]')""")
    button('校验并继续').click()
    page.wait_for_function("services.length===1&&services[0].readyState===3")
    assert page.evaluate("services[0].uploaded===total-block && services[0].sent[0].checkpoint.offset===block")
    assert page.evaluate("async()=>!(await records()).meta.length")
    restart()
    browse()
    page.get_by_title('下载 artifact.dat').click()
    expect(page.get_by_text('失败',exact=True)).to_be_visible()
    page.evaluate('records(true)')
    restart()
    open_center()
    button('继续下载').click()
    button('校验并继续').click()
    expect(page.get_by_text('本机下载缓存校验失败',exact=False).first).to_be_visible()
    assert page.evaluate('!services.length && !window.verified')
    open_center()
    button('清除本机记录').click()
    button('仅清除本机记录').click()
    expect(page.get_by_text('暂无待恢复任务')).to_be_visible()
    assert page.evaluate("async()=>{const data=await records();return !data.length&&!data.meta.length;}")
    print('Checkpoint recovery, stale file, corrupt cache and local commit tests passed')
