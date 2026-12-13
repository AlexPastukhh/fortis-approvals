'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const test=require('node:test');

function harness(initial={}){
  const elements=new Map(),notifications=[],requests=[],timers=[];
  const state={pending:[],history:[], logged:true, csrf:'known-csrf',permission:'default',...initial};
  class Element{
    constructor(tag){this.tag=tag;this.isConnected=true;this.children=[];this.dataset={};this.hidden=false;this.textContent='';this.value='';
      this.classList={toggle(){}};this.style={setProperty(){}};this.onclick=null;this.onsubmit=null;}
    addEventListener(type,fn){this['on'+type]=fn;}
    setAttribute(name,value){this[name]=value;}
    querySelectorAll(selector){assert.equal(selector,'.detail-actions button');return this.children.filter(e=>e.className==='detail-actions').flatMap(e=>e.children.filter(b=>b.tag==='button'));}
    createTHead(){const head=new Element('thead');this.append(head);return head;}
    insertRow(){const row=new Element('tr');this.append(row);return row;}
    insertCell(){const cell=new Element('td');this.append(cell);return cell;}
    replaceChildren(...args){this.children=[...args];}
    append(...args){this.children.push(...args);}
    get childElementCount(){return this.children.length;}
  }
  const document={documentElement:new Element('html'),title:'Fortis Approvals',hidden:false, createElement:tag=>new Element(tag),
    createTextNode:text=>String(text),addEventListener() {},
    getElementById(id){if(!elements.has(id))elements.set(id,new Element(id));return elements.get(id);}};
  class BrowserNotification{
    static get permission(){return state.permission;}
    static async requestPermission(){state.permission='granted';return state.permission;}
    constructor(title,opts){notifications.push({title,opts});}
  }
  const store=state.discoveryStore??{attempts:[],dispatches:0};
  const response=value=>({ok:true,json:async()=>value});
  const fetch=async(url,opts={})=>{
    requests.push({url,opts});
    if(url==='/v1/owner/session')return state.logged?response({owner:'owner',csrf:state.csrf}):{
      ok:false,status:403,json:async()=>({error:'OWNER_SESSION_REQUIRED'})};
    if(url==='/v1/owner/registry/semantic/capabilities'){
      if(state.semanticCapsError)return {ok:false,status:state.semanticCapsError.status,json:async()=>({error:state.semanticCapsError.code})};
      return response(state.semanticCaps??{configured:false});
    }
    if(['/v1/owner/registry/semantic/read','/v1/owner/registry/semantic/read-passive'].includes(url)&&state.semanticReads){
      const {operation,params,requestId}=JSON.parse(opts.body);
      assert.ok(state.semanticReads[operation]);
      if(state.semanticAsk===operation){
        if(url.endsWith('/read-passive'))return {ok:false,status:403,json:async()=>({error:'READ_APPROVAL_REQUIRED'})};
        if(!state.semanticReadApproved)return response({requestId,state:'PENDING'});
      }
      const value=state.semanticReads[operation];
      return response({requestId,data:typeof value==='function'?await value(params):value});
    }
    if(url==='/v1/owner/registry/semantic/read-original'&&state.originalRead){
      const q=JSON.parse(opts.body);assert.deepEqual(Object.keys(q),['requestId']);
      assert.equal(q.requestId,state.originalRead.requestId);
      return response({requestId:q.requestId,data:state.originalRead.data});
    }
    if(url==='/v1/owner/registry/semantic/submit'&&state.semanticSubmissions){
      const q=JSON.parse(opts.body);state.semanticSubmissions.push(q);
      if(state.semanticSubmitError==='pre')return {ok:false,status:403,json:async()=>({error:'POLICY_DENIED',requestId:q.requestId,preEffect:true})};
      if(state.semanticSubmitError==='unknown')return {ok:false,status:403,json:async()=>({error:'REGISTRY_DENIED'})};
      return response({requestId:q.requestId,state:'PENDING'});
    }
    if(url.startsWith('/v1/owner/registry/semantic/discover')){
      const suffix=url.slice('/v1/owner/registry/semantic/discover'.length);
      const current=()=>store.attempts.at(-1)??null;
      const conflict=()=>({ok:false,status:409,json:async()=>({error:'REQUEST_CHANGED'})});
      const view=record=>record===null?null:JSON.parse(JSON.stringify(record));
      const setOutcome=(record,state,result=null)=>{
        record.state=state;record.result=result;
        record.digest=require('node:crypto').createHash('sha256').update(JSON.stringify(
          [record.requestId,record.previous,state,result,record.mutations])).digest('hex');
      };
      if(suffix==='/status'||suffix.startsWith('/status/'))throw Error('invalid fixture path');
      if(suffix==='-status'||suffix.startsWith('-status/')){
        assert.equal(opts.method??'GET','GET');
        if(state.discoveryStatusError)throw Error('status unavailable');
        const record=suffix==='-status'?current():store.attempts.find(r=>r.requestId===suffix.split('/').at(-1))??null;
        return response({attempt:view(record)});
      }
      const q=JSON.parse(opts.body);assert.equal(opts.headers['X-Fortis-CSRF'],state.csrf);
      if(suffix==='-prepare'){
        if(state.discoveryPrepareLost==='before')throw Error('lost prepare before insert');
        const last=current();
        if((last?.requestId??null)!==q.previous||(last&&!last.acknowledged)||
          store.attempts.some(r=>r.requestId===q.requestId))return conflict();
        const record={...q,mutations:[],acknowledged:false};setOutcome(record,'RESERVED');store.attempts.push(record);
        if(state.discoveryPrepareLost==='after')throw Error('lost prepare ACK');
        return response({attempt:view(record)});
      }
      const record=current();
      if(!record||record.requestId!==q.requestId)return conflict();
      if(suffix==='-cancel'){
        if(record.state!=='RESERVED')return conflict();
        setOutcome(record,'CANCELLED');return response({attempt:view(record)});
      }
      if(suffix==='-ack'){
        if(!['COMPLETE','NO_EFFECT','CANCELLED'].includes(record.state)||q.digest!==record.digest)return conflict();
        record.acknowledged=true;
        if(state.discoveryAckLost)throw Error('lost acknowledgement ACK');
        return response({attempt:view(record)});
      }
      assert.equal(suffix,'');
      if(record.state!=='RESERVED')return conflict();
      setOutcome(record,'RUNNING');store.dispatches++;
      if(state.discoveryWait)await state.discoveryWait;
      if(state.discoveryError){
        setOutcome(record,'NO_EFFECT',{code:'DOMAIN_REJECTION'});
        return {ok:false,status:403,json:async()=>({error:'POLICY_DENIED'})};
      }
      if(state.discoveryDiagnostic){
        setOutcome(record,'NO_EFFECT',state.discoveryDiagnostic);
        return {ok:false,status:500,json:async()=>({error:'OUTCOME_UNCONFIRMED',diagnostic:state.discoveryDiagnostic})};
      }
      if(state.discoveryInternalUnknown){
        setOutcome(record,'UNKNOWN');
        return {ok:false,status:500,json:async()=>({error:'OUTCOME_UNCONFIRMED'})};
      }
      setOutcome(record,'COMPLETE',state.discoveryRows??[]);
      if(state.discoveryLostAck)throw Error('lost HTTP ACK');
      return response(state.discoveryRows??[]);
    }
    if(state.registration&&url.startsWith('/v1/owner/registry/semantic/register-')){
      const entry=state.registration, payload=JSON.parse(opts.body);
      assert.equal(opts.headers['X-Fortis-CSRF'],state.csrf);
      assert.equal(payload.requestId,entry.row.requestId);
      assert.equal(url.split('/').at(-2),entry.external?'register-external':'register-confirmed');
      const result={requestId:payload.requestId,state:entry.external?'EXTERNAL_REGISTERED':'EXECUTED'};
      if(url.endsWith('/begin'))return response(entry.settled?result:{
        ceremonyId:'fresh',fingerprint:'d'.repeat(64),mergeSha:'a'.repeat(40),
        options:{publicKey:{challenge:'AQ',userVerification:'required'}}});
      assert.equal(url.split('/').at(-1),'finish');
      assert.deepEqual(payload,{requestId:entry.row.requestId,ceremonyId:'fresh',
        fingerprint:'d'.repeat(64),response:{type:'public-key'}});
      entry.settled=true;
      if(!entry.external){
        entry.row={...entry.row,state:'EXECUTED',mergeRegistrationAvailable:false};
        state.history=state.history.map(row=>row.requestId===entry.row.requestId?entry.row:row);
      }
      return response(result);
    }
    if(state.registration&&url==='/v1/owner/requests/'+state.registration.row.requestId){
      return response(state.registration.row);
    }
    if(state.originals&&url.startsWith('/v1/owner/requests/')){
      const id=url.split('/').at(-1);
      if(state.originals[id])return response(state.originals[id]);
      return {ok:false,status:404,json:async()=>({error:'REQUEST_NOT_FOUND'})};
    }
    if(state.checkCard&&url.startsWith('/v1/owner/release-handoff/')){
      const segment=url.split('/').at(-2);
      assert.equal(url.split('/').at(-1),state.checkCard.releaseId);
      assert.equal(opts.method??'GET','GET');
      if(segment==='readiness'&&state.checkCard.readinessError)
        return {ok:false,status:403,json:async()=>({error:state.checkCard.readinessError})};
      return response(segment==='by-release'?state.checkCard.saved:state.checkCard.ready);
    }
    if(url==='/v1/owner/pending'){
      if(state.pendingWait)await state.pendingWait;
      if(state.pendingError)throw Error('pending unavailable');
      return response(state.pending);
    }
    if(url==='/v1/owner/unresolved'){
      if(state.unresolvedError)throw Error('unresolved unavailable');
      return response(state.unresolved??{items:[],total:0,truncated:false});
    }
    if(url==='/v1/owner/history'){if(state.historyError)throw Error('history unavailable');return response(state.history);}
    if(url==='/v1/owner/decision/session'){
      const body=JSON.parse(opts.body);
      assert.equal(opts.headers['X-Fortis-CSRF'],state.csrf);
      const index=state.pending.findIndex(r=>r.requestId===body.requestId&&r.fingerprint===body.fingerprint);
      assert.notEqual(index,-1);
      const row=state.pending.splice(index,1)[0];const changed={...row,state:body.decision==='approve'?'EXECUTED':'REJECTED'};
      state.history.push(changed);return response(changed);
    }
    throw Error('Unexpected request '+url);
  };
  const location={hash:state.hash??'',pathname:'/',search:''},listeners={};
  const browser={Notification:BrowserNotification,focus(){},matchMedia:()=>({matches:false,addEventListener(){}}),
    location,history:{pushState(_s,_t,url){location.hash=url.includes('#')?'#'+url.split('#')[1]:'';},
      replaceState(_s,_t,url){this.pushState(_s,_t,url);}},
    addEventListener(name,fn){listeners[name]=fn;}};
  const context=vm.createContext({document,window:browser,
    Notification:BrowserNotification,fetch, setInterval:(f,ms)=>timers.push({f,ms}),
    navigator:{credentials:{async get(options){
      assert.equal(options.publicKey.userVerification,'required');
      state.credentialCalls=(state.credentialCalls??0)+1;
      return {toJSON:()=>({type:'public-key'})};
    }}},PublicKeyCredential:{},isSecureContext:true,
    confirm:()=>true, crypto:require('node:crypto').webcrypto,Uint8Array,atob,btoa,console,Error,Set});
  const js=fs.readFileSync(path.join(__dirname,'../static/app.js'),'utf8');
  new vm.Script(js).runInContext(context);
  const flush=async()=>{for(let i=0;i<8;i++)await new Promise(resolve=>setImmediate(resolve));};
  return {document,state,elements,notifications,requests,timers,location,listeners,flush,run:code=>vm.runInContext(code,context)};
}
const row=id=>({requestId:id,fingerprint:'a'.repeat(64),state:'PENDING',actor:'agent-1',
  request:{service:'synthetic',operation:'set_ask',target:'R3',reason:'demo'},preview:{before:{value:'old'},after:{value:'new'}},
  requiresStrongProof:false,result:null,failure:null});

test('auto-polls pending even while history tab selected and notifies only new arrivals',async()=>{
  const h=harness();await h.flush();
  assert.equal(h.timers.length,1);assert.equal(h.timers[0].ms,5000);
  assert.equal(h.notifications.length,0);
  await h.elements.get('notifications').onclick();
  assert.equal(h.state.permission,'granted');
  const historyButton=h.elements.get('history-tab');await historyButton.onclick();
  h.state.pending.push(row('request-new'));
  await h.timers[0].f();await h.flush();
  assert.equal(h.notifications.length,1);
  assert.equal(h.notifications[0].title,'Fortis Approvals: новая заявка');
  assert.equal(h.document.title,'(1) Fortis Approvals');
  assert.equal(h.elements.get('pending-count').textContent,' · 1');
  await h.timers[0].f();await h.flush();
  assert.equal(h.notifications.length,1,'no duplicates on every refresh');
  assert.equal(h.requests.filter(r=>r.url==='/v1/owner/pending').length>=3,true);
});

test('candidate G4 ASK preview cannot approve while WRITE disabled, but can reject',async()=>{
  const h=harness();await h.flush();await h.elements.get('requests-tab').onclick();
  h.state.pending.push({...row('g4-readonly'),requiresStrongProof:true,approvalAllowed:false,
    request:{service:'sonarcloud',operation:'accept_issue',target:'ISSUE-1',reason:'review'}});
  await h.timers[0].f();await h.flush();
  h.elements.get('requests').children[0].onclick();
  const buttons=h.elements.get('detail').children.find(e=>e.className==='detail-actions').children.filter(e=>e.tag==='button');
  assert.equal(buttons.length,2);
  assert.equal(buttons[0].textContent,'Подтвердить');
  assert.equal(buttons[0].disabled,true);
  assert.equal(buttons[0].onclick,null);
  assert.equal(buttons[1].textContent,'Отклонить');
  assert.equal(typeof buttons[1].onclick,'function');
  assert.equal(h.requests.some(r=>r.url.includes('/v1/owner/decision')),false);
});

test('ordinary approval uses session+CSRF+exact fingerprint, not WebAuthn prompt',async()=>{
  const h=harness();await h.flush();await h.elements.get('requests-tab').onclick();
  h.state.pending.push(row('request-ordinary'));
  await h.timers[0].f();await h.flush();
  const buttons=h.elements.get('requests').children;
  assert.equal(buttons.length,1);
  buttons[0].onclick();
  const decisionButton=h.elements.get('detail').children.find(e=>e.className==='detail-actions').children.find(e=>e.tag==='button'&&e.textContent==='Подтвердить');
  assert.ok(decisionButton);
  await decisionButton.onclick();await h.flush();
  const decision=h.requests.find(r=>r.url==='/v1/owner/decision/session');
  assert.ok(decision,'session endpoint invoked');
  assert.equal(JSON.parse(decision.opts.body).fingerprint,'a'.repeat(64));
  assert.equal(h.state.pending.length,0);
  assert.equal(h.state.history.length,1);
  assert.equal(h.requests.some(r=>r.url==='/v1/owner/decision/begin'),false);
});

test('configured owner session startup is passive and offers explicit discovery',async()=>{
 const h=harness({semanticCaps:{configured:true,discoveryConfigured:true,repository:'Owner/repo',target:'scope'}});
 await h.flush();
 assert.equal(h.requests.filter(r=>r.url.endsWith('/discover')).length,0);
 assert.equal(h.elements.get('semantic-discover').hidden,false);
 assert.equal(h.elements.get('semantic-discover').disabled,false);
 assert.equal(h.elements.get('semantic-discovery-coverage').hidden,false);
});

test('semantic discovery below requests: independent count, collapse and visible errors',async()=>{
 const html=fs.readFileSync(path.join(__dirname,'../static/index.html'),'utf8');
 assert.ok(html.indexOf('id="approval-view"')<html.indexOf('id="semantic-discovery-panel"'));
 assert.match(html,/<details id="semantic-discovery-panel" hidden>/);
 assert.match(html,/Очередь ожидающих решений — до 100 записей/);
 const h=harness();await h.flush();await h.elements.get('requests-tab').onclick();
 h.state.pending=[row('pending-one')];
 h.state.unresolved={items:[{...row('u1'),state:'UNCERTAIN'},{...row('u2'),state:'UNCERTAIN'}],total:2,truncated:false};
 h.state.semanticCaps={configured:true,discoveryConfigured:true,repository:'Owner/repo',target:'scope'};
 h.state.discoveryRows=[{number:42,state:'BLOCKED',reason:'CI_NOT_READY'},
                        {number:43,state:'BLOCKED',reason:'EXTERNAL_MERGE'},
                        {requestId:'ready',state:'PENDING'}];
 let before=h.requests.filter(r=>r.url.endsWith('/discover')).length;
 await h.run('loadSemanticRegistry()');await h.flush();
 assert.equal(h.requests.filter(r=>r.url.endsWith('/discover')).length,before,'capabilities load is passive');
 assert.equal(h.elements.get('semantic-discover').hidden,false);
 await h.elements.get('refresh').onclick();await h.flush();
 assert.equal(h.requests.filter(r=>r.url.endsWith('/discover')).length,before,'global refresh is passive');
 await h.elements.get('semantic-discover').onclick();await h.flush();
 const box=h.elements.get('semantic-discovery-status');
 const panel=h.elements.get('semantic-discovery-panel');
 const error=h.elements.get('semantic-discovery-error');
 const count=h.elements.get('semantic-discovery-count');
 assert.equal(h.requests.filter(r=>r.url.endsWith('/discover')).length,before+1);
 assert.equal(panel.hidden,false);
 assert.equal(box.children.length,2);
 assert.equal(count.textContent,' · 2');
 assert.equal(h.elements.get('unresolved-count').textContent,' · 2');
 assert.equal(h.elements.get('requests').children.length,1);
 assert.equal(box.children[0].children[0].href,'https://github.com/Owner/repo/pull/42');
 assert.match(box.children[0].children[1],/CI не подтверждён/);
 assert.match(box.children[1].children[1],/Слито в GitHub/);
 panel.open=true;h.state.discoveryRows=[{number:42,state:'BLOCKED',reason:'CI_NOT_READY'}];
 await h.elements.get('semantic-discover').onclick();
 assert.equal(panel.open,true);
 assert.equal(count.textContent,' · 1');
 assert.equal(h.elements.get('unresolved-count').textContent,' · 2');
 h.state.discoveryError=true;panel.open=false;
 await h.elements.get('semantic-discover').onclick();
 assert.equal(box.children.length,0);
 assert.equal(panel.hidden,true);
 assert.equal(error.hidden,false);assert.match(error.textContent,/POLICY_DENIED/);
 assert.equal(count.textContent,'');
 assert.equal(h.elements.get('semantic-discover').disabled,true);
 await h.elements.get('semantic-discovery-readback').onclick();
 assert.equal(h.elements.get('semantic-discover').disabled,false);
 h.state.discoveryError=false;h.state.discoveryDiagnostic={stage:'main',code:'GITHUB_HTTP_403',number:42};
 await h.elements.get('semantic-discover').onclick();
 assert.match(error.textContent,/OUTCOME_UNCONFIRMED · main · GITHUB_HTTP_403 · PR #42/);
 await h.elements.get('semantic-discovery-readback').onclick();
 assert.equal(h.elements.get('semantic-discover').disabled,false);
 h.state.discoveryDiagnostic=null;
 h.state.discoveryRows=[];await h.elements.get('semantic-discover').onclick();
 assert.equal(error.hidden,true);assert.equal(panel.hidden,true);
 let release;
 h.state.discoveryWait=new Promise(resolve=>{release=resolve;});
 before=h.requests.filter(r=>r.url.endsWith('/discover')).length;
 const first=h.elements.get('semantic-discover').onclick();
 await h.flush();
 h.state.semanticCapsError={status:403,code:'POLICY_DENIED'};
 await h.run('loadSemanticRegistry()');
 h.state.semanticCapsError=null;
 await h.run('loadSemanticRegistry()');
 assert.equal(h.elements.get('semantic-discover').disabled,true,'capability refresh cannot forget an in-flight scan');
 await h.elements.get('semantic-discover').onclick();
 assert.equal(h.requests.filter(r=>r.url.endsWith('/discover')).length,before+1,'single in-flight explicit scan');
 release();await first;
 h.run("signedOut('session ended')");
 assert.equal(panel.hidden,true);assert.equal(error.hidden,true);
});

test('discovery lost ACK and unavailable queues require original readback before next dispatch',async()=>{
 const store={attempts:[],dispatches:0};
 const h=harness({discoveryStore:store,semanticCaps:{configured:true,discoveryConfigured:true,repository:'Owner/repo',target:'scope'}});
 await h.flush();
 const scan=h.elements.get('semantic-discover'),readback=h.elements.get('semantic-discovery-readback');
 h.state.discoveryLostAck=true;
 await scan.onclick();
 assert.equal(store.dispatches,1);assert.equal(store.attempts[0].state,'COMPLETE');
 assert.equal(scan.disabled,true);assert.equal(store.attempts[0].acknowledged,false);
 h.state.pendingError=true;
 await readback.onclick();
 await scan.onclick();
 assert.equal(store.dispatches,1);assert.equal(scan.disabled,true);
 assert.equal(store.attempts[0].acknowledged,false);
 h.state.pendingError=false;h.state.unresolvedError=true;
 await readback.onclick();
 assert.equal(scan.disabled,true);assert.equal(store.attempts[0].acknowledged,false);
 h.state.unresolvedError=false;
 let release;h.state.pendingWait=new Promise(resolve=>{release=resolve;});
 const waiting=readback.onclick();await h.flush();
 await scan.onclick();
 assert.equal(scan.disabled,true);assert.equal(store.dispatches,1);
 assert.equal(store.attempts[0].acknowledged,false);
 release();await waiting;h.state.pendingWait=null;
 assert.equal(scan.disabled,false);assert.equal(store.attempts[0].acknowledged,true);
 h.state.discoveryLostAck=false;
 await scan.onclick();assert.equal(store.dispatches,2);
});

test('discovery malformed owning status or truncated queues never acknowledge',async()=>{
 const store={attempts:[],dispatches:0};
 const h=harness({discoveryStore:store,semanticCaps:{configured:true,discoveryConfigured:true,repository:'Owner/repo',target:'scope'}});
 await h.flush();
 const scan=h.elements.get('semantic-discover'),readback=h.elements.get('semantic-discovery-readback');
 h.state.unresolved={items:[],total:101,truncated:true};
 await scan.onclick();
 assert.equal(store.dispatches,1);assert.equal(store.attempts[0].acknowledged,false);
 assert.equal(scan.disabled,true);
 h.state.unresolved={items:[],total:0,truncated:false};
 h.state.discoveryStatusError=true;
 await readback.onclick();await scan.onclick();
 assert.equal(store.dispatches,1);assert.equal(store.attempts[0].acknowledged,false);
 h.state.discoveryStatusError=false;
 await readback.onclick();assert.equal(store.attempts[0].acknowledged,true);
 assert.equal(scan.disabled,false);
 h.state.discoveryRows={invalid:true};
 await scan.onclick();assert.equal(store.dispatches,2);
 assert.equal(scan.disabled,true);assert.equal(store.attempts[1].acknowledged,false);
});

test('discovery reservation ACK loss can only cancel before dispatch; late execution is fenced',async()=>{
 const store={attempts:[],dispatches:0};
 const h=harness({discoveryStore:store,semanticCaps:{configured:true,discoveryConfigured:true,repository:'Owner/repo',target:'scope'}});
 await h.flush();
 const scan=h.elements.get('semantic-discover'),readback=h.elements.get('semantic-discovery-readback');
 h.state.discoveryPrepareLost='before';await scan.onclick();
 assert.equal(store.dispatches,0);assert.equal(store.attempts.length,0);assert.equal(scan.disabled,true);
 await readback.onclick();assert.equal(scan.disabled,false);
 h.state.discoveryPrepareLost='after';await scan.onclick();
 assert.equal(store.attempts[0].state,'RESERVED');assert.equal(store.dispatches,0);
 await readback.onclick();assert.equal(scan.disabled,true);
 const cancel=h.elements.get('semantic-discovery-cancel');assert.equal(cancel.hidden,false);
 await cancel.onclick();assert.equal(store.attempts[0].state,'CANCELLED');
 assert.equal(store.attempts[0].acknowledged,true);assert.equal(scan.disabled,false);
 h.state.discoveryPrepareLost=null;await scan.onclick();assert.equal(store.dispatches,1);
});

test('discovery two tabs serialize, reload cannot unlock UNKNOWN, lost confirmation ACK is read back',async()=>{
 const store={attempts:[],dispatches:0};
 const init={discoveryStore:store,semanticCaps:{configured:true,discoveryConfigured:true,repository:'Owner/repo',target:'scope'}};
 const a=harness(init),b=harness(init);await a.flush();await b.flush();
 const aScan=a.elements.get('semantic-discover'),bScan=b.elements.get('semantic-discover');
 let release;a.state.discoveryWait=new Promise(resolve=>{release=resolve;});
 const running=aScan.onclick();await a.flush();
 assert.equal(store.dispatches,1);assert.equal(store.attempts[0].state,'RUNNING');
 await bScan.onclick();assert.equal(store.dispatches,1);assert.equal(bScan.disabled,true);
 await b.elements.get('semantic-discovery-readback').onclick();
 assert.equal(bScan.disabled,true);
 a.state.discoveryAckLost=true;release();await running;
 assert.equal(store.attempts[0].acknowledged,true);assert.equal(aScan.disabled,true);
 await a.elements.get('semantic-discovery-readback').onclick();
 assert.equal(aScan.disabled,false);
 await b.elements.get('semantic-discovery-readback').onclick();assert.equal(bScan.disabled,false);
 b.state.discoveryInternalUnknown=true;await bScan.onclick();
 assert.equal(store.dispatches,2);assert.equal(store.attempts[1].state,'UNKNOWN');
 const reloaded=harness(init);await reloaded.flush();
 assert.equal(reloaded.elements.get('semantic-discover').disabled,true);
 await reloaded.elements.get('semantic-discovery-readback').onclick();
 await reloaded.elements.get('semantic-discover').onclick();
 assert.equal(store.dispatches,2);assert.equal(store.attempts[1].acknowledged,false);
 assert.equal(reloaded.elements.get('semantic-discovery-cancel').hidden,true);
});

test('merge accounting selects exact owner action and external readback does not request another proof',async()=>{
  for(const external of [false,true]){
    const h=harness();
    await h.flush();
    h.state.registration={external,settled:false,row:{...row('merge-request'),
      state:external?'STALE':'UNCERTAIN',failure:external?'MERGE_ALREADY_EXTERNAL':null,
      mergeRegistrationAvailable:!external,request:{service:'release',operation:'merge_and_register',
        target:'pilot',params:{repository:'Owner/repo',number:42,classification:'no-deployment'}}}};
    h.state.history=[h.state.registration.row];
    await h.elements.get('history-tab').onclick();
    h.elements.get('requests').children[0].onclick();
    const detail=h.elements.get('detail');
    const buttons=()=>detail.querySelectorAll('.detail-actions button');
    const label=external?'Зарегистрировать merge из GitHub':'Зарегистрировать подтверждённый merge';
    assert.equal(buttons().some(b=>b.textContent==='Предложить снова'),false);
    const register=()=>buttons().find(b=>b.textContent===label);
    await register().onclick();
    assert.equal(h.elements.get('detail-feedback').textContent,
      'Merge зарегистрирован в Registry.');
    if(external)await register().onclick();
    else assert.equal(register(),undefined);
    const endpoints=h.requests.map(r=>r.url).filter(url=>url.includes('/register-'));
    assert.deepEqual(endpoints.map(url=>url.split('/').at(-1)),external?
      ['begin','finish','begin']:['begin','finish']);
    assert.equal(h.state.credentialCalls,1);
  }
});

test('Registry Board and plan display the catalog restrictions, including across providers',async()=>{
  const h=harness();await h.flush();
  const repository='Owner/repo',subject={repository,targetId:'gateway',environment:'test'};
  const source={sourceSha:'b'.repeat(40),catalogCommitSha:'a'.repeat(40),catalogSha256:'c'.repeat(64),artifactSha256:null};
  const pin={instanceId:'11111111-1111-4111-8111-111111111111',snapshotRevision:9,eventDigest:'d'.repeat(64),sourceRevision:11,sourceCursor:source.sourceSha,catalogSha256:source.catalogSha256};
  const restrictionDigest='d'.repeat(64);
  const maintenance={beginRequired:true,stateFreeze:true,notes:[],blockedOperations:[
    {service:'github',operation:'merge_pull_request'},{service:'registry',operation:'register_merge'}]};
  h.state.semanticCaps={configured:true,repository,target:'pilot'};
  h.state.semanticReads={
    list_components:{...pin,data:{items:[
      {subject,deployable:true,desired:{source},maintenanceProfile:maintenance,restrictionDigest},
      {subject:{...subject,targetId:'legacy'},deployable:false,maintenanceProfile:null}],nextCursor:null}},
    plan_batch:{...pin,data:{status:'PLAN_READY',snapshotRevision:pin.snapshotRevision,eventDigest:pin.eventDigest,order:[subject],targets:[
      {subject,source,maintenance,restrictionDigest,outstandingActions:[],procedure:'docs/Release.md',
        verification:[]}],buildGroups:[],windowConflicts:[],checks:[]}}
  };
  await h.run('loadSemanticRegistry()');
  h.elements.get('semantic-filter').value='all';
  await h.elements.get('semantic-registry-tab').onclick();
  const table=h.elements.get('semantic-registry-rows').children[0];
  const cells=table.children[1].children;
  const summary=JSON.stringify(cells[1].children.find(node=>node.tag==='details'));
  assert.match(summary,/github\.merge_pull_request, registry\.register_merge/);
  assert.match(summary,/Заморозка состояния/);
  assert.ok(summary.includes(restrictionDigest));
  assert.match(JSON.stringify(table.children[2].children[1]),/Ограничения не подтверждены/);
  cells[0].children[0].checked=true;
  cells[0].children[0].onchange();
  assert.equal(h.elements.get('semantic-begin').disabled,true);
  assert.match(h.elements.get('semantic-begin').title,/контроллером выпуска/);
  await h.elements.get('semantic-plan').onclick();
  const plan=JSON.stringify(h.elements.get('semantic-registry-result'));
  assert.match(plan,/github\.merge_pull_request, registry\.register_merge/);
  assert.ok(plan.includes(restrictionDigest));
  const reads=h.requests.filter(request=>request.url.endsWith('/semantic/read-passive'));
  assert.deepEqual(reads.map(request=>JSON.parse(request.opts.body).operation),['list_components','plan_batch']);
  assert.equal(h.requests.some(request=>request.url.endsWith('/semantic/submit')),false);
});


test('passive Registry ASK waits for explicit same-UUID request and approved read',async()=>{
 const h=harness();await h.flush();
 const repository='Owner/repo',subject={repository,targetId:'gateway',environment:'test'};
 const source={sourceSha:'b'.repeat(40),catalogCommitSha:'a'.repeat(40),catalogSha256:'c'.repeat(64),artifactSha256:null};
 const pin={instanceId:'11111111-1111-4111-8111-111111111111',snapshotRevision:9,eventDigest:'d'.repeat(64),
   sourceRevision:11,sourceCursor:source.sourceSha,catalogSha256:source.catalogSha256};
 h.state.semanticCaps={configured:true,repository,target:'pilot'};
 h.state.semanticReads={list_components:{...pin,data:{items:[
   {subject,deployable:true,desired:{source},installed:null,planningState:'QUEUED'}],nextCursor:null,complete:true}}};
 h.state.semanticAsk='list_components';
 await h.run('loadSemanticRegistry()');
 await h.elements.get('semantic-registry-tab').onclick();
 const consent=h.elements.get('semantic-read-consent'),submit=h.elements.get('semantic-read-consent-submit');
 assert.equal(consent.hidden,false);
 const explicit=()=>h.requests.filter(r=>r.url.endsWith('/semantic/read'));
 assert.equal(explicit().length,0);
 await submit.onclick();assert.equal(explicit().length,1);
 const original=JSON.parse(explicit()[0].opts.body).requestId;
 assert.match(h.elements.get('semantic-registry-result').textContent,/PENDING/);
 h.state.semanticReadApproved=true;
 await submit.onclick();assert.equal(explicit().length,2);
 assert.equal(JSON.parse(explicit()[1].opts.body).requestId,original);
 assert.equal(consent.hidden,true);
 h.elements.get('semantic-filter').value='unknown';h.run('semanticRender()');
 assert.equal(h.run('semanticVisibleRows().length'),1);
 assert.equal(h.run('semanticUnknownRow(semanticRows[0])'),true);
 // Reload/refresh never calls the effect-capable path, even after ASK.
 await h.run('loadSemanticRegistry()');await h.elements.get('semantic-registry-tab').onclick();
 assert.equal(explicit().length,2);
});

test('passive discovery status does not acknowledge the original terminal attempt',async()=>{
 const store={attempts:[],dispatches:0};
 const h=harness({discoveryStore:store,semanticCaps:{configured:true,discoveryConfigured:true,repository:'Owner/repo',target:'scope'}});
 await h.flush();
 h.state.discoveryLostAck=true;
 await h.elements.get('semantic-discover').onclick();
 assert.equal(store.attempts[0].state,'COMPLETE');
 const posts=()=>h.requests.filter(r=>r.url.includes('/semantic/discover')&&r.opts.method==='POST').length;
 const count=posts();
 await h.elements.get('semantic-discovery-observe').onclick();
 assert.equal(posts(),count);
 assert.equal(store.attempts[0].acknowledged,false);
 assert.equal(h.elements.get('semantic-discover').disabled,true);
 await h.elements.get('semantic-discovery-readback').onclick();
 assert.equal(store.attempts[0].acknowledged,true);
 assert.equal(h.elements.get('semantic-discover').disabled,false);
});

test('Registry group reports preserve per-component outcome, actual source and exact preview',async()=>{
  const h=harness();await h.flush();
  const repository='Owner/repo',a={repository,targetId:'a',environment:'test'},b={...a,targetId:'b'};
  const source={sourceSha:'b'.repeat(40),catalogCommitSha:'a'.repeat(40),catalogSha256:'c'.repeat(64),artifactSha256:null};
  const old={...source,sourceSha:'d'.repeat(40)},attemptId='12345678-1234-4234-8234-123456789abc';
  h.state.semanticCaps={configured:true,repository,target:'pilot'};
  h.state.semanticReads={list_components:{catalogSha256:source.catalogSha256,data:{items:[
    {subject:b,deployable:true,targetRevision:5,desired:{source,recordId:'2'.repeat(64)},ownerReported:{source:old}},
    {subject:a,deployable:true,targetRevision:4,desired:{source,recordId:'1'.repeat(64)},
      activeAttempt:{attemptId,source:old,maintenance:{beginRequired:true}}}
  ],nextCursor:null}}};
  h.state.semanticSubmissions=[];
  await h.run('loadSemanticRegistry()');h.elements.get('semantic-filter').value='all';
  await h.elements.get('semantic-registry-tab').onclick();
  h.run('for(const row of semanticRows)semanticSelected.set(JSON.stringify(row.subject),row)');
  await h.elements.get('semantic-report').onclick();
  h.run("semanticDraft.entries[0].fields.outcome.value='REPORTED_FAILED';semanticDraft.entries[0].fields.assertion.value='first failure';"+
    "semanticDraft.entries[1].fields.context.value='external';semanticDraft.entries[1].fields.outcome.value='UNKNOWN';"+
    "semanticDraft.entries[1].fields.unknown.checked=true;semanticDraft.entries[1].fields.assertion.value='second unknown'");
  await h.elements.get('semantic-report-confirm').onclick();
  assert.equal(h.state.semanticSubmissions.length,0);
  h.run("semanticDraft.entries[1].fields.assertion.value='changed after preview'");
  await h.elements.get('semantic-submit-preview').onclick();
  assert.equal(h.state.semanticSubmissions.length,0);
  assert.equal(h.elements.get('semantic-submit-preview').hidden,true);
  await h.elements.get('semantic-report-confirm').onclick();
  await h.elements.get('semantic-submit-preview').onclick();
  assert.equal(h.state.semanticSubmissions.length,1);
  const q=h.state.semanticSubmissions[0];
  assert.equal(q.operation,'report_release_results');
  assert.equal(q.params.items[0].subject.targetId,'a');
  assert.equal(q.params.items[0].attemptId,attemptId);
  assert.equal(q.params.items[0].source.sourceSha,old.sourceSha);
  assert.equal(q.params.items[0].expected.targetRevision,4);
  assert.equal(q.params.items[0].outcome,'REPORTED_FAILED');
  assert.equal(q.params.items[1].subject.targetId,'b');
  assert.equal(q.params.items[1].source,null);
  assert.equal(q.params.items[1].attemptId,null);
  assert.equal(q.params.items[1].outcome,'UNKNOWN');
  assert.equal(q.params.items[1].assertion,'changed after preview');
});

test('Registry history uses exact subject and continuation cursor, no source writes',async()=>{
 const h=harness();await h.flush();
 const repository='Owner/repo',subject={repository,targetId:'a',environment:'test'};
 h.state.semanticCaps={configured:true,repository,target:'pilot'};
 const cursors=[];
 h.state.semanticReads={
   get_component:{data:{subject,maintenanceProfile:null}},
   list_history:params=>{
     assert.deepEqual(params.subject,subject);cursors.push(params.page.cursor);
     const second=params.page.cursor!==null;
     return {eventDigest:'d'.repeat(64),data:{items:[{event:{kind:second?'OWNER_RESULT_RECORDED':'RELEASE_ATTEMPT_STARTED'},receipt:{recordedAt:100,operationId:second?'second':'first'}}],
       complete:second,nextCursor:second?null:'cursor_1'}};
   }
 };
 await h.run('loadSemanticRegistry()');
 await h.run('semanticHistory({subject:'+JSON.stringify(subject)+'})');
 const box=h.elements.get('semantic-registry-result');
 const next=box.children.find(e=>e.tag==='button');
 assert.ok(next);await next.onclick();
 assert.deepEqual(cursors,[null,'cursor_1']);
 assert.match(JSON.stringify(box),/OWNER_RESULT_RECORDED/);
 assert.equal(h.requests.some(r=>r.url.endsWith('/semantic/submit')),false);
});


test('Board scoped summary and select-all do not present partial data as global or submit automatically',async()=>{
 const h=harness();await h.flush();
 const repository='Owner/repo',a={repository,targetId:'a',environment:'test'},b={...a,targetId:'b'};
 const source={sourceSha:'b'.repeat(40),catalogCommitSha:'a'.repeat(40),catalogSha256:'c'.repeat(64),artifactSha256:null};
 h.state.semanticCaps={configured:true,repository,target:'pilot'};
 h.state.semanticReads={list_components:{catalogSha256:source.catalogSha256,data:{items:[
   {subject:a,deployable:true,targetRevision:1,desired:{source,recordId:'1'.repeat(64)},planningState:'QUEUED'},
   {subject:b,deployable:true,targetRevision:2,desired:{source,recordId:'2'.repeat(64)},planningState:'UNKNOWN',incidentStatus:'UNRESOLVED_RESULT'}
 ],nextCursor:'opaque_cursor'}}};
 h.state.semanticSubmissions=[];
 await h.run('loadSemanticRegistry()');
 h.elements.get('semantic-filter').value='all';
 await h.elements.get('semantic-registry-tab').onclick();
 assert.match(JSON.stringify(h.elements.get('semantic-registry-summary')),/Загружена часть доступного списка/);
 await h.elements.get('semantic-select-all').onclick();
 assert.equal(h.run('semanticSelected.size'),1);
 await h.elements.get('semantic-begin').onclick();
 assert.equal(h.state.semanticSubmissions.length,0);
 await h.elements.get('semantic-submit-preview').onclick();
 assert.equal(h.state.semanticSubmissions.length,1);
 assert.equal(h.state.semanticSubmissions[0].operation,'begin_release');
 assert.equal(h.state.semanticSubmissions[0].params.subject.targetId,'a');
 await h.elements.get('semantic-select-all').onclick();
 await h.elements.get('semantic-clear-selection').onclick();
 assert.equal(h.run('semanticSelected.size'),0);
 h.state.semanticReads.list_components=()=>{throw Error('POLICY_DENIED')};
 await h.run('semanticList()');
 assert.match(JSON.stringify(h.elements.get('semantic-registry-summary')),/UNKNOWN/);
 assert.equal(h.elements.get('semantic-select-all').disabled,true);
});


test('Proven pre-effect denial does not lock Board; ambiguous rejection retains original UUID',async()=>{
 const h=harness();await h.flush();
 const repository='Owner/repo',subject={repository,targetId:'a',environment:'test'};
 const source={sourceSha:'b'.repeat(40),catalogCommitSha:'a'.repeat(40),catalogSha256:'c'.repeat(64),artifactSha256:null};
 h.state.semanticCaps={configured:true,repository,target:'pilot'};
 h.state.semanticReads={list_components:{catalogSha256:source.catalogSha256,data:{items:[
   {subject,deployable:true,targetRevision:1,desired:{source,recordId:'1'.repeat(64)},planningState:'QUEUED'}
 ],nextCursor:null}}};
 h.state.semanticSubmissions=[];
 await h.run('loadSemanticRegistry()');h.elements.get('semantic-filter').value='all';
 await h.elements.get('semantic-registry-tab').onclick();
 async function submit(){
   await h.elements.get('semantic-select-all').onclick();
   await h.elements.get('semantic-begin').onclick();
   await h.elements.get('semantic-submit-preview').onclick();
 }
 h.state.semanticSubmitError='pre';await submit();
 assert.equal(h.run('semanticUnknown'),null);
 assert.equal(h.elements.get('semantic-readback').hidden,true);
 h.state.semanticSubmitError='unknown';await submit();
 assert.equal(h.run('semanticUnknown'),h.state.semanticSubmissions[1].requestId);
 assert.equal(h.elements.get('semantic-readback').hidden,false);
 await h.elements.get('semantic-select-all').onclick();
 assert.equal(h.elements.get('semantic-begin').disabled,true);
 assert.equal(h.state.semanticSubmissions.length,2);
});

test('Board retains exact selections across pages and filters; changed snapshot fails closed; row preview is local',async()=>{
 const h=harness();await h.flush();
 const repository='Owner/repo',source={sourceSha:'b'.repeat(40),catalogCommitSha:'a'.repeat(40),catalogSha256:'c'.repeat(64),artifactSha256:null};
 const row=(targetId,extra={})=>({subject:{repository,targetId,environment:'test'},deployable:true,targetRevision:1,
  desired:{source,recordId:'1'.repeat(64)},planningState:'QUEUED',...extra});
 const a=row('a'),b=row('b'),c=row('c',{maintenanceProfile:{beginRequired:true,stateFreeze:false,blockedOperations:[],notes:[]}});
 let changed=false,wrongTarget=false,wrongPlanPin=false,pendingPlan=null;
 const pin={instanceId:'11111111-1111-4111-8111-111111111111',snapshotRevision:9,eventDigest:'d'.repeat(64),
  sourceRevision:11,sourceCursor:source.sourceSha,catalogSha256:source.catalogSha256};
 h.state.semanticCaps={configured:true,repository,target:'pilot'};
 h.state.semanticReads={list_components:params=>({...pin,eventDigest:changed&&params.page.cursor?'e'.repeat(64):pin.eventDigest,
  data:params.page.cursor?{items:[b,c],nextCursor:null}:{items:[a],nextCursor:'cursor'}}),
  plan_batch:async({items})=>{
   const planPin={...pin,eventDigest:wrongPlanPin?'f'.repeat(64):pin.eventDigest};
   const result={...planPin,data:{status:'PLAN_READY',snapshotRevision:pin.snapshotRevision,eventDigest:planPin.eventDigest,
    order:items.map(x=>x.subject),targets:items.map(x=>({...x,source:wrongTarget?{...x.source,sourceSha:'f'.repeat(40)}:x.source,
    maintenance:null,outstandingActions:[],procedure:'docs/Release.md',verification:[]})),buildGroups:[],windowConflicts:[],checks:[]}};
   if(pendingPlan)await pendingPlan;return result;
  }};
 h.state.semanticSubmissions=[];
 await h.run('loadSemanticRegistry()');h.elements.get('semantic-filter').value='all';
 await h.elements.get('semantic-registry-tab').onclick();
 await h.elements.get('semantic-select-all').onclick();assert.equal(h.run('semanticSelected.size'),1);
 const result=h.elements.get('semantic-registry-result'),plan=()=>h.elements.get('semantic-plan').onclick();
 await plan();assert.match(JSON.stringify(result),/План рассчитан/);
 await h.elements.get('semantic-next').onclick();assert.match(JSON.stringify(result),/План рассчитан/);
 h.elements.get('semantic-filter').onchange();assert.match(JSON.stringify(result),/План рассчитан/);assert.equal(h.run('semanticSelected.size'),1,h.elements.get('semantic-registry-status').textContent);
 assert.equal(h.run('semanticChecks[0].checked'),true);
 assert.equal(h.run("semanticRowActions.find(x=>x.row.subject.targetId==='c'&&!x.report).button.disabled"),true);
 await h.run("semanticRowActions.find(x=>x.row.subject.targetId==='b'&&!x.report).button.onclick()");
 assert.equal(h.run('semanticDraft.entries.length'),1);
 assert.equal(h.run('semanticDraft.entries[0].guard.subject.targetId'),'b');
 assert.equal(h.state.semanticSubmissions.length,0);
 await h.elements.get('semantic-clear-selection').onclick();assert.equal(h.run('semanticSelected.size'),0);assert.equal(result.children.length,0);
 h.run('semanticChecks[0].checked=true;semanticChecks[0].onchange()');
 wrongTarget=true;await plan();assert.equal(result.children.length,0);wrongTarget=false;
 wrongPlanPin=true;await plan();assert.equal(result.children.length,0);wrongPlanPin=false;
 let resolve;pendingPlan=new Promise(r=>resolve=r);const late=plan();
 await h.flush();h.run('semanticChecks[0].checked=false;semanticChecks[0].onchange();semanticChecks[1].checked=true;semanticChecks[1].onchange()');
 resolve();await late;pendingPlan=null;assert.equal(result.children.length,0,'late A cannot display after selecting B');
 await plan();assert.match(JSON.stringify(result),/План рассчитан/);
 await h.run('semanticList()');assert.equal(result.children.length,0);await h.elements.get('semantic-select-all').onclick();
 await plan();assert.match(JSON.stringify(result),/План рассчитан/);
 changed=true;await h.elements.get('semantic-next').onclick();
 assert.equal(h.run('semanticSelected.size'),0);assert.equal(h.run('semanticRows.length'),0);
 assert.match(h.elements.get('semantic-registry-status').textContent,/Снимок Registry изменился/);assert.equal(result.children.length,0);
 assert.equal(h.elements.get('semantic-begin').disabled,true);
});


test('Registry unavailable or policy denied is visible, without discovery or effect calls',async()=>{
 for(const failure of [null,{status:403,code:'POLICY_DENIED'},{status:403,code:'PROVIDER_UNAVAILABLE'},{status:500,code:'OUTCOME_UNCONFIRMED'}]){
  const h=harness();await h.flush();
  h.state.semanticCaps={configured:false,discoveryConfigured:true};h.state.semanticCapsError=failure;
  const start=h.requests.length;await h.run('loadSemanticRegistry()');
  assert.equal(h.elements.get('semantic-registry-tab').hidden,false);
  assert.match(h.elements.get('semantic-registry-status').textContent,failure?.code==='POLICY_DENIED'?/DENY/:/UNKNOWN/);
  assert.equal(h.elements.get('semantic-board').disabled,true);
  assert.equal(h.elements.get('semantic-maintenance').disabled,true);
  await h.elements.get('semantic-registry-tab').onclick();
  assert.equal(h.elements.get('semantic-registry-view').hidden,false);
  assert.equal(h.elements.get('semantic-plan').disabled,true);
  assert.equal(h.elements.get('semantic-begin').disabled,true);
  assert.equal(h.elements.get('semantic-report').disabled,true);
  assert.deepEqual(h.requests.slice(start).map(r=>r.url),['/v1/owner/registry/semantic/capabilities']);
 }
});

test('registered CHECK card exposes absent producer and sealed continuation without a false launch',async()=>{
  const h=harness();await h.flush();
  const releaseId='11111111-1111-4111-8111-111111111111';
  h.state.history=[{...row(releaseId),state:'EXECUTED',request:{service:'release',operation:'merge_and_register',target:'fortis-approvals',params:{repository:'AlexPastukhh/fortis-approvals',number:42,classification:'deployment',targets:[{subject:{repository:'AlexPastukhh/fortis-approvals',targetId:'fortis-gateway',environment:'production'},actions:['image-rebuild']},{subject:{repository:'AlexPastukhh/fortis-approvals',targetId:'fortis-registry-pilot',environment:'non-production'},actions:['image-rebuild']}]}}}];
  h.state.checkCard={releaseId,saved:{state:'NOT_FOUND'},ready:{state:'STOP',reason:'CHECK_MATERIAL_NOT_PRODUCED',job:null}};
  await h.elements.get('history-tab').onclick();
  h.elements.get('requests').children[0].onclick();
  const panel=h.elements.get('detail').children.find(e=>e.tag==='section'&&e.children[0].textContent==='Ordinary CHECK');
  assert.ok(panel);
  const detail=panel.children[1],refresh=panel.children[2],check=panel.children[3];
  await refresh.onclick();await h.flush();
  assert.match(detail.textContent,/ожидает штатной подготовки/);
  assert.equal(check.disabled,true);
  h.state.checkCard.saved={state:'CHECK_SEALED',controllerOutcome:{attemptId:'original-attempt'}};
  await refresh.onclick();await h.flush();
  assert.match(detail.textContent,/продолжить исходную попытку, не создавать новую/);
  for(const [deliveryOutcome,expected] of [
    [{phase:'CHECK_SEALED',declined:'Apply'},/отказ владельца до эффекта/],
    [{phase:'STAGED_TARGET_FROZEN',pending:'Backup'},/не повторять эффект/],
    [{phase:'CHECK_SEALED',unused:'Apply'},/исходный допуск эффекта не использован/],
    [{phase:'RETURNED_RECOVERY_HOLD',installed:false},/RECOVERY_HOLD сохранён/],
    [{phase:'NORMAL',completionDigest:'a'.repeat(64)},/Registry receipts подтверждены/]
  ]){
    h.state.checkCard.saved={state:'CHECK_SEALED',controllerOutcome:{attemptId:'original-attempt'},deliveryOutcome};
    await refresh.onclick();await h.flush();
    assert.match(detail.textContent,expected);
    assert.equal(check.disabled,true);
  }
  assert.equal(check.disabled,true);
  assert.equal(h.requests.filter(r=>r.url.includes('/release-handoff/')&&r.opts.method==='POST').length,0);
});

test('RELEASED retains its receipt through wait, invalidation and unavailable readiness',async()=>{
  const h=harness();await h.flush();
  const releaseId='11111111-1111-4111-8111-111111111111';
  h.state.history=[{...row(releaseId),state:'EXECUTED',request:{service:'release',operation:'merge_and_register',target:'fortis-approvals',params:{repository:'AlexPastukhh/fortis-approvals',number:42,classification:'deployment',targets:[{subject:{repository:'AlexPastukhh/fortis-approvals',targetId:'fortis-gateway',environment:'production'},actions:['image-rebuild']},{subject:{repository:'AlexPastukhh/fortis-approvals',targetId:'fortis-registry-pilot',environment:'non-production'},actions:['image-rebuild']}]}}}];
  h.state.checkCard={releaseId,saved:{state:'RELEASED',actionId:'action',approvalId:'approval'},ready:{state:'STOP',reason:'RELEASE_ACTION_WAIT',job:null}};
  await h.elements.get('history-tab').onclick();
  h.elements.get('requests').children[0].onclick();
  const panel=h.elements.get('detail').children.find(e=>e.tag==='section'&&e.children[0].textContent==='Ordinary CHECK');
  const [,detail,refresh,check,recover]=panel.children;
  await refresh.onclick();await h.flush();
  assert.match(detail.textContent,/^RELEASED.*WAIT:/);
  assert.equal(check.disabled,true);assert.equal(recover.disabled,true);
  h.state.checkCard.ready.reason='REGISTRY_CHECKPOINT_CHANGED';
  await refresh.onclick();await h.flush();
  assert.match(detail.textContent,/^RELEASED.*REGISTRY_CHECKPOINT_CHANGED/);
  assert.equal(check.disabled,true);assert.equal(recover.disabled,false);
  h.state.checkCard.ready.reason='WORKER_QUIESCENCE_NOT_CONFIRMED';
  await refresh.onclick();await h.flush();
  assert.match(detail.textContent,/^RELEASED/);assert.equal(recover.disabled,true);
  h.state.checkCard.readinessError='RELEASE_HANDOFF_UNRESOLVED';
  await refresh.onclick();await h.flush();
  assert.match(detail.textContent,/^RELEASED.*readback недоступен/);
  assert.equal(check.disabled,true);assert.equal(recover.disabled,true);
  assert.equal(h.requests.filter(r=>r.url.includes('/release-handoff/')&&r.opts.method==='POST').length,0);
});

test('no-deployment registration does not start a Windows CHECK query',async()=>{
  const h=harness();await h.flush();
  h.state.history=[{...row('registered-docs'),state:'EXECUTED',request:{service:'release',operation:'merge_and_register',
    target:'fortis-approvals',params:{repository:'AlexPastukhh/fortis-approvals',number:42,classification:'no-deployment'}}}];
  await h.elements.get('history-tab').onclick();
  h.elements.get('requests').children[0].onclick();
  assert.equal(h.elements.get('detail').children.some(e=>e.tag==='section'&&e.children[0].textContent==='Ordinary CHECK'),false);
  assert.equal(h.requests.some(r=>r.url.includes('/release-handoff/')),false);
});

test('original release URL survives reload outside visible history and separates NORMAL from current Installed',async()=>{
 const id='12345678-1234-4234-8234-123456789abc',repository='AlexPastukhh/fortis-approvals';
 const subjects=['fortis-gateway','fortis-registry-pilot'].map(targetId=>({repository,targetId,environment:targetId==='fortis-gateway'?'production':'non-production'}));
 const original={...row(id),state:'EXECUTED',request:{service:'release',operation:'merge_and_register',
  target:'fortis-approvals',params:{repository,number:42,classification:'deployment',
   targets:subjects.map(subject=>({subject,actions:['image-rebuild']}))}}};
 const initial={hash:'#release/'+id,originals:{[id]:original},history:[],
  semanticCaps:{configured:true,repository,target:'registry'},
  semanticReads:{get_component:({subject})=>({snapshotRevision:31,data:{subject,
   installed:{validity:'LAST_ACCEPTED_TECHNICAL_OBSERVATION',source:{sourceSha:'b'.repeat(40)},observedAt:'2026-12-13T00:00:00Z'},
   desired:{source:{sourceSha:'c'.repeat(40)}}}})},
  checkCard:{releaseId:id,saved:{state:'CHECK_SEALED',controllerOutcome:{attemptId:'original-attempt'},
   deliveryOutcome:{phase:'NORMAL',completionDigest:'a'.repeat(64)}}}};
 for(const ask of [false,true]){
  const h=harness({...initial,semanticAsk:ask?'get_component':undefined});await h.flush();
  assert.equal(h.location.hash,'#release/'+id);
  assert.equal(h.requests.some(r=>r.url==='/v1/owner/requests/'+id),true);
  const panel=h.elements.get('detail').children.find(e=>e.tag==='section'&&e.children[0].textContent==='Ordinary CHECK');
  assert.ok(panel);assert.match(panel.children[1].textContent,/Исторический NORMAL/);
  const installed=panel.children[5];
  assert.equal(panel.children[3].disabled,true);
  assert.match(JSON.stringify(installed),ask?/UNKNOWN/:/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/);
  assert.equal(h.requests.filter(r=>r.url.endsWith('/read')).length,0);
  assert.equal(h.requests.filter(r=>r.url.includes('/release-handoff/')&&r.opts.method==='POST').length,0);
  await h.elements.get('history-tab').onclick();assert.equal(h.location.hash,'#view/history');
  h.location.hash='#release/'+id;await h.listeners.popstate();await h.flush();
  assert.equal(h.requests.filter(r=>r.url==='/v1/owner/requests/'+id).length>=2,true);
 }
});
test('unproven release address never queries Windows and does not fall back to another object',async()=>{
 const id='12345678-1234-4234-8234-123456789abc';
 const original={...row(id),state:'EXECUTED',request:{service:'release',operation:'merge_and_register',
  target:'fortis-approvals',params:{repository:'AlexPastukhh/fortis-approvals',classification:'no-deployment'}}};
 const h=harness({hash:'#release/'+id,originals:{[id]:original}});await h.flush();
 assert.match(JSON.stringify(h.elements.get('detail')),/UNKNOWN/);
 assert.equal(h.requests.some(r=>r.url.includes('/release-handoff/')),false);
});

test('dashboard uses bounded independent reads, no scan or ASK, and exact original one-hop navigation',async()=>{
 const id='12345678-1234-4234-8234-123456789abc',rid='12345678-1234-4234-8234-123456789abd';
 const pending=row(id);
 const release={...row(rid),state:'EXECUTED',request:{service:'release',operation:'merge_and_register',
   target:'fortis-approvals',params:{repository:'AlexPastukhh/fortis-approvals',classification:'deployment',number:42,
     targets:[]}}};
 const h=harness({pending:[pending],history:[release],unresolvedError:true,originals:{[id]:pending,[rid]:release},
   checkCard:{releaseId:rid,saved:{state:'NOT_FOUND'},ready:{state:'STOP',reason:'CHECK_MATERIAL_NOT_PRODUCED',job:null}}});
 await h.flush();
 assert.equal(h.elements.get('dashboard-view').hidden,false);
 assert.equal(h.elements.get('approval-view').hidden,true);
 assert.match(JSON.stringify(h.elements.get('dashboard-problems')),/UNKNOWN/);
 assert.equal(h.elements.get('unresolved-count').textContent,' · ?');
 assert.match(JSON.stringify(h.elements.get('dashboard-decisions')),/synthetic/);
 assert.match(JSON.stringify(h.elements.get('dashboard-work')),/зарегистрирован/);
 assert.equal(h.requests.filter(r=>r.opts.method==='POST').length,0);
 assert.equal(h.requests.some(r=>r.url.includes('/release-handoff/')),false);
 const decision=h.elements.get('dashboard-decisions').children.find(e=>e.className==='dashboard-row');
 await decision.onclick();await h.flush();
 assert.equal(h.location.hash,'#request/'+id);
 assert.equal(h.requests.some(r=>r.url==='/v1/owner/requests/'+id),true);
 assert.equal(h.elements.get('approval-view').hidden,false);
 await h.elements.get('dashboard-tab').onclick();await h.flush();
 const original=h.elements.get('dashboard-work').children.find(e=>e.className==='dashboard-row');
 await original.onclick();await h.flush();
 assert.equal(h.location.hash,'#release/'+rid);
 assert.equal(h.elements.get('release-navigation').hidden,false);
 assert.equal(h.requests.filter(r=>r.opts.method==='POST').length,0);
 await h.elements.get('releases-tab').onclick();
 assert.match(h.elements.get('release-coverage').textContent,/не полный реестр/);
 assert.equal(h.elements.get('requests').children.length,1);
 h.state.historyError=true;await h.elements.get('dashboard-tab').onclick();
 assert.match(JSON.stringify(h.elements.get('dashboard-work')),/UNKNOWN/);
 assert.match(JSON.stringify(h.elements.get('dashboard-decisions')),/synthetic/);
 assert.equal(h.requests.filter(r=>r.opts.method==='POST').length,0);
});
test('workspace address reload and PR filter retain safe navigation without requests or discovery',async()=>{
 const h=harness({hash:'#view/pending',pending:[row('non-pr'),
  {...row('pr'),request:{service:'release',operation:'merge_and_register',target:'fortis-approvals',
  params:{repository:'Owner/repo',number:42}}}]});await h.flush();
 assert.equal(h.elements.get('request-navigation').hidden,false);
 assert.equal(h.elements.get('dashboard-view').hidden,true);
 assert.equal(h.elements.get('requests').children.length,2);
 h.elements.get('request-kind').value='pr';h.elements.get('request-kind').onchange();
 assert.equal(h.elements.get('requests').children.length,1);
 assert.match(h.elements.get('requests').children[0].textContent,/PR #42/);
 await h.elements.get('settings-tab').onclick();
 assert.equal(h.elements.get('settings-view').hidden,false);
 assert.equal(h.elements.get('discovery-workspace').hidden,true);
 assert.equal(h.requests.filter(r=>r.opts.method==='POST').length,0);
});

test('original approved owner read resumes only explicitly after reload',async()=>{
 const id='12345678-1234-4234-8234-123456789abc',repository='Owner/repo',actor='owner-actor';
 const q={requestId:id,service:'registry',operation:'get_component',target:'scope',params:{subject:{
  repository,targetId:'app',environment:'test'}},reason:'Owner Portal'};
 const original={...row(id),actor,state:'EXECUTED',request:{service:'read-authorization',operation:'approve',target:'scope',
  params:{actor,query:q}},result:{readApproved:true}};
 const h=harness({hash:'#request/'+id,originals:{[id]:original},
  semanticCaps:{configured:true,repository,target:'scope',ownerActor:actor},
  originalRead:{requestId:id,data:{confirmed:true}}});
 await h.flush();
 const posts=()=>h.requests.filter(r=>r.url.endsWith('/read-original'));
 assert.equal(posts().length,0);
 const controls=h.elements.get('detail').children.find(e=>e.className==='detail-actions');
 const btn=controls.children.find(e=>e.tag==='button'&&e.textContent.includes('исходному разрешению'));
 assert.ok(btn);await btn.onclick();await btn.onclick();
 assert.equal(posts().length,1);assert.deepEqual(JSON.parse(posts()[0].opts.body),{requestId:id});
 assert.match(JSON.stringify(controls),/Исходное чтение получено/);
 const foreign=harness({hash:'#request/'+id,originals:{[id]:{...original,actor:'agent-1',
  request:{...original.request,params:{actor:'agent-1',query:q}}}},semanticCaps:{configured:true,repository,target:'scope',ownerActor:actor}});
 await foreign.flush();
 assert.doesNotMatch(JSON.stringify(foreign.elements.get('detail')),/Прочитать по исходному разрешению/);
});

 test('registered single-target release retains its card without Windows pair query',async()=>{
 const id='12345678-1234-4234-8234-123456789abc',repository='AlexPastukhh/fortis-approvals';
 const original={...row(id),state:'EXECUTED',request:{service:'release',operation:'merge_and_register',target:'fortis-approvals',params:{repository,number:43,classification:'deployment',targets:[{subject:{repository,targetId:'fortis-gateway',environment:'production'},actions:['image-rebuild']}]}}};
 const h=harness({hash:'#release/'+id,originals:{[id]:original}});await h.flush();
 assert.equal(h.location.hash,'#release/'+id);
 assert.match(JSON.stringify(h.elements.get('detail')),/не парная доставка/);
 assert.equal(h.requests.some(r=>r.url.includes('/release-handoff/')),false);
 });

test('owner incident navigation keeps exact unresolved, pending and history rows distinct',async()=>{
 const ids=['12345678-1234-4234-8234-123456789ab1','12345678-1234-4234-8234-123456789ab2','12345678-1234-4234-8234-123456789ab3'];
 const p=row(ids[0]),u={...row(ids[1]),state:'UNCERTAIN'},h0={...row(ids[2]),state:'EXECUTED'};
 const h=harness({pending:[p],unresolved:{items:[u],total:1,truncated:false},history:[h0],
  originals:{[ids[0]]:p,[ids[1]]:u,[ids[2]]:h0}});
 await h.flush();
 const list=()=>h.elements.get('requests').children.map(e=>e.dataset.requestId);
 await h.elements.get('requests-tab').onclick();assert.deepEqual(list(),[ids[0]]);
 await h.elements.get('unresolved-tab').onclick();assert.deepEqual(list(),[ids[1]]);
 assert.equal(h.elements.get('unresolved-tab')['aria-pressed'],'true');
 h.elements.get('requests').children[0].onclick();
 assert.equal(h.location.hash,'#request/'+ids[1]);
 await h.timers[0].f();await h.flush();
 assert.ok(h.requests.some(r=>r.url==='/v1/owner/requests/'+ids[1]));
 assert.match(h.elements.get('detail-feedback').textContent,/Результат неизвестен/);
 await h.elements.get('history-tab').onclick();assert.deepEqual(list(),[ids[2]]);
 assert.equal(h.elements.get('unresolved-count').textContent,' · 1');
 await h.elements.get('unresolved-tab').onclick();assert.deepEqual(list(),[ids[1]]);
 h.state.unresolvedError=true;await h.timers[0].f();await h.flush();
 assert.deepEqual(list(),[]);
 assert.equal(h.elements.get('unresolved-count').textContent,' · ?');
 assert.match(h.elements.get('status').textContent,/UNKNOWN/);
 assert.equal(h.requests.filter(r=>r.opts.method==='POST').length,0);
});
test('ordinary decision controls precede long preview and do not send decisions on open',async()=>{
 const p={...row('12345678-1234-4234-8234-123456789abc'),preview:{before:'x'.repeat(8000),after:'y'.repeat(8000)}};
 const h=harness({pending:[p]});await h.flush();
 await h.elements.get('requests-tab').onclick();h.elements.get('requests').children[0].onclick();
 const children=h.elements.get('detail').children;
 const actions=children.findIndex(e=>e.className==='detail-actions');
 const preview=children.findIndex(e=>e.tag==='pre');
 assert.ok(actions>=0&&preview>actions);
 assert.deepEqual(children[actions].children.filter(e=>e.tag==='button').map(e=>e.textContent),['Подтвердить','Отклонить']);
 assert.ok(children[preview].textContent.length>16000);
 assert.equal(h.requests.filter(r=>r.opts.method==='POST').length,0);
});
