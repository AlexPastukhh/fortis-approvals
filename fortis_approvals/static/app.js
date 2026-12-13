'use strict';
const $=id=>document.getElementById(id);
let csrf=null,selected=null,tab='dashboard',pendingIds=null,pollBusy=false,decisionBusy=false;
let ownerReadback={pending:null,unresolved:null,history:null};
let shellConfigured=false,shellBusy=false;
let originalOpenEpoch=0;
const originalUuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const pollingIntervalMs=5000;
function status(message,error=false){$('status').textContent=message;$('status').classList.toggle('error',error);}
async function api(path,body=null,secured=false){
 const headers={'Accept':'application/json'};
 if(body!==null){headers['Content-Type']='application/json';if(secured)headers['X-Fortis-CSRF']=csrf;}
 const response=await fetch(path,{method:body===null?'GET':'POST',headers,credentials:'same-origin',cache:'no-store',
  ...(body===null?{}:{body:JSON.stringify(body)})});
 const data=await response.json();if(!response.ok){const error=new Error(data.error||`HTTP ${response.status}`);error.httpStatus=response.status;error.preEffect=data.preEffect===true;error.requestId=data.requestId;error.discoveryDiagnostic=data.diagnostic;throw error;}
 return data;
}
const decode=text=>Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const encode=value=>btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function ceremony(begin,registration=false){
 if(!isSecureContext||!navigator.credentials)throw Error('WebAuthn требует HTTPS или localhost.');
 const options=begin.options.publicKey;
 let credential;
 if(registration){
  const publicKey=PublicKeyCredential.parseCreationOptionsFromJSON?
    PublicKeyCredential.parseCreationOptionsFromJSON(options):
    {...options,challenge:decode(options.challenge),user:{...options.user,id:decode(options.user.id)},
     excludeCredentials:options.excludeCredentials?.map(v=>({...v,id:decode(v.id)}))};
  credential=await navigator.credentials.create({publicKey});
 }else{
  const publicKey=PublicKeyCredential.parseRequestOptionsFromJSON?
    PublicKeyCredential.parseRequestOptionsFromJSON(options):
    {...options,challenge:decode(options.challenge),allowCredentials:options.allowCredentials?.map(v=>({...v,id:decode(v.id)}))};
  credential=await navigator.credentials.get({publicKey});
 }
 if(!credential)throw Error('Операция отменена.');
 if(credential.toJSON)return credential.toJSON();
 const r=credential.response,standard={id:credential.id,rawId:encode(credential.rawId),type:credential.type,
  clientExtensionResults:credential.getClientExtensionResults()};
 if(registration)return {...standard,response:{clientDataJSON:encode(r.clientDataJSON),
  attestationObject:encode(r.attestationObject),transports:r.getTransports?.()||[]}};
 return {...standard,response:{clientDataJSON:encode(r.clientDataJSON),
  authenticatorData:encode(r.authenticatorData),signature:encode(r.signature),
  userHandle:r.userHandle==null?null:encode(r.userHandle)}};
}
function signedOut(message){
 originalOpenEpoch++;csrf=null;pendingIds=null;selected=null;ownerReadback={pending:null,unresolved:null,history:null};
 renderDashboard();$('requests').replaceChildren();$('workspace-freshness').textContent='Последнее подтверждённое чтение: неизвестно.';document.title='Fortis Approvals';
 $('workspace').hidden=true;$('signin').hidden=false;$('detail').replaceChildren();
 $('powershell-command').value='';$('powershell-result').textContent='Команды ещё не выполнялись.';
 shellConfigured=false;$('powershell-execute').disabled=true;
 if($('policy-review-button'))clearPolicyReview('Сессия владельца завершена.');
 policyPreviewRow=null;providerInventory=null;policyReviewCapabilities=null;
 resetLocalDenyPanel();resetUnifiedPolicyPanel();
 semanticDiscoveryExpected=null;semanticDiscoveryUnconfirmed=false;
 resetRegistryFunctional();resetSemanticRegistry();
 if(message)status(message,true);
}
async function login(){const begin=await api('/v1/login/begin',{});const response=await ceremony(begin);
 const result=await api('/v1/login/finish',{ceremonyId:begin.ceremonyId,response});csrf=result.csrf;
 $('signin').hidden=true;$('registration').hidden=true;$('workspace').hidden=false;status('Вход подтверждён');
 pendingIds=null;switchWorkspaceTab('dashboard',true);await refresh();await loadRegistryFunctional();await loadSemanticRegistry();await restoreOriginalAddress();}
function notifyOnNewPending(rows){
 const next=new Set(rows.map(r=>r.requestId));
 if(pendingIds!==null){
  const added=rows.filter(r=>!pendingIds.has(r.requestId));
  if(added.length){
   status(`Новых заявок: ${added.length}`);
   if('Notification' in window && Notification.permission==='granted'){
    try{const notification=new Notification('Fortis Approvals: новая заявка',
      {body:`Ожидают подтверждения: ${next.size}`,tag:'fortis-pending',renotify:true});
     notification.onclick=()=>{window.focus();notification.close();};}
    catch(_error){/* browser can disable notifications; queue remains visible */}
   }
  }
 }
 pendingIds=next;
 document.title=(next.size?`(${next.size}) `:'')+'Fortis Approvals';
 $('pending-count').textContent=next.size?` · ${next.size}${next.size>=100?'+':''}`:'';
 $('workspace-pending-count').textContent=$('pending-count').textContent;
}
function render(rows){
 if(['pending','unresolved','history'].includes(tab)&&$('request-kind').value==='pr')
  rows=rows.filter(isPRRequest);
 $('requests').replaceChildren();
 for(const row of rows){const btn=document.createElement('button');btn.type='button';btn.dataset.requestId=row.requestId;
  btn.textContent=requestLabel(row);
  btn.onclick=()=>tab==='releases'?openOriginal(row):show(row,true);$('requests').append(btn);}
 if(selected){const matching=rows.find(r=>r.requestId===selected.requestId);
  if(matching && !decisionBusy && (matching.state!==selected.state || matching.fingerprint!==selected.fingerprint))show(matching);
 }
 if(!selected && !$('detail').childElementCount){const p=document.createElement('p');p.textContent='Выберите заявку.';$('detail').append(p);}
}
function isPRRequest(row){return row.request?.service==='release'&&row.request.operation==='merge_and_register';}
function requestLabel(row){
 const r=row.request,p=r.params??{};
 const name=isPRRequest(row)?'PR #'+(p.number??'?')+' · '+(p.repository??r.target):r.service+' · '+r.operation+' · '+r.target;
 return name+' · '+(isRegisteredOriginal(row)?'зарегистрирован (доставка отдельно)':row.state);
}
function ownerHistoryRows(){return ownerReadback.history?.items??[];}
function releaseRows(){
 // An EXECUTED merge is a known original registration, not a proof of
 // delivery state. Deduplicate only exact original IDs from owning lists.
 const found=new Map();
 for(const r of [...(ownerReadback.pending?.items??[]),...(ownerReadback.unresolved?.items??[]),...ownerHistoryRows()])
  if(isRegisteredOriginal(r)&&originalUuid.test(r.requestId))found.set(r.requestId,r);
 return [...found.values()];
}
async function openOriginal(row){
 const hash=originalAddress(row);
 if(!hash)return;
 setOriginalAddress(hash,true);await restoreOriginalAddress();
}
function renderDashboard(){
 function panel(id,title,rows,empty,coverage,destination,linkText,limit=3){
  const area=$(id);area.replaceChildren();
  const heading=document.createElement('h3');heading.textContent=title;area.append(heading);
  const note=document.createElement('p');note.className='small';note.textContent=coverage;area.append(note);
  if(!rows.length){const p=document.createElement('p');p.textContent=empty;area.append(p);}
  for(const row of rows.slice(0,limit)){
   if(!originalUuid.test(row.requestId))continue;
   const item=document.createElement('button');item.type='button';item.className='dashboard-row';item.textContent=requestLabel(row);
   item.onclick=action(()=>openOriginal(row));area.append(item);
  }
  const link=document.createElement('button');link.type='button';link.textContent=linkText;
  link.onclick=action(async()=>{switchWorkspaceTab(destination);await refresh();});area.append(link);
 }
 const p=ownerReadback.pending,u=ownerReadback.unresolved,h=ownerReadback.history;
 const pending=p?.items??[],unresolved=u?.items??[],releases=releaseRows();
 const problems=new Set(unresolved.map(r=>r.requestId)),decisions=new Set(pending.map(r=>r.requestId));
 const work=ownerHistoryRows().filter(r=>['APPROVED','DISPATCHED'].includes(r.state)&&
   !problems.has(r.requestId)&&!decisions.has(r.requestId));
 const workIds=new Set(work.map(r=>r.requestId));
 for(const r of releases)if(!workIds.has(r.requestId)&&!problems.has(r.requestId)&&!decisions.has(r.requestId))work.push(r);
 panel('dashboard-decisions','Нужно ваше решение',pending,
  p?'В прочитанной очереди решений нет.':'UNKNOWN · очередь не прочитана.',
  p?'Загружено '+pending.length+(pending.length>=100?'+ (ограниченная выборка)':''):'Данные недоступны.','pending','Все ожидающие');
 panel('dashboard-problems','Требуют разбора',unresolved,
  u&&!u.truncated&&u.total===0?'В прочитанной области инцидентов нет.':'UNKNOWN · полное отсутствие проблем не подтверждено.',
  u?'Загружено '+unresolved.length+' из '+u.total+(u.truncated?' · часть списка':''):'Данные недоступны.','unresolved','Все инциденты');
 panel('dashboard-work','В работе и в ожидании',work,
  'Нет найденных карточек в прочитанной выборке. Это не отсутствие активной доставки.',
  h?'Последняя страница истории: '+h.items.length+' записей; регистрация не доказывает текущую фазу доставки.':'История недоступна · UNKNOWN.',
  'releases','Все найденные выпуски');
}
function renderDashboardDiscovery(){
 const box=$('dashboard-discovery');box.replaceChildren();
 box.hidden=!semanticCaps?.discoveryConfigured;
 if(box.hidden)return;
 const title=document.createElement('h3');title.textContent='Проверка PR';box.append(title);
 box.append(line('Исход',!semanticDiscoveryKnown?'UNKNOWN':semanticDiscoveryAttempt?
  semanticDiscoveryAttempt.state+' · '+(semanticDiscoveryAttempt.acknowledged?'подтверждён':'нужна сверка'):'Нет сохранённой попытки'));
 const link=document.createElement('button');link.type='button';link.textContent='Открыть проверку PR';
 link.onclick=action(async()=>{switchWorkspaceTab('pending');$('request-kind').value='pr';await refresh();});box.append(link);
}
function renderReleaseList(){
 const rows=releaseRows();
 $('release-coverage').textContent='Найдено '+rows.length+' зарегистрированных выпусков из доступной ограниченной истории; не полный реестр. '+
  (ownerReadback.history?'История прочитана.':'История UNKNOWN.');
 // No assertion of current state from a registration alone. Only exact
 // owning readback can classify a release as completed or active.
 render(rows);
}
async function refresh(){
 if(!csrf||pollBusy||decisionBusy)return;
 pollBusy=true;
 const session=csrf,active=()=>csrf===session;
 try{
  // Independent passive reads; failure of one does not erase another
  // source or turn unavailable data into a confirmed empty list.
  try{
   const pending=await api('/v1/owner/pending');
   if(!active())return;
   if(!Array.isArray(pending))throw Error('PENDING_UNKNOWN');
   ownerReadback.pending={items:pending};notifyOnNewPending(pending);
  }catch(err){
   if(!active())return;
   ownerReadback.pending=null;$('pending-count').textContent=' · ?';$('workspace-pending-count').textContent=' · ?';
   if(err.httpStatus===403)throw err;
  }
  try{
   const unresolved=await api('/v1/owner/unresolved');
   if(!active())return;
   if(!Array.isArray(unresolved.items)||!Number.isSafeInteger(unresolved.total)||
       unresolved.total<unresolved.items.length||typeof unresolved.truncated!=='boolean')throw Error('UNRESOLVED_UNKNOWN');
   ownerReadback.unresolved=unresolved;$('unresolved-tab').disabled=false;
   $('unresolved-count').textContent=unresolved.total?' · '+unresolved.total:'';
  }catch(err){
   if(!active())return;
   ownerReadback.unresolved=null;$('unresolved-count').textContent=' · ?';
   $('unresolved-tab').disabled=err.httpStatus===404;
   if(err.httpStatus===403)throw err;
  }
  if(['dashboard','releases','history'].includes(tab)){
   try{
    const history=await api('/v1/owner/history');
    if(!active())return;
    if(!Array.isArray(history))throw Error('HISTORY_UNKNOWN');
    ownerReadback.history={items:history};
   }catch(err){
    if(!active())return;
    ownerReadback.history=null;
    if(err.httpStatus===403)throw err;
   }
  }
  if(!active())return;
  $('workspace-freshness').textContent='Очередь: '+(ownerReadback.pending?'прочитана':'UNKNOWN')+
   ' · инциденты: '+(ownerReadback.unresolved?'прочитаны':'UNKNOWN')+' · '+new Date().toLocaleString('ru-RU');
  if(tab==='dashboard')renderDashboard();
  else if(tab==='releases')renderReleaseList();
  else if(['pending','unresolved','history'].includes(tab)){
   const value=ownerReadback[tab];
   render(value?.items??[]);
   if(!value)status('Список недоступен · UNKNOWN',true);
  }
  if(ownerReadback.unresolved?.truncated&&tab==='unresolved')status(
    'Список ограничен. Есть ещё блокирующие заявки.',true);
  if(selected&&!decisionBusy){
   const id=selected.requestId;
   const current=await api('/v1/owner/requests/'+id);
   if(active()&&selected&&selected.requestId===id&&current.requestId===id&&
     (selected.state!==current.state||selected.fingerprint!==current.fingerprint))show(current);
  }
 }catch(err){if(!active())return;if(err.httpStatus===403){signedOut('Сессия истекла — войдите снова.');}
  else status('Нет связи с сервисом: '+err.message,true);
 }finally{pollBusy=false;}
}
function line(label,value){const p=document.createElement('p');const b=document.createElement('strong');b.textContent=label+': ';
 p.append(b,document.createTextNode(String(value??'—')));return p;}
function detailFeedback(message,error=false){
 const element=$('detail-feedback');
 if(element){element.textContent=message;element.classList.toggle('error',error);}
}
function lockDetailActions(locked){
 for(const button of $('detail').querySelectorAll('.detail-actions button')){
  button.disabled=locked||button.dataset.policyDenied==='true';
 }
}
function isRegisteredOriginal(row){
 return row.request?.service==='release'&&row.request.operation==='merge_and_register'&&
  row.state==='EXECUTED'&&row.request.params?.classification==='deployment'&&
  row.request.target==='fortis-approvals'&&row.request.params.repository==='AlexPastukhh/fortis-approvals';
}
function isOrdinaryOriginal(row){
 if(!isRegisteredOriginal(row))return false;
 const p=row.request.params,targets=p.targets;
 return Array.isArray(targets)&&[['fortis-gateway','production'],['fortis-registry-pilot','non-production']].every(([id,env])=>
  targets.some(t=>t?.subject?.repository===p.repository&&t.subject.targetId===id&&t.subject.environment===env));
}
function originalAddress(row){
 return originalUuid.test(row.requestId)?'#'+(isRegisteredOriginal(row)?'release':'request')+'/'+row.requestId:'';
}
function setOriginalAddress(hash,push=false){
 if(!window.location||!window.history||window.location.hash===hash)return;
 window.history[push?'pushState':'replaceState'](null,'',window.location.pathname+window.location.search+hash);
}
async function restoreOriginalAddress(){
 if(!csrf)return;
 const hash=window.location?.hash??'',match=/^#(request|release)\/([0-9a-f-]{36})$/.exec(hash);
 const view=/^#view\/(dashboard|pending|unresolved|history|releases|semantic-registry|providers|powershell|settings)$/.exec(hash);
 if(view){
  originalOpenEpoch++;selected=null;$('detail').replaceChildren();
  switchWorkspaceTab(view[1],true);await refresh();
  if(view[1]==='semantic-registry'&&semanticCaps)await semanticList();
  if(view[1]==='providers')await loadProviderInventory();
  if(view[1]==='powershell')await loadOwnerShell();
  return;
 }
 const n=++originalOpenEpoch,session=csrf;
 if(!match||!originalUuid.test(match[2])){
  selected=null;$('detail').replaceChildren();
  return;
 }
 const [_,kind,id]=match;
 selected=null;switchWorkspaceTab(kind==='release'?'releases':'history',true);
 if(kind==='release')renderReleaseList();else render(ownerHistoryRows());
 $('detail').replaceChildren(line('Исходный ID',id),line('Статус','Чтение исходной карточки…'));
 const current=()=>csrf===session&&originalOpenEpoch===n&&window.location?.hash===hash;
 try{
  const row=await api('/v1/owner/requests/'+id);
  if(!current())return;
  if(row.requestId!==id||!row.request||(kind==='release'&&!isRegisteredOriginal(row)))throw Error('Исходный объект не подтверждён');
  show(row,false,true);
 }catch(e){
  if(!current())return;
  if(e.message==='OWNER_SESSION_REQUIRED'){signedOut('Сессия истекла — войдите снова.');return;}
  $('detail').replaceChildren(line('Исходный ID',id),line('Статус','UNKNOWN · '+e.message));
 }
}
window.addEventListener?.('popstate',()=>restoreOriginalAddress());
window.addEventListener?.('hashchange',()=>restoreOriginalAddress());
function show(row,pushAddress=false,autoRead=false){
 originalOpenEpoch++;setOriginalAddress(originalAddress(row),pushAddress);selected=row;const area=$('detail');area.replaceChildren();
 const h=document.createElement('h2');h.textContent=row.request.service+' · '+row.request.operation;
 area.append(h,line('Состояние',row.state));
 const machinePowerShell=row.request.service==='powershell'&&row.request.operation==='execute';
 if(machinePowerShell){
  const warn=document.createElement('p');
  warn.textContent='⚠ PowerShell от ИИ: произвольная команда под Windows-пользователем. Нет песочницы или автоматической проверки безопасности. Каждое исполнение требует отдельного WebAuthn ASK.';
  area.append(warn,line('Инициатор',row.actor||'—'),line('Windows target',row.request.target));
  area.append(line('SHA256 команды',row.preview?.commandSha256||'—'));
  const label=document.createElement('h3');label.textContent='Полная команда — изучите до решения';
  const command=document.createElement('pre');
  command.textContent=row.request.params?.command||'';
  command.className='machine-command-preview';
  area.append(label,command);
  if(command.textContent.length===0||row.preview?.command!==command.textContent){
   const err=document.createElement('p');
   err.textContent='Команда отсутствует или не совпадает с preview. Подтверждение заблокировано.';
   area.append(err);
  }
 }
 if(row.request.service==='release'&&row.request.operation==='merge_and_register'){
  const p=row.request.params;
  if(/^[-A-Za-z0-9_.]+\/[-A-Za-z0-9_.]+$/.test(p.repository)
     &&Number.isInteger(p.number)&&p.number>0&&p.number<=1000000){
   const pr=document.createElement('a');pr.href='https://github.com/'+p.repository+'/pull/'+p.number;
   pr.target='_blank';pr.rel='noopener noreferrer';pr.textContent=p.repository+' #'+p.number;
   const checks=document.createElement('a');checks.href=pr.href+'/checks';
   checks.target='_blank';checks.rel='noopener noreferrer';checks.textContent='Проверки GitHub';
   const links=document.createElement('p');links.append(pr,document.createTextNode(' · '),checks);
   area.append(links,line('HEAD',p.headSha),line('Base',p.baseSha),
    line('Release Impact',p.classification==='no-deployment'?'Без развёртывания':
     p.targets.map(t=>t.subject.targetId+' · '+t.subject.environment+' · '+t.actions.join(', ')).join('; ')),
    line('Ревизия Registry',p.expectedSourceRevision));
  }
 }
 const controls=document.createElement('div');controls.className='detail-actions';
 const feedback=document.createElement('p');feedback.id='detail-feedback';
 feedback.setAttribute('role','status');feedback.setAttribute('aria-live','polite');
 if(row.state==='PENDING'){
  for(const [decision,title] of [['approve','Подтвердить'],['reject','Отклонить']]){
   const btn=document.createElement('button');btn.type='button';btn.textContent=title;
   const invalidMachine=machinePowerShell&&(row.preview?.command!==row.request.params?.command||
     !row.request.params?.command||row.requiresStrongProof!==true);
   if(decision==='approve'&&(row.approvalAllowed===false||invalidMachine)){
    btn.disabled=true;btn.dataset.policyDenied='true';
    btn.title=invalidMachine?'Требуется полный совпадающий preview и WebAuthn':'Подтверждение этой операции отключено';
   }else btn.onclick=action(()=>decide(row,decision));
   controls.append(btn);
  }
 }
 if(row.request.service==='release'&&row.request.operation==='merge_and_register'
    &&['REJECTED','EXPIRED','STALE'].includes(row.state)&&row.failure!=='MERGE_ALREADY_EXTERNAL'){
  const button=document.createElement('button');button.type='button';button.textContent='Предложить снова';
  button.onclick=action(async()=>{
   const next=await api(semanticPrefix+'/repropose',{requestId:row.requestId},true);
   switchWorkspaceTab('pending');await refresh();
   show(await api('/v1/owner/requests/'+next.requestId));
  });
  controls.append(button);
 }
 if(row.mergeRegistrationAvailable===true || row.failure==='MERGE_ALREADY_EXTERNAL'){
  const external=row.failure==='MERGE_ALREADY_EXTERNAL';
  const btn=document.createElement('button');btn.type='button';
  btn.textContent=external?'Зарегистрировать merge из GitHub':'Зарегистрировать подтверждённый merge';
  btn.onclick=action(()=>registerReviewedMerge(row,external));controls.append(btn);
 }
 if(['UNCERTAIN','DISPATCHED'].includes(row.state)){
  const btn=document.createElement('button');btn.type='button';
  btn.textContent='Проверить подтверждение (receipt)';
  btn.onclick=action(()=>reconcileUncertain(row));controls.append(btn);
 }
 if(['APPROVED','DISPATCHED','UNCERTAIN','CLOSED_UNCONFIRMED',
     'CANCELLED_BEFORE_DISPATCH'].includes(row.state)){
  const assess=document.createElement('button');assess.type='button';
  assess.textContent='Автопроверка результата';
  assess.title='Только чтение сохранённых событий и receipts, без запуска операции.';
  assess.onclick=action(()=>assessIncident(row));controls.append(assess);
 }
 const originalRead=row.request.service==='read-authorization'&&row.request.operation==='approve'&&
  row.state==='EXECUTED'&&row.result?.readApproved===true&&
  semanticCaps?.ownerActor===row.actor&&row.request.params?.actor===row.actor&&
  row.request.params?.query?.service==='registry'&&
  row.request.params.query.requestId===row.requestId&&row.request.target===semanticCaps.target;
 if(originalRead){
  const read=document.createElement('button');read.type='button';
  read.textContent='Прочитать по исходному разрешению (однократно)';
  const result=document.createElement('pre');result.setAttribute('role','status');
  read.onclick=action(async()=>{
   if(read.disabled||selected!==row)return;
   const session=csrf;read.disabled=true;
   try{
    const out=await api(semanticPrefix+'/read-original',{requestId:row.requestId},true);
    if(csrf!==session||selected!==row)return;
    if(out.requestId!==row.requestId||!out.data)throw Error('Исходное чтение не подтверждено');
    result.textContent='Исходное чтение получено · '+row.requestId+'\n'+JSON.stringify(out.data,null,2);
   }catch(e){if(csrf===session&&selected===row)result.textContent='Чтение не подтверждено: '+e.message+
     ' · разрешение могло быть использовано; автоматически повторять нельзя.';}
  });
  controls.append(read,result);
 }
 if(row.state==='APPROVED'){
  const cancel=document.createElement('button');cancel.type='button';
  cancel.textContent='Отменить до выполнения';
  cancel.title='Отмена разрешена только пока Gateway не зафиксировал DISPATCHED.';
  cancel.onclick=action(()=>cancelApproved(row));controls.append(cancel);
 }
 if(row.state==='UNCERTAIN'){
  const close=document.createElement('button');close.type='button';
  close.textContent='Закрыть заявку';
  close.title='Закрыть как CLOSED_UNCONFIRMED. Итог операции не подтверждён.';
  close.onclick=action(()=>closeIncident(row));
  controls.append(close);
 }

 // Machine PowerShell preview precedes any approve control. Existing
 // non-machine actions retain their current ordering and UI behavior.
 area.append(controls,feedback);
 if(row.state==='UNCERTAIN')detailFeedback(
  'Результат неизвестен: действие могло выполниться. Не повторяйте его. Проверка receipt ничего не запускает.',true);
 else if(row.state==='DISPATCHED')detailFeedback(
  'Операция передана исполнителю. Её не следует повторять.');
 else if(row.state==='APPROVED')detailFeedback(
  'Решение принято, выполнение ещё не подтверждено.');
 else if(row.state==='PENDING'){
  if(row.request.service==='release-check-authorization')detailFeedback(
   'Техническое разрешение CHECK подтверждается только в исходной карточке выпуска.',true);
  else if(row.approvalAllowed===false)detailFeedback('Подтверждение недоступно; можно только отклонить.',true);
  else if(row.requiresStrongProof)detailFeedback('Для подтверждения потребуется ключ безопасности.');
 }
 else if(row.state==='CLOSED_UNCONFIRMED')detailFeedback(
  'Расследование закрыто владельцем. Итог исходной операции НЕ доказан; не повторяйте её вслепую.',true);
 else if(row.state==='CANCELLED_BEFORE_DISPATCH')detailFeedback(
  'Отменено до DISPATCHED. Этот UUID не исполнялся; новое действие допускается лишь с новым UUID и актуальными проверками.');
 if(row.incidentClosure){
  const evidence=row.incidentClosure;
  if(evidence.backupVolumeOwnerAttested)area.append(
    line('Резервная копия (указана владельцем)',evidence.backupVolumeOwnerAttested));
  if(evidence.explanation)area.append(line('Обоснование закрытия',evidence.explanation));
  if(evidence.closeMethod==='authenticated_owner_session')area.append(
    line('Закрыто','Владельцем без подтверждения результата операции'));
 }

 area.append(line('Инициатор',row.actor||'проверенный клиент'),
  line('Объект',row.request.target),line('Причина',row.request.reason),line('ID',row.requestId));
 const label=document.createElement('h3');label.textContent='Точное изменение и состояние';area.append(label);
 const preview=document.createElement('pre');preview.textContent=
   JSON.stringify({request:row.request,preview:row.preview},null,2);area.append(preview);
 if(row.result){const p=document.createElement('pre');p.textContent=
  'Результат: '+JSON.stringify(row.result,null,2);area.append(p);}
 if(row.failure)area.append(line('Причина остановки',row.failure));
 if(row.request.service==='release'&&row.request.operation==='merge_and_register'&&row.state==='EXECUTED'){
  if(row.request.params?.classification==='no-deployment'){
   area.append(line('Релиз','Зарегистрирован без развёртывания. Windows CHECK не требуется.'));
  }else if(isOrdinaryOriginal(row)){
   ordinaryCheckCard(area,row,autoRead);
  }else if(isRegisteredOriginal(row)){
   area.append(line('Релиз','Регистрация подтверждена; это не парная доставка Gateway/Registry. Проверяйте целевые компоненты в Registry.'));
  }
 }
}
function ordinaryCheckCard(area,row,autoRead=false){
 const prefix='/v1/owner/release-handoff',releaseId=row.requestId;
 const panel=document.createElement('section'),title=document.createElement('h3');
 title.textContent='Ordinary CHECK';panel.append(title);
 const detail=document.createElement('p');detail.setAttribute('role','status');
 const refreshButton=document.createElement('button');refreshButton.type='button';refreshButton.textContent='Проверить готовность и исходную попытку';
 const checkButton=document.createElement('button');checkButton.type='button';checkButton.textContent='Подтвердить CHECK';checkButton.disabled=true;
 const recoverButton=document.createElement('button');recoverButton.type='button';
 recoverButton.textContent='Уточнить исходное задание без повторного запуска';recoverButton.disabled=true;
 const installedArea=document.createElement('div');installedArea.setAttribute('role','status');
 installedArea.textContent='Installed сейчас: UNKNOWN · требуется отдельное чтение Registry.';
 panel.append(detail,refreshButton,checkButton,recoverButton,installedArea);area.append(panel);
 let revision=0,job=null,recovery=null,busy=false,uncertain=false,phase=null,heldContinuation=null;
 const session=csrf;
 const current=n=>csrf===session&&selected===row&&panel.isConnected&&n===revision;
 async function readInstalled(n){
  installedArea.replaceChildren(line('Installed сейчас','UNKNOWN · чтение Registry'));
  const subjects=(row.request.params.targets??[]).map(t=>t.subject);
  const caps=semanticCaps;
  if(!caps||caps.repository!==row.request.params.repository||!subjects.length||
    subjects.some(x=>x?.repository!==caps.repository||!x.targetId||!x.environment)){
   installedArea.replaceChildren(line('Installed сейчас','UNKNOWN · точный Registry scope недоступен'));return;
  }
  const lines=[];
  for(const subject of subjects){
   if(!current(n))return;
   const label=subject.targetId+' · '+subject.environment;
   try{
    if(semanticCaps!==caps)throw Error('Контекст Registry изменился');
    const q=semanticRequest('get_component',{subject});
    const response=await api(semanticPrefix+'/read-passive',q,true),snapshot=response.data,c=snapshot?.data;
    if(response.state||response.requestId!==q.requestId||!c?.subject||
       semanticSubjectKey(c.subject)!==semanticSubjectKey(subject)||
       !Number.isSafeInteger(snapshot.snapshotRevision))throw Error('Снимок не подтверждён');
    const i=c.installed,verified=i?.validity==='LAST_ACCEPTED_TECHNICAL_OBSERVATION';
    lines.push(line(label,(verified?i.source.sourceSha:'UNKNOWN')+' · снимок Registry '+snapshot.snapshotRevision+
      (verified?' · последнее принятое наблюдение '+semanticDate(i.observedAt):'')+
      ' · Desired '+(c.desired?.source?.sourceSha??'UNKNOWN')));
   }catch(e){lines.push(line(label,'UNKNOWN · '+e.message));}
  }
  if(current(n)&&semanticCaps===caps)installedArea.replaceChildren(line('Installed сейчас',
   'Отдельные принятые наблюдения Registry; не проверка runtime и не квитанция этого выпуска.'),...lines);
 }
 function offerPhase(ready){
    if(ready.phaseApproval&&ready.phaseApproval.state!=='AUTHORIZED'){
     const decision=ready.phaseApproval;phase=decision.nextPhase;
     detail.textContent+=' · Отдельное условное решение '+phase+' только после '+decision.condition?.predecessor+' · Attempt '+decision.condition?.attemptId;
     checkButton.textContent='Разрешить '+phase+' при выполнении условий';
     checkButton.disabled=busy||!['REQUIRED','PENDING'].includes(decision.state)||!['Apply','Backup','Promote'].includes(phase);
    }
 }
 async function read(){
  const n=++revision;checkButton.disabled=true;checkButton.textContent='Подтвердить CHECK';recoverButton.disabled=true;job=null;recovery=null;phase=null;heldContinuation=null;
  try{
   const saved=await api(prefix+'/by-release/'+releaseId);
   if(!current(n))return;
   if(saved.state!=='NOT_FOUND'&&saved.state!=='HELD'){
    detail.textContent=saved.state+' · '+(saved.controllerOutcome?.state||saved.stopReason||'')+
      (saved.controllerOutcome?.attemptId?' · '+saved.controllerOutcome.attemptId:'');
    if(saved.state==='DISPATCHED'&&saved.controllerOutcome?.state==='BEGIN_RECEIPTS_VERIFIED'){
     detail.textContent+=' · Продолжить только исходную попытку штатным recovery.';
    }else if(['UNKNOWN','DISPATCHED','RECOVERY_REQUIRED','CLAIMED'].includes(saved.state)){
     detail.textContent+=' · Не запускать повторно; требуется защищённый readback.';
     if(saved.actionId)detail.textContent+=' · Action '+saved.actionId;
     if(['UNKNOWN','DISPATCHED','RECOVERY_REQUIRED'].includes(saved.state)&&saved.actionId&&saved.approvalId){
      recovery={releaseId,actionId:saved.actionId,approvalId:saved.approvalId};
      recoverButton.disabled=busy;
      if(saved.recoveryRequested)detail.textContent+=' · Уточнение запрошено; при необходимости повторить только readback.';
     }
    }else if(saved.state==='RELEASED'&&saved.actionId&&saved.approvalId){
     // The durable RELEASED receipt is independent of the readiness probe.
     // A normal occupied host or a failed second read is not a new outcome.
     let ready;
     try{ready=await api(prefix+'/readiness/'+releaseId);}
     catch(e){
      if(current(n))detail.textContent+=' · Дополнительный readback недоступен: '+e.message+' · Обновить исходный статус; не повторять CHECK.';
      return;
     }
     if(!current(n))return;
     if(ready.state==='STOP'&&ready.reason==='RELEASE_ACTION_WAIT'){
      detail.textContent+=' · WAIT: исходное действие ожидает штатного выполнения; обновить статус.';
     }else if(ready.state==='STOP'&&['REGISTRY_CHECKPOINT_CHANGED','RELEASE_CHECK_HISTORY_CHANGED','RELEASE_PHASE_APPROVAL_EXPIRED'].includes(ready.reason)){
      detail.textContent+=' · '+ready.reason+' · Только уточнение исходного действия; не повторять CHECK.';
      recovery={releaseId,actionId:saved.actionId,approvalId:saved.approvalId};recoverButton.disabled=busy;
     }else{
      detail.textContent+=' · '+(ready.reason||ready.state)+' · Исходное действие сохраняется; обновить статус, не повторять CHECK.';
     }
    }else if(saved.state==='CHECK_SEALED'){
     const delivery=saved.deliveryOutcome;
     if(delivery?.phase==='NORMAL'&&delivery.completionDigest){
      detail.textContent='Исторический NORMAL · Исходная доставка и Registry receipts подтверждены.';
     }else if(delivery?.phase==='RETURNED_RECOVERY_HOLD'){
      detail.textContent='RETURNED · Исходный runtime восстановлен; RECOVERY_HOLD сохранён. Не Installed, требуется разрешение удержаний.';
     }else if(delivery?.unused){
      detail.textContent+=' · '+delivery.unused+' — исходный допуск эффекта не использован; можно продолжить исходную попытку.';
     }else if(delivery?.declined){
      detail.textContent+=' · '+delivery.declined+' — отказ владельца до эффекта подтверждён; продолжение только исходной попытки.';
     }else if(delivery?.pending){
      detail.textContent+=' · '+delivery.phase+' · '+delivery.pending+' — ожидание решения или исходного readback; не повторять эффект.';
      const recoveryReason={
       WAIT_HOST_BUSY:'WAIT: исходный процесс ещё удерживает исключение; обновить статус после его освобождения.',
       ORIGINAL_READBACK_REQUIRED:'STOP: исходный исход неизвестен; требуется защищённый readback.',
       PREDECESSOR_READBACK_REQUIRED:'WAIT: требуется свежая сверка исходного predecessor.',
       ORIGINAL_RECOVERY_RECORD_UNCONFIRMED:'STOP: исходная recovery-запись не подтверждена; отсутствие записи не разрешает повтор.',
       ORIGINAL_RECOVERY_AVAILABLE:'Исходная recovery-запись подтверждена; допустим только штатный recovery при отдельном действующем допуске.'
      }[saved.deliveryRecovery];
      if(recoveryReason)detail.textContent+=' · '+recoveryReason+' · Action '+saved.actionId;
     }else if(delivery){
      detail.textContent+=' · '+delivery.phase+' · продолжение исходной попытки требует решения владельца.';
     }else{
      detail.textContent+=' · CHECK завершён; продолжить исходную попытку, не создавать новую.';
     }
    }else if(saved.state==='STOP_BEFORE_EFFECT'){
     detail.textContent+=' · Исходное задание завершено без begin; новый допустимый шаг требует отдельного точного допуска.';
     if(['WORKER_INTERRUPTED_BEFORE_LAUNCH','APPROVAL_EXPIRED_UNUSED','ADMISSION_DENIED','PINS_OR_ADMISSION_CHANGED'].includes(saved.stopReason)){
      detail.textContent+=' · До нового ASK необходимо защищённое подтверждение отсутствия begin.';
      recovery={releaseId,actionId:saved.actionId,approvalId:saved.approvalId};
      recoverButton.disabled=busy;
     }else if(saved.stopReason==='PROTECTED_UNUSED'){
      const ready=await api(prefix+'/readiness/'+releaseId);
      if(!current(n))return;
      if(ready.state==='READY_FOR_CHECK'&&ready.job?.releaseId===releaseId&&ready.job.actionId!==saved.actionId){
       job=ready.job;checkButton.textContent='Подтвердить новое задание CHECK';checkButton.disabled=busy;offerPhase(ready);
      }else detail.textContent+=' · Требуется свежий кандидат по сохранённому доказательству.';
     }
    }
    return;
   }
   if(saved.state==='NOT_FOUND'&&uncertain){
    detail.textContent='UNKNOWN · отсутствие квитанции не доказывает отсутствие эффекта.';return;
   }
   const ready=await api(prefix+'/readiness/'+releaseId);
   if(!current(n))return;
   detail.textContent=ready.state+(ready.reason?' · '+ready.reason:'');
   if(ready.reason==='CHECK_MATERIAL_NOT_PRODUCED')detail.textContent+=' · Нет подтверждённого материала. Исходная подготовка может быть восстановлена при текущем допуске владельца; новый выпуск ожидает штатной подготовки при действующих отдельных разрешениях. Не собирать материал вручную и не повторять неизвестный эффект.';
   const preparationReason={
    PREPARATION_WAIT_HOST_BUSY:'WAIT: конфликтующее исключение занято; штатное продолжение после освобождения.',
    PREPARATION_WAIT_MAINTENANCE:'WAIT: требуется подтверждённый NORMAL.',
    PREPARATION_WAIT_SHELL:'STOP: не подтверждено прекращение конфликтующего PowerShell.',
    PREPARATION_WAIT_RELEASE:'WAIT: завершить исходный выпуск; не создавать другой.',
    PREPARATION_ORIGINAL_READBACK_REQUIRED:'STOP: уточнить только исходную подготовку; не создавать новую. Исключительное восстановление выбирает сохранённую подготовку.',
    PREPARATION_PUBLICATION_READBACK_REQUIRED:'STOP: сверить исходную публикацию материала.',
    PREPARATION_STATUS_UNKNOWN:'STOP: статус исходной подготовки недоступен.',
    PREPARATION_SUPERSEDED:'Исходный ресурсный префикс закрыт; подготовка актуального Desired отдельная.',
    RELEASE_CHECK_HISTORY_CHANGED:'STOP: изменился точный witness исходной подготовки. Нужна сверка исходного действия; не повторять ASK.',
    RELEASE_PHASE_APPROVAL_EXPIRED:'STOP: условное решение истекло. Не продлевать TTL и не повторять исходное действие.',
    RELEASE_PHASE_APPROVAL_UNAVAILABLE:'STOP: условное разрешение недоступно. Нужна сверка полномочий и исходного действия.'
   }[ready.reason];
   if(ready.sourceWait){
    const w=ready.sourceWait;
    detail.textContent+=' · WAIT: Windows source '+w.condition+' · требуется '+w.requiredSha+
      ' · наблюдалось '+(w.observedSha??'UNKNOWN')+
      ' · Штатный Mirror Windows: Preview для требуемого main, явное подтверждение владельца и исходный Pull / проверка результата. UNKNOWN не повторять. При dirty/origin/drift сначала устраните причину. Fortis автоматически перепроверит clean main, origin и точный SHA исходного выпуска.';
   }
   if(ready.shellConflict){
    const c=ready.shellConflict;
    detail.textContent+=' · STOP: '+c.reason+(c.requestId?' · Shell '+c.requestId:'')+
      (c.active?.length?' · PID '+c.active.map(p=>p.pid).join(', '):'')+
      ' · Сверить исходную квитанцию и прекращение конфликтующего эффекта.';
   }
   if(preparationReason)detail.textContent+=' · '+preparationReason+' · Release '+releaseId;
   if(ready.state==='READY_FOR_PREPARE')detail.textContent+=' · Ожидается отдельная разрешённая штатная подготовка.';
   if(saved.state==='HELD'&&ready.state==='STOP'&&saved.actionId&&saved.approvalId){
    recovery={releaseId,actionId:saved.actionId,approvalId:saved.approvalId};recoverButton.disabled=busy;
    detail.textContent+=' · Только защищённое уточнение исходного HELD, без нового ASK.';
   }
   if(ready.state==='READY_FOR_CHECK'&&ready.job?.releaseId===releaseId&&
      (saved.state==='NOT_FOUND'||saved.actionId===ready.job.actionId)){
    job=ready.job;checkButton.disabled=busy;
    offerPhase(ready);
    if(saved.state==='HELD'){
     if(!phase&&ready.heldContinuation?.approvalId===saved.approvalId&&saved.approvalId){
      heldContinuation=saved.approvalId;
      checkButton.textContent='Продолжить ранее одобренный CHECK';
      detail.textContent+=' · Исходное решение ещё действительно; продолжение только по вашему действию.';
     }else detail.textContent+=' · Исходное задание HELD; требуется проверка действительности решения.';
    }
   }
  }catch(e){if(current(n))detail.textContent='Статус недоступен / UNKNOWN: '+e.message;}
  finally{if(current(n))await readInstalled(n);}
 }
 refreshButton.onclick=action(async()=>{if(!busy)await read();});
 recoverButton.onclick=action(async()=>{
  if(busy||!recovery)return;
  const n=++revision,exact=recovery;busy=true;checkButton.disabled=true;recoverButton.disabled=true;refreshButton.disabled=true;
  try{await api(prefix+'/recover',exact,true);}
  catch(e){if(current(n))detail.textContent='Уточнение не подтверждено: '+e.message;}
  finally{busy=false;refreshButton.disabled=false;if(current(n))await read();}
 });
 checkButton.onclick=action(async()=>{
  if(busy||!job)return;
  const n=++revision,exact=job,decisionPhase=phase,held=heldContinuation;busy=true;checkButton.disabled=true;refreshButton.disabled=true;
  const decision=decisionPhase?{phase:decisionPhase}:{};
  try{
   if(held){await api(prefix+'/continue',{job:exact,approvalId:held},true);return;}
   const begin=await api(prefix+'/begin',{job:exact,...decision},true);
   if(!current(n))return;
   const response=await ceremony(begin);
   if(!current(n))return;
   if(!decisionPhase)uncertain=true;
   await api(prefix+'/finish',{job:exact,...decision,approvalId:begin.approvalId,
       fingerprint:begin.fingerprint,ceremonyId:begin.ceremonyId,response},true);
  }catch(e){if(current(n))detail.textContent='Ответ не подтверждён: '+e.message;}
  finally{busy=false;refreshButton.disabled=false;if(current(n))await read();}
 });
 if(autoRead)void read();
}
function decisionMessage(result){
 const id=result.requestId;
 if(result.state==='EXECUTED'&&result.request?.service==='release-check-authorization')
  return 'Условное разрешение '+(result.request.params?.condition?.phase||'CHECK')+' записано. Это не результат контроллера.';
 if(result.state==='EXECUTED')return 'Заявка '+id+': выполнение подтверждено.';
 if(result.state==='REJECTED')return 'Заявка '+id+': отклонена. Действие не отправлялось.';
 if(result.state==='UNCERTAIN')return 'Заявка '+id+': результат неизвестен. Не повторяйте действие.';
 if(['APPROVED','DISPATCHED'].includes(result.state))return
  'Решение по '+id+' принято; выполнение ещё не подтверждено ('+result.state+').';
 return 'Заявка '+id+': состояние '+result.state+'.';
}
async function decide(row,decision){
 if(decisionBusy)return;
 decisionBusy=true;lockDetailActions(true);
 detailFeedback(decision==='approve'?'Подтверждение в процессе. Не нажимайте повторно.':
  'Отклонение в процессе. Не нажимайте повторно.');
 try{
  let result;
  if(row.requiresStrongProof){
   const begin=await api('/v1/owner/decision/begin',{requestId:row.requestId,decision},true);
   detailFeedback('Ожидается подтверждение ключом безопасности…');
   const response=await ceremony(begin);
   detailFeedback('Решение отправлено. Проверяю результат…');
   result=await api('/v1/owner/decision/finish',{requestId:row.requestId,decision,
      ceremonyId:begin.ceremonyId,response},true);
  }else{
   detailFeedback('Отправляю решение и ожидаю ответ…');
   result=await api('/v1/owner/decision/session',{
     requestId:row.requestId,fingerprint:row.fingerprint,decision},true);
  }
  show(result);const message=decisionMessage(result);
  detailFeedback(message,result.state==='UNCERTAIN');
  status(message,result.state==='UNCERTAIN');
 }catch(err){
  detailFeedback('Ответ не подтверждён. Проверяю заявку '+row.requestId+
    '. Не отправляйте решение повторно.',true);
  try{
   const exact=await api('/v1/owner/requests/'+row.requestId);
   show(exact);detailFeedback('Текущее состояние '+row.requestId+': '+exact.state,
      exact.state==='UNCERTAIN');
  }catch(_readError){lockDetailActions(true);}
  throw err;
 }finally{decisionBusy=false;await refresh();}
}
async function registerReviewedMerge(row,external){
 if(decisionBusy)return;
 decisionBusy=true;lockDetailActions(true);
 try{
  const path=semanticPrefix+(external?'/register-external':'/register-confirmed');
  const begin=await api(path+'/begin',{requestId:row.requestId},true);
  let result=begin;
  if(!begin.state){
   detailFeedback('Регистрация в Registry · '+begin.mergeSha+' · подтвердите ключом безопасности.');
   const response=await ceremony(begin);
   result=await api(path+'/finish',{requestId:row.requestId,fingerprint:begin.fingerprint,
    ceremonyId:begin.ceremonyId,response},true);
  }
  show(await api('/v1/owner/requests/'+row.requestId));
  const registered=['EXECUTED','EXTERNAL_REGISTERED'].includes(result.state);
  detailFeedback(registered?'Merge зарегистрирован в Registry.':
   'Исход записи требует проверки.',!registered);
 }finally{decisionBusy=false;lockDetailActions(false);await refresh();}
}
async function reconcileUncertain(row){
 if(decisionBusy)return;
 decisionBusy=true;lockDetailActions(true);
 detailFeedback('Проверяю сохранённый receipt. Повторного выполнения не будет.');
 try{
  const result=await api('/v1/owner/reconcile',{requestId:row.requestId},true);
  show(result);
  const message=result.state==='EXECUTED'?
   'Сохранённый receipt подтверждён. Операция помечена выполненной.':
   'Подтверждённый receipt не найден. Заявка остаётся '+result.state+
     '; нельзя объявить её успешной или повторять.';
  detailFeedback(message,result.state!=='EXECUTED');
  status(message,result.state!=='EXECUTED');
 }catch(err){
  detailFeedback('Сверка не завершилась: '+err.message+'. Не повторяйте исходную операцию.',true);
  throw err;
 }finally{decisionBusy=false;await refresh();}
}
async function closeIncident(row){
 if(decisionBusy)return;
 decisionBusy=true;lockDetailActions(true);
 detailFeedback('Закрываю заявку. Итог исходной операции останется неизвестным…');
 try{
  const result=await api('/v1/owner/incidents/close/simple',
   {requestId:row.requestId,fingerprint:row.fingerprint},true);
  show(result);
  status('Заявка '+row.requestId+' закрыта. Результат операции не подтверждён.');
  detailFeedback('CLOSED_UNCONFIRMED: повторного исполнения не было.');
 }catch(err){
  try{
   const actual=await api('/v1/owner/requests/'+row.requestId);
   show(actual);
   detailFeedback('Текущее состояние после ошибки: '+actual.state+'.',true);
  }catch(_lookup){lockDetailActions(true);}
  throw err;
 }finally{decisionBusy=false;await refresh();}
}
async function assessIncident(row){
 if(decisionBusy)return;
 decisionBusy=true;lockDetailActions(true);
 detailFeedback('Проверяю только сохранённый audit, worker и receipt. Ничего не исполняется.');
 try{
  const result=await api('/v1/owner/incidents/assess',{requestId:row.requestId},true);
  const descriptions={
   VERIFIED_NOT_DISPATCHED:'Отмена подтверждена: исходный Gateway не передавал операцию исполнителю. Новый запрос требует свежих условий и UUID.',
   CANCELLABLE_IF_STILL_APPROVED:'Заявка пока APPROVED без записи DISPATCHED. Можно попытаться отменить; повторная проверка произойдёт атомарно.',
   CORE_EXECUTION_CONFIRMED:'Gateway записал подтверждённое EXECUTED. Повторять действие не нужно.',
   RECEIPT_PRESENT_RECONCILE_REQUIRED:'Есть сохранённый receipt. Можно сверить подтверждение; исходная операция не повторится.',
   RECEIPT_AFTER_CLOSURE_REVIEW_REQUIRED:'После административного закрытия обнаружена квитанция. Нужен отдельный разбор; нельзя автоматически менять исход.',
   OUTCOME_UNCONFIRMED:'Достоверного подтверждения нет. Нужны дополнительные независимые проверки, автоматический повтор запрещён.'
  };
  const message=descriptions[result.verdict]||'Статус проверки: '+result.verdict;
  detailFeedback(message,result.verdict==='OUTCOME_UNCONFIRMED');
  status(message,result.verdict==='OUTCOME_UNCONFIRMED');
 }catch(err){
  detailFeedback('Автопроверка не завершена: '+err.message+'. Не повторяйте действие.',true);
  throw err;
 }finally{decisionBusy=false;await refresh();}
}
async function cancelApproved(row){
 if(decisionBusy)return;
 decisionBusy=true;lockDetailActions(true);
 detailFeedback('Пытаюсь отменить только если состояние всё ещё APPROVED…');
 try{
  const result=await api('/v1/owner/incidents/cancel/approved',
   {requestId:row.requestId,fingerprint:row.fingerprint},true);
  show(result);
  const message='Заявка '+row.requestId+
   ' отменена до DISPATCHED. Исходный UUID не исполнять; для новой попытки нужен новый запрос.';
  detailFeedback(message);status(message);
 }catch(err){
  try{
   const actual=await api('/v1/owner/requests/'+row.requestId);
   show(actual);
   detailFeedback('Отмена не подтверждена. Текущее состояние: '+actual.state+
    '. Если DISPATCHED/UNCERTAIN — сначала проверить результат.',true);
  }catch(_lookup){lockDetailActions(true);}
  throw err;
 }finally{decisionBusy=false;await refresh();}
}
async function allowNotifications(){
 if(!('Notification' in window)){status('Этот браузер не поддерживает уведомления.',true);return;}
 if(Notification.permission==='denied'){status('Уведомления заблокированы в настройках браузера.',true);return;}
 const permission=await Notification.requestPermission();
 status(permission==='granted'?'Уведомления включены для открытой вкладки.':'Уведомления не разрешены.',permission!=='granted');
}
function action(fn){return async e=>{e?.preventDefault?.();try{await fn(e);}catch(err){
 if(err.httpStatus===403 && err.message==='OWNER_SESSION_REQUIRED'){signedOut('Сессия истекла — войдите снова.');}
 else status(err.message,true);
}};}
$('login').onclick=action(login);
$('show-enroll').onclick=()=>{$('registration').hidden=!$('registration').hidden;};
$('enroll').onsubmit=action(async()=>{const begin=await api('/v1/enroll/begin',{invitation:$('invitation').value});
 const response=await ceremony(begin,true);await api('/v1/enroll/finish',{ceremonyId:begin.ceremonyId,response});
 $('invitation').value='';$('registration').hidden=true;status('Ключ зарегистрирован. Теперь войдите.');});
function switchWorkspaceTab(which,preserveAddress=false){
 if(!preserveAddress){originalOpenEpoch++;setOriginalAddress('#view/'+which,true);selected=null;$('detail').replaceChildren();}
 if(which!=='providers'){resetLocalDenyPanel();resetUnifiedPolicyPanel();}
 tab=which;
 const requests=['pending','unresolved','history'].includes(which);
 $('approval-view').hidden=!requests&&which!=='releases';
 $('request-navigation').hidden=!requests;
 $('release-navigation').hidden=which!=='releases';
 $('dashboard-view').hidden=which!=='dashboard';
 $('settings-view').hidden=which!=='settings';
 $('discovery-workspace').hidden=!requests;
 $('semantic-registry-view').hidden=which!=='semantic-registry';
 $('powershell-view').hidden=which!=='powershell';
 $('providers-view').hidden=which!=='providers';
 for(const id of ['dashboard','pending','unresolved','history','releases','powershell','providers','semantic-registry','settings'])
  $(id+'-tab').setAttribute('aria-pressed',String(which===id));
 $('requests-tab').setAttribute('aria-pressed',String(requests));
 $('management-menu').setAttribute('data-active',String(['providers','powershell','settings'].includes(which)));
 if(!['providers','powershell','settings'].includes(which))$('management-menu').open=false;
 if(which==='dashboard')renderDashboard();
 if(which==='releases')renderReleaseList();
}
async function loadOwnerShell(){
 const caps=await api('/v1/owner/powershell/capabilities');
 shellConfigured=caps.configured===true;
 $('powershell-availability').textContent=shellConfigured ?
  'Исполнитель сконфигурирован. Команды выполняются на Windows без Analyzer.' :
  'Windows Executor пока не подключён. Выполнение команд недоступно.';
 $('powershell-execute').disabled=!shellConfigured||shellBusy;
}
async function ownerPowerShellExecute(){
 if(!csrf||shellBusy||!shellConfigured)return;
 const command=$('powershell-command').value;
 if(!command.trim())throw Error('Вставьте команду PowerShell.');
 if(new TextEncoder().encode(command).length>8192)throw Error('Команда превышает ограничение 8 КиБ.');
 const requestId=crypto.randomUUID();
 shellBusy=true;$('powershell-execute').disabled=true;
 $('powershell-result').textContent='Выполнение на Windows…\nRequest ID: '+requestId;
 try{
  const result=await api('/v1/owner/powershell/execute',{command,requestId},true);
  $('powershell-result').textContent=[
   'Request ID: '+requestId,
   'Состояние: '+result.state,
   'SHA256 команды: '+(result.commandSha256||'—'),
   'Exit code: '+(result.exitCode??'—'),
   '', 'STDOUT:', result.stdout??'—', '', 'STDERR:', result.stderr??'—',
   result.stdoutTruncated||result.stderrTruncated ? 'ВЫВОД ОБРЕЗАН' : ''
  ].join('\n');
  status(result.state==='EXECUTED'?'Команда выполнена.':'Команда: '+result.state,
   result.state!=='EXECUTED');
 }catch(err){
  $('powershell-result').textContent='Результат неизвестен. Не повторяйте запрос автоматически.\n'+
   'Request ID: '+requestId+'\n'+err.message;
  throw err;
 }finally{shellBusy=false;$('powershell-execute').disabled=!shellConfigured;}
}
$('dashboard-tab').onclick=action(async()=>{switchWorkspaceTab('dashboard');await refresh();});
$('requests-tab').onclick=action(async()=>{switchWorkspaceTab('pending');await refresh();});
$('releases-tab').onclick=action(async()=>{switchWorkspaceTab('releases');await refresh();});
$('settings-tab').onclick=action(()=>switchWorkspaceTab('settings'));
$('request-kind').onchange=()=>{if(['pending','unresolved','history'].includes(tab))render(ownerReadback[tab]?.items??[]);};
$('pending-tab').onclick=action(async()=>{switchWorkspaceTab('pending');selected=null;$('detail').replaceChildren();await refresh();});
$('history-tab').onclick=action(async()=>{switchWorkspaceTab('history');selected=null;$('detail').replaceChildren();await refresh();});
$('unresolved-tab').onclick=action(async()=>{switchWorkspaceTab('unresolved');selected=null;$('detail').replaceChildren();await refresh();});
$('powershell-tab').onclick=action(async()=>{switchWorkspaceTab('powershell');await loadOwnerShell();});
let policyPreviewRow=null;
let providerInventory=null;
let policyPreviewCandidate=null,policyReviewCapabilities=null,policyReviewBusy=false;
function clearPolicyReview(message='Для подтверждения сначала выполните предпросмотр.'){
 policyPreviewCandidate=null;
 $('policy-review-button').disabled=true;
 $('policy-review-output').textContent=message;
}

// Unified V2 editor is never enabled by source presence. Inventory and a
// separate owner-only capability must both confirm the installed authority.
const unifiedPrefix='/v1/owner/policy/editor';
const unifiedValues=['DENY','ASK','ALLOW'];
let unifiedEnabled=false,unifiedRow=null,unifiedPrepared=null,unifiedUnknown=null,unifiedBusy=false,unifiedEpoch=0;
function unifiedSame(epoch,session){
 return !!session&&csrf===session&&tab==='providers'&&unifiedEnabled&&unifiedEpoch===epoch;
}
function updateUnifiedControls(){
 const available=!!csrf&&tab==='providers'&&unifiedEnabled;
 const edit=available&&!unifiedBusy&&!unifiedUnknown&&!!unifiedRow;
 const exact=$('policy-editor-scope').value==='exact';
 $('policy-editor-scope').disabled=!edit||unifiedRow.scope!=='actor';
 $('policy-editor-target').disabled=!edit||!exact||unifiedRow.scope==='exact';
 $('policy-editor-value').disabled=!edit;
 $('policy-editor-prepare').disabled=!edit||!unifiedCandidate();
 $('policy-editor-confirm').disabled=!edit||!unifiedPrepared;
 $('policy-editor-readback').disabled=!available||unifiedBusy||!unifiedUnknown;
}
function resetUnifiedPolicyPanel(){
 unifiedEpoch++;unifiedEnabled=false;unifiedRow=null;unifiedPrepared=null;
 $('policy-editor-panel').hidden=true;
 $('policy-editor-selection').textContent='Выберите изменяемую операцию в списке слева.';
 $('policy-editor-limits').textContent='Разрешённые переходы определяет сервер.';
 $('policy-editor-result').textContent='';
 updateUnifiedControls();
}
function unifiedChoiceExplanation(row){
 const values=row.editablePolicies, choices=values.filter(policy=>policy!==row.currentPolicy);
 const transition=choices.length?choices.join(' / '):'нет';
 if(values.includes('ASK')&&!values.includes('ALLOW'))
  return 'Возможный переход: '+transition+'. Постоянный ALLOW не допускается текущим контрактом операции: будущие запросы ИИ требуют отдельного согласования владельца. Подтверждение смены правила через WebAuthn не заменяет эти решения.';
 if(values.includes('ALLOW')&&!values.includes('ASK'))
  return 'Возможный переход: '+transition+'. Этот синхронный READ не поддерживает очередь ASK.';
 return 'Возможные переходы: '+transition+'. Точечные исключения и прочие ограничения операции сохраняются.';
}
function canSelectUnified(row){
 return unifiedEnabled&&!!row&&row.active===true&&
  ['actor','exact'].includes(row.scope)&&unifiedValues.includes(row.currentPolicy)&&
  Array.isArray(row.editablePolicies)&&row.editablePolicies.every(p=>unifiedValues.includes(p))&&
  row.editablePolicies.some(p=>p!==row.currentPolicy);
}
function unifiedCandidate(){
 if(!unifiedRow||!canSelectUnified(unifiedRow)||!providerInventory)return null;
 const row=unifiedRow,scope=$('policy-editor-scope').value;
 const target=scope==='exact'?$('policy-editor-target').value:null;
 const desiredPolicy=$('policy-editor-value').value;
 if(!['actor','exact'].includes(scope)||(row.scope==='exact'&&(scope!=='exact'||target!==row.target))||
    (scope==='exact'&&!localDenyCoordinate.test(target))||
    !row.editablePolicies.includes(desiredPolicy)||desiredPolicy===row.currentPolicy)return null;
 return {actor:row.actor,provider:row.provider,operation:row.operation,scope,target,
  expectedPolicy:row.currentPolicy,desiredPolicy,expectedRevision:providerInventory.policyRevision,
  expectedPolicyVersion:providerInventory.policyVersion,reasonCode:'OWNER_POLICY_CHANGE'};
}
function chooseUnified(row){
 if(unifiedBusy||unifiedUnknown||!canSelectUnified(row))return;
 unifiedEpoch++;unifiedPrepared=null;unifiedRow=row;
 $('policy-editor-selection').textContent=[row.provider,row.operation,'Actor: '+row.actor,
   row.target??'Все target','Сейчас: '+row.currentPolicy].join(' · ');
 $('policy-editor-limits').textContent=unifiedChoiceExplanation(row);
 $('policy-editor-scope').value=row.scope;
 $('policy-editor-target').value=row.target??'';
 const select=$('policy-editor-value');select.replaceChildren();
 for(const policy of unifiedValues){
  if(!row.editablePolicies.includes(policy)||policy===row.currentPolicy)continue;
  const option=document.createElement('option');option.value=policy;option.textContent=policy;select.append(option);
 }
 select.value=unifiedValues.find(p=>row.editablePolicies.includes(p)&&p!==row.currentPolicy)??'';
 $('policy-editor-result').textContent='Проверьте параметры и последствия. Права ещё не изменены.';
 updateUnifiedControls();
}
function verifiedUnifiedBegin(begin,candidate){
 const change=begin?.change;
 return begin?.kind==='OWNER_UNIFIED_POLICY_CEREMONY_V2'&&
  typeof begin.ceremonyId==='string'&&!!begin.ceremonyId&&
  /^[a-f0-9]{64}$/.test(begin.changeDigest)&&
  begin.options?.publicKey?.userVerification==='required'&&
  change?.purpose==='OWNER_UNIFIED_POLICY_APPLY_V2'&&
  Object.keys(change).length===Object.keys(candidate).length+6&&
  Object.keys(candidate).every(k=>candidate[k]===change[k])&&
  localDenyUuid.test(change.requestId)&&Number.isSafeInteger(change.expiresAt)&&
  ['authorityDigest','sourceDigest','credentialGenerationDigest'].every(k=>/^[a-f0-9]{64}$/.test(change[k]))&&
  begin.preview?.revision===candidate.expectedRevision&&
  begin.preview?.oldPolicy===candidate.expectedPolicy&&begin.preview?.newPolicy===candidate.desiredPolicy&&
  ['EXPANDS','RESTRICTS'].includes(begin.preview?.risk);
}
async function prepareUnified(){
 if(unifiedBusy||unifiedUnknown||localDenyBusy||policyReviewBusy||!csrf)return;
 const candidate=unifiedCandidate();
 if(!candidate)return;
 const epoch=++unifiedEpoch,session=csrf;
 unifiedPrepared=null;unifiedBusy=true;updateUnifiedControls();
 try{
  const begin=await api(unifiedPrefix+'/begin',{candidate},true);
  if(!unifiedSame(epoch,session))return;
  if(!verifiedUnifiedBegin(begin,candidate))throw Error('Описание изменения не соответствует выбранному правилу.');
  unifiedPrepared={begin,epoch,session};
  $('policy-editor-result').textContent=[
   [candidate.provider,candidate.operation,candidate.actor,candidate.target??'Правило метода'].join(' · '),
   candidate.expectedPolicy+' → '+candidate.desiredPolicy,
   begin.preview.risk==='EXPANDS'?'РАСШИРЕНИЕ ПРАВ: метод может получить дополнительные полномочия.':'Ограничение прав.',
   'Точечные исключения сохраняются: '+begin.preview.exactExceptions,
   'Незавершённые заявки этого правила: '+JSON.stringify(begin.preview.unresolvedRequests),
   'Общая ревизия изменится. PENDING/APPROVED требуют нового рассмотрения: '+JSON.stringify(begin.preview.globalRevisionImpact),
   'UUID: '+begin.change.requestId,
   'Права не изменены. Для применения необходимо отдельное подтверждение WebAuthn.'
  ].join('\n');
 }catch(err){
  if(unifiedSame(epoch,session))$('policy-editor-result').textContent=err.message;
  throw err;
 }finally{unifiedBusy=false;updateUnifiedControls();}
}
function unifiedReceiptMatches(result,change){
 return result?.found===true&&result.requestId===change.requestId&&
  result.appliedRevision===change.expectedRevision+1&&Number.isSafeInteger(result.currentRevision)&&
  result.currentRevision>=result.appliedRevision&&
  result.change&&Object.keys(result.change).length===Object.keys(change).length&&
  Object.keys(change).every(k=>result.change[k]===change[k]);
}
async function refreshConfirmedUnified(message,session){
 // Never render stale policies after a confirmed write. The fresh inventory
 // comes only from the authenticated owner GET, with no additional mutation.
 providerInventory=null;
 $('providers-results').replaceChildren();
 $('providers-summary').textContent='Изменение записано. Обновляю инвентаризацию…';
 try{
  await loadProviderInventory();
  if(csrf===session&&tab==='providers'&&unifiedEnabled)
   $('policy-editor-result').textContent=message;
 }catch(_error){
  $('providers-summary').textContent='Изменение записано, но инвентаризация не обновлена. Нажмите «Обновить».';
 }
}
async function confirmUnified(){
 const prepared=unifiedPrepared;
 if(!prepared||unifiedBusy||unifiedUnknown||!unifiedSame(prepared.epoch,prepared.session))return;
 const {begin,epoch,session}=prepared;
 unifiedPrepared=null;unifiedBusy=true;updateUnifiedControls();
 let sent=false,committedMessage='';
 try{
  const response=await ceremony(begin);
  if(!unifiedSame(epoch,session))return;
  unifiedUnknown=begin.change;sent=true;
  const result=await api(unifiedPrefix+'/finish',{ceremonyId:begin.ceremonyId,response,change:begin.change},true);
  if(!unifiedReceiptMatches(result,begin.change))throw Error('Запись не подтверждена.');
  unifiedUnknown=null;unifiedRow=null;
  committedMessage='Изменение подтверждено. UUID: '+result.requestId+
   '. Ревизия: '+result.appliedRevision+'. Инвентаризация обновлена.';
 }catch(err){
  if(unifiedSame(epoch,session))$('policy-editor-result').textContent=sent?
   'Исход неизвестен. UUID: '+begin.change.requestId+'. Используйте проверку UUID, не повторяйте изменение.':
   'WebAuthn не завершён. Изменение не отправлено.';
  throw err;
 }finally{unifiedBusy=false;updateUnifiedControls();}
 if(committedMessage&&csrf===session&&tab==='providers')
  await refreshConfirmedUnified(committedMessage,session);
}
async function readbackUnified(){
 if(!unifiedUnknown||unifiedBusy||!unifiedEnabled||!csrf||tab!=='providers')return;
 const change=unifiedUnknown,epoch=unifiedEpoch,session=csrf;
 unifiedBusy=true;updateUnifiedControls();
 let confirmedMessage='';
 try{
  const result=await api(unifiedPrefix+'/readback',{requestId:change.requestId},true);
  if(!unifiedSame(epoch,session))return;
  if(!unifiedReceiptMatches(result,change)){
   $('policy-editor-result').textContent='Исход не подтверждён. Не повторяйте изменение. UUID: '+change.requestId;return;
  }
  unifiedUnknown=null;unifiedRow=null;
  confirmedMessage='Запись исходного UUID подтверждена. Инвентаризация обновлена.';
  $('policy-editor-result').textContent=confirmedMessage;
 }finally{unifiedBusy=false;updateUnifiedControls();}
 if(confirmedMessage&&csrf===session&&tab==='providers')
  await refreshConfirmedUnified(confirmedMessage,session);
}
for(const id of ['policy-editor-scope','policy-editor-target','policy-editor-value']){
 $(id).addEventListener(id==='policy-editor-target'?'input':'change',()=>{
  unifiedEpoch++;unifiedPrepared=null;updateUnifiedControls();
 });
}
$('policy-editor-prepare').onclick=action(prepareUnified);
$('policy-editor-confirm').onclick=action(confirmUnified);
$('policy-editor-readback').onclick=action(readbackUnified);


// Separate, opt-in local restriction UI. Server WebAuthn/CAS is the authority.
const localDenyPrefix='/v1/owner/policy/local-deny';
const localDenyCoordinate=/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}(?![\s\S])/;
const localDenyUuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
let localDenyEnabled=false,localDenyRow=null,localDenyPrepared=null;
let localDenyBusy=false,localDenyEpoch=0,localDenyUnknown=null;

function updateLocalDenyControls(){
 const available=!!csrf&&tab==='providers'&&localDenyEnabled;
 const editable=available&&!localDenyBusy&&!localDenyUnknown&&!!localDenyRow;
 $('local-deny-target').disabled=!editable||localDenyRow.scope!=='actor';
 $('local-deny-prepare').disabled=!editable||!localDenyCoordinate.test($('local-deny-target').value);
 $('local-deny-confirm').disabled=!editable||!localDenyPrepared;
 $('local-deny-readback').disabled=!available||localDenyBusy||!localDenyUnknown;
}
function resetLocalDenyPanel(){
 localDenyEpoch++;localDenyEnabled=false;localDenyRow=null;localDenyPrepared=null;
 $('local-deny-panel').hidden=true;
 $('local-deny-selection').textContent='Выберите доступное правило.';
 $('local-deny-target').value='';
 $('local-deny-result').textContent='';
 updateLocalDenyControls();
}
function localDenySnapshotValid(){
 return !!providerInventory&&providerInventory.localDenyOnly===true&&
  Number.isSafeInteger(providerInventory.localPolicyRevision)&&providerInventory.localPolicyRevision>=0&&
  typeof providerInventory.policyVersion==='string'&&
  providerInventory.policyVersion.endsWith('|owner-local-deny:'+providerInventory.localPolicyRevision);
}
async function loadLocalDenyCapabilities(session,epoch){
 try{
  const caps=await api(localDenyPrefix+'/capabilities');
  if(!session||csrf!==session||tab!=='providers'||epoch!==localDenyEpoch)return;
  localDenyEnabled=localDenySnapshotValid()&&caps.configured===true&&
   caps.kind==='OWNER_LOCAL_EXACT_DENY_ONLY'&&caps.ownerOnly===true&&
   caps.requiresFreshStrongWebAuthn===true&&caps.canGrantAllow===false&&caps.canRemoveDenial===false;
 }catch(error){
  if(!session||csrf!==session||tab!=='providers'||epoch!==localDenyEpoch)return;
  localDenyEnabled=false;
 }
 $('local-deny-panel').hidden=!localDenyEnabled;
 if(localDenyEnabled&&localDenyUnknown){
  $('local-deny-result').textContent='Исход предыдущего применения не подтверждён. UUID: '+localDenyUnknown.requestId+
   '. Проверьте исходный UUID; не повторяйте применение.';
 }
 updateLocalDenyControls();
}
function canSelectLocalDeny(row){
 return localDenyEnabled&&localDenySnapshotValid()&&row.providerType==='native'&&
  row.active===true&&row.configured===true&&row.localDenialApplied===false&&
  row.localDenyEditable===true&&
  ['ASK','ALLOW'].includes(row.configuredPolicy)&&
  [row.actor,row.provider,row.operation].every(x=>typeof x==='string'&&localDenyCoordinate.test(x))&&
  (row.scope==='actor'||(row.scope==='exact'&&typeof row.target==='string'&&
   localDenyCoordinate.test(row.target)&&row.effectivePolicy===row.configuredPolicy));
}
function selectLocalDeny(row){
 if(localDenyBusy||localDenyUnknown||!canSelectLocalDeny(row))return;
 localDenyEpoch++;localDenyPrepared=null;localDenyRow=row;
 $('local-deny-selection').textContent=[row.actor,row.provider,row.operation,
  'Настроено: '+row.configuredPolicy,'Источник: '+row.scope].join(' · ');
 $('local-deny-target').value=row.scope==='exact'?row.target:'';
 $('local-deny-result').textContent='Будет ограничен только указанный target. Подготовка ничего не сохраняет.';
 updateLocalDenyControls();
}
function sameLocalDenySession(epoch,session){
 return !!session&&csrf===session&&tab==='providers'&&localDenyEnabled&&epoch===localDenyEpoch;
}
function verifiedLocalDenyBegin(begin,candidate){
 const c=begin?.change;
 return begin?.kind==='OWNER_LOCAL_DENY_APPLY_CEREMONY'&&begin.newPolicy==='DENY'&&
  begin.runtimeIntegrated===false&&typeof begin.ceremonyId==='string'&&!!begin.ceremonyId&&
  typeof begin.changeDigest==='string'&&/^[0-9a-f]{64}$/.test(begin.changeDigest)&&
  begin.options?.publicKey?.userVerification==='required'&&c&&
  c.purpose==='OWNER_LOCAL_EXACT_DENY_APPLY_V1'&&c.newPolicy==='DENY'&&
  typeof c.requestId==='string'&&localDenyUuid.test(c.requestId)&&
  Number.isSafeInteger(c.expiresAt)&&
  Object.keys(candidate).every(k=>c[k]===candidate[k])&&
  c.expectedConfiguredScope===candidate.expectedConfiguredScope&&
  Object.keys(c).length===Object.keys(candidate).length+6&&
  typeof c.sourceDigest==='string'&&/^[0-9a-f]{64}$/.test(c.sourceDigest)&&
  typeof c.credentialGenerationDigest==='string'&&/^[0-9a-f]{64}$/.test(c.credentialGenerationDigest);
}
async function prepareLocalDeny(){
 if(localDenyBusy||policyReviewBusy||localDenyUnknown||!localDenyRow||
    !canSelectLocalDeny(localDenyRow)||!csrf||tab!=='providers')return;
 const row=localDenyRow,target=$('local-deny-target').value;
 if(!localDenyCoordinate.test(target)||(row.scope==='exact'&&target!==row.target))return;
 const epoch=++localDenyEpoch,session=csrf;
 const candidate={actor:row.actor,provider:row.provider,operation:row.operation,target,
  expectedConfiguredPolicy:row.configuredPolicy,expectedPolicyVersion:providerInventory.policyVersion,
  expectedRevision:providerInventory.localPolicyRevision,reasonCode:'OWNER_DENY_EXACT'};
 if(row.scope==='actor')candidate.expectedConfiguredScope='actor';
 localDenyPrepared=null;localDenyBusy=true;updateLocalDenyControls();
 try{
  const begin=await api(localDenyPrefix+'/begin',{candidate},true);
  if(!sameLocalDenySession(epoch,session))return;
  if(!verifiedLocalDenyBegin(begin,candidate))throw Error('Неожиданное описание WebAuthn. Операция остановлена.');
  localDenyPrepared={begin,epoch,session};
  $('local-deny-result').textContent=[
   'Actor: '+candidate.actor,'Провайдер: '+candidate.provider,'Метод: '+candidate.operation,
   'Точный target: '+candidate.target,'Изменение: '+candidate.expectedConfiguredPolicy+' → DENY',
   'Источник: '+row.scope+'; другие target не изменяются.',
   'Ревизия: '+candidate.expectedRevision+'; UUID: '+begin.change.requestId,
   'Изменение ещё не применено. Подтвердите только этот локальный запрет.'
  ].join('\n');
 }catch(error){
  if(sameLocalDenySession(epoch,session))$('local-deny-result').textContent='Подготовка отклонена: '+error.message;
  throw error;
 }finally{localDenyBusy=false;updateLocalDenyControls();}
}
async function confirmLocalDeny(){
 const prepared=localDenyPrepared;
 if(!prepared||localDenyBusy||policyReviewBusy||localDenyUnknown||
    !sameLocalDenySession(prepared.epoch,prepared.session))return;
 localDenyPrepared=null;localDenyBusy=true;updateLocalDenyControls();
 const {begin,epoch,session}=prepared;
 let sent=false;
 try{
  const response=await ceremony(begin);
  if(!sameLocalDenySession(epoch,session))return;
  // Set the uncertainty marker BEFORE sending finish. Never retry finish.
  localDenyUnknown={requestId:begin.change.requestId,expectedRevision:begin.change.expectedRevision};
  sent=true;
  const result=await api(localDenyPrefix+'/finish',{ceremonyId:begin.ceremonyId,
   change:begin.change,response},true);
  if(result.kind!=='OWNER_LOCAL_DENY_ONLY_COMMIT'||result.requestId!==begin.change.requestId||
     result.localDenyCommitted!==true||result.runtimeIntegrated!==false||
     result.canGrantAllow!==false||result.newPolicy!=='DENY'||
     result.oldPolicy!==begin.change.expectedConfiguredPolicy||
     result.appliedRevision!==begin.change.expectedRevision+1||
     !Number.isSafeInteger(result.currentRevision)||result.currentRevision<result.appliedRevision){
   throw Error('Ответ не подтверждает запись.');
  }
  localDenyUnknown=null;
  if(sameLocalDenySession(epoch,session)){
   localDenyRow=null;localDenyEnabled=false;
   displayProviderInventory();
   $('local-deny-result').textContent='Локальная запись DENY подтверждена. UUID: '+result.requestId+
     '. Ревизия: '+result.appliedRevision+'. Обновите инвентаризацию; защита всех процессов не подтверждена.';
  }
 }catch(error){
  if(sameLocalDenySession(epoch,session))$('local-deny-result').textContent=sent?
   'Исход неизвестен. UUID: '+begin.change.requestId+'. Используйте проверку UUID, не повторяйте применение.':
   'WebAuthn не завершён; запрос finish не отправлен. Подготовьте новый запрос.';
  throw error;
 }finally{localDenyBusy=false;updateLocalDenyControls();}
}
async function readbackLocalDeny(){
 if(!localDenyUnknown||localDenyBusy||!localDenyEnabled||!csrf||tab!=='providers')return;
 const unknown=localDenyUnknown,epoch=localDenyEpoch,session=csrf;
 localDenyBusy=true;updateLocalDenyControls();
 try{
  const result=await api(localDenyPrefix+'/readback',{requestId:unknown.requestId},true);
  if(!sameLocalDenySession(epoch,session))return;
  if(result.requestId!==unknown.requestId||result.runtimeIntegrated!==false||
     result.found!==true||result.appliedRevision!==unknown.expectedRevision+1||
     !Number.isSafeInteger(result.currentRevision)||result.currentRevision<result.appliedRevision){
   $('local-deny-result').textContent='Исход не подтверждён. UUID: '+unknown.requestId+
    '. Отсутствие записи не доказывает отсутствие эффекта. Не повторяйте; требуется проверка владельцем.';
   return;
  }
  localDenyUnknown=null;localDenyRow=null;localDenyEnabled=false;
  displayProviderInventory();
  $('local-deny-result').textContent='Найдена локальная запись исходного UUID: '+unknown.requestId+
   '. Обновите инвентаризацию. Это не доказательство защиты всех процессов.';
 }catch(error){
  if(sameLocalDenySession(epoch,session))$('local-deny-result').textContent='Проверка не завершена. UUID: '+unknown.requestId+
   '. Не повторяйте применение.';
  throw error;
 }finally{localDenyBusy=false;updateLocalDenyControls();}
}
$('local-deny-target').addEventListener('input',()=>{
 localDenyEpoch++;localDenyPrepared=null;
 if(!localDenyUnknown)$('local-deny-result').textContent='Target изменён. Подготовьте новый запрос.';
 updateLocalDenyControls();
});
$('local-deny-prepare').onclick=action(prepareLocalDeny);
$('local-deny-confirm').onclick=action(confirmLocalDeny);
$('local-deny-readback').onclick=action(readbackLocalDeny);

let selectedProviderFilter='',selectedPolicyFilter='';
function isCompositeRow(row){return row.operationKind==='composite'||(row.provider==='registry'&&['begin_release_group','report_release_results'].includes(row.operation))||(row.provider==='release'&&row.operation==='merge_and_register');}
function providerCategory(row){return isCompositeRow(row)?'@composite':row.provider;}
function providerFilterOptions(inventory){
 const counts=new Map();
 for(const provider of inventory.providers)counts.set(provider.provider,0);
 for(const row of inventory.operations)counts.set(providerCategory(row),(counts.get(providerCategory(row))??0)+1);
 return [...counts.entries()].sort((a,b)=>a[0].localeCompare(b[0]));
}
function syncProviderFilter(){
 const select=$('providers-select'),previous=select.value??'';
 const options=providerFilterOptions(providerInventory);
 const all=document.createElement('option');all.value='';
 all.textContent='Все категории ('+providerInventory.operations.length+')';
 select.replaceChildren(all);
 for(const [provider,count] of options){
  const option=document.createElement('option');option.value=provider;
  option.textContent=(provider==='@composite'?'Composite Actions':provider)+' ('+count+')';select.append(option);
 }
 select.value=options.some(([provider])=>provider===previous)?previous:'';
 selectedProviderFilter=select.value;
}
function visibleProviderRows(inventory,provider,query,policy=''){
 const search=query.trim().toLowerCase();
 return inventory.operations.filter(row=>(!provider||providerCategory(row)===provider)&&
  (!policy||(row.currentPolicy??row.configuredPolicy??'UNKNOWN')===policy)&&[
  row.provider,row.operation,row.actor,row.target,row.currentPolicy??row.configuredPolicy,row.effectivePolicy
 ].some(value=>String(value??'').toLowerCase().includes(search)));
}
function resetProviderSelections(){
 if(localDenyBusy||policyReviewBusy||localDenyUnknown||unifiedBusy||unifiedUnknown)return false;
 unifiedEpoch++;unifiedRow=null;unifiedPrepared=null;
 $('policy-editor-selection').textContent='Выберите правило.';
 $('policy-editor-result').textContent='';
 updateUnifiedControls();
 policyPreviewRow=null;
 $('policy-preview-selection').textContent='Правило не выбрано.';
 $('policy-preview-value').disabled=true;
 $('policy-preview-button').disabled=true;
 $('policy-preview-output').textContent='Выберите правило для предпросмотра.';
 clearPolicyReview();
 localDenyEpoch++;localDenyRow=null;localDenyPrepared=null;
 $('local-deny-selection').textContent='Выберите доступное правило.';
 $('local-deny-target').value='';
 $('local-deny-result').textContent='';
 updateLocalDenyControls();
 return true;
}
function inventoryPolicyText(row){
 const value=row.currentPolicy??row.configuredPolicy;
 if(value==='CONDITIONAL')return 'CONDITIONAL · дополнительные условия';
 if(value==='ASK')return 'ASK · согласование владельца';
 if(value==='DENY')return 'DENY · запрещено';
 if(value==='ALLOW')return 'ALLOW · базовое разрешение';
 return String(value??'UNKNOWN');
}
function inventoryReadOnlyReason(row){
 if(row.configuredPolicy==='CONDITIONAL')
  return 'Условия проверяет код операции. Здесь нельзя превратить их в безусловный ALLOW.';
 if(!row.active)return 'Провайдер неактивен.';
 if(row.scope!=='actor'&&row.scope!=='exact')return 'Для этого типа правила нет редактора.';
 if(!Array.isArray(row.editablePolicies)||!row.editablePolicies.length)
  return 'Сервер не допускает изменение этого правила.';
 if(row.editablePolicies.length===1)return 'Других разрешённых значений нет.';
 return 'Изменение этого правила недоступно.';
}
function renderUnifiedProviderCards(target,rows){
 const groups=new Map();
 for(const row of rows){
  if(!groups.has(row.provider))groups.set(row.provider,[]);
  groups.get(row.provider).push(row);
 }
 for(const [provider,items] of groups){
  const section=document.createElement('section');section.className='provider-group';
  const heading=document.createElement('h4');heading.textContent=provider+' · '+items.length;
  section.append(heading);
  const list=document.createElement('div');list.className='provider-rule-list';
  for(const row of items){
   const eligible=canSelectUnified(row),selected=unifiedRow===row;
   const label=document.createElement('label');
   label.className='provider-rule'+(eligible?' can-edit':'')+(selected?' selected':'');
   const input=document.createElement('input');input.type='radio';input.name='selected-policy-operation';
   input.disabled=!eligible;input.checked=selected;
   if(eligible)input.onchange=()=>chooseUnified(row);
   const info=document.createElement('span');info.className='provider-rule-info';
   const name=document.createElement('strong');name.textContent=row.operation;info.append(name);
   if(row.operationKind==='composite'){
    const children=document.createElement('small');children.textContent=(row.children??[]).map(c=>c.service+'.'+c.operation+' v'+c.version).join(' → ')+(row.protectedOwnerGate?' · обязательное ASK':'');info.append(children);
   }

   if(row.operationKind==='context-child'){
    const context=document.createElement('small');
    context.textContent='Дочерняя операция Composite: '+(row.contextParents??[]).map(p=>p.service+'.'+p.operation).join(', ');
    info.append(context);
   }
   const scope=document.createElement('small');
   scope.textContent=(row.actor?'Actor: '+row.actor:'Общее правило')+
    (row.target?' · Target: '+row.target:' · Все target');
   info.append(scope);
   const policy=document.createElement('span');policy.className='provider-rule-policy';
   policy.textContent=inventoryPolicyText(row);info.append(policy);
   const hint=document.createElement('small');hint.className='provider-rule-hint';
   hint.textContent=eligible?'Можно выбрать для изменения':inventoryReadOnlyReason(row);
   info.append(hint);
   label.append(input,info);list.append(label);
  }
  section.append(list);target.append(section);
 }
}
function displayProviderInventory(){
 const target=$('providers-results');target.replaceChildren();
 if(!providerInventory)return;
 const provider=$('providers-select').value??'';
 const policy=$('providers-policy').value??'';
 const matching=visibleProviderRows(providerInventory,provider,$('providers-filter').value??'',policy);
 const total=providerInventory.operations.filter(row=>!provider||providerCategory(row)===provider).length;
 // Capability controls WRITE permissions, not the presentation of a V2
 // inventory. Never switch to the legacy table during a capability refresh.
 const v2Inventory=providerInventory.policyEditorVersion===2;
 const rows=v2Inventory&&unifiedEnabled&&$('providers-editable-only').checked?
  matching.filter(canSelectUnified):matching;
 $('providers-summary').textContent=rows.length+' из '+total+' правил · '+
  (provider==='@composite'?'Composite Actions':provider||providerInventory.providers.length+' провайдеров')+
  (policy?' · '+policy:'')+(v2Inventory?' · редактор V2':' · инвентаризация');
 if(!rows.length){
  const empty=document.createElement('p');empty.textContent=
   v2Inventory&&unifiedEnabled&&$('providers-editable-only').checked?
   'Нет изменяемых правил. Снимите флажок «Только изменяемые», чтобы увидеть все операции.':
   'Нет правил по выбранному фильтру.';
  target.append(empty);return;
 }
 if(v2Inventory){renderUnifiedProviderCards(target,rows);return;}
 const table=document.createElement('table');
 const head=document.createElement('thead');const tr=document.createElement('tr');
 for(const label of ['Провайдер','Метод / версия','Тип','Actor / target','Настроено','Действующая политика','Готовность','Действия']){
  const th=document.createElement('th');th.textContent=label;tr.append(th);
 }
 head.append(tr);table.append(head);
 const body=document.createElement('tbody');
 for(const row of rows){
  const cells=[row.provider+' ('+row.providerType+')',row.operation+' · '+(row.version??'неизвестна'),
   row.kind,(row.scope==='unconfigured'?'не назначен':(row.actor??'все'))+' / '+(row.target??'все'),
   row.configuredPolicy,(row.currentPolicy&&row.scope==='actor'?row.currentPolicy+' · с точечными исключениями':row.effectivePolicy==='UNKNOWN'&&['actor','global'].includes(row.scope)&&['DENY','ASK','ALLOW'].includes(row.configuredPolicy)?'Зависит от target':row.effectivePolicy),
   (row.active?'active':'inactive')+' / '+row.credentialStatus+' / upstream '+row.upstreamStatus];
  const tr=document.createElement('tr');
  for(const value of cells){const td=document.createElement('td');td.textContent=value;tr.append(td);}
  const cell=document.createElement('td');
  if(!unifiedEnabled&&row.scope==='exact'&&row.configured&&row.active&&
     ['DENY','ASK','ALLOW'].includes(row.configuredPolicy)&&
     ['DENY','ASK','ALLOW'].includes(row.effectivePolicy)){
   const button=document.createElement('button');button.type='button';button.textContent='Предпросмотр';
   button.onclick=()=>{
    if(localDenyBusy||policyReviewBusy||localDenyUnknown)return;
    policyPreviewRow=row;
    $('policy-preview-selection').textContent=[row.provider,row.operation,row.actor,row.target].join(' · ');
    $('policy-preview-value').value=row.configuredPolicy;
    $('policy-preview-value').disabled=false;
    $('policy-preview-button').disabled=false;
    $('policy-preview-output').textContent='Можно запросить только предпросмотр. Сохранение недоступно.';
    clearPolicyReview();
   };
   cell.append(button);
  }
  if(canSelectUnified(row)){
   const button=document.createElement('button');button.type='button';button.textContent='Изменить политику';
   button.disabled=unifiedBusy||!!unifiedUnknown;button.onclick=()=>chooseUnified(row);cell.append(button);
  }else if(canSelectLocalDeny(row)){
   const button=document.createElement('button');button.type='button';
   button.textContent='Точечный DENY';button.disabled=localDenyBusy||!!localDenyUnknown;
   button.onclick=()=>selectLocalDeny(row);cell.append(button);
  }
  tr.append(cell);
  body.append(tr);
 }
 table.append(body);target.append(table);
}
async function loadProviderInventory(){
 if(localDenyBusy||policyReviewBusy||unifiedBusy)return;
 resetLocalDenyPanel();resetUnifiedPolicyPanel();
 const session=csrf,epoch=localDenyEpoch;
 const inventory=await api('/v1/owner/provider-inventory');
 if(!session||csrf!==session||tab!=='providers'||epoch!==localDenyEpoch)return;
 providerInventory=inventory;
 syncProviderFilter();
 $('policy-preview-panel').hidden=false;
 $('providers-editable-control').hidden=true;
 $('providers-workbench').classList.toggle('unified-workbench',false);
 if(inventory.policyEditorVersion===2){
  const editorCaps=await api(unifiedPrefix+'/capabilities');
  if(!session||csrf!==session||tab!=='providers'||epoch!==localDenyEpoch)return;
  unifiedEnabled=editorCaps.configured===true&&editorCaps.version===2&&editorCaps.ownerOnly===true&&
   editorCaps.requiresFreshStrongWebAuthn===true&&Number.isSafeInteger(inventory.policyRevision)&&
   inventory.policyVersion.endsWith('|owner-policy-v2:'+inventory.policyRevision);
  $('policy-editor-panel').hidden=!unifiedEnabled;
  $('policy-preview-panel').hidden=true;
  $('providers-editable-control').hidden=!unifiedEnabled;
  $('providers-workbench').classList.toggle('unified-workbench',unifiedEnabled);
  if(unifiedUnknown)$('policy-editor-result').textContent='Исход неизвестен. UUID: '+unifiedUnknown.requestId;
  updateUnifiedControls();displayProviderInventory();return;
 }
 policyReviewCapabilities=null;
 try{
  policyReviewCapabilities=await api('/v1/owner/policy/review/capabilities');
 }catch(error){
  if(error.httpStatus!==404)throw error;
 }
 $('policy-review-availability').textContent=policyReviewCapabilities?.configured===true?
  'Доступно только подтверждение просмотра через свежий WebAuthn. Применение прав отключено.':
  'Подтверждение просмотра отключено: защищённый журнал черновиков не подключён.';
 clearPolicyReview();
 policyPreviewRow=null;
 $('policy-preview-selection').textContent='Правило не выбрано.';
 $('policy-preview-value').disabled=true;
 $('policy-preview-button').disabled=true;
 $('policy-preview-output').textContent='Изменения политик не разрешены этим интерфейсом.';
 if(!session||csrf!==session||tab!=='providers'||epoch!==localDenyEpoch)return;
 await loadLocalDenyCapabilities(session,epoch);
 if(csrf===session&&tab==='providers'&&epoch===localDenyEpoch)displayProviderInventory();
}
$('policy-preview-button').onclick=action(async()=>{
 if(!policyPreviewRow||!providerInventory)return;
 const row=policyPreviewRow,inventory=providerInventory,session=csrf;
 clearPolicyReview();
 $('policy-preview-button').disabled=true;
 $('policy-preview-output').textContent='Проверяю текущее правило…';
 try{
  const candidate={
    provider:row.provider,operation:row.operation,actor:row.actor,target:row.target,
    desiredPolicy:$('policy-preview-value').value,
    expectedConfiguredPolicy:row.configuredPolicy,
    expectedPolicyVersion:providerInventory.policyVersion
  };
  const result=await api('/v1/owner/policy/preview',candidate,true);
  if(policyPreviewRow!==row||providerInventory!==inventory||csrf!==session||tab!=='providers')return;
  $('policy-preview-output').textContent=[
   'Правило: '+result.identity.provider+' / '+result.identity.operation,
   'Actor: '+result.identity.actor+' · Target: '+result.identity.target,
   'Сейчас: '+result.current.configuredPolicy+' (эффективно '+result.current.effectivePolicy+')',
   'Предлагается: '+result.proposed.configuredPolicy,
   'Изменение: '+(result.changed?'да':'нет')+' · Риск: '+result.risk,
   'Незавершённые заявки: '+JSON.stringify(result.unresolvedRequests),
   'Для применения понадобятся: '+result.requires.join(', '),
   'Применение: НЕДОСТУПНО. Никакие права не изменены.'
  ].join('\n');
  if(result.changed===true&&result.canApply===false&&policyReviewCapabilities?.configured===true){
   policyPreviewCandidate=candidate;
   $('policy-review-button').disabled=false;
   $('policy-review-output').textContent='После проверки параметров потребуется отдельное касание WebAuthn-ключа. Правило не изменится.';
  }
 }catch(error){
  if(policyPreviewRow!==row||providerInventory!==inventory||csrf!==session||tab!=='providers')return;
  $('policy-preview-output').textContent='Предпросмотр отклонён: '+error.message+'. Обновите инвентаризацию.';
  throw error;
 }finally{if(policyPreviewRow===row&&providerInventory===inventory&&csrf===session&&tab==='providers')$('policy-preview-button').disabled=false;}
});
$('policy-preview-value').addEventListener('change',()=>clearPolicyReview());
$('policy-review-button').onclick=action(async()=>{
 if(!policyPreviewCandidate||policyReviewCapabilities?.configured!==true||policyReviewBusy||localDenyBusy)return;
 const candidate={...policyPreviewCandidate};
 clearPolicyReview('Проверяю точное правило и готовлю одноразовый вызов WebAuthn…');
 policyReviewBusy=true;
 $('policy-preview-value').disabled=true;
 $('policy-preview-button').disabled=true;
 try{
  const begin=await api('/v1/owner/policy/review/begin',{candidate},true);
  if(begin.canApply!==false||begin.policyActivated!==false||begin.kind!=='OWNER_POLICY_DRAFT_REVIEW_ONLY'){
   throw Error('Сервер вернул неожиданную возможность применения. Операция остановлена.');
  }
  $('policy-review-output').textContent='Подтвердите только просмотр этого правила ключом WebAuthn. Изменение прав не произойдёт.';
  const response=await ceremony(begin);
  const result=await api('/v1/owner/policy/review/finish',{
   ceremonyId:begin.ceremonyId,response,change:begin.change
  },true);
  if(result.verified!==true||result.canApply!==false||result.policyActivated!==false||
     result.changeDigest!==begin.changeDigest){
   throw Error('Ответ сервера не подтверждает безопасный просмотр.');
  }
  $('policy-review-output').textContent='WebAuthn-подтверждение просмотра проверено. Права и черновик не изменены.';
 }catch(error){
  $('policy-review-output').textContent='Подтверждение просмотра не завершено: '+error.message+'. Обновите инвентаризацию и выполните новый предпросмотр.';
  throw error;
 }finally{
  policyReviewBusy=false;
  $('policy-preview-value').disabled=!policyPreviewRow;
  $('policy-preview-button').disabled=!policyPreviewRow;
 }
});
$('providers-select').addEventListener('change',()=>{
 // A prepared or unknown mutation always remains bound to its original rule.
 // Never make a hidden selection appear to apply to another provider.
 const select=$('providers-select');
 if(!resetProviderSelections()){select.value=selectedProviderFilter;return;}
 selectedProviderFilter=select.value;displayProviderInventory();
});
$('providers-policy').addEventListener('change',()=>{
 const select=$('providers-policy');
 if(!resetProviderSelections()){select.value=selectedPolicyFilter;return;}
 selectedPolicyFilter=select.value;displayProviderInventory();
});
$('providers-filter').addEventListener('input',displayProviderInventory);
$('providers-editable-only').addEventListener('change',()=>{
 if(!resetProviderSelections()){$('providers-editable-only').checked=false;return;}
 displayProviderInventory();
});
$('providers-tab').onclick=action(async()=>{switchWorkspaceTab('providers');await loadProviderInventory();});

$('powershell-execute').onclick=action(ownerPowerShellExecute);
$('refresh').onclick=action(async()=>{await refresh();if(tab==='providers')await loadProviderInventory();await loadSemanticRegistry();if(tab==='semantic-registry')await semanticList();});
$('notifications').onclick=action(allowNotifications);
setInterval(()=>{if(csrf)refresh();},pollingIntervalMs);
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&csrf)refresh();});
let registryCapability=null,registryBusy=false;
function resetRegistryFunctional(){
 registryCapability=null;
 $('registry-functional-panel').hidden=true;
 for(const name of ['pr-number','pr-head','review-id','evidence-id','evidence-digest','revision','ingest-id'])
  $('registry-'+name).value='';
 $('registry-functional-result').textContent='';
}
async function loadRegistryFunctional(){
 const session=csrf;
 if(!session)return;
 try{
  const value=await api('/v1/owner/registry/capabilities');
  if(csrf!==session)return;
  if(value.configured!==true||value.admissionAllowed!==false||value.deploymentAllowed!==false){
   resetRegistryFunctional();return;
  }
  registryCapability=value;
  $('registry-revision').value=String(value.localRevision);
  $('registry-functional-panel').hidden=false;
 }catch(error){
  // Unsupported legacy portal or temporarily unavailable Registry. Do not
  // break the main approval queue or imply successful Registry activation.
  if(csrf===session){registryCapability=null;$('registry-functional-panel').hidden=true;}
 }
}
function registryId(id){
 const field=$(id);
 if(!field.value)field.value=crypto.randomUUID();
 return field.value;
}
async function registryAction(kind){
 if(registryBusy||!registryCapability||!csrf)return;
 const session=csrf;
 registryBusy=true;
 const buttons=['registry-review','registry-retain','registry-ingest','registry-refresh'].map($);
 for(const button of buttons)button.disabled=true;
 try{
  let body;
  if(kind==='review')body={requestId:registryId('registry-review-id'),
   number:Number($('registry-pr-number').value),headSha:$('registry-pr-head').value};
  else if(kind==='retain')body={requestId:$('registry-review-id').value};
  else body={repository:registryCapability.repository,operationId:registryId('registry-ingest-id'),
   evidenceId:$('registry-evidence-id').value,evidenceDigest:$('registry-evidence-digest').value,
   expectedRevision:Number($('registry-revision').value)};
  const result=await api('/v1/owner/registry/'+kind,body,true);
  if(csrf!==session)return;
  $('registry-functional-result').textContent=JSON.stringify(result,null,2);
  if(kind==='retain'){
   $('registry-evidence-id').value=result.evidenceId;
   $('registry-evidence-digest').value=result.evidenceDigest;
  }
  await refresh();
 }catch(error){
  if(csrf===session)$('registry-functional-result').textContent=
   'Остановлено: '+error.message+'. Сохраните UUID и проверьте исходную заявку; не создавайте новый UUID при неизвестном результате.';
 }finally{registryBusy=false;for(const button of buttons)button.disabled=false;}
}
for(const kind of ['review','retain','ingest'])
 $('registry-'+kind).onclick=action(()=>registryAction(kind));
$('registry-refresh').onclick=action(loadRegistryFunctional);
// Live semantic panel: no mock data, no calculated deployment status.
const semanticPrefix='/v1/owner/registry/semantic';
let semanticCaps=null,semanticRows=[],semanticSelected=new Map(),semanticBusy=false,semanticEpoch=0;
let semanticDiscoveryRun=null,semanticDiscoveryAttempt=null,semanticDiscoveryKnown=false;
let semanticDiscoveryUnconfirmed=false,semanticDiscoveryExpected=null;
let semanticCursor=null,semanticView='list_components',semanticUnknown=null,semanticCatalog=null,semanticListed=false,semanticPagePin=null;
const semanticPendingReads=new Map();
let semanticReadChoice=null,semanticReadBusy=false,semanticApprovedRead=null;
let semanticChecks=[],semanticRowActions=[];
let semanticDraft=null,semanticPreview=null,semanticHistoryEpoch=0,semanticPlanVisible=false;
function invalidateSemanticPlan(){
 if(!semanticPlanVisible)return;
 semanticHistoryEpoch++;semanticPlanVisible=false;$('semantic-registry-result').replaceChildren();
}
function semanticSnapshotPin(data){
 return JSON.stringify([data.instanceId,data.snapshotRevision,data.eventDigest,data.sourceRevision,data.sourceCursor,data.catalogSha256]);
}
function semanticPlanItemsPin(items){
 return JSON.stringify(items.map(({subject,source})=>[semanticSubjectKey(subject),source?.sourceSha,
  source?.catalogCommitSha,source?.catalogSha256,source?.artifactSha256]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0));
}
function closeSemanticDraft(){
 semanticDraft=null;semanticPreview=null;
 $('semantic-report-form').hidden=true;
 $('semantic-report-items').replaceChildren();$('semantic-draft-preview').replaceChildren();
 $('semantic-submit-preview').hidden=true;$('semantic-report-confirm').hidden=false;
}
function resetSemanticRegistry(){
 semanticEpoch++;semanticHistoryEpoch++;semanticPlanVisible=false;semanticCaps=null;semanticRows=[];semanticSelected.clear();semanticChecks=[];semanticRowActions=[];semanticCursor=null;semanticPendingReads.clear();semanticReadChoice=null;semanticApprovedRead=null;semanticCatalog=null;semanticPagePin=null;semanticListed=false;closeSemanticDraft();semanticSummary();
 $('semantic-registry-tab').hidden=true;$('semantic-registry-rows').replaceChildren();
 $('semantic-registry-result').textContent='';$('semantic-report-form').hidden=true;
 semanticDiscoveryKnown=false;semanticDiscoveryAttempt=null;
 resetDiscoveryPresentation();
 semanticControls();
}
function semanticControls(){
 const ready=!!semanticCaps&&!semanticBusy&&!semanticUnknown&&semanticSelected.size>0;
 const discovery=!!semanticCaps?.discoveryConfigured;
 const needsReadback=semanticDiscoveryUnconfirmed||!semanticDiscoveryKnown||
  (semanticDiscoveryAttempt!==null&&!semanticDiscoveryAttempt.acknowledged);
 $('semantic-discover').hidden=!discovery;
 $('semantic-discover').disabled=!discovery||!!semanticDiscoveryRun||needsReadback;
 $('semantic-discovery-observe').hidden=!discovery;
 $('semantic-discovery-observe').disabled=!!semanticDiscoveryRun;
 $('semantic-discovery-readback').hidden=!discovery||!needsReadback;
 $('semantic-discovery-readback').disabled=!!semanticDiscoveryRun;
 $('semantic-discovery-cancel').hidden=!discovery||!semanticDiscoveryKnown||
  semanticDiscoveryAttempt?.state!=='RESERVED';
 $('semantic-discovery-cancel').disabled=!!semanticDiscoveryRun;
 $('semantic-discovery-coverage').hidden=!discovery;
 const attempt=$('semantic-discovery-attempt');
 attempt.hidden=!discovery;
 attempt.textContent=!semanticDiscoveryKnown?'Исход проверки PR не прочитан.':
  semanticDiscoveryAttempt===null?'Проверок PR пока нет.':
  'Проверка '+semanticDiscoveryAttempt.requestId+' · '+semanticDiscoveryAttempt.state+
   (semanticDiscoveryAttempt.acknowledged?' · исход подтверждён':' · требуется сверка исхода');
 const rows=[...semanticSelected.values()];
 $('semantic-plan').disabled=!ready||rows.some(r=>!r.desired);
 $('semantic-begin').disabled=!ready||rows.some(r=>!r.desired||r.activeAttempt||r.incidentStatus||r.maintenanceProfile?.beginRequired||r.maintenanceProfile?.stateFreeze);
 $('semantic-begin').title=rows.some(r=>r.maintenanceProfile?.beginRequired||r.maintenanceProfile?.stateFreeze)?'Обязательное окно открывается защищённым контроллером выпуска.':'';
 $('semantic-report').disabled=!ready||rows.some(r=>r.incidentStatus);
 $('semantic-readback').hidden=!semanticUnknown;
 $('semantic-select-all').disabled=!semanticCaps||semanticBusy||!semanticListed;
 $('semantic-clear-selection').disabled=!semanticSelected.size;
 $('semantic-selection-count').textContent='Выбрано: '+semanticSelected.size;
 $('semantic-next').hidden=!semanticCursor;$('semantic-next').disabled=semanticBusy;
 $('semantic-board').disabled=!semanticCaps||semanticBusy;$('semantic-active').disabled=!semanticCaps||semanticBusy;
 $('semantic-maintenance').disabled=!semanticCaps||semanticBusy;$('semantic-filter').disabled=!semanticCaps;
 for(const {button,row,report} of semanticRowActions)button.disabled=!semanticCaps||semanticBusy||!!semanticUnknown||!semanticCanDraft(row,report); renderSemanticReadChoice();
 $('workspace-scope').textContent=semanticCaps?'Registry · '+semanticCaps.repository+' · '+semanticCaps.target:
  'Область Registry: недоступна / UNKNOWN.';
 renderDashboardDiscovery();
}
function semanticReadChoiceCurrent(choice){
 return !!choice&&csrf===choice.session&&semanticCaps?.target===choice.target&&
  semanticEpoch===choice.epoch&&semanticHistoryEpoch===choice.historyEpoch&&choice.current();
}
function renderSemanticReadChoice(){
 const choice=semanticReadChoice,active=semanticReadChoiceCurrent(choice);
 $('semantic-read-consent').hidden=!active;
 $('semantic-read-consent-submit').disabled=!active||semanticReadBusy;
 if(!active)return;
 const pending=semanticPendingReads.has(choice.key);
 $('semantic-read-consent-detail').textContent=(pending?'Исходное чтение: ':'Для чтения требуется отдельное решение: ')+
  choice.q.operation+' · '+JSON.stringify(choice.q.params)+' · '+choice.q.requestId;
 $('semantic-read-consent-submit').textContent=pending?'Прочитать по исходному разрешению':'Запросить разрешение на это чтение';
}
function semanticRequest(operation,params,service='registry'){
 return {requestId:crypto.randomUUID(),service,operation,target:semanticCaps.target,params,reason:'Owner Portal'};
}
function resetDiscoveryPresentation(){
 $('semantic-discovery-status').replaceChildren();$('semantic-discovery-count').textContent='';
 $('semantic-discovery-panel').hidden=true;
 $('semantic-discovery-error').textContent='';$('semantic-discovery-error').hidden=true;
}
function discoveryPresentationError(message){
 resetDiscoveryPresentation();
 const error=$('semantic-discovery-error');error.textContent=message;error.hidden=false;
}
function showDiscoveryStatus(rows,repository){
 resetDiscoveryPresentation();
 const box=$('semantic-discovery-status');
 if(!Array.isArray(rows)||!/^[-A-Za-z0-9_.]+\/[-A-Za-z0-9_.]+$/.test(repository)){
  discoveryPresentationError('Обнаружение PR · UNKNOWN');return;
 }
 const labels={CI_NOT_READY:'CI не подтверждён',DRAFT:'Черновик',BASE_NOT_MAIN:'Целевая ветка не main',
  BASE_CHANGED:'Изменён base',DIFF_UNVERIFIED:'Diff не подтверждён',IMPACT_INVALID:'Release Impact не подтверждён',
  DEPENDENCY_UNVERIFIED:'Зависимости не подтверждены',REVIEW_CHANGED:'Данные изменились после проверки',
  PROPOSAL_UNAVAILABLE:'Создание заявки недоступно',
  EXTERNAL_MERGE:'Слито в GitHub. Запись в Registry требует отдельной проверки'};
 for(const row of rows){
  if(!row||row.state!=='BLOCKED'||!Number.isInteger(row.number)||row.number<1||row.number>1000000)continue;
  const line=document.createElement('p'),link=document.createElement('a');
  link.href='https://github.com/'+repository+'/pull/'+row.number;link.target='_blank';link.rel='noopener noreferrer';
  link.textContent='PR #'+row.number;line.append(link,document.createTextNode(' — '+(labels[row.reason]??'Предложение заблокировано')));
  box.append(line);
 }
 $('semantic-discovery-count').textContent=box.childElementCount?' · '+box.childElementCount:'';
 $('semantic-discovery-panel').hidden=!box.childElementCount;
}
function semanticUnavailable(message){
 resetSemanticRegistry();$('semantic-registry-tab').hidden=false;
 $('semantic-registry-status').textContent=message;
}
async function loadSemanticRegistry(){
 if(!csrf)return;
 const session=csrf;let epoch=++semanticEpoch;
 try{
  const caps=await api(semanticPrefix+'/capabilities');
  if(csrf!==session||epoch!==semanticEpoch)return;
  if(caps.configured!==true){semanticUnavailable('Registry недоступен · UNKNOWN');return;}
  if(semanticCaps&&(semanticCaps.repository!==caps.repository||semanticCaps.target!==caps.target)){resetSemanticRegistry();epoch=semanticEpoch;}
  semanticCaps=caps;$('semantic-registry-tab').hidden=false;
  if(!semanticListed)$('semantic-registry-status').textContent='Данные не загружены.';semanticControls();
  // Loading or refreshing the Board must not create or settle requests.
  if(!caps.discoveryConfigured){semanticDiscoveryKnown=false;semanticDiscoveryAttempt=null;resetDiscoveryPresentation();}
  else if(!semanticDiscoveryRun){
   semanticDiscoveryKnown=false;semanticControls();
   try{
    const attempt=await readDiscoveryAttempt();
    if(csrf===session&&epoch===semanticEpoch&&!semanticDiscoveryRun){
     semanticDiscoveryAttempt=attempt;semanticDiscoveryKnown=true;
     if(!semanticDiscoveryUnconfirmed){
      if(attempt?.acknowledged)renderDiscoveryOutcome(attempt,caps.repository);
      else resetDiscoveryPresentation();
     }
    }
   }catch(_err){
    // A failed status read cannot enable a new scan. Board stays available.
    if(csrf===session&&epoch===semanticEpoch&&!semanticDiscoveryRun)semanticDiscoveryKnown=false;
   }
  }
  semanticControls();
 }catch(err){if(csrf===session&&epoch===semanticEpoch)semanticUnavailable(
  err.httpStatus===403&&err.message==='POLICY_DENIED'?'Registry · DENY (POLICY_DENIED)':'Registry недоступен · UNKNOWN');}
}
const discoveryTerminal=new Set(['COMPLETE','NO_EFFECT','CANCELLED']);
function discoveryAttempt(value){
 if(!value||!Object.prototype.hasOwnProperty.call(value,'attempt'))throw Error('DISCOVERY_STATUS_UNKNOWN');
 const row=value.attempt;
 if(row===null)return null;
 const uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
 if(!row||!uuid.test(row.requestId)||(row.previous!==null&&!uuid.test(row.previous))||
  !['RESERVED','RUNNING','COMPLETE','NO_EFFECT','CANCELLED','UNKNOWN'].includes(row.state)||
  !/^[0-9a-f]{64}$/.test(row.digest)||typeof row.acknowledged!=='boolean'||
  (row.acknowledged&&!discoveryTerminal.has(row.state))||
  !Array.isArray(row.mutations)||row.mutations.length>240||
  row.mutations.some(m=>!m||!['SUBMIT','SETTLE'].includes(m.kind)||!uuid.test(m.requestId))||
  (row.state==='COMPLETE'&&(!Array.isArray(row.result)||row.result.length>220))||
  (row.state==='NO_EFFECT'&&(!row.result||typeof row.result.code!=='string'))||
  (!['COMPLETE','NO_EFFECT'].includes(row.state)&&row.result!==null))throw Error('DISCOVERY_STATUS_UNKNOWN');
 return row;
}
async function readDiscoveryAttempt(id=null){
 return discoveryAttempt(await api(semanticPrefix+'/discover-status'+(id?'/'+id:'')));
}
function discoveryScope(){
 return {session:csrf,repository:semanticCaps.repository,target:semanticCaps.target};
}
function currentDiscovery(run){
 return semanticDiscoveryRun===run&&csrf===run.session&&semanticCaps?.discoveryConfigured&&
  semanticCaps.repository===run.repository&&semanticCaps.target===run.target;
}
function sameDiscoveryScope(a,b){
 return a&&b&&a.session===b.session&&a.repository===b.repository&&a.target===b.target;
}
async function readDiscoveryQueues(run){
 // Do not use refresh(): it may skip because of polling or swallow errors.
 // Pending is a bounded first page (100), not an inventory/absence proof.
 // Original durable outcome + digest, not queue coverage, admits ACK.
 const pending=await api('/v1/owner/pending');
 const unresolved=await api('/v1/owner/unresolved');
 if(!Array.isArray(pending)||!unresolved||!Array.isArray(unresolved.items)||
    !Number.isSafeInteger(unresolved.total)||unresolved.total!==unresolved.items.length||
    unresolved.truncated!==false)throw Error('DISCOVERY_QUEUES_UNKNOWN');
 if(!currentDiscovery(run))throw Error('DISCOVERY_SCOPE_CHANGED');
 ownerReadback.pending={items:pending};ownerReadback.unresolved=unresolved;
 notifyOnNewPending(pending);
 $('unresolved-count').textContent=unresolved.total?' · '+unresolved.total:'';
 if(tab==='dashboard')renderDashboard();
 if(!decisionBusy&&tab==='pending')render(pending);
 if(!decisionBusy&&tab==='unresolved')render(unresolved.items);
}
async function confirmDiscoveryOutcome(run){
 // An exact durable outcome, not the contents of the general queues,
 // is the owning readback. Only then may an ACK permit the next scan.
 const row=await readDiscoveryAttempt();
 if(!currentDiscovery(run))throw Error('DISCOVERY_SCOPE_CHANGED');
 const expected=semanticDiscoveryExpected;
 if(sameDiscoveryScope(expected,run)&&expected.prepareConfirmed&&row?.requestId!==expected.id){
  const original=await readDiscoveryAttempt(expected.id);
  if(!currentDiscovery(run)||!original?.acknowledged||original.requestId!==expected.id||
      !discoveryTerminal.has(original.state))throw Error('DISCOVERY_ORIGINAL_REQUIRED');
 }
 semanticDiscoveryAttempt=row;semanticDiscoveryKnown=true;
 if(row&&!discoveryTerminal.has(row.state)){
  semanticDiscoveryUnconfirmed=true;
  discoveryPresentationError(row.state==='RESERVED'?
   'Проверка зарезервирована, но ещё не начата. Можно явно отменить резерв.':
   'Исход проверки PR не подтверждён. Новая проверка запрещена.');
  return;
 }
 await readDiscoveryQueues(run);
 if(row&&!row.acknowledged){
  const ack=discoveryAttempt(await api(semanticPrefix+'/discover-ack',
    {requestId:row.requestId,digest:row.digest},true));
  if(!currentDiscovery(run)||!ack?.acknowledged||ack.requestId!==row.requestId||ack.digest!==row.digest)
   throw Error('DISCOVERY_ACK_UNKNOWN');
  semanticDiscoveryAttempt=ack;
 }
 if(!currentDiscovery(run))throw Error('DISCOVERY_SCOPE_CHANGED');
 semanticDiscoveryUnconfirmed=false;semanticDiscoveryExpected=null;
 renderDiscoveryOutcome(row,run.repository);
}
function renderDiscoveryOutcome(row,repository){
 if(row?.state==='COMPLETE')showDiscoveryStatus(row.result,repository);
 else if(row?.state==='NO_EFFECT'){
  const d=row.result;
  discoveryPresentationError('Исход подтверждён: без изменений · '+(d.stage?d.stage+' · ':'')+
   d.code+(Number.isInteger(d.number)?' · PR #'+d.number:''));
 }else resetDiscoveryPresentation();
}
function discoveryError(run,err){
 if(!currentDiscovery(run))return;
 // Re-read exact server state explicitly; never infer absence from HTTP,
 // an empty queue, or an unavailable refresh.
 semanticDiscoveryUnconfirmed=true;semanticDiscoveryKnown=false;
 const d=err.discoveryDiagnostic;
 const detail=d&&typeof d.stage==='string'&&typeof d.code==='string'?
  ' · '+d.stage+' · '+d.code+(Number.isInteger(d.number)?' · PR #'+d.number:''):'';
 discoveryPresentationError('Обнаружение PR недоступно: '+err.message+detail+
  ' · Проверьте исходную попытку. Новая проверка запрещена.');
}
async function discoverSemanticPRs(){
 if(!csrf||!semanticCaps?.discoveryConfigured||semanticDiscoveryRun||!semanticDiscoveryKnown||
    semanticDiscoveryUnconfirmed||(semanticDiscoveryAttempt&&!semanticDiscoveryAttempt.acknowledged))return;
 const run={...discoveryScope(),id:crypto.randomUUID(),previous:semanticDiscoveryAttempt?.requestId??null,
  prepareConfirmed:false};
 semanticDiscoveryRun=run;semanticDiscoveryExpected=run;semanticDiscoveryUnconfirmed=true;
 semanticDiscoveryKnown=false;semanticControls();resetDiscoveryPresentation();
 try{
  const reserved=discoveryAttempt(await api(semanticPrefix+'/discover-prepare',
    {requestId:run.id,previous:run.previous},true));
  if(!currentDiscovery(run)||reserved?.requestId!==run.id||reserved.previous!==run.previous||
      reserved.state!=='RESERVED'||reserved.acknowledged)throw Error('DISCOVERY_RESERVATION_UNKNOWN');
  run.prepareConfirmed=true;
  await api(semanticPrefix+'/discover',{requestId:run.id},true);
  await confirmDiscoveryOutcome(run);
 }catch(err){discoveryError(run,err);}
 finally{if(semanticDiscoveryRun===run){semanticDiscoveryRun=null;semanticControls();}}
}
async function observeDiscovery(){
 if(!csrf||!semanticCaps?.discoveryConfigured||semanticDiscoveryRun)return;
 const run=discoveryScope();semanticDiscoveryRun=run;semanticControls();
 try{
  const row=await readDiscoveryAttempt();
  if(!currentDiscovery(run))return;
  semanticDiscoveryAttempt=row;semanticDiscoveryKnown=true;
  // Observing a terminal result never sends ACK or lifts a local unknown
  // fence. A separate explicit reconciliation can do that.
  if(row?.state==='COMPLETE'||row?.state==='NO_EFFECT')renderDiscoveryOutcome(row,run.repository);
 }catch(err){discoveryError(run,err);}
 finally{if(semanticDiscoveryRun===run){semanticDiscoveryRun=null;semanticControls();}}
}
async function reconcileDiscovery(cancel=false){
 if(!csrf||!semanticCaps?.discoveryConfigured||semanticDiscoveryRun)return;
 if(cancel&&(!semanticDiscoveryKnown||semanticDiscoveryAttempt?.state!=='RESERVED'))return;
 const run=discoveryScope(),original=semanticDiscoveryAttempt;
 semanticDiscoveryRun=run;semanticDiscoveryUnconfirmed=true;semanticControls();
 try{
  if(cancel){
   const result=discoveryAttempt(await api(semanticPrefix+'/discover-cancel',
     {requestId:original.requestId},true));
   if(!currentDiscovery(run)||result?.requestId!==original.requestId||result.state!=='CANCELLED')
    throw Error('DISCOVERY_CANCELLATION_UNKNOWN');
  }
  await confirmDiscoveryOutcome(run);
 }catch(err){discoveryError(run,err);}
 finally{if(semanticDiscoveryRun===run){semanticDiscoveryRun=null;semanticControls();}}
}
function semanticText(parent,tag,text){const node=document.createElement(tag);node.textContent=String(text??'UNKNOWN');parent.append(node);return node;}
function semanticDate(value){
 return Number.isSafeInteger(value)?new Date(value*1000).toLocaleString():'Время неизвестно';
}
function semanticMaintenance(parent,profile,digest){
 const details=document.createElement('details');parent.append(details);
 semanticText(details,'summary','Профиль паузы');
 if(!profile){
  semanticText(details,'p','Ограничения не подтверждены.');
  return;
 }
 details.append(line('Окно релиза',profile.beginRequired?'Обязательно':'Не требуется'));
 details.append(line('Заморозка состояния',profile.stateFreeze?'Требуется':'Не требуется'));
 const ops=profile.blockedOperations.map(op=>op.service+'.'+op.operation);
 details.append(line('Явные блокировки',ops.length?ops.join(', '):'Нет'));
 for(const note of profile.notes)semanticText(details,'p',note);
 if(/^[0-9a-f]{64}$/.test(digest??''))details.append(line('Версия ограничений',digest));
}
function semanticUnknownRow(row){
 return row.installed?.validity!=='LAST_ACCEPTED_TECHNICAL_OBSERVATION'||!['QUEUED','DEPLOYED','IN_PROGRESS'].includes(row.planningState)||!!row.incidentStatus;
}
function semanticActionable(row){
 return row.deployable&&(row.planningState!=='DEPLOYED'||!!row.incidentStatus||!!row.activeAttempt||
  !!row.outstandingActions?.length);
}
function semanticVisibleRows(){
 const filter=$('semantic-filter').value;
 return semanticView==='list_active_releases'?semanticRows:semanticRows.filter(row=>
  filter==='all'||(filter==='unknown'?semanticUnknownRow(row):semanticActionable(row)));
}
function semanticSummary(){
 const box=$('semantic-registry-summary');box.replaceChildren();
 if(!semanticListed){semanticText(box,'p','Сводка недоступна · UNKNOWN');return;}
 const board=semanticView==='list_components';
 const counts=[['Загружено',semanticRows.length],
  ['Активные окна',semanticRows.filter(r=>r.activeAttempt).length]];
 if(board)counts.push(['Требуют действий',semanticRows.filter(semanticActionable).length],
  ['Сообщено владельцем',semanticRows.filter(r=>r.ownerReported?.outcome==='REPORTED_COMPLETE').length],
  ['UNKNOWN / блокеры',semanticRows.filter(semanticUnknownRow).length]);
 for(const [label,count] of counts){const card=semanticText(box,'div','');semanticText(card,'strong',count);semanticText(card,'span',label);}
 semanticText(box,'p',semanticCursor?'Загружена часть доступного списка.':'Загружен доступный список.').className='muted';
}
function semanticCanDraft(row,report){
 return row.deployable&&!row.incidentStatus&&(report||!!row.desired&&!row.activeAttempt&&!row.maintenanceProfile?.beginRequired&&!row.maintenanceProfile?.stateFreeze);
}
function semanticSubjectKey(subject){return JSON.stringify([subject.repository,subject.targetId,subject.environment]);}
function semanticRender(){
 const box=$('semantic-registry-rows');box.replaceChildren();semanticChecks=[];semanticRowActions=[];closeSemanticDraft();
 const table=document.createElement('table');table.className='semantic-table';box.append(table);
 const head=table.createTHead().insertRow();
 for(const h of ['Выбор','Компонент','Installed','Desired','Owner Reported','Состояние','Действия'])semanticText(head,'th',h);
 semanticSummary();
 const rows=semanticVisibleRows();
 for(const row of rows){
  const tr=table.insertRow(),cell=tr.insertCell(),check=document.createElement('input');check.type='checkbox';
  const k=semanticSubjectKey(row.subject);
  check.disabled=!row.deployable||!!row.incidentStatus;check.checked=semanticSelected.has(k);cell.append(check);semanticChecks.push(check);
  check.onchange=()=>{closeSemanticDraft();if(check.checked){
   if(!semanticSelected.has(k)&&semanticSelected.size>=20){check.checked=false;semanticControls();return;}
   semanticSelected.set(k,row);
  }else semanticSelected.delete(k);invalidateSemanticPlan();semanticControls();};
  tr.onclick=event=>{if(event.target?.closest?.('button,a,input,label,select,textarea,summary,details')||check.disabled||semanticBusy)return;check.checked=!check.checked;check.onchange();};
  const link=document.createElement('button');link.type='button';link.textContent=row.subject.targetId+' · '+row.subject.environment;
  const component=tr.insertCell();component.append(link);link.onclick=action(()=>semanticHistory(row));
  semanticMaintenance(component,row.maintenanceProfile,row.restrictionDigest);
  const installed=semanticText(tr,'td',row.installed?row.installed.source.sourceSha:'UNKNOWN');
  if(row.installed)semanticText(installed,'p',row.installed.validity+' · '+semanticDate(row.installed.observedAt));
  const desired=semanticText(tr,'td',row.desired?.source?.sourceSha??'UNKNOWN');
  const pr=row.desired?.pullRequest;
  if(pr?.repository===row.subject.repository&&/^[-A-Za-z0-9_.]+\/[-A-Za-z0-9_.]+$/.test(pr.repository)
     &&Number.isInteger(pr.number)&&pr.number>0&&pr.number<=1000000){
   const source=semanticText(desired,'p',row.desired.evidenceVerified?'Подтверждённый merge ':'Переход на новую версию ');
   const prLink=semanticText(source,'a','PR #'+pr.number);
   prLink.href='https://github.com/'+pr.repository+'/pull/'+pr.number;
   prLink.target='_blank';prLink.rel='noopener noreferrer';
  }
  const reported=semanticText(tr,'td',row.ownerReported?.outcome??'UNKNOWN');
  if(row.ownerReported){
   semanticText(reported,'p',row.ownerReported.source?.sourceSha??'Источник UNKNOWN');
   semanticText(reported,'p',row.ownerReported.actor+' · '+semanticDate(row.ownerReported.observedAt));
  }
  const planning={QUEUED:'Ожидает релиза',DEPLOYED:'Установлен',IN_PROGRESS:'Релиз идёт',
   FAILED:'Ошибка релиза',PLANNED_UNVERIFIED:'Источник требует проверки',UNKNOWN:'Неизвестно'};
  const current=semanticText(tr,'td',(planning[row.planningState]??'Неизвестно')+(row.activeAttempt?' · активное окно':''));
  if(row.activeAttempt){
   current.append(line('Окно',row.activeAttempt.attemptId),
                  line('Источник окна',row.activeAttempt.verifiedSource?.sourceSha??row.activeAttempt.source?.sourceSha??'UNKNOWN'));
   if(row.activeAttempt.result)current.append(line('Сообщение',row.activeAttempt.result));
   if(row.activeAttempt.maintenance?.beginRequired)semanticText(current,'p','Hold снимается только защищённым подтверждением.');
  }
  const actions=semanticText(tr,'td',(row.outstandingActions??[]).join(', ')||'—');
  for(const [report,label] of [[false,'Начать'],[true,'Отчёт']]){
   const button=semanticText(actions,'button',label);button.type='button';
   if(!report&&(row.maintenanceProfile?.beginRequired||row.maintenanceProfile?.stateFreeze))button.title='Обязательное окно открывает защищённый контроллер выпуска.';
   button.onclick=action(()=>semanticOpenDraft(report,[row]));semanticRowActions.push({button,row,report});
  }
 }
 semanticControls();
}
async function semanticRead(operation,params,current=()=>true,retry=null){
 if(!semanticCaps)throw Error('Registry недоступен · UNKNOWN');
 const key=JSON.stringify([operation,params,semanticCaps.target]),session=csrf;
 // Only a freshly explicit original read may feed the same rendering path.
 // This value is consumed once and never triggers a second provider read.
 const approved=semanticApprovedRead;semanticApprovedRead=null;
 if(approved){
  if(approved.key!==key||approved.session!==session)throw Error('Исходное чтение относится к другому контексту');
  return approved.data;
 }
 semanticReadChoice=null;renderSemanticReadChoice();
 const q=semanticPendingReads.get(key)??semanticRequest(operation,params);
 const epoch=semanticEpoch,historyEpoch=semanticHistoryEpoch,target=semanticCaps.target;
 try{
  const response=await api(semanticPrefix+'/read-passive',q,true);
  if(csrf!==session||epoch!==semanticEpoch||historyEpoch!==semanticHistoryEpoch||!current())throw Error('Контекст чтения изменился');
  if(response.state||!response.data)throw Error('Пассивное чтение не подтверждено');
  return response.data;
 }catch(err){
  if(err.httpStatus===403&&err.message==='READ_APPROVAL_REQUIRED'&&retry&&
    csrf===session&&epoch===semanticEpoch&&historyEpoch===semanticHistoryEpoch&&current()){
   semanticReadChoice={key,q,session,epoch,historyEpoch,target,current,retry};
   renderSemanticReadChoice();
  }
  throw err;
 }
}
async function explicitSemanticRead(){
 const choice=semanticReadChoice;
 if(!semanticReadChoiceCurrent(choice)||semanticReadBusy||semanticBusy)return;
 semanticReadBusy=true;renderSemanticReadChoice();
 // Preserve original UUID even if the request ACK is lost. No automatic
 // /read calls, including after approval, refresh or navigation.
 semanticPendingReads.set(choice.key,choice.q);
 try{
  const response=await api(semanticPrefix+'/read',choice.q,true);
  if(!semanticReadChoiceCurrent(choice))return;
  if(response.requestId!==choice.q.requestId)throw Error('Исходное чтение не подтверждено');
  if(response.state){
   $('semantic-registry-result').textContent=response.state+' · '+choice.q.requestId+
    ' · решение в очереди; затем явно прочитайте по исходному разрешению.';
   return;
  }
  if(!response.data)throw Error('Исходное чтение не подтверждено');
  semanticPendingReads.delete(choice.key);semanticReadChoice=null;
  semanticApprovedRead={key:choice.key,session:choice.session,data:response.data};
  try{await choice.retry();}finally{semanticApprovedRead=null;}
 }finally{semanticReadBusy=false;renderSemanticReadChoice();}
}
async function semanticList(append=false){
 if(!semanticCaps||semanticBusy)return;
 const session=csrf,epoch=++semanticEpoch;semanticHistoryEpoch++;closeSemanticDraft();semanticBusy=true;semanticControls();
 if(!append){invalidateSemanticPlan();semanticRows=[];semanticCursor=null;semanticPagePin=null;semanticListed=false;semanticSelected.clear();semanticRowActions=[];$('semantic-registry-rows').replaceChildren();semanticSummary();}
 try{
  const view=semanticView;
  const data=await semanticRead(view,{repository:semanticCaps.repository,page:{limit:20,cursor:append?semanticCursor:null}},
    ()=>csrf===session&&epoch===semanticEpoch&&semanticView===view,()=>semanticList(append));
  if(csrf!==session||epoch!==semanticEpoch)return;
  const pin=semanticSnapshotPin(data);
  if(append&&(pin!==semanticPagePin||!data.instanceId||!Number.isSafeInteger(data.snapshotRevision)||!data.eventDigest))throw Error('Снимок Registry изменился; обновите список.');
  const existing=new Set(semanticRows.map(row=>semanticSubjectKey(row.subject)));
  for(const row of data.data.items){const key=semanticSubjectKey(row.subject);if(existing.has(key))throw Error('Повтор компонента в снимке Registry.');existing.add(key);}
  semanticPagePin=pin;
  semanticRows.push(...data.data.items);semanticCursor=data.data.nextCursor;semanticCatalog=data.catalogSha256;semanticListed=true;
  $('semantic-registry-status').textContent='Ревизия '+data.snapshotRevision+' · '+(data.runtimeAdmissionAllowed?'':'локальная проекция, допуск не подтверждён');
  semanticRender();
 }catch(err){if(csrf===session&&epoch===semanticEpoch){
  if(append&&err.httpStatus===403&&err.message==='READ_APPROVAL_REQUIRED'){
   // Keep the exact loaded prefix/cursor for an explicitly authorized page.
   $('semantic-registry-status').textContent='Следующая страница требует отдельного разрешения; показана загруженная часть.';
  }else{
   invalidateSemanticPlan();semanticRows=[];semanticSelected.clear();semanticChecks=[];semanticRowActions=[];semanticCursor=null;semanticPagePin=null;semanticListed=false;semanticSummary();
   $('semantic-registry-rows').replaceChildren();$('semantic-registry-status').textContent=err.message+' · состояние неизвестно';
  }
 }}
 finally{semanticBusy=false;semanticControls();}
}
async function semanticHistory(row){
 semanticPlanVisible=false;
 const box=$('semantic-registry-result');box.replaceChildren();
 const epoch=++semanticHistoryEpoch,session=csrf;
 const current=()=>epoch===semanticHistoryEpoch&&csrf===session;
 const component=await semanticRead('get_component',{subject:row.subject},current,()=>semanticHistory(row));
 if(!current())return;
 semanticText(box,'h3',row.subject.targetId+' · '+row.subject.environment);
 const c=component.data;
 box.append(line('Installed',c.installed?.source?.sourceSha??'UNKNOWN'),
  line('Desired',c.desired?.source?.sourceSha??'UNKNOWN'),
  line('Owner Reported',c.ownerReported?.source?.sourceSha??'UNKNOWN'));
 semanticMaintenance(box,c.maintenanceProfile,c.restrictionDigest);
 semanticText(box,'h4','История компонента');
 let historyDigest=null;
 async function page(cursor){
  const data=await semanticRead('list_history',{subject:row.subject,page:{limit:20,cursor}},current,()=>page(cursor));
  if(!current())return;
  if(historyDigest!==null&&historyDigest!==data.eventDigest)throw Error('История изменилась. Откройте компонент заново.');
  historyDigest=data.eventDigest;
  for(const entry of data.data.items){
   const event=entry.event,receipt=entry.receipt;
   const description=event.number?'PR #'+event.number+' · '+event.sourceSha:
    [event.kind,event.params?.outcome,event.actor].filter(Boolean).join(' · ');
   box.append(line(semanticDate(event.params?.observedAt??receipt.recordedAt),description));
   if(receipt.operationId)box.append(line('Операция',receipt.operationId));
   if(event.params?.source?.sourceSha)box.append(line('Источник',event.params.source.sourceSha));
   if(event.params?.evidenceDigests?.length)box.append(line('Свидетельства',event.params.evidenceDigests.join(', ')));
  }
  if(!cursor&&!data.data.items.length)semanticText(box,'p','Записей пока нет.');
  if(!data.data.complete&&data.data.nextCursor){
   const next=semanticText(box,'button','Следующая страница истории');next.type='button';
   next.onclick=action(async()=>{if(!current()||next.disabled)return;next.disabled=true;
    try{await page(data.data.nextCursor);next.hidden=true;}catch(err){next.disabled=false;throw err;}});
  }
 }
 await page(null);
}
function semanticItems(){
 return [...semanticSelected.values()].sort((a,b)=>{
 const x=[a.subject.repository.toLowerCase(),a.subject.targetId,a.subject.environment].join('\0');
 const y=[b.subject.repository.toLowerCase(),b.subject.targetId,b.subject.environment].join('\0');return x<y?-1:x>y?1:0;});
}
function semanticGuard(row){return {subject:row.subject,source:row.desired?.source??null,
 expected:{targetRevision:row.targetRevision,desiredRecordId:row.desired?.recordId??null,catalogSha256:semanticCatalog}};}
function semanticField(parent,label,tag='input',options=null){
 const wrap=document.createElement('label'),input=document.createElement(tag);wrap.append(document.createTextNode(label+' '),input);
 if(options){for(const [value,title] of options){const option=semanticText(input,'option',title);option.value=value;}input.value=options[0][0];}
 else input.autocomplete='off';
 parent.append(wrap);return input;
}
function semanticOpenDraft(report,rows=semanticItems()){
 if(semanticBusy||semanticUnknown||!semanticCaps)return;
 if(!rows.length||rows.length>20)throw Error('Выберите от 1 до 20 компонентов.');
 if(!report&&rows.some(r=>r.maintenanceProfile?.beginRequired||r.maintenanceProfile?.stateFreeze))throw Error('Обязательное окно открывается защищённым контроллером выпуска.');
 if(rows.some(r=>r.incidentStatus||!r.deployable)||(!report&&rows.some(r=>!r.desired||r.activeAttempt)))throw Error('Выбранный компонент недоступен для этого действия.');
 closeSemanticDraft();
 const box=$('semantic-report-items'),entries=[];
 $('semantic-draft-title').textContent=report?'Регистрация результатов':'Начало релиза';
 $('semantic-draft-note').textContent=report?'Укажите отдельный результат и фактический источник каждого компонента. Сообщение не является техническим Installed и не снимает обязательный hold.':'Источник и ограничения фиксируются для каждого компонента. Заявка не запускает установку.';
 for(const row of rows){
  const fieldset=document.createElement('fieldset');box.append(fieldset);
  semanticText(fieldset,'legend',row.subject.targetId+' · '+row.subject.environment);
  const guard=semanticGuard(row),active=row.activeAttempt??null;
  const entry={guard,active,fields:null};entries.push(entry);
  if(!report){
   fieldset.append(line('Desired',guard.source.sourceSha));
   semanticMaintenance(fieldset,row.maintenanceProfile,row.restrictionDigest);
   continue;
  }
  const context=semanticField(fieldset,'Контекст','select',active?[['release','Активное окно']]:[
   ['release','Результат релиза'],['initial','Исходное наблюдение'],['external','Текущее внешнее наблюдение'],
   ['historical','Историческая запись'],['rollback','Rollback']]);
  const outcome=semanticField(fieldset,'Результат','select',[
   ['','Выберите результат'],['REPORTED_COMPLETE','Выполнено (сообщение)'],['REPORTED_FAILED','Ошибка'],['UNKNOWN','Неизвестно']]);
  const releaseSource=active?.verifiedSource??active?.source??guard.source;
  fieldset.append(line(active?'Источник окна':'Источник release',releaseSource?.sourceSha??'UNKNOWN'));
  if(active)fieldset.append(line('Окно',active.attemptId));
  const actual=document.createElement('div');actual.className='semantic-actual-source';actual.hidden=true;fieldset.append(actual);
  const unknown=semanticField(actual,'Источник неизвестен');unknown.type='checkbox';
  const known=[['','Указать точные SHA вручную']];
  const candidates=[row.installed?.source,row.ownerReported?.source,guard.source].filter(Boolean);
  for(const candidate of candidates){if(!known.some(([key])=>key===JSON.stringify(candidate)))known.push([JSON.stringify(candidate),candidate.sourceSha+' · '+(candidate.artifactSha256??'artifact UNKNOWN')]);}
  const choice=semanticField(actual,'Известный источник','select',known);
  const sourceSha=semanticField(actual,'Source SHA'),catalogCommitSha=semanticField(actual,'Catalog commit SHA'),
   catalogSha256=semanticField(actual,'Catalog SHA256'),artifactSha256=semanticField(actual,'Artifact SHA256');
  sourceSha.maxLength=40;catalogCommitSha.maxLength=40;catalogSha256.maxLength=64;artifactSha256.maxLength=64;
  choice.onchange=()=>{if(!choice.value)return;const value=JSON.parse(choice.value);
   for(const [key,input] of Object.entries({sourceSha,catalogCommitSha,catalogSha256,artifactSha256}))input.value=value[key]??'';
   unknown.checked=false;};
  context.onchange=()=>{actual.hidden=context.value==='release';};
  const observed=semanticField(fieldset,'Время наблюдения');observed.type='datetime-local';
  const evidence=semanticField(fieldset,'SHA256 свидетельств','textarea');evidence.maxLength=1100;
  const assertion=semanticField(fieldset,'Сообщение владельца','textarea');assertion.maxLength=2000;
  entry.fields={context,outcome,unknown,sourceSha,catalogCommitSha,catalogSha256,artifactSha256,observed,evidence,assertion,releaseSource};
 }
 semanticDraft={report,entries,session:csrf,epoch:semanticEpoch};
 $('semantic-report-form').hidden=false;
 if(!report)semanticPreparePreview();
}
function semanticReportItem(entry){
 const f=entry.fields,context=f.context.value,outcome=f.outcome.value;
 if(!['REPORTED_COMPLETE','REPORTED_FAILED','UNKNOWN'].includes(outcome))throw Error('Выберите результат каждого компонента.');
 let source=f.releaseSource;
 if(context!=='release'){
  if(f.unknown.checked){
   if(!['initial','external'].includes(context)||outcome!=='UNKNOWN')throw Error('Неизвестный источник допустим только для initial/external и UNKNOWN.');
   source=null;
  }else{
   source={sourceSha:f.sourceSha.value.trim(),catalogCommitSha:f.catalogCommitSha.value.trim(),
    catalogSha256:f.catalogSha256.value.trim(),artifactSha256:f.artifactSha256.value.trim()||null};
   if(!/^[a-f0-9]{40}$/.test(source.sourceSha)||!/^[a-f0-9]{40}$/.test(source.catalogCommitSha)||
      !/^[a-f0-9]{64}$/.test(source.catalogSha256)||(source.artifactSha256!==null&&!/^[a-f0-9]{64}$/.test(source.artifactSha256)))throw Error('Укажите точные фактические SHA каждого компонента.');
  }
 }else if(!source)throw Error('Нет точного источника релиза.');
 const time=f.observed.value,observedAt=time?Math.floor(new Date(time).getTime()/1000):null;
 const evidenceDigests=[...new Set(f.evidence.value.trim().split(/[\s,]+/).filter(Boolean))].sort();
 if((time&&(!Number.isSafeInteger(observedAt)||observedAt<0))||evidenceDigests.length>16||
    evidenceDigests.some(d=>!/^[a-f0-9]{64}$/.test(d)))throw Error('Проверьте время и SHA256 свидетельств.');
 const assertion=f.assertion.value.trim();
 if(!assertion||assertion.length>2000)throw Error('Укажите сообщение для каждого компонента.');
 return {...entry.guard,source,attemptId:context==='release'?entry.active?.attemptId??null:null,
  context,outcome,assertion,observedAt,evidenceDigests};
}
function semanticPreparePreview(){
 const draft=semanticDraft;
 if(!draft||draft.session!==csrf||draft.epoch!==semanticEpoch||semanticBusy||semanticUnknown)throw Error('Данные изменились. Подготовьте действие заново.');
 const items=draft.entries.map(e=>draft.report?semanticReportItem(e):e.guard);
 const operation=draft.report?(items.length===1?'report_release_result':'report_release_results'):
  (items.length===1?'begin_release':'begin_release_group');
 semanticPreview={operation,params:JSON.parse(JSON.stringify(items.length===1?items[0]:{items})),draft};
 const box=$('semantic-draft-preview');box.replaceChildren();
 semanticText(box,'h4','Точная заявка · '+operation);
 for(const item of items){
  semanticText(box,'p',item.subject.targetId+' · '+(item.source?.sourceSha??'UNKNOWN')+
   (draft.report?' · '+item.context+' · '+item.outcome:''));
  if(draft.report)box.append(line('Сообщение',item.assertion),line('Окно',item.attemptId??'—'));
 }
 semanticText(box,'p','До отправки эффектов нет. Сервер повторно проверит scope, policy, источник и ревизии.');
 $('semantic-submit-preview').hidden=false;
}
async function semanticPlan(){
 if(!semanticCaps||semanticBusy||semanticUnknown||!semanticListed||!semanticSelected.size)return;
 const epoch=++semanticHistoryEpoch,session=csrf,snapshot=semanticPagePin;
 const items=semanticItems().map(r=>({subject:r.subject,source:r.desired.source})),selection=semanticPlanItemsPin(items);
 semanticPlanVisible=true;$('semantic-registry-result').replaceChildren();
 const current=()=>epoch===semanticHistoryEpoch&&session===csrf&&snapshot===semanticPagePin&&
    selection===semanticPlanItemsPin(semanticItems().map(r=>({subject:r.subject,source:r.desired?.source})));
 let data;try{data=await semanticRead('plan_batch',{items},current,semanticPlan);}catch(err){if(!current())return;throw err;}
 if(!current())return;
 const plan=data.data,box=$('semantic-registry-result');
 if(!data.instanceId||!Number.isSafeInteger(data.snapshotRevision)||!data.eventDigest||
    semanticSnapshotPin(data)!==snapshot||plan.snapshotRevision!==data.snapshotRevision||plan.eventDigest!==data.eventDigest||
    !Array.isArray(plan.targets)||semanticPlanItemsPin(plan.targets)!==selection){
  invalidateSemanticPlan();throw Error('План устарел: изменился снимок или выбранные источники. Обновите список.');
 }
 const status={PLAN_READY:'План рассчитан',STALE:'Исходники изменились',BLOCKED:'Есть ограничения',UNKNOWN:'Не хватает подтверждений'};
 semanticText(box,'h3',status[plan.status]??plan.status);
 if(plan.order.length)box.append(line('Порядок релиза',plan.order.map(s=>s.targetId+' · '+s.environment).join(' → ')));
 for(const target of plan.targets){
  semanticText(box,'h4',target.subject.targetId+' · '+target.subject.environment);
  box.append(line('Источник',target.source.sourceSha),line('Artifact',target.source.artifactSha256??'UNKNOWN'));
  if(target.outstandingActions.length)box.append(line('Действия',target.outstandingActions.join(', ')));
  const procedure=semanticText(box,'p','Процедура ');
  if(/^docs\/[A-Za-z0-9_./-]+\.md(?:#[a-z0-9-]+)?$/.test(target.procedure)
     &&!target.procedure.split('/').includes('..')&&/^[a-f0-9]{40}$/.test(target.source.sourceSha)){
   const link=semanticText(procedure,'a',target.procedure);
   link.href='https://github.com/'+target.subject.repository+'/blob/'+target.source.sourceSha+'/'+target.procedure;
   link.target='_blank';link.rel='noopener noreferrer';
  }else procedure.append(document.createTextNode(target.procedure));
  box.append(line('Проверки',target.verification.join(', ')));
  semanticMaintenance(box,target.maintenance,target.restrictionDigest);
 }
 for(const group of plan.buildGroups){
  box.append(line('Сборка',group.identity.buildUnitId+' · '+group.artifactState+' · '+group.subjects.map(s=>s.targetId).join(', ')));
  if(group.affectedUnselected?.length)box.append(line('Затронуты вне выбора',group.affectedUnselected.map(s=>s.targetId+' · '+s.environment).join(', ')));
 }
 for(const conflict of plan.windowConflicts)
  box.append(line('Раздельные окна',conflict.subjects.map(s=>s.targetId).join(', ')));
 for(const check of plan.checks){
  box.append(line(check.subject?.targetId??'Проверка',check.code+' · '+check.status));
 }
 semanticText(box,'p','План — только чтение; не является разрешением на установку.');
}
async function semanticSubmit(){
 const preview=semanticPreview,draft=semanticDraft;
 if(!preview||preview.draft!==draft||draft.session!==csrf||draft.epoch!==semanticEpoch||semanticBusy||semanticUnknown)
  throw Error('Предпросмотр устарел. Подготовьте действие заново.');
 const current=draft.entries.map(e=>draft.report?semanticReportItem(e):e.guard);
 if(JSON.stringify(current.length===1?current[0]:{items:current})!==JSON.stringify(preview.params)){
  semanticPreview=null;$('semantic-submit-preview').hidden=true;
  throw Error('Данные формы изменились. Повторите предпросмотр.');
 }
 const q=semanticRequest(preview.operation,preview.params);
 invalidateSemanticPlan();semanticBusy=true;semanticControls();$('semantic-submit-preview').disabled=true;
 try{
  const out=await api(semanticPrefix+'/submit',q,true);
  $('semantic-registry-result').textContent=out.state+' · '+out.requestId;
  if(out.state==='UNCERTAIN'||out.state==='DISPATCHED')semanticUnknown=out.requestId;
  closeSemanticDraft();
 }catch(err){
  const rejected=err.preEffect===true&&err.requestId===q.requestId&&[403,409].includes(err.httpStatus);
  if(!rejected)semanticUnknown=q.requestId;
  $('semantic-registry-result').textContent=(rejected?'Отклонено до эффекта: ':'Не подтверждено: ')+q.requestId+' · '+err.message+
   (rejected?' · исправьте причину, затем подготовьте новое действие.':' · проверьте исходную заявку. Новый UUID не создаётся.');
  closeSemanticDraft();
 }finally{semanticBusy=false;$('semantic-submit-preview').disabled=false;semanticControls();}
 // Failure of a subsequent refresh is not failure of an acknowledged submit.
 await refresh();await semanticList();
}
$('semantic-discover').onclick=action(discoverSemanticPRs);
$('semantic-discovery-observe').onclick=action(observeDiscovery);
$('semantic-read-consent-submit').onclick=action(explicitSemanticRead);
$('semantic-discovery-readback').onclick=action(()=>reconcileDiscovery());
$('semantic-discovery-cancel').onclick=action(()=>reconcileDiscovery(true));
$('semantic-registry-tab').onclick=action(async()=>{switchWorkspaceTab('semantic-registry');await semanticList();});
$('semantic-board').onclick=action(async()=>{if(semanticBusy)return;semanticView='list_components';await semanticList();});
$('semantic-active').onclick=action(async()=>{if(semanticBusy)return;semanticView='list_active_releases';await semanticList();});
$('semantic-filter').onchange=()=>semanticRender();
$('semantic-select-all').onclick=action(()=>{
 const allowed=semanticChecks.filter(check=>!check.disabled);
 if(semanticSelected.size+allowed.filter(check=>!check.checked).length>20)throw Error('Выберите не более 20 компонентов.');
 for(const check of allowed){if(!check.checked){check.checked=true;check.onchange();}}
});
$('semantic-clear-selection').onclick=()=>{invalidateSemanticPlan();semanticSelected.clear();for(const check of semanticChecks)check.checked=false;closeSemanticDraft();semanticControls();};
$('semantic-next').onclick=action(()=>semanticList(true));
async function semanticReadMaintenance(){
 if(!semanticCaps)return;semanticPlanVisible=false;
 const epoch=++semanticHistoryEpoch,session=csrf;
 const box=$('semantic-registry-result');box.replaceChildren();
 const response=await semanticRead('get_maintenance_status',{repository:semanticCaps.repository},
  ()=>epoch===semanticHistoryEpoch&&session===csrf,semanticReadMaintenance);
 if(epoch!==semanticHistoryEpoch||session!==csrf)return;
 const status=response.data;
 box.append(line('Состояние',status.status),line('State Freeze',status.stateFreeze===null?'Неизвестно':status.stateFreeze?'Активен':'Нет'));
 if(status.holds===null||status.blockedOperations===null)semanticText(box,'p','Полные ограничения недоступны. Это не отсутствие блокировок.');
 else if(!status.holds.length)semanticText(box,'p','Активные окна в подтверждённом scope отсутствуют.');
 for(const op of status.blockedOperations??[])box.append(line('Заблокировано',op.service+'.'+op.operation));
 for(const hold of status.holds??[]){
  semanticText(box,'h4',hold.subject.targetId+' · '+hold.subject.environment);
  box.append(line('Окно',hold.attemptId),line('Источник',hold.source.sourceSha));
  semanticMaintenance(box,hold.maintenance,null);
 }
}
$('semantic-maintenance').onclick=action(semanticReadMaintenance);
$('semantic-plan').onclick=action(semanticPlan);
$('semantic-begin').onclick=action(()=>semanticOpenDraft(false));
$('semantic-report').onclick=action(()=>semanticOpenDraft(true));
$('semantic-draft-cancel').onclick=closeSemanticDraft;
$('semantic-submit-preview').onclick=action(semanticSubmit);
$('semantic-readback').onclick=action(async()=>{
 const ident=semanticUnknown;if(!ident)return;invalidateSemanticPlan();
 const row=await api('/v1/owner/requests/'+ident);
 $('semantic-registry-result').textContent=row.state+' · '+ident;
 if(!['UNCERTAIN','DISPATCHED','APPROVED','PENDING'].includes(row.state)){semanticUnknown=null;await semanticList();}
 semanticControls();
});
$('semantic-report-confirm').onclick=action(semanticPreparePreview);

const paletteTokens=[['primary','Primary · основная кнопка'],['primary-text','Текст Primary'],['accent','Акцент'],['page','Общий фон'],['surface','Карточки и поля'],['text','Основной текст'],['muted','Вторичный текст'],['border','Границы'],['soft','Вторичный фон'],['selection','Выбранная строка'],['selection-border','Граница выбора'],['link','Ссылки'],['ok','Успех'],['warn','Предупреждение'],['bad','Ошибка'],['open-bg','Фон Open'],['closed-bg','Фон Merged'],['closed-text','Текст Merged'],['focus','Фокус клавиатуры']];
const paletteDefaults={light:{'primary':'#356b50','primary-text':'#ffffff','accent':'#355f8b','page':'#f4f6f8','surface':'#fbfcfd','text':'#293442','muted':'#586677','border':'#d9e0e7','soft':'#eef2f6','selection':'#eaf1f8','selection-border':'#8ca9c8','link':'#315d89','ok':'#326849','warn':'#80571e','bad':'#a13d42','open-bg':'#e5eee7','closed-bg':'#ede9f2','closed-text':'#705781','focus':'#3b73a6'},dark:{'primary':'#36694e','primary-text':'#ffffff','accent':'#8aafcf','page':'#171c23','surface':'#1e252e','text':'#d5dde6','muted':'#a3afbf','border':'#37414e','soft':'#272f3a','selection':'#283b4c','selection-border':'#6587a7','link':'#9cbddd','ok':'#9bc5a8','warn':'#dfba80','bad':'#e1a1a1','open-bg':'#293e33','closed-bg':'#382e45','closed-text':'#c8b3db','focus':'#9cbddd'}};
const paletteKey='fortis.owner.palette.v1',media=window.matchMedia('(prefers-color-scheme: dark)');
let palette={light:{...paletteDefaults.light},dark:{...paletteDefaults.dark}},themeChoice='auto';
const validColor=v=>typeof v==='string'&&/^#[0-9a-f]{6}$/i.test(v);
function readPalette(value){if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!['light','dark'].includes(k)))throw Error('Ожидается объект light/dark');const next={light:{...paletteDefaults.light},dark:{...paletteDefaults.dark}};for(const m of ['light','dark']){const part=value[m];if(!part||typeof part!=='object'||Array.isArray(part))throw Error('Нужны обе темы');for(const [k,v] of Object.entries(part)){if(!Object.hasOwn(paletteDefaults[m],k)||!validColor(v))throw Error('Некорректный токен: '+k);next[m][k]=v.toLowerCase()}}return next;}
function persistPalette(){try{localStorage.setItem(paletteKey,JSON.stringify({theme:themeChoice,palette}));$('palette-storage').textContent='Настройки сохранены локально в браузере.'}catch{$('palette-storage').textContent='Локальное сохранение недоступно. Для переноса используйте экспорт JSON.'}}
function effectiveTheme(){return themeChoice==='auto'?(media.matches?'dark':'light'):themeChoice}
function applyPalette(){const m=effectiveTheme(),root=document.documentElement;root.setAttribute('data-theme',m);for(const [k,v] of Object.entries(palette[m]))root.style.setProperty('--'+k,v);$('palette-mode').value=m;checkPaletteContrast(m)}
function lum(h){const c=h.slice(1).match(/../g).map(x=>parseInt(x,16)/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4);return .2126*c[0]+.7152*c[1]+.0722*c[2]}
function contrast(a,b){const x=lum(a),y=lum(b);return (Math.max(x,y)+.05)/(Math.min(x,y)+.05)}
function checkPaletteContrast(m){const p=palette[m],pairs=[['text','surface'],['text','page'],['muted','surface'],['muted','page'],['link','surface'],['ok','surface'],['warn','surface'],['bad','surface'],['primary-text','primary'],['text','selection'],['ok','open-bg'],['closed-text','closed-bg']];const results=pairs.map(([a,b])=>({name:a+' / '+b,ratio:contrast(p[a],p[b])}));const failures=results.filter(x=>x.ratio<4.5);$('palette-contrast').className=failures.length?'warn':'ok';$('palette-contrast').textContent=failures.length?'Низкий контраст текста: '+failures.map(x=>x.name+' '+x.ratio.toFixed(2)+':1').join('; '):'Основные пары текста: контраст не ниже 4.5:1. Это не полная проверка доступности.';}
function drawPaletteFields(){const m=effectiveTheme(),area=$('palette-fields');area.replaceChildren();for(const [k,label] of paletteTokens){const row=document.createElement('label');row.className='palette-item';const title=document.createElement('span');title.textContent=label;const picker=document.createElement('input');picker.type='color';picker.value=palette[m][k];picker.setAttribute('aria-label',label+' — выбор цвета');const hex=document.createElement('input');hex.type='text';hex.value=picker.value;hex.maxLength=7;hex.spellcheck=false;hex.setAttribute('aria-label',label+' — HEX');const update=v=>{if(!validColor(v)){hex.setAttribute('aria-invalid','true');return}hex.removeAttribute('aria-invalid');palette[m][k]=v.toLowerCase();picker.value=palette[m][k];applyPalette();persistPalette()};picker.oninput=()=>{hex.value=picker.value;update(picker.value)};hex.oninput=()=>update(hex.value);row.append(title,picker,hex);area.append(row)}}
function changeTheme(v){themeChoice=v;$('theme').value=v;applyPalette();drawPaletteFields();persistPalette()}
try{const saved=JSON.parse(localStorage.getItem(paletteKey)||'null');if(saved){palette=readPalette(saved.palette);if(['auto','light','dark'].includes(saved.theme))themeChoice=saved.theme}}catch{}
$('theme').onchange=()=>changeTheme($('theme').value);
$('palette-mode').onchange=()=>changeTheme($('palette-mode').value);
$('palette-reset').onclick=()=>{const m=effectiveTheme();palette[m]={...paletteDefaults[m]};applyPalette();drawPaletteFields();persistPalette()};
$('palette-reset-all').onclick=()=>{palette={light:{...paletteDefaults.light},dark:{...paletteDefaults.dark}};applyPalette();drawPaletteFields();persistPalette()};
$('palette-export').onclick=()=>{$('palette-json').value=JSON.stringify(palette,null,2);$('palette-json').select();$('palette-feedback').textContent='JSON готов для копирования.'};
$('palette-import').onclick=()=>{try{const next=readPalette(JSON.parse($('palette-json').value));palette=next;applyPalette();drawPaletteFields();persistPalette();$('palette-feedback').textContent='Палитра импортирована.'}catch(e){$('palette-feedback').textContent='Импорт отклонён: '+e.message}};
if(media.addEventListener)media.addEventListener('change',()=>{if(themeChoice==='auto'){applyPalette();drawPaletteFields()}});
changeTheme(themeChoice);

api('/v1/owner/session').then(async data=>{csrf=data.csrf;$('signin').hidden=true;$('workspace').hidden=false;switchWorkspaceTab('dashboard',true);await refresh();await loadRegistryFunctional();await loadSemanticRegistry();await restoreOriginalAddress();}).catch(()=>{});
