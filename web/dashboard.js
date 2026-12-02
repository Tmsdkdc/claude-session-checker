import {STATUS_LABELS,KYC_LABELS,PORTAL_LABELS,PORTAL_VERIFICATION_LABELS,OUTCOMES,FIELD_DEFS,reasonText,maskKey,maskEmail,parseInput,rowStatus,planName,linksFor,countsFor,filterRows,exportCandidates,fieldValue,makeExport,fileStem,duration} from '/core.mjs';
import {zipFiles} from '/zip.mjs';

const $=id=>document.getElementById(id),mode=document.body.dataset.mode,refreshMode=mode==='refresh';
const token=document.querySelector('meta[name="local-token"]').content;
const state={rows:[],parsed:{inputs:[],duplicates:0,rejected:[]},running:false,private:true,status:'all',selected:new Set(),expanded:new Set(),history:[],title:'',inputText:'',runId:null,batchId:null,controller:null,elapsed:0,startedAt:0,connected:false,target:'subscription'};
const exporter={fields:FIELD_DEFS.map(field=>field[0]),enabled:new Set(['sessionKey']),statuses:new Set(['alive','alive-but-restricted'])};
let frame=0,timer=null,toastTimer;
function el(tag,className,text){const node=document.createElement(tag);if(className)node.className=className;if(text!=null)node.textContent=text;return node;}
function icon(name){const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('class','icon');svg.setAttribute('aria-hidden','true');const use=document.createElementNS(svg.namespaceURI,'use');use.setAttribute('href',`#i-${name}`);svg.append(use);return svg;}
function button(text,action,className='ghost small'){const b=el('button',className,text);b.type='button';b.addEventListener('click',action);return b;}
function notice(text,warning=false){$('notice').textContent=text;$('notice').classList.toggle('warning',warning);}
function toast(text){$('toast').textContent=text;$('toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').hidden=true,3200);}
async function copy(text){if(!text)return;try{await navigator.clipboard.writeText(text);toast('已复制到剪贴板');}catch{toast('浏览器未允许复制，请使用下载功能');}}
function visible(){return filterRows(state.rows,{status:state.status,query:$('search').value,sort:$('sort').value});}
function exportRows(){return exportCandidates(state.rows,{statuses:[...exporter.statuses],query:$('export-search').value,selected:$('selected-only').checked?state.selected:null});}
function exportOptions(preview=false){let delimiter=$('delimiter').value;if(delimiter==='tab')delimiter='\t';if(delimiter==='space')delimiter=' ';if(delimiter==='custom')delimiter=$('custom-delimiter').value||' | ';return{fields:exporter.fields.filter(field=>exporter.enabled.has(field)),delimiter,quote:$('csv-quote').checked,heading:$('export-heading').checked,includeSecrets:$('export-secrets').checked&&(!preview||!state.private),maskPersonal:preview&&state.private};}
function checkSettings(){return{mode:$('parse-mode').value,separator:$('parse-separator').value,position:Number($('parse-position').value),dedup:$('dedup').checked};}
function updateInput(){
  state.parsed=parseInput($('keys').value,checkSettings());const {inputs,duplicates,rejected}=state.parsed;
  $('parse-summary').replaceChildren(el('strong','',`识别 ${inputs.length} 条`),el('span','',[duplicates?`去重 ${duplicates}`:'',rejected.length?`${rejected.length} 行未识别`:''].filter(Boolean).join(' · ')||'最多 1,000 条 / 批'));
  $('parse-summary').classList.toggle('warning',inputs.length>1000||rejected.length>0);
  $('input-preview').replaceChildren();if(!inputs.length)$('input-preview').append(el('span','muted','输入后显示已识别会话。'));
  for(const input of inputs.slice(0,5))$('input-preview').append(el('div','',state.private?maskKey(input.sessionKey):input.sessionKey));
  if(inputs.length>5)$('input-preview').append(el('div','muted',`还有 ${inputs.length-5} 条`));
  $('start').disabled=state.running||!state.connected||!inputs.length||inputs.length>1000;
  $('parse-separator').disabled=state.running||$('parse-mode').value!=='manual';$('parse-position').disabled=$('parse-separator').disabled;
  if(inputs.length>1000)notice('单批最多 1,000 条，请拆分输入。',true);
}
function renderFields(){
  $('export-fields').replaceChildren();
  exporter.fields.forEach((field,index)=>{
    const item=el('div','export-field'),label=el('label','check'),input=el('input');input.type='checkbox';input.checked=exporter.enabled.has(field);input.dataset.field=field;input.addEventListener('change',()=>{input.checked?exporter.enabled.add(field):exporter.enabled.delete(field);renderExport();});label.append(input,document.createTextNode(FIELD_DEFS.find(def=>def[0]===field)[1]));
    const order=el('div','field-order');for(const [text,delta] of [['前移',-1],['后移',1]]){const b=button(text,()=>{const other=index+delta;[exporter.fields[index],exporter.fields[other]]=[exporter.fields[other],exporter.fields[index]];renderFields();renderExport();});b.disabled=index+delta<0||index+delta>=exporter.fields.length;b.setAttribute('aria-label',`${text}${FIELD_DEFS.find(def=>def[0]===field)[1]}`);order.append(b);}item.append(label,order);$('export-fields').append(item);
  });
}
function renderExport(){
  const rows=exportRows(),opts=exportOptions(true);$('export-count').textContent=`${rows.length} 条可导出`;$('preview-count').textContent=`${rows.length} 条`;
  $('export-preview').textContent=rows.length&&opts.fields.length?makeExport(rows.slice(0,5),opts).split(/\r?\n/).map(line=>line.slice(0,1200)).join('\n')+(rows.length>5?'\n… 预览前 5 条':''):state.rows.some(row=>row.result)?'当前范围内没有可导出的结果，调整状态或关键词筛选。':'检测完成后，可在这里预览当前导出内容。';
  $('export-tip').textContent=$('export-secrets').checked?'本次导出包含完整凭据；预览仍遵循隐藏设置。':'默认隐藏完整 Key 与原始行。';
  for(const id of ['copy-export','download-text','download-json'])$(id).disabled=state.running||!rows.length||!opts.fields.length;
  $('custom-delimiter').hidden=$('delimiter').value!=='custom';$('split-label').hidden=!$('split-export').checked;
}
function renderSummary(){
  const counts=countsFor(state.rows),definition=[['total','总计',''],['alive','存活','alive'],['alive-but-restricted','受限','restricted'],['invalid','失效','invalid'],['error','错误','error'],['pending','待测','pending']];
  $('stats').replaceChildren(...definition.map(([key,label,cls])=>{const stat=el('div',`stat ${cls}`);stat.append(el('strong','',counts[key]),el('span','',label));return stat;}));
  const completed=state.rows.length-counts.pending,percent=state.rows.length?Math.round(completed/state.rows.length*100):0;
  $('progress').style.width=`${percent}%`;$('progress-count').textContent=`${completed} / ${state.rows.length}（${percent}%）`;$('progress-track').setAttribute('aria-valuenow',String(percent));
  const seconds=state.elapsed+(state.running?(performance.now()-state.startedAt)/1000:0);$('elapsed').textContent=state.rows.length?`已用 ${duration(seconds)}`:'尚未开始';
  const plans=new Map();for(const row of state.rows)if(['alive','alive-but-restricted'].includes(rowStatus(row)))plans.set(planName(row.result),(plans.get(planName(row.result))||0)+1);
  $('plan-summary').replaceChildren();if(!plans.size)$('plan-summary').append(el('span','muted','等待检测结果'));
  for(const [name,count] of plans){const item=el('span','plan-count',name);item.append(el('strong','',count));$('plan-summary').append(item);}
  $('current-title').textContent=state.title;$('resume').hidden=state.running||!counts.pending;$('resume').textContent=`继续待测（${counts.pending}）`;$('retry-errors').hidden=state.running||!counts.error;$('retry-errors').textContent=`重试错误（${counts.error}）`;
}
function redacted(value,key=''){
  if(!state.private)return value;
  if(typeof value==='string'){
    if(/url/i.test(key))return value?'[链接已隐藏]':value;
    if(/^(orgName|name|fullName|displayName)$/i.test(key))return value?'[名称已隐藏]':value;
    if(/uuid/i.test(key))return value.length>12?`${value.slice(0,8)}…${value.slice(-4)}`:value;
    return value.replace(/sk-ant-sid[0-9A-Za-z._-]+/g,'[Key 已隐藏]').replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,email=>maskEmail(email));
  }
  if(Array.isArray(value))return value.map(v=>redacted(v,key));
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,redacted(v,k)]));return value;
}
function detailFor(row){
  const detail=el('tr','detail-row'),td=el('td');td.colSpan=12;const grid=el('div','detail-grid'),result=row.result;
  const entries=[['组织名称',state.private&&result?.orgName?'[组织名称已隐藏]':result?.orgName],['组织 ID',redacted(result?.orgUuid,'uuid')],['组织创建时间',result?.createdAt],['订阅 KYC',KYC_LABELS[result?.kyc?.status]],['Portal 限制通知',PORTAL_LABELS[result?.portalKyc?.state]],['Portal 通过记录',PORTAL_VERIFICATION_LABELS[result?.portalVerification?.status]||'未检测'],['通过记录诊断',reasonText(result?.portalVerification?.reason)||'—'],['历史通过证据',result?.portalVerification?.everVerified===true?'查到已通过记录':'未确认'],['HTTP / 耗时',result?`${result.statusCode??'—'} / ${result.latencyMs??'—'} ms`:'—'],['Claude 会话',STATUS_LABELS[result?.detectionStatus]||STATUS_LABELS[result?.status]||'—'],['Claude 会话 HTTP',result?.sessionStatusCode??result?.statusCode??'—'],['原因',reasonText(result?.reason||result?.lastRefreshError)||(result?.restrictionReasons||[]).join(' · ')||'—'],['刷新结果',OUTCOMES[result?.refreshOutcome]||'—'],['Portal RPC',result?.portalRefresh?`${result.portalRefresh.attempts} 次获取 · ${reasonText(result.portalRefresh.reason)||OUTCOMES[result.refreshOutcome]}`:'—'],['检查时间',result?.observedAt||result?.checkedAt||'—']];
  const authentication=result?.portalRefresh?.authentication||result?.portalVerification?.authentication;
  if(authentication)entries.push(['Portal REST 认证',authentication.restAuthenticated===true?'已通过':authentication.restAuthenticated===false?'未通过':'未确认'],['Portal RPC 认证',authentication.rpcAuthenticated===true?'已通过':authentication.rpcAuthenticated===false?'被拒绝':'尚未确认'],['Portal 账户 / 组织',`${authentication.accountMatched===true?'账户匹配':'账户未确认'} / ${authentication.organizationConfirmed===true?'组织已确认':'组织未确认'}`]);
  for(const [name,value] of entries){const item=el('div','detail-item');item.append(el('span','',name),document.createTextNode(value||'—'));grid.append(item);}td.append(grid);
  const links=linksFor(row);if(links.length){const group=el('div','detail-links');for(const link of links){const a=el('a','',link.kind==='portal'?(link.source==='portal-rpc'?'Portal 验证链接':'Portal 入口链接'):'订阅验证链接');a.href=link.url;a.target='_blank';a.rel='noopener noreferrer';group.append(a,button('复制链接',()=>copy(link.url)));if(link.stale)group.append(el('span','stale','旧链接：未确认已刷新'));}td.append(group);}
  if(result){const raw=el('details','json-detail');raw.append(el('summary','','查看本次返回 JSON'),el('pre','',JSON.stringify(redacted(result),null,2)));td.append(raw);}detail.append(td);return detail;
}
function renderTable(){
  const rows=visible(),fragment=document.createDocumentFragment();$('empty').hidden=state.rows.length>0;$('table-wrap').hidden=!state.rows.length;$('table-footer').hidden=!state.rows.length;
  for(const row of rows){
    const result=row.result,status=rowStatus(row),tr=el('tr',`result-row${state.selected.has(row.index)?' selected':''}`);
    const cell=(text='',cls='')=>{const td=el('td',cls,text);tr.append(td);return td;};
    const selection=el('input');selection.type='checkbox';selection.checked=state.selected.has(row.index);selection.setAttribute('aria-label',`选择第 ${row.index+1} 条记录`);selection.addEventListener('change',()=>{selection.checked?state.selected.add(row.index):state.selected.delete(row.index);render();});cell('','select-cell').append(selection);
    const expand=button('',()=>{state.expanded.has(row.index)?state.expanded.delete(row.index):state.expanded.add(row.index);renderTable();},'expand-button');expand.append(icon('chevron'));expand.setAttribute('aria-label',`展开第 ${row.index+1} 条详情`);expand.setAttribute('aria-expanded',String(state.expanded.has(row.index)));cell('','expand-cell').append(expand);
    cell(String(row.index+1),'muted');const statusCell=cell(),badge=el('span',`status-badge ${status}`);badge.append(el('span','status-symbol',status==='alive'?'✓':status==='pending'?'·':'!'),document.createTextNode(STATUS_LABELS[status]));statusCell.append(badge);
    if(refreshMode&&result)statusCell.append(el('div','result-subline',OUTCOMES[result.refreshOutcome]||''));else if(result?.reason)statusCell.append(el('div','result-subline',reasonText(result.reason)));
    cell(result?.email?(state.private?maskEmail(result.email):result.email):'—','email-cell');const plan=cell();plan.append(el('span','plan-badge',planName(result)));
    const sub=result?.kyc?.status,portal=result?.portalKyc?.state;
    const subClass=['not_required','approved','verified','completed'].includes(sub)?'clear':sub&&!['unknown','not_checked'].includes(sub)?'required':'';
    cell().append(el('span',`kyc-label ${subClass}`,KYC_LABELS[sub]||'—'));cell().append(el('span',`kyc-label ${portal==='required'?'required':''}`,PORTAL_LABELS[portal]||'—'));
    const verification=result?.portalVerification;cell().append(el('span',`kyc-label ${verification?.status==='verified'?'clear':''}`,PORTAL_VERIFICATION_LABELS[verification?.status]||'未检测'));
    cell(result?.accountAgeDays==null?'—':`${result.accountAgeDays} 天`);cell(state.private?maskKey(row.input.sessionKey):row.input.sessionKey,'key-cell');cell(result?.latencyMs==null?'—':`${result.latencyMs} ms`,'muted');fragment.append(tr);if(state.expanded.has(row.index))fragment.append(detailFor(row));
  }
  if(state.rows.length&&!rows.length){const tr=el('tr'),td=el('td','muted','没有符合当前筛选条件的结果。');td.colSpan=12;tr.append(td);fragment.append(tr);}
  $('rows').replaceChildren(fragment);$('visible-count').textContent=`显示 ${rows.length} / ${state.rows.length} 条`;$('selected-count').textContent=state.selected.size?`已选中 ${state.selected.size} 条`:'未选中记录';
  $('select-all').checked=!!rows.length&&rows.every(row=>state.selected.has(row.index));$('select-all').indeterminate=rows.some(row=>state.selected.has(row.index))&&!$('select-all').checked;
  const actual=rows.filter(row=>row.result);$('copy-visible').disabled=state.running||!actual.length;$('copy-visible').querySelector('span').textContent=`复制 Key（${actual.length}）`;$('capture').disabled=state.running||!actual.length;
}
function render(){renderSummary();renderTable();renderExport();}
function queueRender(){if(!frame)frame=requestAnimationFrame(()=>{frame=0;render();});}
function setRunning(value){
  state.running=value;for(const id of ['keys','batch-title','parse-mode','parse-separator','parse-position','dedup','include-kyc','include-usage','include-portal-verification','extra-retry','refresh-target','portal-cookie','clear-input','import'])$(id).disabled=value;
  $('include-portal-verification').disabled=value||!$('include-kyc').checked;
  $('stop').hidden=!value;$('stop').disabled=!value;$('history').disabled=value;$('start').hidden=value;$('start').querySelector('span').textContent=refreshMode?($('refresh-target').value==='verification'?'查询 Portal 通过记录':'获取并刷新链接'):'开始测试';updateInput();render();
}
function archiveCurrent(){
  if(!state.rows.some(row=>row.result))return;
  const record={id:state.runId,title:state.title||`批次 ${new Date().toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit'})}`,rows:structuredClone(state.rows),inputText:state.inputText,target:state.target,elapsed:state.elapsed,createdAt:new Date().toISOString()};
  state.history=state.history.filter(item=>item.id!==record.id);state.history.unshift(record);state.history=state.history.slice(0,12);$('history-count').textContent=String(state.history.length);
}
async function run(targets,newBatch=false){
  if(state.running||!targets.length)return;
  if(newBatch){archiveCurrent();state.rows=targets.map(input=>({index:input.index,input,result:null}));state.title=$('batch-title').value.trim();state.inputText=$('keys').value;state.elapsed=0;state.target=$('refresh-target').value;state.runId=crypto.randomUUID();state.selected.clear();state.expanded.clear();}
  if(refreshMode&&state.target!=='subscription'&&$('portal-cookie').value.trim()&&targets.length!==1){notice('填写 Portal Cookie 时只允许检测一条 Key，以核对同一账户和组织。',true);return;}
  const targetIds=new Set(targets.map(item=>item.index));for(const row of state.rows)if(targetIds.has(row.index))row.result=null;
  state.batchId=crypto.randomUUID();state.controller=new AbortController();state.startedAt=performance.now();setRunning(true);timer=setInterval(renderSummary,400);notice(refreshMode?(state.target==='verification'?'正在只读查询 Portal 身份验证记录，不创建或刷新验证会话。':state.target==='portal'?'正在向官方 Portal RPC 读取待办，并获取允许开始 / 继续的身份验证链接。':'正在读取实际 KYC 状态，并刷新需要验证的订阅会话链接。'):'正在向 Claude 发起检测，结果会逐条返回。');
  let done=false,stopped=false;
  try{
    const body={items:targets.map(({index,sessionKey})=>({index,sessionKey})),batchId:state.batchId,includeKyc:$('include-kyc').checked,includeUsage:$('include-usage').checked,includePortalVerification:$('include-kyc').checked&&$('include-portal-verification').checked,extraRounds:$('extra-retry').checked?4:0};
    if(refreshMode&&state.target!=='subscription'&&$('portal-cookie').value.trim())body.portalCookie=$('portal-cookie').value.trim();
    const response=await fetch(refreshMode?(state.target==='portal'?'/api/refresh-portal-kyc':state.target==='verification'?'/api/check-portal-verification':'/api/refresh-kyc'):'/api/test',{method:'POST',headers:{'Content-Type':'application/json','X-Local-Token':token},body:JSON.stringify(body),signal:state.controller.signal});
    if(!response.ok)throw new Error(response.status===409?'上一批任务尚在结束，请稍后重试。':`本地接口返回 HTTP ${response.status}`);
    const reader=response.body.getReader(),decoder=new TextDecoder();let buffer='';const rowMap=new Map(state.rows.map(row=>[row.index,row]));
    function event(line){if(!line.trim())return;const message=JSON.parse(line);if(message.type==='result'){const row=rowMap.get(message.data.index);if(row&&targetIds.has(row.index)){row.result=message.data;queueRender();}}else if(message.type==='done'){done=true;stopped=message.stopped===true;}else if(message.type==='fatal')throw new Error(`检测中止：${reasonText(message.reason)}`);}
    while(true){const chunk=await reader.read();if(chunk.done)break;buffer+=decoder.decode(chunk.value,{stream:true});let newline;while((newline=buffer.indexOf('\n'))!==-1){event(buffer.slice(0,newline));buffer=buffer.slice(newline+1);}}
    buffer+=decoder.decode();if(buffer.trim())event(buffer);if(!done)throw new Error('连接提前结束，未完成的记录保留为待测，可以继续。');
    const counts=countsFor(state.rows);notice(stopped?'已停止，已返回结果保留，可继续待测记录。':`本批次完成 ${state.rows.length-counts.pending} / ${state.rows.length} 条。${refreshMode?(state.target==='verification'?'通过记录查询完成；无法确认项可展开查看原因。':'链接仅使用上游实际返回的 URL。'):'KYC 未知项可展开查看具体原因。'}`);
  }catch(error){notice(error.name==='AbortError'?'已停止，已返回结果保留。未完成记录可点击“继续待测”。':error.message,true);}
  finally{state.elapsed+=(performance.now()-state.startedAt)/1000;clearInterval(timer);state.controller=null;setRunning(false);archiveCurrent();}
}
async function stop(){if(!state.running)return;$('stop').disabled=true;notice('正在停止后续请求，保留已返回结果。');try{await fetch('/api/stop',{method:'POST',headers:{'Content-Type':'application/json','X-Local-Token':token},body:JSON.stringify({batchId:state.batchId}),signal:AbortSignal.timeout(2500)});}catch{}state.controller?.abort();}
function download(name,blob){const url=URL.createObjectURL(blob),a=el('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1500);}
async function exportText(){
  const rows=exportRows(),opts=exportOptions(),name=fileStem(state.title||'session-results'),ext=$('delimiter').value===','?'csv':'txt';if(!rows.length||!opts.fields.length)return;
  if($('split-export').checked){const size=Math.max(1,Math.min(1000,Number($('split-size').value)||500)),files=[];for(let i=0;i<rows.length;i+=size)files.push({name:`${name}-${String(files.length+1).padStart(2,'0')}.${ext}`,data:'\ufeff'+makeExport(rows.slice(i,i+size),opts)});download(`${name}.zip`,zipFiles(files));toast(`已导出 ${files.length} 份文本（ZIP）`);}else{download(`${name}.${ext}`,new Blob(['\ufeff'+makeExport(rows,opts)],{type:'text/plain;charset=utf-8'}));toast('已导出文本');}
}
function exportJson(){const rows=exportRows(),opts=exportOptions();if(!rows.length)return;const data={title:state.title,exportedAt:new Date().toISOString(),source:refreshMode?'live-refresh':'live-web',includesFullCredentials:opts.includeSecrets,rows:rows.map(row=>Object.fromEntries(opts.fields.map(field=>[field,fieldValue(row,field,opts)])))};download(`${fileStem(state.title||'session-results')}.json`,new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));toast('已导出 JSON');}
async function capture(){
  const rows=visible().filter(row=>row.result);if(!rows.length)return;
  $('capture').disabled=true;const files=[],perPage=60,counts=countsFor(state.rows);
  try{for(let offset=0;offset<rows.length;offset+=perPage){
    const page=rows.slice(offset,offset+perPage),canvas=document.createElement('canvas');canvas.width=1400;canvas.height=190+page.length*46;const ctx=canvas.getContext('2d');ctx.fillStyle='#0b1220';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#e4edf8';ctx.font='600 25px "Segoe UI","Microsoft YaHei",sans-serif';ctx.fillText(state.title||'SessionKey 实际检测结果',32,45);ctx.fillStyle='#7f97b5';ctx.font='15px "Segoe UI","Microsoft YaHei",sans-serif';ctx.fillText(`${new Date().toLocaleString('zh-CN')}  ·  存活 ${counts.alive}  受限 ${counts['alive-but-restricted']}  失效 ${counts.invalid}  错误 ${counts.error}  ·  第 ${files.length+1} 页`,32,77);
    const cols=[32,85,180,460,600,755,920,1105],heads=['#','状态','邮箱','套餐','订阅 KYC','Portal 限制','Portal 通过记录','Session Key'];ctx.fillStyle='#1d2c40';ctx.fillRect(20,104,1360,38);ctx.fillStyle='#9db1cb';heads.forEach((name,i)=>ctx.fillText(name,cols[i],129));
    page.forEach((row,index)=>{const y=142+index*46,r=row.result;ctx.fillStyle=index%2?'#111d2d':'#0e1929';ctx.fillRect(20,y,1360,46);const values=[String(row.index+1),STATUS_LABELS[rowStatus(row)],state.private?maskEmail(r.email):r.email||'—',planName(r),KYC_LABELS[r.kyc?.status]||'—',PORTAL_LABELS[r.portalKyc?.state]||'—',PORTAL_VERIFICATION_LABELS[r.portalVerification?.status]||'未检测',state.private?maskKey(row.input.sessionKey):row.input.sessionKey];values.forEach((value,i)=>{ctx.fillStyle=i===1?(rowStatus(row)==='alive'?'#35d6ab':'#e4b16d'):'#c3d0e2';if(i===7)ctx.fillText(String(value||'—').slice(0,38),cols[i],y+28,270);else ctx.fillText(String(value||'—').slice(0,i===2?36:38),cols[i],y+28);});});
    const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/png'));if(!blob)throw new Error('图片生成失败');files.push({name:`${fileStem(state.title||'session-results')}-${files.length+1}.png`,data:new Uint8Array(await blob.arrayBuffer())});
  }if(files.length===1)download(files[0].name,new Blob([files[0].data],{type:'image/png'}));else download(`${fileStem(state.title||'session-results')}-images.zip`,zipFiles(files));toast('已导出当前可见的实际结果图片');}catch(error){toast(error.message);}finally{renderTable();}
}
function showHistory(){
  $('history-list').replaceChildren();if(!state.history.length)$('history-list').append(el('p','history-empty','本页尚无已完成的批次。'));
  for(const record of state.history){const b=button('',()=>{archiveCurrent();state.rows=structuredClone(record.rows);state.title=record.title;state.runId=record.id;state.elapsed=record.elapsed;state.inputText=record.inputText;state.target=record.target||'subscription';$('refresh-target').value=state.target;updateRefreshTarget();$('keys').value=record.inputText;$('portal-cookie').value='';$('batch-title').value=record.title;state.selected.clear();state.expanded.clear();state.status='all';updateFilterButtons();updateInput();render();$('history-dialog').close();notice('已恢复本次页面内存中的实际批次记录。');},'history-entry');const label=el('span','',record.title),counts=countsFor(record.rows);label.append(el('small','',`${record.rows.length} 条 · 存活 ${counts.alive} · 受限 ${counts['alive-but-restricted']} · ${duration(record.elapsed)}`));b.append(label,el('small','',new Date(record.createdAt).toLocaleTimeString('zh-CN')));$('history-list').append(b);}$('history-dialog').showModal();
}
function updateFilterButtons(){for(const b of $('filters').children)b.setAttribute('aria-pressed',String(b.dataset.status===state.status));}
for(const [value,name] of [['all','全部'],...Object.entries(STATUS_LABELS).filter(([value])=>value!=='pending')]){const b=button(name,()=>{state.status=value;updateFilterButtons();render();},'');b.dataset.status=value;b.setAttribute('aria-pressed',String(value==='all'));$('filters').append(b);}
for(const [value,label] of Object.entries(STATUS_LABELS).filter(([value])=>value!=='pending')){const wrapper=el('label','check'),input=el('input');input.type='checkbox';input.checked=exporter.statuses.has(value);input.dataset.exportStatus=value;input.addEventListener('change',()=>{input.checked?exporter.statuses.add(value):exporter.statuses.delete(value);renderExport();});wrapper.append(input,document.createTextNode(label));$('export-statuses').append(wrapper);}
for(const b of document.querySelectorAll('[data-preset]'))b.addEventListener('click',()=>{const preset=b.dataset.preset;exporter.enabled=new Set(preset==='raw'?['raw']:preset==='org'?['raw','orgUuid']:preset==='links'?['email','subscriptionUrl','portalUrl']:['sessionKey']);exporter.statuses=new Set(['alive','alive-but-restricted']);for(const input of document.querySelectorAll('[data-export-status]'))input.checked=exporter.statuses.has(input.dataset.exportStatus);renderFields();renderExport();});
function updateRefreshTarget(){const target=$('refresh-target').value,portal=target!=='subscription';$('portal-auth-option').hidden=!portal;$('retry-option').hidden=portal;$('scope-note').querySelector('span').textContent=target==='verification'?'只读查询 Portal 身份验证记录；未标记不等于已通过，401 会保留无法确认。':portal?'Portal RPC 只读取 / 获取允许开始或继续的链接；等待、受限和重新开始要求会单独显示。':'只使用实际返回的验证 URL；未返回时保留“未获取到链接”。';if(!state.running)$('start').querySelector('span').textContent=target==='verification'?'查询 Portal 通过记录':'获取并刷新链接';}
$('refresh-target').addEventListener('change',updateRefreshTarget);
$('include-kyc').addEventListener('change',()=>{$('include-portal-verification').disabled=state.running||!$('include-kyc').checked;});
$('keys').addEventListener('input',()=>{$('portal-cookie').value='';});
$('start').addEventListener('click',()=>run(state.parsed.inputs,true));$('stop').addEventListener('click',stop);$('resume').addEventListener('click',()=>run(state.rows.filter(row=>rowStatus(row)==='pending').map(row=>row.input)));$('retry-errors').addEventListener('click',()=>run(state.rows.filter(row=>rowStatus(row)==='error').map(row=>row.input)));
for(const id of ['keys','parse-mode','parse-separator','parse-position','dedup'])$(id).addEventListener(['keys','parse-separator','parse-position'].includes(id)?'input':'change',updateInput);
$('clear-input').addEventListener('click',()=>{$('keys').value='';$('portal-cookie').value='';updateInput();toast('已清空输入，当前结果仍保留');});$('import').addEventListener('click',()=>$('file').click());
async function importFile(file){if(!file)return;if(file.size>2*1024*1024){toast('文件不能超过 2 MB');return;}$('keys').value=await file.text();$('portal-cookie').value='';updateInput();toast('已读取本地文件');}
$('file').addEventListener('change',event=>{importFile(event.target.files[0]);$('file').value='';});$('keys').addEventListener('dragover',event=>event.preventDefault());$('keys').addEventListener('drop',event=>{event.preventDefault();if(!state.running)importFile(event.dataTransfer.files[0]);});
$('search').addEventListener('input',()=>{renderTable();});$('sort').addEventListener('change',renderTable);$('select-all').addEventListener('change',()=>{for(const row of visible())$('select-all').checked?state.selected.add(row.index):state.selected.delete(row.index);render();});$('clear-selection').addEventListener('click',()=>{state.selected.clear();render();});
$('privacy').addEventListener('click',()=>{state.private=!state.private;document.body.classList.toggle('privacy-on',state.private);$('privacy').setAttribute('aria-pressed',String(state.private));$('privacy').querySelector('span').textContent=state.private?'隐藏敏感信息':'显示敏感信息';updateInput();render();});
$('copy-visible').addEventListener('click',()=>copy(visible().filter(row=>row.result).map(row=>row.input.sessionKey).join('\n')));$('copy-visible').title='复制当前可见结果对应的完整 Session Key';$('capture').addEventListener('click',capture);
$('open-export').addEventListener('click',()=>{$('export-panel').open=true;$('export-panel').scrollIntoView({behavior:'smooth',block:'nearest'});});
for(const id of ['export-search','selected-only','export-secrets','delimiter','custom-delimiter','csv-quote','export-heading','split-export','split-size'])$(id).addEventListener(id.includes('search')||id==='custom-delimiter'?'input':'change',renderExport);
$('copy-export').addEventListener('click',()=>copy(makeExport(exportRows(),exportOptions())));$('download-text').addEventListener('click',exportText);$('download-json').addEventListener('click',exportJson);
$('history').addEventListener('click',showHistory);$('close-history').addEventListener('click',()=>$('history-dialog').close());$('clear-history').addEventListener('click',()=>{state.history=[];$('history-count').textContent='0';$('history-dialog').close();toast('已清空本次记录');});
$('batch-title').addEventListener('input',()=>{document.title=$('batch-title').value.trim()|| (refreshMode?'KYC 链接工作台':'SessionKey 批量测试');});
window.addEventListener('pagehide',()=>{if(state.running)fetch('/api/stop',{method:'POST',keepalive:true,headers:{'Content-Type':'application/json','X-Local-Token':token},body:JSON.stringify({batchId:state.batchId})}).catch(()=>{});state.controller?.abort();});
document.querySelector(`[data-mode-tab="${mode}"]`).setAttribute('aria-current','page');
if(refreshMode){$('refresh-target-option').hidden=false;$('brand-mode').textContent='KYC 链接';$('input-title').textContent='链接获取 / 刷新';$('include-kyc').closest('label').hidden=true;$('include-usage').closest('label').hidden=true;$('include-portal-verification').closest('label').hidden=true;$('retry-option').hidden=false;$('scope-note').querySelector('span').textContent='只使用实际返回的验证 URL；未返回时保留“未获取到链接”。';$('start').querySelector('span').textContent='获取并刷新链接';updateRefreshTarget();}
renderFields();updateInput();render();
try{const response=await fetch('/api/session',{headers:{'X-Local-Token':token}});if(!response.ok)throw new Error();const session=await response.json();state.connected=true;$('connection-dot').className='connection-dot ready';$('connection-label').textContent='本地服务已连接';$('connection-limit').textContent=`并发 ${session.limits?.concurrency??'—'}`;updateInput();}catch{$('connection-dot').className='connection-dot error';$('connection-label').textContent='本地服务连接失败';notice('无法连接本地服务，请重新启动工具并刷新页面。',true);}
