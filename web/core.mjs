export const STATUS_LABELS = {pending: '待测', alive: '存活', 'alive-but-restricted': '受限', invalid: '失效', error: '错误'};
export const KYC_LABELS = {not_required: '无需', approved: '已通过', completed: '已完成', verified: '已通过', created: '待验证', pending: '审核中', needs_review: '待复核', marked_for_review: '待复核', expired: '已过期', denied: '被拒绝', declined: '被拒绝', failed: '未通过', in_progress: '进行中', unknown: '未知', not_checked: '未检测'};
export const PORTAL_LABELS = {required: '需验证', not_flagged: '未标记', unknown: '未知', not_checked: '未检测'};
export const PORTAL_VERIFICATION_LABELS = {verified:'已通过',unknown:'无法确认',not_checked:'未检测',no_record:'未查到记录',action_required:'待验证',in_review:'审核中',expired:'已过期',denied:'未通过',revoked:'已撤销'};
export const OUTCOMES = {not_needed: '订阅无需刷新', refreshed: '已获取订阅链接', missing_link: '未返回订阅链接', retained_after_retry_error: '补发失败，保留先前数据', not_started: '未刷新', failed: '刷新失败', cancelled: '已停止'};
Object.assign(OUTCOMES,{portal_not_started:'Portal 未刷新',portal_refreshed:'已获取 Portal 链接',portal_not_needed:'Portal 无待办身份验证',portal_waiting:'Portal 等待审核',portal_missing_link:'Portal 未返回链接',portal_manual_action_required:'Portal 需人工处理 / 重新开始',portal_auth_required:'Portal 认证未通过',portal_failed:'Portal 刷新失败',portal_partial:'Portal 部分完成',portal_cancelled:'Portal 已停止'});
export const FIELD_DEFS = [
  ['index','编号'], ['sessionKey','Session Key'], ['email','邮箱'], ['raw','原始行'], ['status','状态'], ['plan','套餐'], ['age','组织年龄（天）'], ['statusCode','HTTP 状态码'], ['subscriptionKyc','订阅 KYC 状态'], ['portalKyc','Portal 限制通知'], ['portalVerification','Portal 通过记录'], ['subscriptionUrl','订阅 KYC 链接'], ['portalUrl','Portal 当前链接'], ['orgUuid','组织 ID'], ['orgName','组织名称'], ['createdAt','组织创建时间'], ['capabilities','能力'], ['reason','原因'], ['latency','耗时（ms）'], ['refreshOutcome','刷新结果'], ['observedAt','检查时间']
];
const REASONS = {input_format:'Key 格式不正确', auth_rejected:'会话认证被拒绝', cloudflare_challenge:'Cloudflare 验证阻断', forbidden_unconfirmed:'403：无法确认会话失效', rate_limited:'请求被限流', timeout:'请求超时', tls_error:'TLS 证书验证失败', network_error:'网络连接失败', upstream_error:'上游服务异常', redirect:'上游返回重定向', non_json_response:'响应不是 JSON', unexpected_schema:'响应结构未识别', empty_organizations:'未返回组织', response_too_large:'响应超过读取上限', session_changed_during_check:'检测期间会话状态变化', internal_error:'本地处理异常', bad_response:'响应字段不完整', unsupported_status:'状态未识别', org_mismatch:'返回组织不匹配', account_mismatch:'返回账户不匹配', org_unconfirmed:'无法确认所选组织', unsupported_notice:'验证通知结构未识别', non_kyc_hold:'存在其他验证要求', auth_or_permission_error:'认证或权限错误', disabled:'未启用', not_reached:'尚未执行', cancelled:'已停止'};
Object.assign(REASONS,{portal_auth_required:'Portal 会话认证未通过，Claude 会话状态单独保留',portal_rpc_auth_rejected:'Portal REST 会话有效，但 RPC 仍拒绝认证',portal_permission_denied:'Portal RPC 权限不足',portal_precondition:'Portal 当前状态不允许该操作，请在官方页面查看',portal_not_found:'Portal 验证记录不存在',portal_unimplemented:'Portal RPC 暂不可用',portal_rpc_error:'Portal RPC 请求失败',portal_provider_unsupported:'Portal 验证服务商未识别'});
Object.assign(REASONS,{account_unconfirmed:'无法确认当前账户，未读取 Portal 身份验证记录',no_identity_verification_record:'未查到明确的 Portal KYC 记录，不能据此断言从未通过',unclassified_verification_records:'记录类型无法确认是否为 KYC',conflicting_or_unclassified_verifications:'验证记录存在不一致或未识别类型',unsupported_verification_records:'验证记录结构未识别'});
export function reasonText(reason) { return REASONS[reason] || reason || ''; }
export function maskKey(value) { return value ? `${value.slice(0,12)}…${value.slice(-4)}` : '—'; }
export function maskEmail(value) { const [local,host] = String(value || '').split('@'); return host ? `${local.slice(0,2)}•••@${host}` : value || '—'; }
export function parseInput(text, options = {}) {
  const {mode='auto', separator='----', position=3, dedup=true} = options;
  const inputs = [], seen = new Set(), rejected = []; let duplicates = 0;
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, line) => {
    if (!raw.trim()) return;
    let values;
    if (mode === 'manual') {
      const value = separator && Number.isInteger(position) && position > 0 ? raw.split(separator)[position-1] : '';
      values = value ? [value.trim().replace(/^["']|["']$/g,'')] : [];
    } else values = raw.match(/sk-ant-sid(?:(?!----)[0-9A-Za-z._-])+/g) || [];
    values = values.filter(value => /^sk-ant-sid[0-9A-Za-z._-]{6,1014}$/.test(value));
    if (!values.length) { rejected.push(line+1); return; }
    for (const sessionKey of values) {
      if (dedup && seen.has(sessionKey)) { duplicates++; continue; }
      seen.add(sessionKey); inputs.push({index:inputs.length,sessionKey,raw,line:line+1});
    }
  });
  return {inputs,duplicates,rejected};
}
export function rowStatus(row) {
  const result = row.result;
  if (!result || result.status === 'cancelled') return 'pending';
  if (result.status === 'ok') return result.detectionStatus === 'alive-but-restricted' ? 'alive-but-restricted' : 'alive';
  return Object.hasOwn(STATUS_LABELS,result.status) ? result.status : 'error';
}
export function planName(result) {
  if (!result) return '—'; const tier = result.planTier || ''; const caps = result.capabilities || [];
  if (tier.includes('enterprise') || caps.includes('claude_enterprise')) return 'Enterprise';
  if (tier.includes('team') || tier.includes('raven') || caps.includes('claude_team')) return 'Team';
  if (tier.includes('max') || caps.includes('claude_max')) return tier.includes('20') ? 'Max 20x' : tier.includes('5') ? 'Max 5x' : 'Max';
  if (tier.includes('pro') || caps.includes('claude_pro')) return 'Pro';
  return tier === 'default_claude_ai' ? 'Free' : tier || '未知';
}
export function safeUrl(value) { try { const url=new URL(value); return url.protocol==='https:' && !url.username && !url.password && (!url.port || url.port==='443') && (url.hostname==='portal.anthropic.com' || url.hostname==='withpersona.com' || url.hostname.endsWith('.withpersona.com')) ? value : null; } catch { return null; } }
export function linksFor(row) {
  const result = row.result; if (!result) return [];
  if (Array.isArray(result.links)) return result.links.filter(link=>safeUrl(link.url));
  return [
    {kind:'subscription',url:result.kyc?.vendorInquiryUrl,source:'upstream',stale:false},
    {kind:'portal',url:result.portalKyc?.verificationUrl,source:'bootstrap',stale:false}
  ].filter(link=>safeUrl(link.url));
}
export function countsFor(rows) {
  const counts={total:rows.length,pending:0,alive:0,'alive-but-restricted':0,invalid:0,error:0};
  rows.forEach(row=>counts[rowStatus(row)]++); return counts;
}
export function matchesQuery(row, query) {
  const q=query.trim().toLowerCase(); if(!q)return true;
  const r=row.result || {};
  return [row.input.sessionKey,r.email,r.orgName,r.orgUuid,r.reason,r.lastRefreshError,reasonText(r.reason),STATUS_LABELS[rowStatus(row)],planName(row.result),r.kyc?.status,KYC_LABELS[r.kyc?.status],r.portalKyc?.state,PORTAL_LABELS[r.portalKyc?.state],PORTAL_VERIFICATION_LABELS[r.portalVerification?.status],reasonText(r.portalVerification?.reason),OUTCOMES[r.refreshOutcome],...(r.warnings||[])].some(value=>String(value||'').toLowerCase().includes(q));
}
export function filterRows(rows,{status='all',query='',sort='index'}={}) {
  const rank={alive:0,'alive-but-restricted':1,invalid:2,error:3,pending:4};
  return rows.filter(row=>(status==='all'||rowStatus(row)===status) && matchesQuery(row,query)).sort((a,b)=>{
    let difference=0;
    if(sort==='status')difference=rank[rowStatus(a)]-rank[rowStatus(b)];
    if(sort==='plan')difference=planName(a.result).localeCompare(planName(b.result));
    if(sort==='age')difference=(b.result?.accountAgeDays??-1)-(a.result?.accountAgeDays??-1);
    if(sort==='latency')difference=(a.result?.latencyMs??Infinity)-(b.result?.latencyMs??Infinity);
    return Number.isNaN(difference)?a.index-b.index:difference || a.index-b.index;
  });
}
export function fieldValue(row, field, {includeSecrets=false,maskPersonal=false}={}) {
  const r=row.result || {}, link=kind=>linksFor(row).find(l=>l.kind===kind&&!l.stale)?.url || '';
  const values={index:row.index+1,sessionKey:includeSecrets?row.input.sessionKey:maskKey(row.input.sessionKey),raw:includeSecrets?row.input.raw:'[原始行已隐藏]',email:r.email||'',status:STATUS_LABELS[rowStatus(row)],plan:planName(row.result),age:r.accountAgeDays??'',statusCode:r.statusCode??'',subscriptionKyc:KYC_LABELS[r.kyc?.status]||'',portalKyc:PORTAL_LABELS[r.portalKyc?.state]||'',portalVerification:PORTAL_VERIFICATION_LABELS[r.portalVerification?.status]||'未检测',subscriptionUrl:link('subscription'),portalUrl:link('portal'),orgUuid:r.orgUuid||'',orgName:r.orgName||'',createdAt:r.createdAt||'',capabilities:(r.capabilities||[]).join(', '),reason:reasonText(r.reason||r.lastRefreshError)||(r.restrictionReasons||[]).join(', '),latency:r.latencyMs??'',refreshOutcome:OUTCOMES[r.refreshOutcome]||'',observedAt:r.observedAt||r.checkedAt||''};
  let value=String(values[field]??'');
  if(maskPersonal){
    value=value.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,maskEmail);
    if(field==='orgUuid'&&value.length>12)value=`${value.slice(0,8)}…${value.slice(-4)}`;
    if(['subscriptionUrl','portalUrl'].includes(field)&&value)value='[验证链接已隐藏]';
  }
  return value;
}
export function exportCandidates(rows,{statuses=['alive','alive-but-restricted'],query='',selected=null}={}) {
  return rows.filter(row=>row.result && statuses.includes(rowStatus(row)) && matchesQuery(row,query) && (!selected || selected.has(row.index)));
}
export function escapeCell(value,delimiter,quote=true) {
  const text=String(value);return quote && (text.includes(delimiter)||/["\r\n]/.test(text)) ? `"${text.replaceAll('"','""')}"` : text;
}
export function makeExport(rows,{fields=['sessionKey'],delimiter='----',quote=true,includeSecrets=false,maskPersonal=false,heading=false}={}) {
  const values=rows.map(row=>fields.map(field=>fieldValue(row,field,{includeSecrets,maskPersonal})).map(value=>escapeCell(value,delimiter,quote)).join(delimiter));
  if(heading)values.unshift(fields.map(field=>escapeCell(FIELD_DEFS.find(f=>f[0]===field)?.[1]||field,delimiter,quote)).join(delimiter));
  return values.join('\r\n');
}
export function fileStem(title='session-results') { return (title.trim().replace(/[<>:"/\\|?*\x00-\x1f]/g,'_').replace(/[. ]+$/g,'').slice(0,70)||'session-results'); }
export function duration(seconds) { const n=Math.max(0,Math.floor(seconds));return n<60?`${n} 秒`:`${Math.floor(n/60)} 分 ${n%60} 秒`; }
