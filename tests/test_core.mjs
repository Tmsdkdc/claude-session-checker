import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parseInput,rowStatus,countsFor,filterRows,exportCandidates,makeExport,fieldValue,linksFor,fileStem} from '../web/core.mjs';

const key='sk-ant-sid01-unit-test-key-value',other='sk-ant-sid02-second-unit-test';
const row=(index,result)=>({index,input:{index,sessionKey:index?other:key,raw:`user${index}----secret----${index?other:key}`},result});
test('auto parser handles Cookie and mixed records without swallowing delimiters',()=>{
  const parsed=parseInput(`Cookie: sessionKey=${key};\naccount----secret----${key}----tail\n${other}\nno session here`);
  assert.deepEqual(parsed.inputs.map(i=>i.sessionKey),[key,other]);assert.equal(parsed.duplicates,1);assert.deepEqual(parsed.rejected,[4]);
});
test('manual parser preserves selected key and supports non-deduplicated records',()=>{
  const parsed=parseInput(`a::${key}::z\na::${key}::z`,{mode:'manual',separator:'::',position:2,dedup:false});assert.equal(parsed.inputs.length,2);assert.equal(parsed.inputs[0].sessionKey,key);assert.equal(parseInput('a::x',{mode:'manual',separator:'',position:2}).inputs.length,0);
});
test('pending is input state, and cancelled requests remain resumable',()=>{
  assert.equal(rowStatus(row(0,null)),'pending');assert.equal(rowStatus(row(0,{status:'cancelled'})),'pending');assert.equal(rowStatus(row(0,{status:'ok',detectionStatus:'alive-but-restricted'})),'alive-but-restricted');
  assert.deepEqual(countsFor([row(0,null),row(1,{status:'error'}),row(2,{status:'alive'})]),{total:3,pending:1,alive:1,'alive-but-restricted':0,invalid:0,error:1});
});
test('filter, search and numerical sort operate on actual returned fields',()=>{
  const rows=[row(0,{status:'alive',email:'alice@example.invalid',latencyMs:200}),row(1,{status:'error',reason:'timeout',latencyMs:20})];assert.equal(filterRows(rows,{query:'超时'})[0].index,1);assert.equal(filterRows(rows,{status:'alive'}).length,1);assert.equal(filterRows(rows,{sort:'latency'})[0].index,1);
});
test('export excludes pending input and respects selected rows and scope',()=>{
  const rows=[row(0,{status:'alive'}),row(1,{status:'error'}),row(2,null)];assert.equal(exportCandidates(rows).length,1);assert.equal(exportCandidates(rows,{statuses:['error'],selected:new Set([0])}).length,0);
});
test('credentials are masked unless explicitly requested, preview can redact personal data',()=>{
  const item=row(0,{status:'alive',email:'alice@example.invalid'});assert.ok(!makeExport([item]).includes(key));assert.ok(makeExport([item],{includeSecrets:true}).includes(key));assert.equal(fieldValue(item,'raw'),'[原始行已隐藏]');assert.equal(fieldValue(item,'email',{maskPersonal:true}),'al•••@example.invalid');
});
test('CSV quotes embedded separators, quotes and line breaks and keeps chosen field order',()=>{
  const item=row(0,{status:'alive',orgName:'A,"B"\nC'});assert.equal(makeExport([item],{fields:['orgName','index'],delimiter:',',heading:true}),'组织名称,编号\r\n"A,""B""\nC",1');
});
test('no URL is generated from an inquiry ID and untrusted links are excluded',()=>{
  assert.deepEqual(linksFor(row(0,{status:'alive',kyc:{vendorInquiryId:'inq_unit'}})),[]);assert.deepEqual(linksFor(row(0,{links:[{url:'https://evil.invalid/'},{kind:'portal',url:'https://portal.anthropic.com/'}]})),[{kind:'portal',url:'https://portal.anthropic.com/'}]);assert.equal(fileStem('../bad:file*'),'.._bad_file_');
});
test('Portal hold and verification are exported as independent observations',()=>{
  const item=row(0,{status:'alive',portalKyc:{state:'not_flagged'},portalVerification:{status:'verified'}});
  assert.equal(fieldValue(item,'portalKyc'),'未标记');assert.equal(fieldValue(item,'portalVerification'),'已通过');
  item.result.portalVerification={status:'unknown',reason:'portal_rpc_auth_rejected'};
  assert.equal(fieldValue(item,'portalKyc'),'未标记');assert.equal(fieldValue(item,'portalVerification'),'无法确认');
});
