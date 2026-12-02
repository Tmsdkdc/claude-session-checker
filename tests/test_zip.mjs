import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {crc32,zipFiles} from '../web/zip.mjs';
test('CRC32 matches an independent known vector',()=>assert.equal(crc32(new TextEncoder().encode('123456789')),0xcbf43926));
test('ZIP is readable by Python zipfile and preserves UTF-8 text and binary bytes',async()=>{
  const archive=await zipFiles([{name:'结果-01.txt',data:'实际记录\r\n第二行'},{name:'bytes.bin',data:new Uint8Array([0,128,255])}]).arrayBuffer();
  const code="import sys,zipfile,io,json; z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())); print(json.dumps({'names':z.namelist(),'text':z.read(z.namelist()[0]).decode('utf-8'),'binary':list(z.read('bytes.bin')),'valid':z.testzip() is None}))";
  const result=JSON.parse(execFileSync('python',['-c',code],{input:Buffer.from(archive),encoding:'utf8'}));assert.deepEqual(result.names,['结果-01.txt','bytes.bin']);assert.equal(result.text,'实际记录\r\n第二行');assert.deepEqual(result.binary,[0,128,255]);assert.equal(result.valid,true);
});
