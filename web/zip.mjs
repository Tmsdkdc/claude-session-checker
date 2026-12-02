const encoder=new TextEncoder();
const crcTable=Array.from({length:256},(_,value)=>{let crc=value;for(let i=0;i<8;i++)crc=crc&1?0xedb88320^(crc>>>1):crc>>>1;return crc>>>0;});
export function crc32(bytes) { let crc=0xffffffff;for(const value of bytes)crc=crcTable[(crc^value)&255]^(crc>>>8);return (crc^0xffffffff)>>>0; }
// Uncompressed ZIP, UTF-8 filenames. No remote library or upload is needed.
export function zipFiles(files) {
  const locals=[],central=[];let offset=0,centralLength=0;
  for(const file of files){
    const name=encoder.encode(file.name),data=typeof file.data==='string'?encoder.encode(file.data):file.data;
    const checksum=crc32(data),local=new Uint8Array(30+name.length),lv=new DataView(local.buffer);
    lv.setUint32(0,0x04034b50,true);lv.setUint16(4,20,true);lv.setUint16(6,0x800,true);lv.setUint32(14,checksum,true);lv.setUint32(18,data.length,true);lv.setUint32(22,data.length,true);lv.setUint16(26,name.length,true);local.set(name,30);locals.push(local,data);
    const entry=new Uint8Array(46+name.length),view=new DataView(entry.buffer);view.setUint32(0,0x02014b50,true);view.setUint16(4,20,true);view.setUint16(6,20,true);view.setUint16(8,0x800,true);view.setUint32(16,checksum,true);view.setUint32(20,data.length,true);view.setUint32(24,data.length,true);view.setUint16(28,name.length,true);view.setUint32(42,offset,true);entry.set(name,46);central.push(entry);centralLength+=entry.length;offset+=local.length+data.length;
  }
  const end=new Uint8Array(22),view=new DataView(end.buffer);view.setUint32(0,0x06054b50,true);view.setUint16(8,files.length,true);view.setUint16(10,files.length,true);view.setUint32(12,centralLength,true);view.setUint32(16,offset,true);
  return new Blob([...locals,...central,end],{type:'application/zip'});
}
