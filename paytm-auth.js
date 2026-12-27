import crypto from 'node:crypto';
import dns from 'node:dns/promises';
const required=['from','to','subject','message-id','content-type','mime-version'];
const unfold=s=>s.replace(/\r\n[ \t]+/g,' ');
const tags=s=>{const out={};for(const part of unfold(s).split(';')){if(!part.trim())continue;const i=part.indexOf('=');if(i<1)throw Error('tag');const k=part.slice(0,i).trim().toLowerCase();if(Object.hasOwn(out,k))throw Error('tag');out[k]=part.slice(i+1).trim();}return out;};
function relaxedHeader(line){const i=line.indexOf(':');return line.slice(0,i).trim().toLowerCase()+':'+unfold(line.slice(i+1)).replace(/[ \t]+/g,' ').trim();}
function canonicalBody(body,mode){let lines=body.split('\r\n');if(mode==='relaxed')lines=lines.map(x=>x.replace(/[ \t]+/g,' ').replace(/ $/,''));while(lines.length&&lines.at(-1)==='')lines.pop();return lines.length?lines.join('\r\n')+'\r\n':mode==='simple'?'\r\n':'';}
const strip64=s=>s.replace(/[ \t\r\n]/g,'');
const address=s=>{const x=unfold(s).trim();return (/^(?:[^<>\r\n,]*<([^<>]+)>|([^<>\s,]+))$/.exec(x)?.slice(1).find(Boolean)||'').toLowerCase();};
// Fail closed: only the exact Paytm signing domain, signed mandatory header fields,
// a full-body RSA-SHA256 signature, and the connected recipient are accepted.
export async function authenticatePaytm(raw,mailbox,resolveTxt=dns.resolveTxt){
 try{
  const msg=Buffer.isBuffer(raw)?raw.toString('latin1'):Buffer.from(raw,'base64url').toString('latin1');
  if(msg.length>2_000_000||/(?:^|[^\r])\n/.test(msg)||/\r(?!\n)/.test(msg))return null;
  const sep=msg.indexOf('\r\n\r\n');if(sep<0)return null;
  const lines=msg.slice(0,sep).split(/\r\n(?![ \t])/);
  const fields=lines.map(line=>({line,name:line.slice(0,line.indexOf(':')).toLowerCase(),value:line.slice(line.indexOf(':')+1)}));
  if(fields.some(f=>!f.name||!/^[-a-z0-9]+$/.test(f.name)))return null;
  const only=n=>{const xs=fields.filter(f=>f.name===n);if(xs.length!==1)throw Error('header');return unfold(xs[0].value).trim();};
  const from=only('from'),to=only('to'),subject=only('subject'),messageId=only('message-id');
  if(address(from)!=='no-reply@paytm.com'||address(to)!==mailbox.toLowerCase()||!/^<[^<>\s]{1,240}>$/.test(messageId))return null;
  for(const n of required)only(n);
  const paytm=fields.filter(f=>f.name==='dkim-signature').map(f=>({f,t:tags(f.value)})).filter(x=>x.t.d?.toLowerCase()==='paytm.com');
  if(paytm.length!==1)return null;
  const {f,t}=paytm[0];
  if(t.v!=='1'||t.a!=='rsa-sha256'||Object.hasOwn(t,'l')||!/^[-a-z0-9_]{1,63}$/i.test(t.s||'')||(t.q&&t.q!=='dns/txt'))return null;
  const modes=(t.c||'simple/simple').split('/');const hc=modes[0],bc=modes[1]||'simple';
  if(!['simple','relaxed'].includes(hc)||!['simple','relaxed'].includes(bc)||modes.length>2)return null;
  const signed=(t.h||'').split(':').map(x=>x.trim().toLowerCase());
  if(!required.every(n=>signed.includes(n)))return null;
  for(const n of ['content-transfer-encoding','content-disposition'])if(fields.some(x=>x.name===n)){only(n);if(!signed.includes(n))return null;}
  const body=canonicalBody(msg.slice(sep+4),bc);
  if(crypto.createHash('sha256').update(body,'latin1').digest('base64')!==strip64(t.bh||''))return null;
  const canon=hc==='relaxed'?relaxedHeader:x=>x;
  const used=new Set(),selected=[];
  for(const name of signed){for(let i=fields.length-1;i>=0;i--){if(fields[i].name===name&&!used.has(i)){used.add(i);selected.push(canon(fields[i].line));break;}}}
  const emptySig=f.line.replace(/(^|;)([ \t\r\n]*b[ \t]*=)[^;]*/i,'$1$2');
  if(emptySig===f.line)return null;
  const records=await resolveTxt(t.s+'._domainkey.paytm.com');
  if(records.length!==1)return null;
  const k=tags(records[0].join(''));
  if((k.v&&k.v!=='DKIM1')||(k.k&&k.k!=='rsa')||!k.p||k.h&&!k.h.split(':').includes('sha256')||k.s&&!k.s.split(':').some(v=>v==='*'||v==='email'))return null;
  const key=crypto.createPublicKey({key:Buffer.from(strip64(k.p),'base64'),format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='rsa'||key.asymmetricKeyDetails.modulusLength<1024)return null;
  const signedBytes=Buffer.from(selected.join('\r\n')+'\r\n'+canon(emptySig),'latin1');
  if(!crypto.verify('RSA-SHA256',signedBytes,key,Buffer.from(strip64(t.b||''),'base64')))return null;
  return {from,to,subject,messageId,providerReceiptId:crypto.createHash('sha256').update('paytm:'+messageId).digest('hex')};
 }catch{return null;}
}
