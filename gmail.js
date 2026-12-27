import crypto from 'node:crypto';
import {authenticatePaytm} from './paytm-auth.js';
import {inspectReceipt,reconcile,log,iso,RECEIPT_PARSER_VERSION,confirmAuthenticatedPaytm} from './engine.js';

const SCOPE='https://www.googleapis.com/auth/gmail.readonly';
const PROFILE='https://gmail.googleapis.com/gmail/v1/users/me/profile';
const MESSAGES='https://gmail.googleapis.com/gmail/v1/users/me/messages';
const TOKEN='https://oauth2.googleapis.com/token';
const random=()=>crypto.randomBytes(32).toString('base64url');
const hash=v=>crypto.createHash('sha256').update(v).digest('hex');
const validEmail=v=>typeof v==='string'&&v.length<=254&&/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$/.test(v);
const failure=(code,message,http=400)=>Object.assign(Error(message),{gmailCode:code,http});
const eq=(a,b)=>{if(typeof a!=='string'||typeof b!=='string')return false;const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&crypto.timingSafeEqual(x,y);};
const tokenVersion=s=>s.auth?.data||'';

export function seal(value,keyHex){
 if(!/^[0-9a-f]{64}$/i.test(keyHex||''))throw Error('TOKEN_ENCRYPTION_KEY must be 64 hex characters.');
 const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',Buffer.from(keyHex,'hex'),iv),data=Buffer.concat([cipher.update(JSON.stringify(value)),cipher.final()]);
 return {iv:iv.toString('hex'),tag:cipher.getAuthTag().toString('hex'),data:data.toString('base64')};
}
export function unseal(value,keyHex){
 let dec=crypto.createDecipheriv('aes-256-gcm',Buffer.from(keyHex,'hex'),Buffer.from(value.iv,'hex'));dec.setAuthTag(Buffer.from(value.tag,'hex'));return JSON.parse(Buffer.concat([dec.update(Buffer.from(value.data,'base64')),dec.final()]).toString());
}
async function jsonFetch(fetcher,url,options={}){
 let response,data;
 try{response=await fetcher(url,{...options,redirect:'error',signal:AbortSignal.timeout(12000)});data=await response.json();}
 catch{throw failure('unavailable','Google API is temporarily unavailable.',502);}
 if(!response.ok){
  if(data?.error==='invalid_grant'||response.status===401)throw failure('reauthorize','Gmail authorization expired or was revoked. Reconnect Gmail.',401);
  if(response.status===403)throw failure('permission','Gmail permission denied. Check Gmail API, consent scope and test-user settings.',403);
  if(response.status===429)throw failure('quota','Gmail API quota reached. Retry later.',429);
  throw failure('unavailable','Google API request failed (HTTP '+response.status+').',502);
 }
 return data;
}
export function authorizationUrl(c,state,challenge){
 if(!c.googleConfigured)throw failure('setup','Gmail OAuth is not configured.');
 return 'https://accounts.google.com/o/oauth2/v2/auth?'+new URLSearchParams({
  client_id:c.googleId,redirect_uri:c.googleRedirect,response_type:'code',scope:SCOPE,access_type:'offline',
  prompt:'select_account consent',state,code_challenge:challenge,code_challenge_method:'S256'
 });
}
async function exchange(c,fields,fetcher){
 return jsonFetch(fetcher,TOKEN,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:c.googleId,client_secret:c.googleSecret,...fields})});
}
export async function beginGmailConnect(c,store,sessionId,now=Date.now()){
 if(c.mode!=='reconciliation'||!c.googleConfigured)throw failure('setup','Enable reconciliation and configure Gmail OAuth and token encryption first.');
 const state=random(),verifier=random(),challenge=crypto.createHash('sha256').update(verifier).digest('base64url');
 await store.transact(s=>{
  s.gmailAttempts=(s.gmailAttempts||[]).filter(a=>a.expiresAt>now&&a.sessionId!==sessionId).slice(-29);
  s.gmailAttempts.push({stateHash:hash(state),verifier,sessionId,version:hash(tokenVersion(s)),profileVersion:c.profileVersion??null,expiresAt:now+600000});
 });
 return {state,url:authorizationUrl(c,state,challenge)};
}
export async function finishGmailConnect(c,store,{state,cookieState,sessionId,code,error},fetcher=fetch,now=Date.now()){
 if(c.mode!=='reconciliation'||!c.googleConfigured)throw failure('setup','Gmail OAuth is not configured.');
 if(typeof state!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(state)||!eq(state,cookieState))throw failure('state','Invalid or expired Gmail connection request.',403);
 const attempt=await store.transact(s=>{
  s.gmailAttempts=(s.gmailAttempts||[]).filter(a=>a.expiresAt>now);
  const i=s.gmailAttempts.findIndex(a=>eq(a.stateHash,hash(state))&&eq(a.sessionId,sessionId));
  if(i<0)return null;
  const a=s.gmailAttempts.splice(i,1)[0];
  return a.version===hash(tokenVersion(s))&&a.profileVersion===(c.profileVersion??null)&&(c.profileVersion===undefined||s.merchantProfile?.version===c.profileVersion)?a:null;
 });
 if(!attempt)throw failure('state','Invalid or expired Gmail connection request.',403);
 if(error||typeof code!=='string'||!code||code.length>2048)throw failure('cancelled','Gmail authorization cancelled.');
 const tokens=await exchange(c,{code,grant_type:'authorization_code',redirect_uri:c.googleRedirect,code_verifier:attempt.verifier},fetcher);
 if(typeof tokens.refresh_token!=='string'||!tokens.refresh_token||typeof tokens.access_token!=='string'||!tokens.access_token)throw failure('reauthorize','Google did not supply offline access. Reconnect and grant Gmail read-only permission.');
 if(typeof tokens.scope!=='string'||!tokens.scope.split(/\s+/).includes(SCOPE))throw failure('permission','Gmail read-only permission was not granted.');
 const profile=await jsonFetch(fetcher,PROFILE,{headers:{Authorization:'Bearer '+tokens.access_token}}),email=String(profile.emailAddress||'').trim().toLowerCase();
 if(!validEmail(email))throw failure('permission','Could not verify the connected Gmail address.');
 if(c.receiptEmail&&email!==c.receiptEmail)throw failure('account','Choose the configured merchant receipt mailbox.',403);
 await store.transact(s=>{
  if(hash(tokenVersion(s))!==attempt.version||(c.profileVersion!==undefined&&s.merchantProfile?.version!==c.profileVersion))throw failure('state','Mailbox changed during authorization. Try connecting again.',409);
  s.auth=seal({refresh_token:tokens.refresh_token},c.encryptionKey);
  s.gmailMeta={email,connectedAt:iso(now),lastSync:null,lastError:null,scanned:0,matched:0};
  s.gmailAttempts=[];
  log(s,'gmail.connected','Authorized read-only access to '+email,now);
 });
 return {email};
}
export async function disconnectGmail(store,now=Date.now()){
 await store.transact(s=>{s.auth=null;s.gmailMeta=null;s.gmailAttempts=[];log(s,'gmail.disconnected','Receipt mailbox disconnected; historical receipt records retained',now);});
}
function hdr(payload,key){return (payload?.headers||[]).find(h=>h.name?.toLowerCase()===key)?.value||'';}
function bodyText(payload){
 if(!payload||payload.filename||payload.mimeType==='message/rfc822')return '';
 let text='';
 if(payload.body?.data&&['text/plain','text/html'].includes(payload.mimeType)){
  text=Buffer.from(payload.body.data,'base64url').toString('utf8').replace(/<\s*br\s*\/?>/gi,'\n').replace(/<[^>]*>/g,' ').replace(/&nbsp;|&#160;|&#xA0;/gi,' ').replace(/&#8377;|&#x20b9;|&inr;|&rupee;/gi,'₹').replace(/&amp;/gi,'&');
 }
 for(let part of payload.parts||[])text+='\n'+bodyText(part);
 return text;
}
export function inspectMessage(message,sender){
 const p=message.payload,from=hdr(p,'from'),match=from.match(/<([^<>]+)>\s*$/),address=(match?match[1]:from).trim().toLowerCase();
 if(address!==sender.toLowerCase())return {reason:'sender_mismatch'};
 const body=bodyText(p).trim();
 // The scanner also reads the Gmail snippet. Only use it when the body is absent,
 // to avoid treating truncated text as more authoritative than an available full receipt.
 const snippet=typeof message.snippet==='string'?message.snippet.replace(/&nbsp;|&#160;/gi,' ').replace(/&#8377;|&#x20b9;/gi,'₹'):'';
 if(!body&&!snippet)return {reason:'body_missing'};
 const timestamp=Number(message.internalDate);
 if(!Number.isSafeInteger(timestamp)||timestamp<=0)return {reason:'timestamp_invalid'};
 const result=inspectReceipt(hdr(p,'subject')+'\n'+(body||snippet));
 if(!result.receipt)return result;
 return {receipt:{...result.receipt,timestamp,messageId:message.id}};
}
export function receiptFromMessage(message,sender){return inspectMessage(message,sender).receipt||null;}
const scanState=new WeakMap();
export async function syncGmail(c,store,force=false,fetcher=fetch,now=Date.now()){
 if(c.mode!=='reconciliation'||!c.googleConfigured||!c.senderConfigured)throw failure('setup','Configure reconciliation mode, OAuth and the exact receipt sender first.');
 let gate=scanState.get(store);
 if(!gate){gate={running:null,lastRun:0};scanState.set(store,gate);}
 if(gate.running)return gate.running;
 if(!force&&now-gate.lastRun<8000)return {status:'Throttled',matched:0,scanned:0};
 gate.lastRun=now;
 gate.running=(async()=>{
  const snapshot=await store.transact(s=>({auth:s.auth,meta:s.gmailMeta,profileVersion:s.merchantProfile?.version}));
  if(c.profileVersion!==undefined&&c.profileVersion!==snapshot.profileVersion)throw failure('setup','Merchant settings changed. Refresh and retry.');
  if(!snapshot.auth||!snapshot.meta?.email)throw failure('reauthorize','Connect or reconnect Gmail first.');
  if(c.receiptEmail&&snapshot.meta.email!==c.receiptEmail)throw failure('account','Reconnect the configured receipt mailbox.',403);
  const version=snapshot.auth.data;
  try{
   let token;try{token=unseal(snapshot.auth,c.encryptionKey);}catch{throw failure('reauthorize','Gmail token cannot be decrypted. Reconnect Gmail.');}
   const access=await exchange(c,{refresh_token:token.refresh_token,grant_type:'refresh_token'},fetcher);
   if(typeof access.access_token!=='string'||!access.access_token)throw failure('reauthorize','No valid Gmail access token. Reconnect Gmail.');
   const headers={Authorization:'Bearer '+access.access_token};
   const messages=[],seen=new Set();let pageToken='',truncated=false;
   // Bounded scan of notification sender only, at most 100 messages in the last day.
   for(let page=0;page<2;page++){
    const q=new URLSearchParams({q:'from:'+c.sender+' newer_than:1d -in:spam -in:trash',maxResults:'50'});
    if(pageToken)q.set('pageToken',pageToken);
    const list=await jsonFetch(fetcher,MESSAGES+'?'+q,{headers});
    for(let msg of list.messages||[]){if(typeof msg.id==='string'&&msg.id.length<=180&&!seen.has(msg.id)&&messages.length<100){messages.push(msg);seen.add(msg.id);}}
    pageToken=typeof list.nextPageToken==='string'?list.nextPageToken:'';
    if(!pageToken)break;
    if(page===1)truncated=true;
   }
   const receipts=[],rejectionReasons={};
   for(let i=0;i<messages.length;i+=5){
    let batch=await Promise.all(messages.slice(i,i+5).map(msg=>jsonFetch(fetcher,MESSAGES+'/'+encodeURIComponent(msg.id)+'?format=full',{headers})));
    for(let m of batch){const inspection=inspectMessage(m,c.sender);if(inspection.receipt){
       const r=inspection.receipt;
       if(c.paytmAutoConfirm&&c.sender==='no-reply@paytm.com'&&r.orderId&&m.id&&bodyText(m.payload).trim()){
        try{
         const raw=await jsonFetch(fetcher,MESSAGES+'/'+encodeURIComponent(m.id)+'?format=raw',{headers});
         const auth=raw.id===m.id&&raw.raw?await authenticatePaytm(raw.raw,snapshot.meta.email):null;
         const body=bodyText(m.payload),subject=hdr(m.payload,'subject');
         const sm=subject.match(/^Rs\.\s*([\d,]+(?:\.\d{1,2})?)\s+paid at\s+/i);
         const actualBody=inspectReceipt(body);
         if(auth&&auth.subject===subject&&auth.messageId===hdr(m.payload,'message-id')&&sm&&actualBody.receipt?.orderId===r.orderId&&actualBody.receipt?.amount===r.amount&&Math.round(Number(sm[1].replaceAll(',',''))*100)===r.amount&&/\bpayment\s+received\b/i.test(body))r.providerReceiptId=auth.providerReceiptId;
         else rejectionReasons.sender_auth_failed=(rejectionReasons.sender_auth_failed||0)+1;
        }catch{rejectionReasons.sender_auth_failed=(rejectionReasons.sender_auth_failed||0)+1;}
       }
       receipts.push(r);
      }else {const reason=inspection.reason||'unknown';rejectionReasons[reason]=(rejectionReasons[reason]||0)+1;}}
   }
   return await store.transact(s=>{
    if(tokenVersion(s)!==version||(c.profileVersion!==undefined&&s.merchantProfile?.version!==c.profileVersion))return {status:'Mailbox changed',matched:0,scanned:0};
    let matched=0,duplicates=0,unmatched=0,ambiguous=0,confirmed=0;
    const unparsed=messages.length-receipts.length;
    for(let r of receipts){
     const result=reconcile(s,r,now,'gmail');
     if(r.providerReceiptId&&['Review','Duplicate'].includes(result.status)&&confirmAuthenticatedPaytm(s,r,now)){matched++;confirmed++;}
     else if(result.status==='Review')matched++;
     else if(result.status==='Duplicate')duplicates++;
     else if(result.status==='Ambiguous')ambiguous++;
     else unmatched++;
    }
    s.gmailMeta={...s.gmailMeta,lastSync:iso(now),lastError:null,scanned:messages.length,matched,confirmed,duplicates,unmatched,unparsed,ambiguous,truncated,rejectionReasons,parserVersion:RECEIPT_PARSER_VERSION};
    if(matched)log(s,'gmail.sync','Scanned '+messages.length+' notification(s); '+matched+' matched; '+confirmed+' auto-confirmed',now);
    return {status:'Scanned',matched,confirmed,scanned:messages.length,duplicates,unmatched,unparsed,ambiguous,truncated,rejectionReasons,parserVersion:RECEIPT_PARSER_VERSION};
   });
  }catch(e){
   await store.transact(s=>{
    if(tokenVersion(s)===version&&s.gmailMeta&&(c.profileVersion===undefined||s.merchantProfile?.version===c.profileVersion))s.gmailMeta={...s.gmailMeta,lastError:e.gmailCode||'unavailable',lastAttempt:iso(now)};
   });
   throw e;
  }
 })().finally(()=>{gate.running=null;});return gate.running;
}
