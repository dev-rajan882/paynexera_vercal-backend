import crypto from 'node:crypto';
import {blank,expire,log,iso,validOrderId} from './engine.js';

// Bounded, transactional multi-merchant development storage. Never scope by a caller-supplied UID.
const fail=(message,http=400,extra={})=>Object.assign(Error(message),{http,...extra});
const emailRx=/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$/;
const upiRx=/^[a-z0-9._-]{2,100}@[a-z0-9.-]{2,70}$/;
const hash=v=>crypto.createHash('sha256').update(String(v)).digest('hex');
const MAX_ACCOUNTS=50;
const MAX_BYTES=740000;
const ownerKey=user=>{
 if(user?.provider!=='firebase'||typeof user.uid!=='string'||!user.uid||user.uid.length>128||!user.projectId)throw fail('Verified Firebase sign-in required.',401);
 return hash(user.projectId+'\0'+user.uid);
};
const newProfile=()=>({upi:'',name:'',sender:'',receiptEmail:'',updatedAt:null,version:0,authorized:false});
function initRoot(s){
 if(s.accountMode==='public'&&s.tenants&&typeof s.tenants==='object'&&!Array.isArray(s.tenants))return;
 const oldData=['orders','transactions','apps','links','requests','refunds','settlements','customers','events','receipts','authSessions','loginAttempts','gmailAttempts'].some(k=>Array.isArray(s[k])&&s[k].length>0)||s.auth||s.gmailMeta;
 if(s.accountMode||oldData)throw fail('Public workspace must use a new storage namespace; legacy merchant records are not imported.',409);
 s.accountMode='public';s.tenants={};
}
function checkUnique(s,key,workspace){
 const p=workspace.merchantProfile||{},mail=workspace.gmailMeta?.email;
 for(const [otherKey,other] of Object.entries(s.tenants)){
  if(otherKey===key)continue;
  const otherProfile=other.merchantProfile||{},otherMailbox=other.gmailMeta?.email;
  if(p.upi&&p.upi===otherProfile.upi)throw fail('This UPI ID is already registered to another workspace. Contact the platform operator.',409);
  if(mail&&mail===otherMailbox)throw fail('This receipt mailbox is already connected to another workspace.',409,{gmailCode:'account'});
 }
}
export function publicPlatform(storage,mode){
 const cached=new Map();
 const root={transact:fn=>storage.transact(async s=>{
  initRoot(s);
  const result=await fn(s);
  if(Buffer.byteLength(JSON.stringify(s))>MAX_BYTES)throw fail('Public development workspace capacity reached; use a scalable datastore.',503);
  return result;
 })};
 function scope(key){
  if(!cached.has(key))cached.set(key,{transact:fn=>root.transact(async s=>{
   if(!Object.hasOwn(s.tenants,key))throw fail('Workspace not found.',404);
   const w=s.tenants[key];if(w.mode!==mode)throw fail('Workspace mode mismatch.',409);
   const result=await fn(w);checkUnique(s,key,w);return result;
  })});
  return cached.get(key);
 }
 function workspaceForUser(s,user){
  const key=ownerKey(user);
  if(!Object.hasOwn(s.tenants,key)){
   if(Object.keys(s.tenants).length>=MAX_ACCOUNTS)throw fail('Development workspace signup capacity reached.',503);
   const w=blank(mode);w.merchantProfile=newProfile();
   w.settings.name=String(user.name||'Merchant').slice(0,100);
   w.settings.email=String(user.email||'').slice(0,254);
   w.settings.business='My business';
   s.tenants[key]=w;
  }
  const w=s.tenants[key];if(w.mode!==mode)throw fail('Workspace mode mismatch.',409);
  return {key,w};
 }
 async function forUser(user){
  const key=await root.transact(s=>workspaceForUser(s,user).key);
  return scope(key);
 }
 // Verify the server-held session and get/create only its own merchant scope in one transaction.
 async function transactUser(resolveUser,fn){
  return root.transact(async s=>{
   const user=resolveUser(s);
   if(!user)throw fail('Google sign-in required.',401);
   const {key,w}=workspaceForUser(s,user);
   const result=await fn(w,user);checkUnique(s,key,w);return result;
  });
 }
 // Fresh Firestore reads for display-only endpoints: no transaction lock or persisted modifications.
 async function readUser(resolveUser,fn){
  const read=storage.read||storage.transact;
  return read(s=>{
   initRoot(s);const user=resolveUser(s);if(!user)throw fail('Google sign-in required.',401);
   const w=s.tenants[ownerKey(user)];if(!w)return null;
   if(w.mode!==mode)throw fail('Workspace mode mismatch.',409);
   return fn(w,user);
  });
 }
 async function readOrder(id,token,fn){
  if(!validOrderId(id)||typeof token!=='string'||!(/^[a-f0-9]{48}$/).test(token))throw fail('Order not found.',404);
  const read=storage.read||storage.transact;
  return read(s=>{
   initRoot(s);const w=Object.values(s.tenants).find(w=>w.orders.some(o=>o.id===id&&o.checkoutToken===token));
   if(!w)throw fail('Order not found.',404);
   if(w.mode!==mode)throw fail('Workspace mode mismatch.',409);
   return fn(w);
  });
 }
 async function transactMatching(predicate,missing,fn){
  return root.transact(async s=>{
   const pair=Object.entries(s.tenants).find(([,w])=>predicate(w));
   if(!pair)throw fail(missing.message,missing.http);
   const [key,w]=pair;if(w.mode!==mode)throw fail('Workspace mode mismatch.',409);
   const result=await fn(w);checkUnique(s,key,w);return result;
  });
 }
 async function transactApiKey(raw,fn){
  if(typeof raw!=='string'||!(/^(?:pay_nexera_|pay_nexora_|vex_)[a-f0-9]{48}$/).test(raw))throw fail('Missing or invalid x-pay-nexera-api-key.',401);
  const digest=hash(raw);
  return transactMatching(w=>w.apps.some(a=>a.active&&a.apiKeyHash===digest),{message:'Invalid or disabled API key.',http:401},fn);
 }
 async function transactRequest(id,token,fn){
  if(typeof id!=='string'||!/^REQ_[A-F0-9]{24}$/.test(id)||typeof token!=='string'||!(/^[a-f0-9]{64}$/).test(token))throw fail('Payment request not found.',404);
  return transactMatching(w=>w.requests.some(r=>r.id===id&&r.requestToken===token),{message:'Payment request not found.',http:404},fn);
 }
 async function transactLink(id,fn){
  if(typeof id!=='string'||!/^PLINK_[A-F0-9]{24}$/.test(id))throw fail('Link not found.',404);
  return transactMatching(w=>w.links.some(l=>l.id===id),{message:'Link not found.',http:404},fn);
 }
 async function findScope(predicate,missing){
  const key=await root.transact(s=>Object.entries(s.tenants).find(([,w])=>predicate(w))?.[0]||null);
  if(!key)throw fail(missing.message,missing.http);
  return scope(key);
 }
 async function forApiKey(raw){
  if(typeof raw!=='string'||!(/^(?:pay_nexera_|pay_nexora_|vex_)[a-f0-9]{48}$/).test(raw))throw fail('Missing or invalid x-pay-nexera-api-key.',401);
  const digest=hash(raw);
  return findScope(w=>w.apps.some(a=>a.active&&a.apiKeyHash===digest),{message:'Invalid or disabled API key.',http:401});
 }
 async function forOrder(id,token){
  if(!validOrderId(id)||typeof token!=='string'||!(/^[a-f0-9]{48}$/).test(token))throw fail('Order not found.',404);
  return findScope(w=>w.orders.some(o=>o.id===id&&o.checkoutToken===token),{message:'Order not found.',http:404});
 }
 async function forRequest(id,token){
  if(typeof id!=='string'||!/^REQ_[A-F0-9]{24}$/.test(id)||typeof token!=='string'||!(/^[a-f0-9]{64}$/).test(token))throw fail('Payment request not found.',404);
  return findScope(w=>w.requests.some(r=>r.id===id&&r.requestToken===token),{message:'Payment request not found.',http:404});
 }
 async function forLink(id){
  if(typeof id!=='string'||!/^PLINK_[A-F0-9]{24}$/.test(id))throw fail('Link not found.',404);
  return findScope(w=>w.links.some(l=>l.id===id),{message:'Link not found.',http:404});
 }
 async function allScopes(){return (await root.transact(s=>Object.keys(s.tenants))).map(scope);}
 return {root,forUser,transactUser,readUser,readOrder,transactApiKey,transactRequest,transactLink,forApiKey,forOrder,forLink,forRequest,allScopes};
}

export function merchantConfig(global,state){
 const p=state.merchantProfile||newProfile();
 return {...global,merchantUpi:p.upi,merchantName:p.name,sender:p.sender,receiptEmail:p.receiptEmail,
  senderConfigured:emailRx.test(p.sender),merchantConfigured:p.authorized===true&&upiRx.test(p.upi)&&!!p.name,
  profileVersion:p.version,accountMode:'public'};
}
export function paymentProfile(state){return {...(state.merchantProfile||newProfile())};}
export function savePaymentProfile(s,d,t=Date.now()){
 const upi=String(d.upi||'').trim().toLowerCase(),name=String(d.name||'').trim(),
  sender=String(d.sender||'').trim().toLowerCase(),receiptEmail=String(d.receiptEmail||'').trim().toLowerCase();
 if(!upiRx.test(upi)||name.length<2||name.length>100||/[\x00-\x1f\x7f]/.test(name))throw fail('Enter a valid merchant UPI ID and account holder name.');
 if(sender&&(!emailRx.test(sender)||sender.length>254))throw fail('Enter the exact official receipt sender email.');
 if(receiptEmail&&(!emailRx.test(receiptEmail)||receiptEmail.length>254))throw fail('Enter a valid receipt mailbox email or leave it blank.');
 if(d.authorized!=='yes'&&d.authorized!==true)throw fail('Confirm you are authorized to use this merchant account.');
 const old=paymentProfile(s);
 if(old.upi===upi&&old.name===name&&old.sender===sender&&old.receiptEmail===receiptEmail&&old.authorized)return old;
 expire(s,t);
 // Do not reroute active/checking orders or change receipt interpretation during the late-match window.
 if(s.orders.some(o=>o.status==='Pending'||o.status==='Review'||(o.status==='Expired'&&t<o.expiresAtMs+600000)))throw fail('Resolve active or recent orders before changing payment settings.',409);
 if(s.auth&&receiptEmail&&s.gmailMeta?.email!==receiptEmail)throw fail('Disconnect the existing Gmail mailbox before setting another receipt email.',409);
 s.merchantProfile={upi,name,sender,receiptEmail,authorized:true,version:(old.version||0)+1,updatedAt:iso(t)};
 s.gmailAttempts=[];log(s,'merchant.profile_saved','Merchant payment settings updated',t);
 return paymentProfile(s);
}
