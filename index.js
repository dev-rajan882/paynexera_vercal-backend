import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import crypto from 'node:crypto';
import {blank,apply,expire,find,publicState,publicOrder,publicApp,createOrder,hash,iso,issueSandboxReceipt,money,req,paise,rotateApp,validateWebhook,requestCheckoutOrder} from './engine.js';
import {localStore,firestoreStore} from './store.js';
import {publicPlatform,merchantConfig,paymentProfile,savePaymentProfile} from './merchants.js';
import {mailSettings,smtpSender,deliverRequest,requestUrl} from './request-mail.js';
import {flushReceiptMail} from './receipt-mail.js';
import {beginGmailConnect,finishGmailConnect,disconnectGmail} from './gmail.js';
import {pollReceipts,canPollOrder,ORDER_POLL_MS,DASHBOARD_POLL_MS} from './polling.js';
import {firebaseConfig} from './firebase-login.js';
import {googleConfig,beginGoogleLogin,finishGoogleLogin,createSession,readSession,readSessionFromState,revokeSession,publicIdentity,LOGIN_PATH,CALLBACK_PATH,SESSION_COOKIE,STATE_COOKIE,SESSION_SECONDS,STATE_SECONDS} from './auth.js';
const ROOT=path.dirname(fileURLToPath(import.meta.url));
// Load simple .env lines without third-party dependencies. Environment always wins.
try{for(let l of fs.readFileSync(path.join(ROOT,'.env'),'utf8').split(/\r?\n/)){let m=l.match(/^\s*([A-Z_0-9]+)\s*=\s*(.*?)\s*$/);if(m&&process.env[m[1]]===undefined)process.env[m[1]]=m[2].replace(/^(['"])(.*)\1$/,'$2');}}catch(e){if(e.code!=='ENOENT')throw e;}
const mode=process.env.PAYMENT_MODE||'sandbox',deployed=Boolean(process.env.VERCEL)||process.env.RENDER==='true'||process.env.HOSTED==='true',port=Number(process.env.PORT||8000);
if(!['sandbox','reconciliation'].includes(mode))throw Error('Invalid PAYMENT_MODE.');
const base=(process.env.PUBLIC_BASE_URL||('http://127.0.0.1:'+port)).replace(/\/$/,'');
const mail=mailSettings(process.env,base),sendRequest=smtpSender(mail);
const receiptMailEnabled=process.env.PAYMENT_RECEIPT_EMAIL!=='false'&&mode==='reconciliation'&&mail.ready;
const accountMode=process.env.ACCOUNT_MODE||'private',publicMode=accountMode==='public';
const c={mode,base,merchantUpi:publicMode?'':process.env.MERCHANT_UPI_ID||'',merchantName:publicMode?'':process.env.MERCHANT_NAME||'',googleId:process.env.GOOGLE_CLIENT_ID||process.env.GOOGLE_LOGIN_CLIENT_ID||'',googleSecret:process.env.GOOGLE_CLIENT_SECRET||process.env.GOOGLE_LOGIN_CLIENT_SECRET||'',googleRedirect:process.env.GOOGLE_REDIRECT_URI||base+'/oauth2callback',sender:publicMode?'':(process.env.GMAIL_RECEIPT_SENDER||'').trim().toLowerCase(),receiptEmail:publicMode?'':(process.env.GMAIL_RECEIPT_EMAIL||'').trim().toLowerCase(),encryptionKey:process.env.TOKEN_ENCRYPTION_KEY||'',admin:process.env.ADMIN_KEY||'',session:process.env.SESSION_SECRET||'',allowed:(process.env.WEBHOOK_ALLOWED_URLS||'').split(',').map(x=>x.trim()).filter(Boolean)};
const emailPattern=/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$/;
c.paytmAutoConfirm=process.env.PAYTM_EMAIL_AUTO_CONFIRM==='true';
c.senderConfigured=emailPattern.test(c.sender);
if(c.receiptEmail&&!emailPattern.test(c.receiptEmail))throw Error('Invalid GMAIL_RECEIPT_EMAIL.');
if(c.sender&&!c.senderConfigured)throw Error('Invalid GMAIL_RECEIPT_SENDER.');
c.googleConfigured=!!((!!process.env.GOOGLE_CLIENT_ID===!!process.env.GOOGLE_CLIENT_SECRET)&&c.googleId&&c.googleSecret&&/^[a-f0-9]{64}$/i.test(c.encryptionKey)&&c.googleRedirect===base+'/oauth2callback');
const directServer=!!(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url));
c.autoSyncSeconds=0;
c.merchantConfigured=!!(c.merchantUpi&&/^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$/.test(c.merchantUpi)&&c.merchantName);

const authMode=process.env.AUTH_MODE||'firebase',loginConfig=googleConfig(process.env,base);
if(!['private','public'].includes(accountMode))throw Error('Invalid ACCOUNT_MODE.');
if(publicMode&&authMode!=='firebase')throw Error('Public account mode requires verified Firebase authentication.');
if(!['firebase','google','local-key'].includes(authMode))throw Error('Invalid AUTH_MODE.');
loginConfig.authMode=authMode;
if(authMode==='firebase'){loginConfig.firebase=firebaseConfig(process.env,loginConfig.redirectUri);loginConfig.missing.push(...loginConfig.firebase.missing);loginConfig.configured=!loginConfig.missing.length;}
if(authMode==='local-key'&&(deployed||mode!=='sandbox'||process.env.STORE==='firestore'||c.admin.length<32||c.session.length<32))throw Error('AUTH_MODE=local-key is only for a loopback sandbox with explicit ADMIN_KEY and SESSION_SECRET.');
if(deployed&&(!process.env.PUBLIC_BASE_URL||new URL(c.base).protocol!=='https:'))throw Error('Hosted mode requires HTTPS PUBLIC_BASE_URL.');
if((deployed||mode==='reconciliation'||process.env.STORE==='firestore')&&!loginConfig.configured)throw Error('Configure the Google login client, SESSION_SECRET, and Firebase web API key/project; private mode also requires the email allowlist.');
// Incomplete reconciliation setup can open the authenticated dashboard, but cannot create new payment orders.
if(deployed&&process.env.STORE!=='firestore')throw Error('Hosted mode requires STORE=firestore for durable storage.');
const rawStorePromise=process.env.STORE==='firestore'?firestoreStore(mode,publicMode):Promise.resolve(localStore(process.env.DATA_FILE||path.join(ROOT,'data',(publicMode?'public-':'')+mode+'.json'),mode));
const platformPromise=rawStorePromise.then(raw=>publicMode?publicPlatform(raw,mode):null);
const storePromise=platformPromise.then(async platform=>{if(platform)return platform.root;const raw=await rawStorePromise;const checked=fn=>s=>{if(s.accountMode==='public'||s.tenants)err('Storage account mode mismatch; use separate workspaces.',409);return fn(s);};return {transact:fn=>raw.transact(checked(fn)),read:fn=>raw.read(checked(fn))};});
const configFor=s=>publicMode?merchantConfig(c,s):c;
const apiKeyFrom=req=>req.headers['x-pay-nexera-api-key']||req.headers['x-pay-nexora-api-key']||req.headers['x-vex-api-key']||String(req.headers.authorization||'').replace(/^Bearer /,'');
const safeEq=(a,b)=>{const x=Buffer.from(String(a??'')),y=Buffer.from(String(b??''));return x.length===y.length&&crypto.timingSafeEqual(x,y);};
const cookies=req=>Object.fromEntries((req.headers.cookie||'').split(';').map(x=>x.trim().split(/=(.*)/s).slice(0,2)).filter(x=>x.length===2));
async function identity(req,store){
 if(req._identityChecked)return req._merchantIdentity;
 req._identityChecked=true;
 // The legacy admin header cannot bypass Google sign-in. It is permitted only in explicit local test mode.
 if(authMode==='local-key'&&c.admin&&safeEq(req.headers['x-dashboard-admin-key'],c.admin)){
  req._merchantIdentity={provider:'local-key',name:'Local test administrator',email:'',sessionId:'local-key-header'};return req._merchantIdentity;
 }
 req._merchantIdentity=await readSession(store,loginConfig,cookies(req)[SESSION_COOKIE],authMode);
 return req._merchantIdentity;
}
function err(message,http=400){throw Object.assign(Error(message),{http});}
async function ensureAdmin(req,store){const user=await identity(req,store);if(!user)err('Google sign-in required.',401);return user;}
function ensureOrigin(req){let origin=req.headers.origin;if(origin&&origin!==new URL(c.base).origin)err('Cross-origin request blocked.',403);}
function security(res){res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");}
function json(res,status,v){security(res);res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(v));}
function redirect(res,target){if(deployed&&target.startsWith('/')&&!target.startsWith('//'))target=c.base+target;security(res);res.writeHead(302,{Location:target});res.end();}
const cookie=(name,value,max=1800)=>name+'='+value+'; Path=/; Max-Age='+max+'; HttpOnly; SameSite=Lax'+(new URL(c.base).protocol==='https:'?'; Secure':'');
async function body(req){if(req.body&&typeof req.body==='object'){if(Array.isArray(req.body)||Buffer.byteLength(JSON.stringify(req.body))>32768)err('Invalid or oversized JSON body.',400);return req.body;}if(!String(req.headers['content-type']||'').startsWith('application/json'))err('JSON body required.',415);let bytes=0,chunks=[];for await(let v of req){bytes+=v.length;if(bytes>32768)err('Request too large.',413);chunks.push(v);}let data;try{data=JSON.parse(Buffer.concat(chunks).toString());}catch{err('Invalid JSON.');}if(!data||typeof data!=='object'||Array.isArray(data))err('Expected JSON object.');return data;}
function appAuth(s,req){let raw=apiKeyFrom(req);if(!raw)err('Missing x-pay-nexera-api-key.',401);let app=s.apps.find(x=>x.active&&safeEq(x.apiKeyHash,hash(raw)));if(!app)err('Invalid or disabled API key.',401);return app;}
function checkoutUrl(o){return c.base+'/checkout?order='+encodeURIComponent(o.id)+'&token='+encodeURIComponent(o.checkoutToken);}
function orderResult(o){let x=publicOrder(o);return {...x,checkoutUrl:checkoutUrl(o),qrImageUrl:o.upiIntentUrl?c.base+'/api/qr?order='+encodeURIComponent(o.id)+'&token='+encodeURIComponent(o.checkoutToken):null,status:({Pending:'PENDING',Review:'REVIEW',Paid:'SUCCESS',Expired:'EXPIRED',Cancelled:'CANCELLED',Failed:'FAILED'})[o.status]||o.status};}
function getCheckoutOrder(s,url){let o=find(s,'orders',url.searchParams.get('order'));if(!safeEq(url.searchParams.get('token'),o.checkoutToken))err('Invalid checkout token.',404);return o;}
function checkoutProjection(o){let r=orderResult(o);return {id:r.id,originalAmount:r.originalAmount,payableAmount:r.payableAmount,decimalAdjustment:r.decimalAdjustment!==false,status:r.status,expiresAt:r.expiresAtMs,payeeName:r.payeeName||null,payeeUpi:r.payeeUpi||null,upiIntentUrl:r.upiIntentUrl,qrImageUrl:r.qrImageUrl,mode};}
function createLinkCheckout(s,d){let l=find(s,'links',d.id);if(l.status!=='Active')err('Link unavailable.',409);expire(s);let pending=s.orders.find(x=>x.linkId===l.id&&['Pending','Review'].includes(x.status));if(pending)err('An active checkout already exists for this link. Retry after it expires.',409);return createOrder(s,{customer_name:req(d,'customer'),email:req(d,'email'),amount:money(l.amount),linkId:l.id,description:l.title},null,configFor(s));}
async function dispatchEvent(store,eventId){
 let ev=await store.transact(s=>{
  let e=s.events.find(x=>x.id===eventId);if(!e||e.status!=='Queued')return null;
  if(mode==='sandbox'){e.status='Simulated';return null;}
  if(!e.url||!c.allowed.includes(e.url)){e.status='Not allowlisted';return null;}
  e.status='Dispatching';return {...structuredClone(e),legacyHeaders:!s.apps.find(a=>a.id===e.appId)?.apiKeyHint?.startsWith('pay_nexera_')};
 });
 if(!ev)return;
 let status='Failed network';
 try{validateWebhook(ev.url);const response=await fetch(ev.url,{method:'POST',headers:{'Content-Type':'application/json','X-Pay-Nexera-Event':ev.id,'X-Pay-Nexera-Timestamp':ev.timestamp,'X-Pay-Nexera-Signature':ev.signature,'X-Pay-Nexora-Event':ev.id,'X-Pay-Nexora-Timestamp':ev.timestamp,'X-Pay-Nexora-Signature':ev.signature,...(ev.legacyHeaders?{'X-Vex-Event':ev.id,'X-Vex-Timestamp':ev.timestamp,'X-Vex-Signature':ev.signature}:{})},body:ev.body,redirect:'error',signal:AbortSignal.timeout(8000)});status=response.ok?'Delivered':'Failed HTTP '+response.status;}catch{}
 await store.transact(s=>{let x=s.events.find(e=>e.id===eventId);if(x&&x.status==='Dispatching')x.status=status;});
}
async function flushReceipt(store){if(receiptMailEnabled)try{await flushReceiptMail(store,mail,sendRequest);}catch{console.warn('Payment receipt email could not complete.');}}
async function flushQueued(store){await Promise.all([flushReceipt(store),(async()=>{const ids=await store.transact(s=>s.events.filter(e=>e.status==='Queued').slice(0,10).map(e=>e.id));for(let i of ids)await dispatchEvent(store,i);})()]);}
async function autoPoll(store,interval){
 if(mode!=='reconciliation')return;
 try{
  await pollReceipts(store,configFor,{interval});
  // Webhooks are still signed and restricted to operator-allowlisted URLs.
  await flushQueued(store);
 }catch{/* Keep the stored payment status during Gmail/provider failures. */}
}
function dashboardProjection(s){let p=publicState(s,configFor(s));return {...p,storage:process.env.STORE==='firestore'?'firestore':'local',paymentReceiptEmail:{enabled:receiptMailEnabled,configured:mail.ready},requestEmail:{configured:mail.ready,publicUrl:mail.reachable,reason:mail.reason},accountMode,merchantProfile:publicMode?paymentProfile(s):null,orders:p.orders,apps:p.apps,events:p.events,logs:p.events,gmail:p.gmail};}
let badLogin=0,lastBad=0;

export default async function handler(request,response){
 let requestMethod=request.method||'GET',u;
 try{
  u=new URL(request.url,c.base);let p=u.pathname,method=requestMethod;
  if(method==='GET'&&p==='/healthz'){response.setHeader('X-PayNexera-Revision','3.2-fast-data-qr');return json(response,200,{ok:true,service:'PayNexera'});}
  if(method==='GET'&&p==='/')return json(response,200,{ok:true,service:'PayNexera API',frontend:deployed?c.base:null});
  let store=await storePromise;
  if(!deployed&&!['127.0.0.1','localhost'].includes(String(request.headers.host||'').split(':')[0]))err('Local host only.',403);
  if(!deployed&&method==='GET'&&request.headers.host!==new URL(c.base).host&&['/','/login',LOGIN_PATH,CALLBACK_PATH].includes(p))return redirect(response,c.base+p+u.search);
  if(method!=='GET'&&method!=='HEAD')ensureOrigin(request);
  if(method==='GET'&&['/login','/checkout'].includes(p)){
   if(deployed)return redirect(response,c.base+p+u.search);
   return json(response,404,{error:'Frontend is hosted separately on Netlify.'});
  }
  if(method==='GET'&&p==='/api/auth/session'){
   const user=await identity(request,store);
   return json(response,200,{authenticated:!!user,user:publicIdentity(user),mode:authMode,accountMode,configured:authMode==='local-key'||loginConfig.configured,setupRequired:['google','firebase'].includes(authMode)&&!loginConfig.configured});
  }
  if(method==='GET'&&p===LOGIN_PATH){
   if(!['google','firebase'].includes(authMode)||!loginConfig.configured)return redirect(response,'/login?error=setup_required');
   if(await identity(request,store))return redirect(response,'/');
   const login=await beginGoogleLogin(store,loginConfig);
   response.setHeader('Set-Cookie',cookie(STATE_COOKIE,login.state,STATE_SECONDS));return redirect(response,login.url);
  }
  if(method==='GET'&&p===CALLBACK_PATH){
   response.setHeader('Set-Cookie',cookie(STATE_COOKIE,'',0));
   if(!['google','firebase'].includes(authMode))return redirect(response,'/login?error=setup_required');
   try{
    const result=await finishGoogleLogin(store,loginConfig,{state:u.searchParams.get('state'),cookieState:cookies(request)[STATE_COOKIE],code:u.searchParams.get('code'),error:u.searchParams.get('error')});
    // Rotating login revokes any old merchant session.
    await revokeSession(store,loginConfig,cookies(request)[SESSION_COOKIE]);
    response.setHeader('Set-Cookie',[cookie(STATE_COOKIE,'',0),cookie(SESSION_COOKIE,result.token,Math.max(0,Math.floor((result.expiresAt-Date.now())/1000)))]);
    return redirect(response,'/');
   }catch(e){return redirect(response,'/login?error='+encodeURIComponent(e.loginCode||'login_failed'));}
  }
  if(method==='POST'&&p==='/api/login'){
   if(authMode!=='local-key')err('Use Google sign-in.',403);
   let d=await body(request);if(Date.now()-lastBad>60000)badLogin=0;if(badLogin>=10)err('Too many login attempts. Wait one minute.',429);
   if(!safeEq(d.key,c.admin)){badLogin++;lastBad=Date.now();err('Invalid test admin key.',401);}
   badLogin=0;await revokeSession(store,loginConfig,cookies(request)[SESSION_COOKIE]);
   let session=await createSession(store,loginConfig,{provider:'local-key',sub:'local-test',name:'Local test administrator',email:''});
   response.setHeader('Set-Cookie',cookie(SESSION_COOKIE,session.token,SESSION_SECONDS));return json(response,200,{success:true});
  }
  if(method==='POST'&&p==='/api/logout'){
   await revokeSession(store,loginConfig,cookies(request)[SESSION_COOKIE]);
   response.setHeader('Set-Cookie',[cookie(SESSION_COOKIE,'',0),cookie(STATE_COOKIE,'',0),cookie('neon_oauth','',0)]);
   return json(response,200,{success:true});
  }
  // Fast dashboard route: one transaction for session validation, tenant selection and projection.
  // Never await Gmail or outbound webhooks on initial page load.
  if(method==='GET'&&p==='/api/state'){
   const start=performance.now();
   const resolveUser=s=>{
    if(authMode==='local-key'&&c.admin&&safeEq(request.headers['x-dashboard-admin-key'],c.admin))return {provider:'local-key',name:'Local test administrator',email:'',sessionId:'local-key-header'};
    return readSessionFromState(s,loginConfig,cookies(request)[SESSION_COOKIE],authMode);
   };
   const project=(s,user)=>{expire(s);return {...dashboardProjection(s),identity:publicIdentity(user)};};
   const snapshotProject=(s,user)=>{
    const now=Date.now();
    // Persist newly expired orders through a real transaction; otherwise simply read.
    if(s.orders.some(o=>o.status==='Pending'&&now>=o.expiresAtMs)||s.requests.some(r=>r.status==='Pending'&&r.expiresAtMs&&now>=r.expiresAtMs))return null;
    return {...dashboardProjection(s),identity:publicIdentity(user)};
   };
   let result;
   if(publicMode){
    const platform=await platformPromise;
    result=await platform.readUser(resolveUser,snapshotProject);
    if(!result)result=await platform.transactUser(resolveUser,project);
   }else{
    const checked=(s,fn)=>{const user=resolveUser(s);if(!user)err('Google sign-in required.',401);return fn(s,user);};
    result=await store.read(s=>checked(s,snapshotProject));
    if(!result)result=await store.transact(s=>checked(s,project));
   }
   response.setHeader('Server-Timing','workspace;dur='+Math.round(performance.now()-start));
   return json(response,200,result);
  }
  // Initial checkout and PNG requests use a single authenticated snapshot, not a scan.
  if(method==='GET'&&(p==='/api/qr'||p==='/api/checkout/order'&&u.searchParams.get('initial')==='1')){
   const start=performance.now(),read=s=>getCheckoutOrder(s,u);
   let o=publicMode?await (await platformPromise).readOrder(u.searchParams.get('order'),u.searchParams.get('token'),read):await store.read(read);
   if(o.status==='Pending'&&Date.now()>=o.expiresAtMs)o={...o,status:'Expired'};
   const active=!!o.upiIntentUrl&&o.status==='Pending'&&Date.now()<o.expiresAtMs;
   response.setHeader('Server-Timing','checkout;dur='+Math.round(performance.now()-start));
   if(p==='/api/qr'){
    if(!active)err('UPI QR unavailable.',404);
    const qrcode=(await import('qrcode')).default,buffer=await qrcode.toBuffer(o.upiIntentUrl,{width:260,margin:2,errorCorrectionLevel:'M'});
    security(response);response.writeHead(200,{'Content-Type':'image/png'});return response.end(buffer);
   }
   let qrDataUrl=null;
   if(active){try{const qrcode=(await import('qrcode')).default;qrDataUrl=await qrcode.toDataURL(o.upiIntentUrl,{width:260,margin:2,errorCorrectionLevel:'M'});}catch{/* Preserve the existing PNG URL as a fallback. */}}
   return json(response,200,{...checkoutProjection(o),qrDataUrl});
  }
  // Combine tenant lookup and atomic order allocation; do not weaken app keys or checkout capabilities.
  if(publicMode&&method==='POST'&&['/api/v1/orders','/v1/orders','/api/request/pay','/api/checkout/create'].includes(p)){
   const d=await body(request),platform=await platformPromise;
   if(p==='/api/v1/orders'||p==='/v1/orders'){
    const o=await platform.transactApiKey(apiKeyFrom(request),s=>createOrder(s,d,appAuth(s,request),configFor(s)));
    return json(response,201,{success:true,order:orderResult(o)});
   }
   if(p==='/api/request/pay'){
    const o=await platform.transactRequest(d.request,d.token,s=>{const r=find(s,'requests',d.request);if(!r.requestToken||!safeEq(d.token,r.requestToken))err('Payment request not found.',404);return requestCheckoutOrder(s,r,configFor(s));});
    return json(response,200,{checkoutUrl:checkoutUrl(o)});
   }
   const o=await platform.transactLink(d.id,s=>createLinkCheckout(s,d));
   return json(response,200,{checkoutUrl:checkoutUrl(o)});
  }
  if(publicMode){
   const platform=await platformPromise;
   if(['/api/v1/orders','/v1/orders','/api/order-status','/order-status','/api/v1/application'].includes(p))store=await platform.forApiKey(apiKeyFrom(request));
   else if(method==='GET'&&p==='/api/request/checkout')store=await platform.forRequest(u.searchParams.get('request'),u.searchParams.get('token'));
   else if(method==='POST'&&p==='/api/request/pay'){let d=await body(request);request.body=d;store=await platform.forRequest(d.request,d.token);}
   else if(method==='GET'&&['/api/checkout/order','/api/qr'].includes(p))store=await platform.forOrder(u.searchParams.get('order'),u.searchParams.get('token'));
   else if(method==='GET'&&p.startsWith('/api/checkout/'))store=await platform.forLink(decodeURIComponent(p.slice('/api/checkout/'.length)));
   else if(method==='POST'&&['/api/checkout/create','/api/checkout/simulate'].includes(p)){
    const d=await body(request);request.body=d;
    store=p==='/api/checkout/create'?await platform.forLink(d.id):await platform.forOrder(d.order,d.token);
   }else{
    // The authenticated Firebase UID, not request headers or form fields, owns this workspace.
    const user=await ensureAdmin(request,store);store=await platform.forUser(user);
   }
  }
  if(method==='GET'&&p==='/api/merchant/profile'){
   await ensureAdmin(request,store);
   if(!publicMode)err('Dashboard merchant settings require ACCOUNT_MODE=public.',409);
   return json(response,200,{profile:await store.transact(paymentProfile)});
  }
  if(method==='POST'&&p==='/api/merchant/profile'){
   await ensureAdmin(request,store);
   if(!publicMode)err('Dashboard merchant settings require ACCOUNT_MODE=public.',409);
   const d=await body(request),profile=await store.transact(s=>savePaymentProfile(s,d));
   return json(response,200,{success:true,profile});
  }
  if(method==='GET'&&['/api/auth/google','/auth/google'].includes(p)){
   const user=await ensureAdmin(request,store);
   try{
    const config=await store.transact(configFor);const login=await beginGmailConnect(config,store,user.sessionId);
    response.setHeader('Set-Cookie',cookie('neon_oauth',login.state,600));return redirect(response,login.url);
   }catch(e){return redirect(response,c.base+'/?gmail='+encodeURIComponent(e.gmailCode||'setup')+'#payment-setup');}
  }
  if(method==='GET'&&['/api/oauth2callback','/oauth2callback'].includes(p)){
   const user=await ensureAdmin(request,store);
   response.setHeader('Set-Cookie',cookie('neon_oauth','',0));
   try{
    const config=await store.transact(configFor);await finishGmailConnect(config,store,{state:u.searchParams.get('state'),cookieState:cookies(request).neon_oauth,sessionId:user.sessionId,code:u.searchParams.get('code'),error:u.searchParams.get('error')});
    return redirect(response,c.base+'/?gmail=connected#payment-setup');
   }catch(e){return redirect(response,c.base+'/?gmail='+encodeURIComponent(e.gmailCode||'unavailable')+'#payment-setup');}
  }
  if(method==='POST'&&p==='/api/gmail/disconnect'){
   await ensureAdmin(request,store);await disconnectGmail(store);return json(response,200,{success:true});
  }
  if(method==='POST'&&['/api/sync','/sync'].includes(p)){
   await ensureAdmin(request,store);
   try{const result=await pollReceipts(store,configFor,{manual:true});await flushQueued(store);return json(response,200,{success:true,...result});}
   catch(e){return json(response,e.gmailCode==='reauthorize'?422:e.http||400,{success:false,error:e.gmailCode?e.message:'Receipt sync could not complete.'});}
  }
  if(method==='GET'&&['/api/dashboard','/dashboard'].includes(p)){
   const user=await ensureAdmin(request,store);
   await autoPoll(store,DASHBOARD_POLL_MS);let s=await store.transact(s=>{expire(s);return dashboardProjection(s);});return json(response,200,{...s,identity:publicIdentity(user)});
  }
  if(method==='GET'&&p==='/api/request/checkout'){
   const result=await store.transact(s=>{expire(s);const r=find(s,'requests',u.searchParams.get('request'));if(!r.requestToken||!safeEq(u.searchParams.get('token'),r.requestToken))err('Payment request not found.',404);return {id:r.id,customer:r.customer,email:r.email,amount:money(r.amount),comment:r.comment??r.description,expiresAt:r.expiresAt||null,status:r.status,merchant:s.merchantProfile?.name||s.settings.business,mode};});
   return json(response,200,{request:result});
  }
  if(method==='POST'&&p==='/api/request/pay'){
   const d=await body(request),o=await store.transact(s=>{const r=find(s,'requests',d.request);if(!r.requestToken||!safeEq(d.token,r.requestToken))err('Payment request not found.',404);return requestCheckoutOrder(s,r,configFor(s));});
   return json(response,200,{checkoutUrl:checkoutUrl(o)});
  }
  if(method==='GET'&&p==='/api/admin/request-link'){
   await ensureAdmin(request,store);const url=await store.transact(s=>{const r=find(s,'requests',u.searchParams.get('id'));if(!r.requestToken)r.requestToken=crypto.randomBytes(32).toString('hex');return requestUrl(base,r);});return json(response,200,{requestUrl:url});
  }
  if(method==='POST'&&p==='/api/action'){
   await ensureAdmin(request,store);let d=await body(request);if(!d.data||typeof d.data!=='object'||Array.isArray(d.data))err('Expected data object.');
   if(d.action==='send_request_email'){const result=await deliverRequest(store,d.data.id,mail,base,mode,sendRequest);return json(response,200,{result});}
   let result=await store.transact(s=>d.action==='save_payment_profile'?(publicMode?savePaymentProfile(s,d.data):err('Dashboard merchant settings require ACCOUNT_MODE=public.',409)):apply(s,d.action,d.data,configFor(s)));if(['pay_order','simulate_payment','pay_request','confirm_receipt'].includes(d.action))await flushQueued(store);
   if(d.action==='create_request'){const delivery=await deliverRequest(store,result.id,mail,base,mode,sendRequest);return json(response,200,{result:{id:result.id,status:result.status,...delivery,requestUrl:requestUrl(base,result)}});}
   return json(response,200,{result});
  }
  if(method==='GET'&&p==='/api/admin/order-checkout'){await ensureAdmin(request,store);let o=await store.transact(s=>find(s,'orders',u.searchParams.get('id')));return json(response,200,{checkoutUrl:checkoutUrl(o)});}
  if(method==='POST'&&['/api/admin/apps','/admin/apps'].includes(p)){await ensureAdmin(request,store);let d=await body(request),r=await store.transact(s=>apply(s,'create_app',d,configFor(s)));return json(response,201,{success:true,...r.app,apiKey:r.apiKey,webhookSecret:r.webhookSecret});}
  let appPath=p.match(/^\/(?:api\/)?admin\/apps\/([^/]+)(?:\/(webhook|status|rotate-credentials|amount-mode))?$/);
  if(appPath){
   await ensureAdmin(request,store);let [,id,verb]=appPath;
   if(method==='POST'&&verb==='rotate-credentials'){let r=await store.transact(s=>apply(s,'rotate_app',{id},configFor(s)));return json(response,200,{success:true,apiKey:r.apiKey,webhookSecret:r.webhookSecret});}
   if(method==='PUT'&&verb==='amount-mode'){let d=await body(request),result=await store.transact(s=>apply(s,'update_app_amount_mode',{id,decimalAdjustment:d.decimalAdjustment},configFor(s)));return json(response,200,{success:true,application:result});}
   if(method==='PUT'&&verb==='webhook'){let d=await body(request);await store.transact(s=>apply(s,'update_app_webhook',{id,webhookUrl:d.webhookUrl},configFor(s)));return json(response,200,{success:true});}
   if(method==='PUT'&&verb==='status'){let d=await body(request);await store.transact(s=>{find(s,'apps',id).active=d.active===true;});return json(response,200,{success:true});}
   if(method==='DELETE'&&!verb){await store.transact(s=>{find(s,'apps',id).active=false;});return json(response,200,{success:true,disabledId:id});}
  }
  if(method==='GET'&&p==='/api/v1/application'){let a=await store.transact(s=>publicApp(appAuth(s,request),s));return json(response,200,{success:true,application:{id:a.id,name:a.name,decimalAdjustment:a.decimalAdjustment,amountMode:a.amountMode,amountModeForced:a.amountModeForced}});}
  if(method==='POST'&&['/api/v1/orders','/v1/orders'].includes(p)){let d=await body(request);let o=await store.transact(s=>createOrder(s,d,appAuth(s,request),configFor(s)));return json(response,201,{success:true,order:orderResult(o)});}
  if(method==='GET'&&['/api/v1/orders','/v1/orders'].includes(p)){
   let orders=await store.transact(s=>{let a=appAuth(s,request);expire(s);return s.orders.filter(o=>o.appId===a.id).map(orderResult);});return json(response,200,{success:true,orders});
  }
  if(method==='GET'&&['/api/order-status','/order-status'].includes(p)){
   const statusRead=()=>store.transact(s=>{let a=appAuth(s,request);expire(s);let identifier=u.searchParams.get('orderId'),o=s.orders.find(x=>x.appId===a.id&&(x.id===identifier||x.appOrderId===identifier));if(!o)err('Order not found.',404);let r=orderResult(o);return {pollable:canPollOrder(o),receiptQueued:o.receiptEmailStatus==='Queued',result:{success:true,orderId:r.id,status:r.status,payableAmount:r.payableAmount,originalAmount:r.originalAmount,decimalAdjustment:r.decimalAdjustment!==false,appId:r.appId,appName:r.appName,appOrderId:r.appOrderId,utr:r.status==='SUCCESS'?r.utr:null,providerReceiptId:r.providerReceiptId||null,verificationSource:r.verificationSource||null,settlementVerified:r.settlementVerified??null,expiresAt:r.expiresAtMs}};});let {pollable,result,receiptQueued}=await statusRead();if(pollable){await autoPoll(store,ORDER_POLL_MS);({result}=await statusRead());}else if(receiptQueued)await flushReceipt(store);return json(response,200,result);
  }
  if(method==='GET'&&['/api/orders.csv','/orders.csv'].includes(p)){
   await ensureAdmin(request,store);let orders=await store.transact(s=>{expire(s);return s.orders.map(publicOrder);});let fields=['orderId','appId','appName','appOrderId','customerName','email','customerId','customerPhone','decimalAdjustment','originalAmount','payableAmount','slotIndex','status','utr','createdAt','verifiedAt'];let cell=v=>'"'+String(v??'').replace(/^[=+@-]/,"'$&").replaceAll('"','""')+'"';let csv=[fields.join(','),...orders.map(o=>fields.map(k=>cell(o[k])).join(','))].join('\r\n');security(response);response.writeHead(200,{'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="pay_nexera-orders.csv"'});return response.end(csv);
  }
  if(method==='GET'&&p==='/api/checkout/order'){const read=()=>store.transact(s=>{expire(s);return getCheckoutOrder(s,u);});let o=await read();if(canPollOrder(o)){await autoPoll(store,ORDER_POLL_MS);o=await read();}else if(o.receiptEmailStatus==='Queued')await flushReceipt(store);return json(response,200,checkoutProjection(o));}
  if(method==='GET'&&p.startsWith('/api/checkout/')){let id=decodeURIComponent(p.slice('/api/checkout/'.length)),l=await store.transact(s=>find(s,'links',id));return json(response,200,{link:l,mode});}
  if(method==='POST'&&p==='/api/checkout/create'){
   let d=await body(request),order=await store.transact(s=>createLinkCheckout(s,d));return json(response,200,{checkoutUrl:checkoutUrl(order)});
  }
  if(method==='POST'&&p==='/api/checkout/simulate'){
   if(mode!=='sandbox')err('Simulation is disabled.',403);let d=await body(request),r=await store.transact(s=>{let o=find(s,'orders',d.order);if(!safeEq(d.token,o.checkoutToken))err('Invalid checkout token.',404);return issueSandboxReceipt(s,o);});await flushQueued(store);return json(response,200,{result:r});
  }
  err('Not found.',404);
 }catch(e){if((e.http||400)>=500)console.error('Gateway request failed');if(!response.headersSent)return json(response,e.http||400,{success:false,error:e.http?e.message:((/Google API|configured|capacity|storage mode|amount|order|receipt|webhook|payment|key|customer|URL|refund|settlement|required|expired|pending|invalid|available|disabled|status|timezone|method|simulation|application|workspace|UTR/i).test(e.message)?e.message:'Request failed.')});response.end();}
}
if(directServer){
 let server=http.createServer(handler);server.listen(port,deployed&&(process.env.BIND_HOST==='0.0.0.0'||process.env.RENDER==='true')?'0.0.0.0':'127.0.0.1',()=>console.log('PayNexera '+mode+' — '+base));
}
