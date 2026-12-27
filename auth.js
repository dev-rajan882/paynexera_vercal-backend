import crypto from 'node:crypto';
import {signInFirebaseWithGoogle} from './firebase-login.js';

export const LOGIN_PATH='/auth/login/google';
export const CALLBACK_PATH='/auth/login/google/callback';
export const SESSION_COOKIE='neon_session_v3';
export const STATE_COOKIE='neon_login_state';
export const SESSION_SECONDS=4*60*60;
export const STATE_SECONDS=10*60;
const random=()=>crypto.randomBytes(32).toString('base64url');
const digest=v=>crypto.createHash('sha256').update(v).digest('hex');
const fail=(code='login_failed',http=400)=>Object.assign(Error(code),{loginCode:code,http});
const eq=(a,b)=>{if(typeof a!=='string'||typeof b!=='string')return false;const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&crypto.timingSafeEqual(x,y);};
const isRandom=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);
const emailRx=/^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/;
export function googleConfig(env,base){
 const clientId=env.GOOGLE_LOGIN_CLIENT_ID||env.GOOGLE_CLIENT_ID||'';
 const clientSecret=env.GOOGLE_LOGIN_CLIENT_SECRET||env.GOOGLE_CLIENT_SECRET||'';
 const redirectUri=env.GOOGLE_LOGIN_REDIRECT_URI||base+CALLBACK_PATH;
 const allowedEmails=[...new Set((env.GOOGLE_ALLOWED_EMAILS||'').split(',').map(v=>v.trim().toLowerCase()).filter(Boolean))];
 const secret=env.SESSION_SECRET||'',publicSignup=env.ACCOUNT_MODE==='public';
 let missing=[];
 if(!clientId)missing.push('GOOGLE_LOGIN_CLIENT_ID');
 if(!clientSecret)missing.push('GOOGLE_LOGIN_CLIENT_SECRET');
 if(!publicSignup&&(!allowedEmails.length||allowedEmails.some(x=>!emailRx.test(x))))missing.push('GOOGLE_ALLOWED_EMAILS');
 if(publicSignup&&(env.AUTH_MODE||'firebase')!=='firebase')missing.push('AUTH_MODE');
 if(secret.length<32)missing.push('SESSION_SECRET');
 // Fixed callback on the configured origin, not on a caller-supplied Host or redirect.
 if(redirectUri!==base+CALLBACK_PATH)missing.push('GOOGLE_LOGIN_REDIRECT_URI');
 return {clientId,clientSecret,redirectUri,allowedEmails,publicSignup,secret,configured:!missing.length,missing};
}

function prune(state,now){
 state.loginAttempts=(state.loginAttempts||[]).filter(x=>Number.isSafeInteger(x.expiresAt)&&x.expiresAt>now);
 state.authSessions=(state.authSessions||[]).filter(x=>Number.isSafeInteger(x.expiresAt)&&x.expiresAt>now);
}
function tokenHash(config,token){return crypto.createHmac('sha256',config.secret).update('session-v3:'+token).digest('hex');}

export async function beginGoogleLogin(store,config,now=Date.now()){
 if(!config.configured)throw fail('setup_required',503);
 const state=random(),nonce=random(),verifier=random(),challenge=crypto.createHash('sha256').update(verifier).digest('base64url');
 // Keep the code verifier and nonce server-side; the browser only holds the random state.
 await store.transact(s=>{
  prune(s,now);
  s.loginAttempts=s.loginAttempts.slice(-99);
  s.loginAttempts.push({stateHash:digest(state),nonce,verifier,authMode:config.authMode||'google',firebaseProject:config.firebase?.projectId||'',publicSignup:!!config.publicSignup,expiresAt:now+STATE_SECONDS*1000});
 });
 let url=new URL('https://accounts.google.com/o/oauth2/v2/auth');
 url.search=new URLSearchParams({client_id:config.clientId,redirect_uri:config.redirectUri,response_type:'code',
  scope:'openid email profile',state,nonce,code_challenge:challenge,code_challenge_method:'S256',
  access_type:'online',prompt:'select_account'}).toString();
 return {state,url:url.toString()};
}

async function consumeAttempt(store,queryState,cookieState,now){
 if(!isRandom(queryState)||!isRandom(cookieState)||!eq(queryState,cookieState))throw fail('invalid_state',403);
 const key=digest(queryState);
 let attempt=await store.transact(s=>{
  prune(s,now);
  let i=s.loginAttempts.findIndex(x=>eq(x.stateHash,key));
  if(i===-1)return null;
  return s.loginAttempts.splice(i,1)[0];
 });
 if(!attempt)throw fail('invalid_state',403);
 return attempt;
}

function parseJsonSegment(value){
 if(!/^[A-Za-z0-9_-]+$/.test(value)||value.length>20000)throw fail('invalid_identity',403);
 try{let v=JSON.parse(Buffer.from(value,'base64url').toString('utf8'));if(!v||typeof v!=='object'||Array.isArray(v))throw Error();return v;}catch{throw fail('invalid_identity',403);}
}
export function verifyGoogleIdToken(token,jwks,config,expectedNonce,now=Date.now()){
 if(typeof token!=='string'||token.length>24000)throw fail('invalid_identity',403);
 const parts=token.split('.');if(parts.length!==3||!/^[A-Za-z0-9_-]+$/.test(parts[2]))throw fail('invalid_identity',403);
 const [h,p,sig]=parts,header=parseJsonSegment(h),claims=parseJsonSegment(p);
 if(header.alg!=='RS256'||typeof header.kid!=='string'||!header.kid||header.crit!==undefined)throw fail('invalid_identity',403);
 const jwk=Array.isArray(jwks?.keys)&&jwks.keys.find(k=>k.kid===header.kid&&k.kty==='RSA'&&(!k.use||k.use==='sig')&&(!k.alg||k.alg==='RS256'));
 if(!jwk)throw fail('invalid_identity',403);
 try{
  const key=crypto.createPublicKey({key:jwk,format:'jwk'});
  if(!crypto.verify('RSA-SHA256',Buffer.from(h+'.'+p),key,Buffer.from(sig,'base64url')))throw Error();
 }catch{throw fail('invalid_identity',403);}
 const ts=Math.floor(now/1000),aud=Array.isArray(claims.aud)?claims.aud:[claims.aud];
 if(!['https://accounts.google.com','accounts.google.com'].includes(claims.iss)||!aud.includes(config.clientId)||((aud.length>1||claims.azp!==undefined)&&claims.azp!==config.clientId))throw fail('invalid_identity',403);
 if(!Number.isSafeInteger(claims.exp)||claims.exp<=ts||!Number.isSafeInteger(claims.iat)||claims.iat>ts+60||claims.iat<ts-600||(claims.nbf!==undefined&&(!Number.isSafeInteger(claims.nbf)||claims.nbf>ts+60)))throw fail('invalid_identity',403);
 if(!eq(claims.nonce,expectedNonce)||typeof claims.sub!=='string'||!claims.sub||claims.sub.length>160||claims.email_verified!==true||typeof claims.email!=='string')throw fail('invalid_identity',403);
 const email=claims.email.trim().toLowerCase();
 // Google is authoritative for Gmail or verified Workspace accounts (hd claim).
 const authoritative=email.endsWith('@gmail.com')||(typeof claims.hd==='string'&&!!claims.hd);
 if(!emailRx.test(email)||!authoritative||(!config.publicSignup&&!config.allowedEmails.includes(email)))throw fail('account_not_allowed',403);
 return {provider:'google',sub:claims.sub,email,name:typeof claims.name==='string'&&claims.name.trim()?claims.name.trim().slice(0,100):email};
}

async function jsonFetch(fetcher,url,options){
 let r;
 try{r=await fetcher(url,{...options,redirect:'error',signal:AbortSignal.timeout(12000)});}catch{throw fail('google_unavailable',502);}
 if(!r.ok)throw fail('google_unavailable',502);
 try{return await r.json();}catch{throw fail('google_unavailable',502);}
}

export async function finishGoogleLogin(store,config,{state,cookieState,code,error},fetcher=fetch,now=Date.now()){
 if(!config.configured)throw fail('setup_required',503);
 const attempt=await consumeAttempt(store,state,cookieState,now);
 if((attempt.authMode||'google')!==(config.authMode||'google')||(attempt.firebaseProject||'')!==(config.firebase?.projectId||'')||!!attempt.publicSignup!==!!config.publicSignup)throw fail('invalid_state',403);
 if(error||typeof code!=='string'||!code||code.length>2048)throw fail('cancelled',400);
 const tokens=await jsonFetch(fetcher,'https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:config.clientId,client_secret:config.clientSecret,redirect_uri:config.redirectUri,grant_type:'authorization_code',code,code_verifier:attempt.verifier})});
 const jwks=await jsonFetch(fetcher,'https://www.googleapis.com/oauth2/v3/certs',{method:'GET'});
 let identity=verifyGoogleIdToken(tokens.id_token,jwks,config,attempt.nonce,now);
 // Permit only the verified allowlisted Google identity to sign in to Firebase. Never auto-link conflicting accounts.
 if(config.publicSignup&&config.authMode!=='firebase')throw fail('setup_required',503);
 if(config.authMode==='firebase')identity=await signInFirebaseWithGoogle(config.firebase,tokens.id_token,identity,fetcher,now);
 // Login access/ID/refresh tokens are deliberately not persisted.
 return createSession(store,config,identity,now);
}

export async function createSession(store,config,identity,now=Date.now()){
 if(typeof config.secret!=='string'||config.secret.length<32)throw fail('setup_required',503);
 const token=random(),sessionId=tokenHash(config,token),expiresAt=identity.provider==='firebase'?Math.min(now+SESSION_SECONDS*1000,identity.verifiedUntil):now+SESSION_SECONDS*1000;
 if(!Number.isSafeInteger(expiresAt)||expiresAt<=now)throw fail('invalid_identity',403);
 await store.transact(s=>{
  prune(s,now);
  s.authSessions=s.authSessions.slice(config.publicSignup?-199:-63);
  s.authSessions.push({sessionId,...identity,publicSignup:!!config.publicSignup,expiresAt});
 });
 return {token,expiresAt,identity};
}
// Same session checks, usable inside an already-open workspace transaction.
export function readSessionFromState(s,config,token,authMode,now=Date.now()){
 if(!isRandom(token)||config.secret.length<32||(['google','firebase'].includes(authMode)&&!config.configured))return null;
 const key=tokenHash(config,token);
 prune(s,now);
 const record=s.authSessions.find(x=>eq(x.sessionId,key));
 if(!record||!!record.publicSignup!==!!config.publicSignup)return null;
 if(authMode==='google'&&(record.provider!=='google'||!config.allowedEmails.includes(record.email)))return null;
 if(authMode==='firebase'&&(record.provider!=='firebase'||record.projectId!==config.firebase?.projectId||!record.uid||(config.publicSignup?false:!config.allowedEmails.includes(record.email))))return null;
 if(authMode==='local-key'&&record.provider!=='local-key')return null;
 return {...record};
}
export async function readSession(store,config,token,authMode,now=Date.now()){
 if(!isRandom(token)||config.secret.length<32||(['google','firebase'].includes(authMode)&&!config.configured))return null;
 return store.transact(s=>readSessionFromState(s,config,token,authMode,now));
}
export async function revokeSession(store,config,token){
 if(!isRandom(token)||config.secret.length<32)return;
 const key=tokenHash(config,token);
 await store.transact(s=>{s.authSessions=(s.authSessions||[]).filter(x=>!eq(x.sessionId,key));});
}
export function publicIdentity(record){
 if(!record)return null;
 return {provider:record.provider,uid:record.provider==='firebase'?record.uid:null,email:record.email||'',name:record.name||'Merchant admin',expiresAt:record.expiresAt||null};
}
