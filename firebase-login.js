import crypto from 'node:crypto';

const error=(loginCode,http=403)=>Object.assign(Error(loginCode),{loginCode,http});
const fail=()=>error('firebase_invalid_identity');
const CERTS='https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
export function firebaseConfig(env,googleRedirect){
 const projectId=(env.FIREBASE_PROJECT_ID||'').trim();
 const apiKey=(env.FIREBASE_WEB_API_KEY||'').trim();
 const missing=[];
 if(!/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(projectId))missing.push('FIREBASE_PROJECT_ID');
 if(!/^AIza[A-Za-z0-9_-]{25,80}$/.test(apiKey))missing.push('FIREBASE_WEB_API_KEY');
 return {projectId,apiKey,requestUri:googleRedirect,configured:!missing.length,missing};
}
function decode(part){
 if(typeof part!=='string'||!/^[A-Za-z0-9_-]+$/.test(part)||part.length>20000)throw fail();
 try{const json=JSON.parse(Buffer.from(part,'base64url').toString('utf8'));if(!json||typeof json!=='object'||Array.isArray(json))throw Error();return json;}catch{throw fail();}
}
// Verify the Firebase token independently, including project, Google provider, UID, and the same Google account.
export function verifyFirebaseIdToken(token,certs,config,googleIdentity,localId,now=Date.now()){
 if(typeof token!=='string'||token.length>24000)throw fail();
 const parts=token.split('.');
 if(parts.length!==3||!/^[A-Za-z0-9_-]+$/.test(parts[2]))throw fail();
 const [h,p,sig]=parts,header=decode(h),claims=decode(p);
 if(header.alg!=='RS256'||typeof header.kid!=='string'||!header.kid||header.crit!==undefined||!certs||!Object.hasOwn(certs,header.kid)||typeof certs[header.kid]!=='string')throw fail();
 try{
  let key=crypto.createPublicKey(certs[header.kid]);
  if(key.asymmetricKeyType!=='rsa'||!crypto.verify('RSA-SHA256',Buffer.from(h+'.'+p),key,Buffer.from(sig,'base64url')))throw Error();
 }catch{throw fail();}
 const ts=Math.floor(now/1000);
 if(claims.aud!==config.projectId||claims.iss!=='https://securetoken.google.com/'+config.projectId||!Number.isSafeInteger(claims.exp)||claims.exp<=ts||!Number.isSafeInteger(claims.iat)||claims.iat>ts+30||claims.iat<ts-600||claims.exp<=claims.iat||!Number.isSafeInteger(claims.auth_time)||claims.auth_time>ts+30||claims.auth_time>claims.iat+30)throw fail();
 if(typeof claims.sub!=='string'||!claims.sub||claims.sub.length>128||claims.sub!==localId||typeof localId!=='string'||claims.email_verified!==true||typeof claims.email!=='string'||claims.email.trim().toLowerCase()!==googleIdentity.email)throw fail();
 const provider=claims.firebase;
 if(!provider||provider.sign_in_provider!=='google.com'||(typeof provider.tenant==='string'&&provider.tenant)||!Array.isArray(provider.identities?.['google.com'])||!provider.identities['google.com'].includes(googleIdentity.sub))throw fail();
 return {uid:claims.sub,expiresAt:claims.exp*1000};
}
function mappedProviderError(data){
 const raw=typeof data?.error?.message==='string'?data.error.message.split(' : ')[0].split(':')[0].trim():'';
 if(['OPERATION_NOT_ALLOWED','PASSWORD_LOGIN_DISABLED','CONFIGURATION_NOT_FOUND','PROJECT_NUMBER_MISMATCH','INVALID_API_KEY','API_KEY_INVALID','API_KEY_SERVICE_BLOCKED','API_KEY_HTTP_REFERRER_BLOCKED','API_KEY_IP_ADDRESS_BLOCKED','UNAUTHORIZED_DOMAIN','INVALID_DYNAMIC_LINK_DOMAIN','INVALID_PROVIDER_ID','INVALID_OAUTH_CLIENT_ID'].includes(raw))return error('firebase_setup_required',503);
 if(['USER_DISABLED','USER_NOT_FOUND'].includes(raw))return error('firebase_user_disabled');
 if(['EMAIL_EXISTS','FEDERATED_USER_ID_ALREADY_LINKED','NEED_CONFIRMATION','ACCOUNT_EXISTS_WITH_DIFFERENT_CREDENTIAL'].includes(raw))return error('firebase_account_conflict');
 if(['INVALID_IDP_RESPONSE','INVALID_CREDENTIAL','INVALID_ID_TOKEN','INVALID_PENDING_TOKEN'].includes(raw))return error('firebase_provider_rejected');
 return error('firebase_unavailable',502);
}
async function json(fetcher,url,options,provider=false){
 let response,data;
 try{
  response=await fetcher(url,{...options,redirect:'error',signal:AbortSignal.timeout(12000)});
  data=await response.json();
 }catch{throw error('firebase_unavailable',502);}
 if(!response.ok)throw provider?mappedProviderError(data):error('firebase_unavailable',502);
 return data;
}
export async function signInFirebaseWithGoogle(config,googleToken,googleIdentity,fetcher=fetch,now=Date.now()){
 if(!config.configured)throw error('firebase_setup_required',503);
 const uri=new URL('https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp');
 uri.searchParams.set('key',config.apiKey);
 const body={requestUri:config.requestUri,postBody:new URLSearchParams({id_token:googleToken,providerId:'google.com'}).toString(),returnSecureToken:true,returnIdpCredential:false};
 // This is an actual Firebase Authentication federated sign-in, not a Firestore user document.
 const result=await json(fetcher,uri.toString(),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)},true);
 if(result.needConfirmation===true||result.pendingToken)throw error('firebase_account_conflict');
 if(result.providerId!=='google.com'||typeof result.idToken!=='string'||typeof result.localId!=='string')throw fail();
 const certs=await json(fetcher,CERTS,{method:'GET'});
 const {uid,expiresAt}=verifyFirebaseIdToken(result.idToken,certs,config,googleIdentity,result.localId,now);
 // Do not retain Firebase ID/refresh tokens, Google tokens, or provider responses.
 return {provider:'firebase',sub:googleIdentity.sub,uid,projectId:config.projectId,email:googleIdentity.email,name:googleIdentity.name,verifiedUntil:expiresAt};
}
