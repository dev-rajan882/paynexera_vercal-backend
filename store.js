import fs from 'node:fs/promises';
import path from 'node:path';
import {blank} from './engine.js';
// Local transactions are serialized and persisted by atomic rename. Run one local process only.
export function localStore(file,mode){
 let queue=Promise.resolve();
 async function transact(fn){
  const job=queue.then(async()=>{
   let state;try{state=JSON.parse(await fs.readFile(file,'utf8'));}catch(err){if(err.code!=='ENOENT')throw err;state=blank(mode);}
   if(state.mode!==mode)throw Error('Storage mode mismatch; use a separate workspace for reconciliation.');
   let result=await fn(state);
   await fs.mkdir(path.dirname(file),{recursive:true,mode:0o700});
   let tmp=file+'.tmp';await fs.writeFile(tmp,JSON.stringify(state),{mode:0o600});await fs.rename(tmp,file);return result;
  });queue=job.catch(()=>{});return job;
 }
 async function read(fn){
  // Read a fresh snapshot; atomic rename means readers never see a partially-written file.
  await queue;
  let state;try{state=JSON.parse(await fs.readFile(file,'utf8'));}catch(e){if(e.code!=='ENOENT')throw e;state=blank(mode);}
  if(state.mode!==mode)throw Error('Storage mode mismatch; use a separate workspace for reconciliation.');
  return fn(state);
 }
 return {transact,read};
}
// Small-workspace Firestore adapter. Transaction protects allocation, idempotency and duplicate receipt checks.
// New namespace, not a migration of the legacy VEX collections. Cap state before Firestore's document size limit.
export async function firestoreTarget(mode,publicMode=false){
 const {initializeApp,cert,getApps,applicationDefault}=await import('firebase-admin/app'),{initializeFirestore}=await import('firebase-admin/firestore');
 const projectId=process.env.FIREBASE_PROJECT_ID;
 if(!projectId)throw Error('Set FIREBASE_PROJECT_ID for Firestore.');
 const account=process.env.FIREBASE_SERVICE_ACCOUNT_JSON?JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON):null;
 if(account&&account.project_id!==projectId)throw Error('Service account project does not match FIREBASE_PROJECT_ID.');
 const app=getApps()[0]||initializeApp({projectId,credential:account?cert(account):applicationDefault()});
 if(app.options.projectId!==projectId)throw Error('Firebase project mismatch.');
 const firestore=initializeFirestore(app,{preferRest:process.env.FIRESTORE_PREFER_REST!=='false'}),workspace=process.env.FIRESTORE_WORKSPACE||'neon_vex_v2';
 if(!/^[a-zA-Z0-9_-]{1,100}$/.test(workspace))throw Error('Invalid FIRESTORE_WORKSPACE.');
 const ref=firestore.collection('neonpay_workspaces').doc(publicMode?workspace+'_public_'+mode:workspace);
 return {firestore,ref};
}
function checkedState(s,mode){
 if(!s||s.mode!==mode)throw Error('Storage mode mismatch. Use a separate Firestore workspace.');
 const json=JSON.stringify(s);
 if(Buffer.byteLength(json)>750000)throw Error('Workspace capacity reached. Archive/migrate to a scalable ledger before adding records.');
 return json;
}
export async function firestoreStore(mode,publicMode=false){
 const {firestore,ref}=await firestoreTarget(mode,publicMode);
 return {read:async fn=>{const snap=await ref.get();const s=snap.exists?snap.data().state:blank(mode);checkedState(s,mode);return fn(s);},transact:fn=>firestore.runTransaction(async tx=>{
  const snap=await tx.get(ref),s=snap.exists?snap.data().state:blank(mode);
  const before=checkedState(s,mode),result=await fn(s),after=checkedState(s,mode);
  // Avoid billed writes on unchanged reads and strip undefined values for old records.
  if(!snap.exists||before!==after)tx.set(ref,{state:JSON.parse(after)});
  return result;
 })};
}
export async function importFirestoreSnapshot(target,state,mode,publicMode){
 const data=checkedState(state,mode);
 if(publicMode?(state.accountMode!=='public'||!state.tenants):(state.accountMode==='public'||state.tenants))throw Error('Local account mode does not match target.');
 if(!Array.isArray(state.orders)||!Array.isArray(state.apps)||!Array.isArray(state.requests))throw Error('Invalid local gateway snapshot.');
 return target.firestore.runTransaction(async tx=>{
  const snapshot=await tx.get(target.ref);
  if(snapshot.exists)throw Error('Destination already exists. Import refused to avoid overwriting cloud data.');
  tx.set(target.ref,{state:JSON.parse(data)});return {bytes:Buffer.byteLength(data),tenants:publicMode?Object.keys(state.tenants).length:1};
 });
}
