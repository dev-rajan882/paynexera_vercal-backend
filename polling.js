import crypto from 'node:crypto';
import {syncGmail} from './gmail.js';

export const ORDER_POLL_MS=4000;
export const DASHBOARD_POLL_MS=8000;
const LEASE_MS=90000;
const LIVE_ORDER_MS=600000;
export function canPollOrder(o,now=Date.now()){
 return !!o&&['Pending','Review','Expired'].includes(o.status)&&Number.isFinite(o.expiresAtMs)&&now<o.expiresAtMs+LIVE_ORDER_MS;
}
// Firestore scope transaction is the cross-instance lock. No timers or detached background work.
export async function pollReceipts(store,configFor,{interval=ORDER_POLL_MS,manual=false,clock=Date.now,scan=syncGmail}={}){
 const now=clock(),id=crypto.randomUUID();
 const claimed=await store.transact(s=>{
  const c=configFor(s);
  if(c.mode!=='reconciliation'||!c.googleConfigured||!c.senderConfigured||!s.auth||!s.gmailMeta?.email){
   if(manual)throw Object.assign(Error('Connect Gmail and configure reconciliation and receipt sender first.'),{http:400,gmailCode:'setup'});
   return {status:'Not configured'};
  }
  if(!manual&&(s.gmailMeta.lastError==='reauthorize'||!s.orders.some(o=>canPollOrder(o,now))))return {status:'Idle'};
  const gate=s.gmailPoll||{};
  if(gate.leaseUntil>now)return {status:'Busy'};
  if(now-(gate.lastStarted||0)<interval)return {status:'Throttled'};
  s.gmailPoll={leaseId:id,leaseUntil:now+LEASE_MS,lastStarted:now};
  return {c};
 });
 if(!claimed.c)return {...claimed,matched:0,scanned:0};
 // Bound HTTP requests from one invocation; a later poll can retry safely.
 const deadline=AbortSignal.timeout(15000);
 const fetcher=(url,options={})=>fetch(url,{...options,signal:options.signal?AbortSignal.any([deadline,options.signal]):deadline});
 try{return await scan(claimed.c,store,true,fetcher,now);}
 finally{await store.transact(s=>{if(s.gmailPoll?.leaseId===id)s.gmailPoll={lastStarted:s.gmailPoll.lastStarted,leaseUntil:0};});}
}
