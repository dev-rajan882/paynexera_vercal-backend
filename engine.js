import crypto from 'node:crypto';
export const validOrderId=v=>typeof v==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(v);
export const ORDER_PREFIX='pay_nexera_';
export function decimalSetting(v,defaultValue=true){if(v===undefined)return defaultValue;if(v===true||v==='true')return true;if(v===false||v==='false')return false;throw Error('Invalid decimal amount setting.');}
export const TTL=300_000, COOLDOWN=300_000, MAX_SLOTS=30;
export const id=(p)=>p+'_'+crypto.randomBytes(12).toString('hex').toUpperCase();
export const hash=s=>crypto.createHash('sha256').update(String(s)).digest('hex');
export const iso=t=>new Date(t??Date.now()).toISOString();
export const money=p=>(p/100).toFixed(2);
export function paise(v){let s=String(v??'').trim();if(!/^\d{1,8}(?:\.\d{1,2})?$/.test(s))throw Error('Enter a positive amount in INR (up to two decimal places).');let [a,b='']=s.split('.');let n=Number(a)*100+Number(b.padEnd(2,'0'));if(!Number.isSafeInteger(n)||n<1||n>1000000000)throw Error('Amount out of range.');return n;}
export function req(d,k,max=160){let v=String(d[k]??'').trim();if(!v||v.length>max)throw Error(k+' is required (max '+max+' characters).');return v;}
export function email(d){let v=req(d,'email').toLowerCase();if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v))throw Error('Enter a valid email.');return v;}
export function find(s,k,i){let x=s[k].find(r=>r.id===i);if(!x)throw Object.assign(Error('Record not found.'),{http:404});return x;}
export function log(s,event,detail,t=Date.now(),status='Recorded'){s.events.unshift({id:id('EVT'),event,detail,date:iso(t),status});}
export function blank(mode='sandbox'){return {schema:2,mode,transactions:[],orders:[],links:[],requests:[],refunds:[],settlements:[],customers:[],apps:[],keys:[],webhooks:[],events:[],receipts:[],auth:null,seq:0,integrations:{UPI:true,Card:false,'Net Banking':false,Wallet:false,EMI:false},settings:{name:'Merchant Admin',business:'PayNexera',email:'admin@example.test',timezone:'Asia/Kolkata',notifications:true}};}
export function expire(s,t=Date.now()){
 for(let o of s.orders)if(o.status==='Pending'&&t>=o.expiresAtMs){o.status='Expired';o.expiredAtMs=o.expiresAtMs;log(s,'order.expired',o.id,t);}
 for(const r of s.requests)if(r.status==='Pending'&&r.expiresAtMs&&t>=r.expiresAtMs){r.status='Expired';log(s,'request.expired',r.id,t);}
}
export function allocate(s,base,t=Date.now()){
 expire(s,t);
 for(let slot=1;slot<=MAX_SLOTS;slot++){
  let amount=base+slot;
  if(!s.orders.some(o=>o.payablePaise===amount&&((o.status==='Pending'&&t<o.expiresAtMs)||(o.status==='Review')||t<(o.releasedAtMs??o.verifiedAtMs??o.expiredAtMs??o.expiresAtMs)+COOLDOWN)))return {amount,slot};
 }
 throw Object.assign(Error('All 30 payable-amount slots are busy. Retry after cooldown.'),{http:409});
}
export function createApp(s,d,t=Date.now()){
 let name=req(d,'name'),webhookUrl=String(d.webhookUrl??'').trim();
 validateWebhook(webhookUrl);
 let a={id:id('APP'),name,webhookUrl,active:true,date:iso(t),createdAt:iso(t)};
 setAppAmount(a,d.decimalAdjustment);let secret=rotateApp(a);s.apps.unshift(a);log(s,'application.created',a.id,t);return {app:publicApp(a,s),...secret};
}
export function validateWebhook(v){if(!v)return;let parsed;try{parsed=new URL(v);}catch{throw Error('Enter a valid HTTPS webhook URL.');}if(parsed.protocol!=='https:'||parsed.username||parsed.password||parsed.hash||parsed.port&&parsed.port!=='443')throw Error('Webhook must use HTTPS on port 443 without credentials or fragment.');}
export function rotateApp(a){let apiKey='pay_nexera_'+crypto.randomBytes(24).toString('hex'),webhookSecret='whsec_'+crypto.randomBytes(24).toString('hex');a.apiKeyHash=hash(apiKey);a.apiKeyHint=apiKey.slice(0,15)+'…'+apiKey.slice(-4);a.webhookSecret=webhookSecret;return {apiKey,webhookSecret};}
export function appAmountMode(a){return a?.amountMode==='inherit'?'inherit':a?.decimalAdjustment===false?'false':a?.decimalAdjustment===true?'true':'inherit';}
export function workspaceAmountMode(s){return {decimalAdjustment:s?.settings?.decimalAdjustment!==false,forceAll:s?.settings?.forceAllAmountMode===true};}
export function effectiveDecimal(s,a){const global=workspaceAmountMode(s),selected=appAmountMode(a);return !a||global.forceAll||selected==='inherit'?global.decimalAdjustment:selected==='true';}
function setAppAmount(a,value){if(value==='inherit'||value===undefined){a.amountMode='inherit';delete a.decimalAdjustment;}else{a.decimalAdjustment=decimalSetting(value);a.amountMode=a.decimalAdjustment?'true':'false';}}
export function publicApp(a,s){let {apiKeyHash,webhookSecret,...v}=a;return {...v,amountMode:appAmountMode(a),decimalAdjustment:effectiveDecimal(s,a),amountModeForced:workspaceAmountMode(s).forceAll};}
export const validReceiptEmail=v=>typeof v==='string'&&v.length<=160&&/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(v);
export function publicOrder(o){let {checkoutToken,...v}=o;return v;}
export function createOrder(s,d,app,config,t=Date.now()){
 let base=paise(d.amount), appOrderId=String(d.app_order_id??'').trim(), requestedId=d.order_id??'';
 if(requestedId!==''&&!validOrderId(requestedId))throw Error('Invalid order_id: use ASCII letters, digits, hyphens or underscores; start with a letter.');
 const legacyPrefix='pay_nexora_';
 const bare=requestedId.startsWith(legacyPrefix)?requestedId.slice(legacyPrefix.length):requestedId.startsWith(ORDER_PREFIX)?requestedId.slice(ORDER_PREFIX.length):requestedId;
 const customId=requestedId?ORDER_PREFIX+bare:'';
 const legacyId=bare?legacyPrefix+bare:'';
 if(customId&&!validOrderId(customId))throw Error('Invalid order_id: full branded order ID must be at most 64 characters.');
 if(customId===ORDER_PREFIX)throw Error('Custom order ID needs a suffix.');
 if(requestedId&&!appOrderId)appOrderId=requestedId;
 if(appOrderId.length>160)throw Error('app_order_id too long.');
 if(app&&!app.active)throw Error('Application is disabled.');
 const appId=app?.id??'DASHBOARD';
 const conflict=()=>{throw Object.assign(Error('Order ID already used for another order or amount.'),{http:409});};
 if(app&&appOrderId){let old=s.orders.find(o=>o.appId===appId&&o.appOrderId===appOrderId);if(old){if(old.originalPaise!==base)throw Object.assign(Error('app_order_id already used with different amount.'),{http:409});if(customId&&customId!==old.id&&requestedId!==old.id&&legacyId!==old.id)conflict();return old;}}
 if(customId){
  const existing=s.orders.find(o=>o.id===customId||o.id===requestedId||o.id===legacyId);
  if(existing){if(app&&existing.appId===appId&&existing.originalPaise===base&&existing.appOrderId===(appOrderId||requestedId))return existing;conflict();}
 }
 // Both gateway IDs and app correlation IDs must resolve unambiguously per app.
 if(s.orders.some(o=>o.appId===appId&&((appOrderId&&o.id===appOrderId)||(customId&&o.appOrderId===customId))))conflict();
 if(!s.integrations.UPI)throw Error('UPI is disabled.');
 if(s.mode==='reconciliation'&&(!config.merchantConfigured||!config.googleConfigured||!config.senderConfigured||!s.auth||!s.gmailMeta?.email||s.gmailMeta.lastError==='reauthorize'||(config.receiptEmail&&config.receiptEmail!==s.gmailMeta.email)))throw Object.assign(Error('Complete merchant UPI and Gmail receipt setup before creating payment orders.'),{http:409});
 const decimalAdjustment=effectiveDecimal(s,app);
 let {amount,slot}=decimalAdjustment?allocate(s,base,t):{amount:base,slot:0},orderId=customId||id('pay_nexera'),name=String(d.customer_name??d.customer??d.customer_id??'Guest').trim().slice(0,120)||'Guest',customerEmail=String(d.email??d.customer_email??'').trim().slice(0,160),customerPhone=String(d.customer_phone??d.phone??'').trim().slice(0,40),note='Order '+orderId;
 let upiIntentUrl=null;
 if(s.mode==='reconciliation'&&config.merchantUpi&&config.merchantName){
  let q=new URLSearchParams({pa:config.merchantUpi,pn:config.merchantName,am:money(amount),cu:'INR',tn:note,tr:orderId});upiIntentUrl='upi://pay?'+q.toString();
 }
 let o={id:orderId,orderId,appId:app?.id??'DASHBOARD',appName:app?.name??'Dashboard',appOrderId:appOrderId||orderId,
 customer:name,customerName:name,email:customerEmail,customerPhone,customerId:String(d.customer_id??'').slice(0,160),description:String(d.description??'').slice(0,200),
 amount,originalPaise:base,originalAmount:money(base),payablePaise:amount,payableAmount:money(amount),slotIndex:slot,decimalAdjustment,transactionNote:note,
 upiIntentUrl,payeeName:upiIntentUrl?config.merchantName:null,payeeUpi:upiIntentUrl?config.merchantUpi:null,checkoutToken:crypto.randomBytes(24).toString('hex'),createdAt:iso(t),date:iso(t),createdAtMs:t,expiresAtMs:t+TTL,status:'Pending'};
 if(!app&&d.linkId)o.linkId=d.linkId;if(!app&&d.requestId)o.requestId=d.requestId;
 s.orders.unshift(o);
 if(customerEmail&&!s.customers.some(c=>c.email===customerEmail))s.customers.unshift({id:id('CUS'),name,email:customerEmail,phone:customerPhone,date:iso(t)});
 log(s,'order.created',orderId,t);return o;
}
export function signedEvent(s,o,t=Date.now()){
 let a=s.apps.find(x=>x.id===o.appId),eventId=id('EVT'),payload={event:'payment.success',eventId,orderId:o.id,appOrderId:o.appOrderId,appId:o.appId,appName:o.appName,amount:o.payableAmount,originalAmount:o.originalAmount,decimalAdjustment:o.decimalAdjustment!==false,utr:o.utr,providerReceiptId:o.providerReceiptId||null,verificationSource:o.verificationSource,settlementVerified:o.settlementVerified??null,timestamp:iso(t),mode:s.mode};
 let body=JSON.stringify(payload),stamp=String(Math.floor(t/1000)),signature=a?crypto.createHmac('sha256',a.webhookSecret).update(stamp+'.'+body).digest('hex'):null;
 let ev={id:eventId,event:'payment.success',detail:o.id,date:iso(t),status:a?.webhookUrl?'Queued':'Not configured',appId:o.appId,url:a?.webhookUrl||'',payload,body,timestamp:stamp,signature};
 s.events.unshift(ev);return ev;
}
function verify(s,o,utr,t,source,providerReceiptId=null){
 if(!['Pending','Review'].includes(o.status))throw Error('Order is not eligible for confirmation.');
 if(!providerReceiptId&&!/^[A-Z0-9]{8,35}$/.test(utr))throw Error('Valid transaction reference required.');
 if(utr&&(s.orders.some(x=>x.id!==o.id&&x.utr===utr)||s.transactions.some(x=>x.utr===utr)))throw Error('UTR already used.');
 // Only after known verifier; never accept amount alone as final confirmation in reconciliation mode.
 o.status='Paid';o.utr=utr;o.verifiedAt=iso(t);o.verifiedAtMs=t;o.releasedAtMs=t;o.verificationSource=source;o.providerReceiptId=providerReceiptId;o.settlementVerified=source==='merchant-confirmed bank/PSP record';
 // Queue only at the verified payment transition, never on a client-side success screen.
 if(s.mode==='reconciliation')o.receiptEmailStatus=validReceiptEmail(o.email)?'Queued':'Skipped: no valid email';
 let tx={id:id('TXN'),order:o.id,customer:o.customer,email:o.email,customerId:o.customerId,customerPhone:o.customerPhone,appName:o.appName,amount:o.amount,method:'UPI',status:'Success',date:iso(t),utr,providerReceiptId,appId:o.appId,source};
 s.transactions.unshift(tx);if(o.linkId){let l=s.links.find(x=>x.id===o.linkId);if(l){l.status='Paid';for(let other of s.orders)if(other.id!==o.id&&other.linkId===l.id&&other.status==='Pending'){other.status='Cancelled';other.releasedAtMs=t;}}}
 if(o.requestId){let r=s.requests.find(x=>x.id===o.requestId);if(r){r.status='Paid';r.paidAt=iso(t);r.paidOrderId=o.id;r.paidAmount=o.payableAmount;for(const other of s.orders)if(other.id!==o.id&&other.requestId===r.id&&other.status==='Pending'){other.status='Cancelled';other.releasedAtMs=t;}}}
 log(s,'payment.confirmed',o.id+' · '+source,t);signedEvent(s,o,t);return tx;
}
export const RECEIPT_PARSER_VERSION="paytm-order-v4";
export function inspectReceipt(text){
 // Receipt candidates only. Never manufacture a reference or infer SUCCESS from email.
 if(!/\b(received|credited|payment successful|payment received)\b/i.test(text))return {reason:'not_received'};
 if(/\b(debited|refund(?:ed)?|failed|payment request|collect request|pending)\b/i.test(text))return {reason:'negative_payment_text'};
 const amounts=new Set(),refs=new Set(),fallbackRefs=new Set(),orderIds=new Set();
 for(let m of text.matchAll(/(?:₹|INR\b|Rs\.?\s*)\s*([\d,]+(?:\.\d{1,2})?)(?!\d|\.\d)/gi)){let raw=m[1].replaceAll(',','');try{amounts.add(paise(raw));}catch{}}
 // Prefer bank-specific labels over provider order/transaction identifiers. The latter
 // are only candidates for review when they look like a 12-digit bank reference.
 for(let m of text.matchAll(/(?:\bUTR|\bRRN|\bUPI\s*(?:Ref(?:erence)?|Transaction|Txn)|\bBank\s*Ref(?:erence)?)\s*(?:(?:No\.?|Number|ID)\s*)?[:#-]?\s*([A-Z0-9]{8,35})\b/gi))refs.add(m[1].toUpperCase());
 if(!refs.size)for(let m of text.matchAll(/\b(?:Transaction|Txn)\s*ID\s*[:#-]?\s*(\d{12})\b/gi))fallbackRefs.add(m[1]);
 const candidates=refs.size?refs:fallbackRefs;
 // Paytm for Business receipts can include the gateway's exact order ID but no UTR.
 // An ID is a correlation key, not a bank transaction reference.
 for(const m of text.matchAll(/\bOrder\s*ID\s*[:#-]?\s*([A-Za-z][A-Za-z0-9_-]{0,63})(?=\s|$)/gi))orderIds.add(m[1]);
 if(!amounts.size)return {reason:'amount_missing'};
 if(amounts.size!==1)return {reason:'amount_ambiguous'};
 if(candidates.size>1||orderIds.size>1)return {reason:'reference_ambiguous'};
 if(!candidates.size&&!orderIds.size)return {reason:'order_id_or_utr_missing'};
 if(!candidates.size&&!/\bpayment\s+received\b/i.test(text))return {reason:'not_received'};
 return {receipt:{amount:[...amounts][0],utr:[...candidates][0]||null,...(orderIds.size?{orderId:[...orderIds][0]}:{})}};

}
export function parseReceipt(text){return inspectReceipt(text).receipt||null;}
function requestMayConfirm(s,o){
 const r=s.requests.find(x=>x.id===o.requestId);
 return !!r&&['Pending','Expired'].includes(r.status)&&r.amount===o.originalPaise;
}
export function createPaymentRequest(s,d,t=Date.now()){
 const customer=req(d,'customer',120),recipient=email(d);
 if(!/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(recipient)||recipient.length>160)throw Error('Enter one valid customer email address.');
 const expiry=d.expiresAt?Date.parse(d.expiresAt):t+86400000;
 if(!Number.isFinite(expiry)||expiry<=t||expiry>t+90*86400000)throw Error('Payment request expiry must be in the future and within 90 days.');
 const comment=String(d.comment??d.description??'').trim();
 if(comment.length>500)throw Error('Comment must be at most 500 characters.');
 const r={id:id('REQ'),customer,email:recipient,amount:paise(d.amount),description:comment,comment,status:'Pending',date:iso(t),expiresAt:iso(expiry),expiresAtMs:expiry,requestToken:crypto.randomBytes(32).toString('hex'),emailStatus:'Not sent',emailAttempts:0};
 s.requests.unshift(r);log(s,'request.created',r.id,t);return r;
}
export function requestCheckoutOrder(s,r,c,t=Date.now()){
 expire(s,t);
 if(r.status!=='Pending'||(r.expiresAtMs&&r.expiresAtMs<=t))throw Object.assign(Error('Payment request is no longer payable.'),{http:409});
 const active=s.orders.find(o=>o.requestId===r.id&&['Pending','Review'].includes(o.status));
 if(active)return active;
 const o=createOrder(s,{amount:money(r.amount),customer_name:r.customer,email:r.email,description:r.comment??r.description,requestId:r.id},null,c,t);
 if(r.expiresAtMs)o.expiresAtMs=Math.min(o.expiresAtMs,r.expiresAtMs);
 return o;
}
export function reconcile(s,receipt,t=Date.now(),source='gmail'){
 if(!receipt||typeof receipt.messageId!=='string'||receipt.messageId.length>180||!receipt.messageId||!Number.isSafeInteger(receipt.timestamp)||!Number.isSafeInteger(receipt.amount)||receipt.amount<=0)return {status:'Ignored'};
 const hasUtr=typeof receipt.utr==='string'&&/^[A-Z0-9]{8,35}$/.test(receipt.utr),hasOrder=validOrderId(receipt.orderId);
 if((receipt.utr&&!hasUtr)||(receipt.orderId&&!hasOrder)||(!hasUtr&&!(hasOrder&&source==='gmail'&&s.mode==='reconciliation')))return {status:'Ignored'};
 if(receipt.timestamp>t+10000)return {status:'Ignored'};
 if(s.receipts.some(x=>x.messageId===receipt.messageId||(hasUtr&&x.utr===receipt.utr)||(hasOrder&&x.orderId===receipt.orderId))||(hasUtr&&s.orders.some(x=>x.utr===receipt.utr)))return {status:'Duplicate'};
 expire(s,t);
 // Exact-amount orders cannot be assigned by amount/UTR alone. A receipt without
 // the order ID is ambiguous if an exact-amount order shares its receipt window.
 if(!hasOrder&&s.orders.some(o=>o.decimalAdjustment===false&&o.payablePaise===receipt.amount&&receipt.timestamp>=o.createdAtMs&&receipt.timestamp<o.expiresAtMs))return {status:'Ambiguous'};
 const matches=s.orders.filter(o=>(!hasOrder||o.id===receipt.orderId)&&o.payablePaise===receipt.amount&&['Pending','Expired'].includes(o.status)&&receipt.timestamp>=o.createdAtMs&&receipt.timestamp<o.expiresAtMs&&(!o.utr));
 if(matches.length!==1)return {status:matches.length?'Ambiguous':'Unmatched'};
 let o=matches[0];
 // A verified receipt can arrive in sync after expiry, but its actual timestamp must be within the original order window.
 if(o.linkId&&s.links.find(x=>x.id===o.linkId)?.status!=='Active')return {status:'Unmatched'};
 if(o.requestId&&!requestMayConfirm(s,o))return {status:'Unmatched'};
 let entry={id:id('REC'),messageId:receipt.messageId,utr:receipt.utr||null,amount:receipt.amount,date:iso(receipt.timestamp),orderId:o.id,status:'Review',source,matchMethod:hasOrder?(hasUtr?'order-id-and-utr':'order-id-only'):'amount-and-utr'};
 s.receipts.unshift(entry);o.status='Review';o.receiptId=entry.id;o.utr=receipt.utr||null;log(s,'payment.receipt_matched',o.id,t,'Review');
 if(source==='sandbox'&&s.mode==='sandbox'){let tx=verify(s,o,receipt.utr,t,'sandbox receipt');entry.status='Confirmed';return {status:'Success',order:publicOrder(o),transaction:tx};}
 return {status:'Review',order:publicOrder(o)};
}
// Internal scanner only: authenticated provider receipt, never an admin/API field.
export function confirmAuthenticatedPaytm(s,r,t=Date.now()){
 if(s.mode!=='reconciliation'||!r.orderId||!validOrderId(r.orderId)||!(/^[a-f0-9]{64}$/).test(r.providerReceiptId||''))return false;
 const o=s.orders.find(x=>x.id===r.orderId);
 if(!o||o.status!=='Review'||o.payablePaise!==r.amount||r.timestamp<o.createdAtMs||r.timestamp>=o.expiresAtMs)return false;
 const entry=s.receipts.find(x=>x.id===o.receiptId);
 if(!entry||entry.status!=='Review'||entry.messageId!==r.messageId||entry.amount!==r.amount||entry.orderId!==o.id)return false;
 if(s.orders.some(x=>x.id!==o.id&&x.providerReceiptId===r.providerReceiptId)||s.transactions.some(x=>x.providerReceiptId===r.providerReceiptId))return false;
 if(o.linkId&&s.links.find(x=>x.id===o.linkId)?.status!=='Active')return false;
 if(o.requestId&&!requestMayConfirm(s,o))return false;
 verify(s,o,r.utr||null,t,'paytm-dkim-receipt',r.providerReceiptId);
 entry.status='Confirmed';entry.providerReceiptId=r.providerReceiptId;return true;
}
export function confirmReceipt(s,d,t=Date.now()){
 if(s.mode!=='reconciliation')throw Error('Manual bank review is available in reconciliation mode.');
 let r=find(s,'receipts',d.id);if(r.status!=='Review')throw Error('Receipt already reviewed.');
 if(d.confirmed!=='yes')throw Error('Confirm the reference against your independent bank/PSP records.');
 const bankUtr=req(d,'utr').toUpperCase();
 if((r.utr&&bankUtr!==r.utr)||paise(d.amount)!==r.amount)throw Error('Bank reference and amount must match.');
 if(s.receipts.some(x=>x.id!==r.id&&x.utr===bankUtr))throw Error('UTR already used.');
 let o=find(s,'orders',r.orderId);if(o.status!=='Review')throw Error('Order is not under review.');
 if(o.linkId&&s.links.find(x=>x.id===o.linkId)?.status!=='Active')throw Error('Linked payment is no longer active; reconcile externally.');
 if(o.requestId&&!requestMayConfirm(s,o))throw Error('Request is no longer pending; reconcile externally.');
 let tx=verify(s,o,bankUtr,t,'merchant-confirmed bank/PSP record');r.utr=bankUtr;r.status='Confirmed';return tx;
}
export function issueSandboxReceipt(s,o,t=Date.now()){
 if(s.mode!=='sandbox')throw Error('Simulation disabled in reconciliation mode.');
 if(o.status!=='Pending'||t>=o.expiresAtMs)throw Error('Order has expired or already processed.');
 return reconcile(s,{messageId:id('SIM'),amount:o.payablePaise,orderId:o.id,utr:crypto.randomBytes(10).toString('hex').toUpperCase(),timestamp:t},t,'sandbox');
}
export function available(s){return Math.max(0,s.transactions.filter(t=>t.status==='Success').reduce((n,x)=>n+x.amount,0)-s.refunds.filter(r=>['Refunded','Processing'].includes(r.status)).reduce((n,x)=>n+x.amount,0)-s.settlements.reduce((n,x)=>n+x.amount,0));}
export function publicState(s,config){
 const {auth,authSessions,loginAttempts,gmailAttempts,gmailMeta,gmailPoll,tenants,apps,orders,events,requests,...rest}=s;
 // Admin dashboard can see event metadata, not signatures or signed raw payloads.
 return {...rest,requests:requests.map(({requestToken,emailAttemptId,...r})=>r),apps:apps.map(a=>publicApp(a,s)),amountPolicy:workspaceAmountMode(s),orders:orders.map(publicOrder),keys:apps.map(a=>({id:a.id,name:a.name,prefix:a.apiKeyHint,status:a.active?'Active':'Revoked',date:a.date})),events:events.map(({body,signature,...x})=>x),gmail:{connected:!!auth&&!!gmailMeta?.email,configured:config.googleConfigured??false,needsReconnect:!!auth&&(!gmailMeta?.email||gmailMeta.lastError==='reauthorize'||!!(config.receiptEmail&&config.receiptEmail!==gmailMeta.email)),email:gmailMeta?.email||null,connectedAt:gmailMeta?.connectedAt||null,lastSync:gmailMeta?.lastSync||null,lastError:gmailMeta?.lastError||null,scanned:gmailMeta?.scanned||0,matched:gmailMeta?.matched||0,confirmed:gmailMeta?.confirmed||0,duplicates:gmailMeta?.duplicates||0,unmatched:gmailMeta?.unmatched||0,unparsed:gmailMeta?.unparsed||0,parserVersion:RECEIPT_PARSER_VERSION,rejectionReasons:gmailMeta?.rejectionReasons||{},ambiguous:gmailMeta?.ambiguous||0,truncated:!!gmailMeta?.truncated,sender:config.senderConfigured?config.sender:null,expectedEmail:config.receiptEmail||null,autoSyncSeconds:config.autoSyncSeconds||0,pollingEnabled:config.mode==='reconciliation',orderPollMinimumMs:4000,dashboardPollMinimumMs:8000,autoConfirm:!!config.paytmAutoConfirm},merchantConfigured:!!config.merchantConfigured};
}
export function apply(s,a,d,c,t=Date.now()){
 expire(s,t);
 switch(a){
 case 'create_app':case 'create_key':return createApp(s,d,t);
 case 'rotate_app':{let app=find(s,'apps',d.id);let secret=rotateApp(app);log(s,'application.rotated',app.id,t);return {app:publicApp(app,s),...secret};}
 case 'toggle_app':{let app=find(s,'apps',d.id);app.active=!app.active;return publicApp(app,s);}
 case 'revoke_key':{let app=find(s,'apps',d.id);app.active=false;return publicApp(app,s);}
 case 'update_app_amount_mode':{let app=find(s,'apps',d.id);if(d.decimalAdjustment===undefined)throw Error('Amount mode required.');setAppAmount(app,d.decimalAdjustment);log(s,'application.amount_mode',app.id+' · '+appAmountMode(app),t);return publicApp(app,s);}
 case 'update_app_webhook':{let app=find(s,'apps',d.id),url=String(d.webhookUrl??'').trim();validateWebhook(url);app.webhookUrl=url;return publicApp(app,s);}
 case 'create_order':return publicOrder(createOrder(s,{...d,requestId:undefined,linkId:undefined},null,c,t));
 case 'simulate_payment':{if(s.mode!=='sandbox')throw Error('Simulation disabled.');let o=createOrder(s,{...d,requestId:undefined,linkId:undefined},null,c,t);return issueSandboxReceipt(s,o,t);}
 case 'pay_order':return issueSandboxReceipt(s,find(s,'orders',d.id),t);
 case 'cancel_order':{let o=find(s,'orders',d.id);if(o.status!=='Pending')throw Error('Only pending orders can be cancelled.');o.status='Cancelled';o.releasedAtMs=t;return publicOrder(o);}
 case 'create_link':{let o={id:id('PLINK'),title:req(d,'title'),amount:paise(d.amount),status:'Active',date:iso(t)};s.links.unshift(o);return o;}
 case 'expire_link':{let o=find(s,'links',d.id);if(o.status!=='Active')throw Error('Link is not active.');if(s.orders.some(x=>x.linkId===o.id&&x.status==='Review'))throw Error('Resolve matched payment review before expiring link.');o.status='Expired';for(let x of s.orders)if(x.linkId===o.id&&x.status==='Pending'){x.status='Cancelled';x.releasedAtMs=t;}return o;}
 case 'create_request':return createPaymentRequest(s,d,t);
 case 'create_request_order':case 'pay_request':{let r=find(s,'requests',d.id);if(a==='pay_request'&&s.mode!=='sandbox')throw Error('Simulation disabled.');let o=requestCheckoutOrder(s,r,c,t);return a==='pay_request'?issueSandboxReceipt(s,o,t):publicOrder(o);}
 case 'cancel_request':{let r=find(s,'requests',d.id);if(r.status!=='Pending')throw Error('Not pending.');if(s.orders.some(o=>o.requestId===r.id&&o.status==='Review'))throw Error('Resolve payment review first.');r.status='Cancelled';for(let o of s.orders)if(o.requestId===r.id&&o.status==='Pending'){o.status='Cancelled';o.releasedAtMs=t;}return r;}
 case 'create_customer':{let mail=email(d);if(s.customers.some(x=>x.email===mail))throw Error('Customer already exists.');let x={id:id('CUS'),name:req(d,'name'),email:mail,phone:String(d.phone??'').slice(0,32),date:iso(t)};s.customers.unshift(x);return x;}
 case 'create_refund':case 'resolve_refund':throw Object.assign(Error('Refund feature is disabled.'),{http:403});
 case 'create_settlement':{if(s.mode!=='sandbox')throw Error('Provider settlements are not implemented.');let amount=paise(d.amount);if(amount>available(s))throw Error('Insufficient sandbox balance.');let x={id:id('SET'),amount,bank:'Sandbox ledger',date:iso(t),status:'Pending'};s.settlements.unshift(x);return x;}
 case 'settle':{if(s.mode!=='sandbox')throw Error('Provider settlements are not implemented.');let x=find(s,'settlements',d.id);if(x.status!=='Pending')throw Error('Settlement not pending.');x.status='Settled';return x;}
 case 'toggle_integration':{if(d.method!=='UPI')throw Error('PayNexera only implements UPI.');s.integrations.UPI=!s.integrations.UPI;return {method:'UPI',enabled:s.integrations.UPI};}
 case 'create_webhook':{let url=req(d,'url',500);validateWebhook(url);let x={id:id('WH'),url,event:req(d,'event'),status:'Active',date:iso(t)};s.webhooks.unshift(x);return x;}
 case 'toggle_webhook':{let x=find(s,'webhooks',d.id);x.status=x.status==='Active'?'Disabled':'Active';return x;}
 case 'test_webhook':{let x=find(s,'webhooks',d.id);if(x.status!=='Active')throw Error('Webhook disabled.');log(s,'webhook.test',x.url,t,'Simulated');return {status:'Simulated'};}
 case 'confirm_receipt':return confirmReceipt(s,d,t);
 case 'reject_receipt':{let r=find(s,'receipts',d.id);if(r.status!=='Review')throw Error('Already reviewed.');let o=find(s,'orders',r.orderId);o.status='Expired';o.expiredAtMs=t;o.releasedAtMs=t;r.status='Rejected';log(s,'payment.receipt_rejected',r.utr,t);return {status:'Rejected'};}
 case 'save_amount_policy':{if(d.decimalAdjustment===undefined||d.forceAll===undefined)throw Error('Amount policy required.');const enabled=decimalSetting(d.decimalAdjustment),force=decimalSetting(d.forceAll);s.settings={...s.settings,decimalAdjustment:enabled,forceAllAmountMode:force};log(s,'settings.amount_policy', (enabled?'Adjusted':'Exact')+' · '+(force?'Force all':'Respect app overrides'),t);return workspaceAmountMode(s);}
 case 'save_settings':{if(!['Asia/Kolkata','UTC','America/New_York','Europe/London'].includes(d.timezone))throw Error('Invalid timezone.');s.settings={...s.settings,name:req(d,'name'),business:req(d,'business'),email:email(d),timezone:d.timezone,notifications:d.notifications===true};return s.settings;}
 default:throw Error('Unknown action.');
 }
}
