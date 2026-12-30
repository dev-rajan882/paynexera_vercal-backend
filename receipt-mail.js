import {readFileSync} from 'node:fs';
const receiptBanner=readFileSync(new URL('./static/email-banner.png',import.meta.url));
import {iso,log,money,validReceiptEmail} from './engine.js';
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const inr=p=>'INR '+money(p);
const date=t=>new Date(t).toLocaleString('en-IN',{timeZone:'Asia/Kolkata',dateStyle:'medium',timeStyle:'medium'})+' IST';
export function receiptContent(o,merchant){
 const application=o.appName&&o.appName!=='Dashboard'?o.appName:merchant;
 const amount=inr(o.payablePaise), original=inr(o.originalPaise);
 const settlement=o.settlementVerified===true?'Merchant confirmed against bank/PSP records.':'Recorded by PayNexera from an authenticated payment receipt. Independent bank settlement is not verified.';
 const details=[['Gateway status','Success'],['Merchant',merchant],['Application',o.appName],['Customer',o.customerName||o.customer],['Customer email',o.email],['Payment method','UPI'],['Order ID',o.id],['Application order ID',o.appOrderId],...(o.receiptTransactionId?[['Transaction ID',o.receiptTransactionId]]:[]),['Original amount',original],['Amount paid',amount],['Confirmed at',date(o.verifiedAtMs)],...(o.utr?[['UTR / bank reference',o.utr]]:[]),...(o.requestId?[['Payment request ID',o.requestId]]:[]),...(o.description?[['Description',o.description]]:[])].filter(([,v])=>v!=null&&v!=='');
 if(o.payablePaise!==o.originalPaise)details.splice(details.findIndex(([k])=>k==='Confirmed at'),0,['Amount adjustment',inr(o.payablePaise-o.originalPaise)]);
 const text=['PayNexera | Payment confirmation','Hello '+(o.customerName||o.customer||'Customer')+',','Your payment to '+application+' has been recorded as successful.',...details.map(([k,v])=>k+': '+v),settlement,'Keep this email for your records. Contact the merchant with your order ID for payment questions.'].join('\n');
 const rows=details.map(([k,v])=>`<tr><td style="padding:11px 4px;border-bottom:1px solid #ece8f2;color:#635a74;font-size:13px;vertical-align:top;width:38%">${esc(k)}</td><td style="padding:11px 4px;border-bottom:1px solid #ece8f2;color:#211934;font-size:14px;font-weight:bold;overflow-wrap:anywhere;word-break:break-word">${esc(v)}</td></tr>`).join('');
 const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="margin:0;background:#f1edf8;font-family:Arial,Helvetica,sans-serif;color:#211934"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#fff;border:1px solid #e2d9ee;border-radius:16px;overflow:hidden"><tr><td style="padding:0;background:#241540"><img src="cid:paynexera-banner" width="560" alt="PayNexera — Payment Gateway" style="display:block;width:100%;max-width:560px;height:auto;border:0;"></td></tr><tr><td style="padding:24px"><div style="text-align:center;background:#eaf8ef;border-radius:12px;padding:23px 10px;color:#176a42"><div style="font-size:32px">✓</div><strong>Payment successful</strong><div style="font-size:32px;font-weight:bold;margin:12px 0">₹${esc(money(o.payablePaise))}</div><div style="font-size:12px">Recorded by PayNexera</div></div><h2 style="font-size:20px">Hello ${esc(o.customerName||o.customer||'Customer')},</h2><p style="font-size:14px;line-height:1.6">Your payment to <strong>${esc(application)}</strong> has been recorded as successful. Here are your payment details.</p><table role="presentation" width="100%" cellpadding="0" cellspacing="0">${rows}</table><p style="font-size:12px;line-height:1.6;background:#f4f1f8;padding:14px;border-radius:8px">${esc(settlement)}</p><p style="font-size:13px;line-height:1.6;color:#625973">Keep this email for your records. Contact the merchant with your order ID for payment questions.</p></td></tr><tr><td align="center" style="padding:20px;background:#f8f5fc;color:#756987;font-size:12px">PayNexera · Payment confirmation</td></tr></table></td></tr></table></body></html>`;
 return {to:o.email,subject:'PayNexera | Payment successful · '+amount,text,html,receipt:true,attachments:[{filename:"paynexera-banner.png",content:receiptBanner,contentType:"image/png",cid:"paynexera-banner",contentDisposition:"inline"}]};
}
// A transaction claims at most one queued receipt. Never automatically resend
// after a provider attempt: a timeout may mean the message was accepted.
export async function flushReceiptMail(store,config,send,now=Date.now()){
 if(!config.ready)return null;
 const claimed=await store.transact(s=>{
  if(s.mode!=='reconciliation')return null;
  const o=s.orders.filter(o=>o.status==='Paid'&&o.receiptEmailStatus==='Queued').at(-1);
  if(!o)return null;
  if(!validReceiptEmail(o.email)){o.receiptEmailStatus='Skipped: no valid email';return null;}
  // Keep a rate limit per workspace and avoid replaying stale confirmations.
  if(now-o.verifiedAtMs>86400000){o.receiptEmailStatus='Skipped: expired queue';return null;}
  if(s.orders.filter(x=>x.receiptEmailAttemptAtMs>now-3600000).length>=60)return null;
  o.receiptEmailStatus='Sending';o.receiptEmailAttemptAtMs=now;
  return {o:{...structuredClone(o),receiptTransactionId:s.transactions.find(tx=>tx.order===o.id)?.id},merchant:o.payeeName||s.merchantProfile?.name||s.settings.business||'Merchant'};
 });
 if(!claimed)return null;
 let status='Delivery uncertain',messageId=null;
 try{
  const result=await send({...receiptContent(claimed.o,claimed.merchant),from:{name:'PayNexera',address:config.user}});
  if(result?.accepted?.length){status='Sent';messageId=String(result.messageId||'').slice(0,250);}
 }catch{/* Do not store raw provider errors or retry an uncertain send. */}
 return store.transact(s=>{
  const o=s.orders.find(x=>x.id===claimed.o.id);
  if(o?.receiptEmailStatus==='Sending'){
   o.receiptEmailStatus=status;
   if(status==='Sent'){o.receiptEmailSentAt=iso(Date.now());o.receiptEmailMessageId=messageId;}
   log(s,'payment.receipt_email',o.id,Date.now(),status);
  }
  return status;
 });
}
