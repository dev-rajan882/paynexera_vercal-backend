import crypto from 'node:crypto';
import {readFileSync} from 'node:fs';
const banner=readFileSync(new URL('./static/email-banner.png',import.meta.url));
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
import {find,log,iso,money,expire} from './engine.js';

export const requestUrl=(base,r)=>base+'/checkout?request='+encodeURIComponent(r.id)+'&token='+encodeURIComponent(r.requestToken);
export function mailSettings(env,base){
 const user=String(env.SMTP_USER||'').trim(),password=String(env.SMTP_APP_PASSWORD||'').replace(/\s/g,'');
 let reachable=false;try{const u=new URL(base),local=['localhost','127.0.0.1','[::1]'].includes(u.hostname);reachable=(u.protocol==='https:'&&!local)||((u.protocol==='http:'||u.protocol==='https:')&&local&&env.SMTP_ALLOW_LOCAL_LINKS==='true');}catch{}
 const provider=String(env.MAIL_PROVIDER||'smtp').trim().toLowerCase();
 if(provider==='brevo'){
  const apiKey=String(env.BREVO_API_KEY||'').trim(),sender=String(env.BREVO_SENDER_EMAIL||'').trim();
  const senderName=String(env.BREVO_SENDER_NAME||'PayNexera').replace(/[\r\n]/g,' ').trim().slice(0,100)||'PayNexera';
  const credentials=!!(apiKey.startsWith('xkeysib-')&&apiKey.length>30&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(sender));
  let publicHttps=false,logoUrl='';try{const u=new URL(base);publicHttps=u.protocol==='https:'&&!['localhost','127.0.0.1','[::1]'].includes(u.hostname);if(publicHttps)logoUrl=new URL('/brand-mark.png',u).href;}catch{}
  return {provider,user:sender,apiKey,senderName,logoUrl,ready:credentials&&publicHttps,reachable:publicHttps,reason:!credentials?'credentials':!publicHttps?'local-link':null};
 }
 const credentials=!!(provider==='smtp'&&/^[^\s@]+@gmail\.com$/i.test(user)&&password.length===16);
 return {provider,user,password,ready:credentials&&reachable,reachable,reason:!credentials?'credentials':!reachable?'local-link':null};
}
export function emailContent(r,merchant,base,mode){
 const amount='INR '+money(r.amount),expiry=new Date(r.expiresAtMs).toLocaleString('en-IN',{timeZone:'Asia/Kolkata',dateStyle:'medium',timeStyle:'short'});
 const link=requestUrl(base,r),brand=String(merchant||'Merchant').replace(/[\r\n]/g,' ').slice(0,100);
 const safeBrand=brand==='PayNexora'?'PayNexera':brand,comment=r.comment||r.description||'—',isTest=mode==='sandbox';
 const text=[isTest?'SANDBOX TEST — no real funds.':'Payment request from '+safeBrand,'Hello '+r.customer+',','Amount requested: '+amount,'Customer email: '+r.email,'Request ID: '+r.id,'Expires: '+expiry+' IST','Comment: '+comment,'Open payment request: '+link,'The checkout displays the final payable amount. Only pay if you recognize this merchant and request.','PayNexera'].join('\n\n');
 const detail=(label,value)=>'<tr><td style="padding:10px 0;border-bottom:1px solid #ece8f2;color:#6c647b;font-size:13px;vertical-align:top;width:34%">'+esc(label)+'</td><td style="padding:10px 0 10px 12px;border-bottom:1px solid #ece8f2;color:#262039;font-size:14px;font-weight:600;word-break:break-word;overflow-wrap:anywhere;vertical-align:top">'+esc(value)+'</td></tr>';
 const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PayNexera payment request</title></head><body style="margin:0;padding:0;background:#f1edf8;font-family:Arial,Helvetica,sans-serif;color:#211934"><div style="display:none;max-height:0;overflow:hidden;opacity:0">Payment request from ${esc(safeBrand)} · ${esc(amount)}</div><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1edf8"><tr><td align="center" style="padding:24px 12px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border:1px solid #e2d9ee;border-radius:18px;overflow:hidden"><tr><td style="padding:0;background:#241540"><img src="cid:paynexera-banner" width="560" alt="PayNexera — Payment Gateway" style="display:block;width:100%;max-width:560px;height:auto;border:0;"></td></tr><tr><td style="padding:26px 25px 8px"><div style="font-size:13px;color:#6942ac;font-weight:bold;letter-spacing:.4px">PAYNEXERA · PAYMENT REQUEST</div><h1 style="font-size:25px;line-height:1.3;margin:12px 0 8px;color:#211934">Hello ${esc(r.customer)},</h1><p style="font-size:15px;line-height:1.6;color:#625973;margin:0 0 19px"><strong style="color:#211934">${esc(safeBrand)}</strong> has requested a payment from you.</p>${isTest?'<p style="padding:12px;background:#fff1d0;color:#704300;font-size:13px;font-weight:bold;border-radius:8px">SANDBOX TEST — Do not send real money.</p>':''}<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="background:#f7f2ff;border:1px solid #e3d7fa;border-radius:13px"><tr><td align="center" style="padding:22px 10px"><div style="font-size:13px;color:#6744a5;font-weight:bold">REQUESTED AMOUNT</div><div style="font-size:36px;font-weight:800;color:#211934;line-height:1.2;margin:8px 0 4px">₹${esc(money(r.amount))}</div><div style="font-size:12px;color:#756987">INR · Awaiting payment</div></td></tr></table><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:18px 0 22px">${detail('Merchant',safeBrand)}${detail('Customer',r.customer)}${detail('Email',r.email)}${detail('Request ID',r.id)}${detail('Expires',expiry+' IST')}${detail('Comment',comment)}</table><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" bgcolor="#7739db" style="border-radius:10px"><a href="${esc(link)}" style="display:block;padding:16px 18px;color:white;font-size:16px;font-weight:bold;text-decoration:none" target="_blank" rel="noopener noreferrer">Pay now with UPI →</a></td></tr></table><p style="font-size:12px;color:#746a83;text-align:center;line-height:1.5;margin:13px 0 22px">Your checkout shows the final payable amount.<br>Only pay if you recognize the merchant and this request.</p><div style="background:#f4f1f8;border-radius:9px;padding:12px;color:#655a76;font-size:12px;line-height:1.55">If the button does not work, copy this link:<br><a href="${esc(link)}" style="color:#6942ac;word-break:break-all;overflow-wrap:anywhere">${esc(link)}</a></div></td></tr><tr><td align="center" style="padding:23px 20px;font-size:12px;line-height:1.6;color:#867d95">Sent via <strong style="color:#6942ac">PayNexera</strong> · Payment Gateway<br>This request is not a payment confirmation.</td></tr></table></td></tr></table></body></html>`;
 return {to:r.email,subject:(isTest?'[TEST] ':'')+'PayNexera | Payment request · '+amount,text,html,attachments:[{filename:'paynexera-banner.png',content:banner,contentType:'image/png',cid:'paynexera-banner',contentDisposition:'inline'}]};
}
let recent=[];
export async function deliverRequest(store,id,config,base,mode,send,now=Date.now()){
 const claimed=await store.transact(s=>{
  expire(s,now);const r=find(s,'requests',id);
  if(r.status!=='Pending'||!r.requestToken||!r.expiresAtMs)return {emailStatus:'Unavailable'};
  if(!config.ready){r.emailStatus='Not configured';return {emailStatus:r.emailStatus};}
  if(r.emailStatus==='Sent')return {emailStatus:'Sent'};
  if(r.emailStatus==='Sending'&&now-(r.emailAttemptAtMs||0)<120000)return {emailStatus:'Sending'};
  const attempts=s.events.filter(e=>e.event==='request.email_attempt'&&Date.parse(e.date)>now-3600000).length;
  if(attempts>=10||r.emailAttemptAtMs&&now-r.emailAttemptAtMs<60000){r.emailStatus='Rate limited';return {emailStatus:r.emailStatus};}
  r.emailStatus='Sending';r.emailAttempts=(r.emailAttempts||0)+1;r.emailAttemptAtMs=now;r.emailAttemptId=crypto.randomBytes(12).toString('hex');log(s,'request.email_attempt',r.id,now);
  return {r:structuredClone(r),merchant:s.merchantProfile?.name||s.settings.business};
 });
 if(!claimed.r)return claimed;
 let status='Failed',messageId=null;
 try{
  recent=recent.filter(t=>now-t<3600000);if(recent.length>=60)status='Rate limited';
  else{recent.push(now);const content=emailContent(claimed.r,claimed.merchant,base,mode);
   const result=await send({...content,from:{name:'PayNexera',address:config.user}});if(result?.accepted?.length){status='Sent';messageId=String(result.messageId||'').slice(0,250);}
  }
 }catch{/* Never store SMTP credentials, message body, or raw provider errors. */}
 return store.transact(s=>{const r=find(s,'requests',id);if(r.emailAttemptId===claimed.r.emailAttemptId){r.emailStatus=status;if(status==='Sent'){r.emailSentAt=iso(Date.now());r.emailMessageId=messageId;}log(s,'request.email_'+status.toLowerCase().replaceAll(' ','_'),id,Date.now(),status);}return {emailStatus:r.emailStatus};});
}
// Preserve the existing sender interface so the dashboard and payment API remain unchanged.
export function smtpSender(config,fetcher=globalThis.fetch){
 if(config.provider==='brevo')return async message=>{
  if(!config.ready)throw Error('Brevo not configured.');
  const html=message.html.replace('<img src="cid:paynexera-banner" width="560" alt="PayNexera — Payment Gateway" style="display:block;width:100%;max-width:560px;height:auto;border:0;">',
   '<div style="padding:24px;text-align:center"><img src="'+esc(config.logoUrl)+'" width="74" height="74" alt="PayNexera" style="display:block;margin:0 auto 12px;border:0;border-radius:14px"><div style="color:#ffffff;font-size:24px;font-weight:bold">PayNexera</div><div style="color:#d9c5ff;font-size:12px;letter-spacing:1px;margin-top:6px">PAYMENT GATEWAY</div></div>');
  const response=await fetcher('https://api.brevo.com/v3/smtp/email',{
   method:'POST',redirect:'error',signal:AbortSignal.timeout(12000),
   headers:{'api-key':config.apiKey,'content-type':'application/json',accept:'application/json'},
   body:JSON.stringify({sender:{email:config.user,name:config.senderName},to:[{email:message.to}],subject:message.subject,htmlContent:html,textContent:message.text,tags:[message.receipt===true?'paynexera-payment-receipt':'paynexera-payment-request']})
  });
  if(response.status!==201){console.warn('Brevo email request rejected (HTTP '+Number(response.status)+').');throw Error('Brevo email request rejected.');}
  const result=await response.json();
  if(typeof result.messageId!=='string'||!result.messageId.trim())throw Error('Brevo did not return a message ID.');
  return {accepted:[message.to],messageId:result.messageId};
 };
 return async message=>{
  const {default:nodemailer}=await import('nodemailer');
  const transport=nodemailer.createTransport({host:'smtp.gmail.com',port:465,secure:true,auth:{user:config.user,pass:config.password},connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000,disableFileAccess:true,disableUrlAccess:true});
  try{return await transport.sendMail(message);}finally{transport.close();}
 };
}
