export function safeWebhook(value) {
  let u;
  try {u=new URL(value.trim());} catch {throw Error('Enter a complete HTTPS Tines webhook URL.');}
  if(u.protocol!=='https:'||u.username||u.password||u.port||u.search||u.hash||!(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.tines\.com$/i.test(u.hostname))||!(/^\/webhook\/[A-Za-z0-9_-]{1,120}\/[A-Za-z0-9_-]{1,120}\/?$/.test(u.pathname)))throw Error('Use an HTTPS webhook from your own *.tines.com tenant.');
  return u.href;
}
export function validIP(s){
  if(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s))return s.split('.').every(x=>String(Number(x))===x&&Number(x)<=255);
  if(!/^[a-f0-9:.]+$/i.test(s)||!s.includes(':'))return false;
  try {return new URL('http://['+s+']/').hostname.startsWith('[');}catch{return false;}
}
export function makeAlert({ip,username,type,severity,live},id,ts){
  if(!validIP(ip))throw Error('Enter a valid IPv4 or IPv6 address.');
  if(!username||username.length>80)throw Error('Enter a username of 1–80 characters.');
  if(!['failed-sign-in','unusual-vpn','new-source'].includes(type)||!['low','medium','high'].includes(severity))throw Error('Choose a supported alert type and severity.');
  return {source:'siem-alert-relay',simulation:true,alert_id:id,observed_at:ts,alert_type:type,severity,ip,username,live_lookup:Boolean(live)};
}
export async function deliver(url,payload,fetcher=fetch){
  const checked=safeWebhook(url);
  return await fetcher(checked,{method:'POST',mode:'cors',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),signal:AbortSignal.timeout(12000)});
}
export async function deliverForm(url,payload,fetcher=fetch){
  const checked=safeWebhook(url);
  const body=new URLSearchParams();
  for(const [key,value] of Object.entries(payload)){
    if(key!=='live_lookup')body.set(key,String(value));
  }
  return await fetcher(checked,{method:'POST',mode:'cors',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',cache:'no-store',body,signal:AbortSignal.timeout(12000)});
}
if(typeof document!=='undefined'){
  const el=id=>document.getElementById(id), form=el('form'), send=el('send'), result=el('result');
  let busy=false, id=crypto.randomUUID(), ts=new Date().toISOString();
  const payload=()=>makeAlert({ip:el('ip').value.trim(),username:el('user').value.trim(),type:el('kind').value,severity:el('severity').value,live:el('live').checked},id,ts);
  const say=(text,state='')=>{result.textContent=text;result.dataset.state=state;};
  function preview(){try{el('payload').textContent=JSON.stringify(payload(),null,2)}catch(e){el('payload').textContent=e.message}}
  form.addEventListener('input',e=>{if(e.target!==el('hook'))preview()});
  el('reveal').onclick=()=>{const show=el('hook').type==='password';el('hook').type=show?'text':'password';el('reveal').textContent=show?'Hide':'Show';el('reveal').setAttribute('aria-pressed',String(show))};
  el('reset').onclick=()=>{if(busy)return;form.reset();el('hook').type='password';el('reveal').textContent='Show';el('reveal').setAttribute('aria-pressed','false');id=crypto.randomUUID();ts=new Date().toISOString();say('');preview()};
  el('copy').onclick=async()=>{try{await navigator.clipboard.writeText(JSON.stringify(payload(),null,2));say('Payload copied without the webhook URL.')}catch(e){say('Could not copy. Check the preview.','error')}};
  async function sendAlert(mode){
    if(busy)return;
    let u,v;try{u=safeWebhook(el('hook').value);v=payload()}catch(e){say(e.message,'error');return}
    busy=true;send.disabled=true;el('form-test').disabled=true;say(mode==='form'?'Sending one dry run (no live lookup)…':'Sending one test alert…');
    try{const res=await (mode==='form'?deliverForm(u,v):deliver(u,v));if(res.ok){say('Webhook accepted the alert (HTTP '+res.status+'). Check Events to verify the story ran.');}
      else say('Webhook returned HTTP '+res.status+'. Check the URL and story before retrying.','error');}
    catch{say('Delivery unconfirmed. Check Tines Events for alert ID '+v.alert_id+' before retrying. If it is absent, verify the webhook URL and Enable CORS.','error');}
    finally{busy=false;send.disabled=false;el('form-test').disabled=false;id=crypto.randomUUID();ts=new Date().toISOString();preview()}
  }
  form.onsubmit=e=>{e.preventDefault();sendAlert('json')};
  el('form-test').onclick=()=>sendAlert('form');
  preview();
}
