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
// Conservative filter for external reputation queries. Tines must also enforce it independently.
export function eligibleForLookup(ip){
  if(!validIP(ip))return false;
  if(!ip.includes(':')){
    const [a,b,c]=ip.split('.').map(Number);
    return !(a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||
      (a===169&&b===254)||(a===172&&b>=16&&b<=31)||
      (a===192&&(b===168||(b===0&&(c===0||c===2))||(b===88&&c===99)))||
      (a===198&&(b===18||b===19||(b===51&&c===100)))||(a===203&&b===0&&c===113));
  }
  const normal=new URL('http://['+ip+']/').hostname.slice(1,-1);
  const [first,second]=normal.split(':').map(x=>parseInt(x||'0',16));
  return first>=0x2000&&first<=0x3fff && first!==0x2002 && first!==0x3fff &&
    !(first===0x2001&&(second<0x200||second===0xdb8));
}
export function makeAlert({ip,username,type,severity},id,ts){
  if(!validIP(ip))throw Error('Enter a valid IPv4 or IPv6 address.');
  if(!username||username.length>80)throw Error('Enter a username of 1–80 characters.');
  if(!['failed-sign-in','unusual-vpn','new-source'].includes(type)||!['low','medium','high'].includes(severity))throw Error('Choose a supported alert type and severity.');
  return {source:'siem-alert-relay',simulation:true,alert_id:id,observed_at:ts,alert_type:type,severity,ip,username};
}
export async function deliver(url,payload,fetcher=fetch){
  const checked=safeWebhook(url);
  const body=new URLSearchParams();
  for(const [key,value] of Object.entries(payload)){
    if(key!=='live_lookup'||(value===true&&eligibleForLookup(String(payload.ip))))body.set(key,String(value));
  }
  return await fetcher(checked,{method:'POST',mode:'cors',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',cache:'no-store',body,signal:AbortSignal.timeout(12000)});
}
if(typeof document!=='undefined'){
  const el=id=>document.getElementById(id), form=el('form'), send=el('send'), result=el('result');
  let busy=false, id=crypto.randomUUID(), ts=new Date().toISOString();
  const payload=()=>makeAlert({ip:el('ip').value.trim(),username:el('user').value.trim(),type:el('kind').value,severity:el('severity').value},id,ts);
  const say=(text,state='')=>{result.textContent=text;result.dataset.state=state;};
  function preview(){try{el('payload').textContent=JSON.stringify(payload(),null,2)}catch(e){el('payload').textContent=e.message}}
  form.addEventListener('input',e=>{if(e.target!==el('hook'))preview()});
  el('reveal').onclick=()=>{const show=el('hook').type==='password';el('hook').type=show?'text':'password';el('reveal').textContent=show?'Hide':'Show';el('reveal').setAttribute('aria-pressed',String(show))};
  async function sendAlert(){
    if(busy)return;
    let u,v;try{u=safeWebhook(el('hook').value);v=payload()}catch(e){say(e.message,'error');return}
    if(eligibleForLookup(v.ip)){
      if(!window.confirm('Send '+v.ip+' to VirusTotal for a reputation report? Tines checks its cache first and sends only the IP on a cache miss.'))return;
      v.live_lookup=true;
    }
    busy=true;send.disabled=true;say('Sending test alert…');
    try{await deliver(u,v);}
    catch{/* A browser response error does not establish whether Tines received the alert. */}
    finally{busy=false;send.disabled=false;say('');id=crypto.randomUUID();ts=new Date().toISOString();preview()}
  }
  form.onsubmit=e=>{e.preventDefault();sendAlert()};
  preview();
}
