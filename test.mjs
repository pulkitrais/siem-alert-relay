import assert from 'node:assert/strict';
import {safeWebhook,validIP,makeAlert,deliver,eligibleForLookup} from './app.mjs';
const u='https://owner-team.tines.com/webhook/lab/sample_token';
assert.equal(safeWebhook(u),u);
for(const v of ['http://owner.tines.com/webhook/a/b','https://owner.tines.com.evil.test/webhook/a/b','https://owner.tines.com@evil.test/webhook/a/b','https://evil.test@owner.tines.com/webhook/a/b','https://127.0.0.1/webhook/a/b','https://owner.tines.com:555/webhook/a/b','https://owner.tines.com/api/a/b','https://owner.tines.com/webhook/a/b?x=y','https://owner.tines.com/webhook/a/b/extra'])assert.throws(()=>safeWebhook(v));
for(const a of ['203.0.113.20','1.1.1.1','2001:db8::5'])assert(validIP(a));
for(const a of ['999.0.0.0','01.0.0.0','1.0.0','::bad::','host.example'])assert(!validIP(a));
const alert=makeAlert({ip:'203.0.113.20',username:'soc.demo',type:'failed-sign-in',severity:'medium'},'demo','2026-12-04T00:00:00.000Z');
assert.equal(alert.simulation,true);assert(!Object.hasOwn(alert,"live_lookup"));assert(!JSON.stringify(alert).includes('sample_token'));
console.log('PASS: destination restrictions, IPv4 and IPv6 validation, payload, request options');

await deliver(u,{...alert,live_lookup:true},async(url,o)=>{assert.equal(url,u);assert.equal(o.method,'POST');assert.equal(o.mode,'cors');assert.equal(o.redirect,'error');assert.equal(o.headers,undefined);assert.equal(o.body.get('ip'),alert.ip);for(const [key,value] of Object.entries(alert))assert.equal(o.body.get(key),String(value)); assert.equal(o.credentials,'omit');assert(!o.body.has('live_lookup'));return {ok:true,status:201}});
console.log('PASS: form POST preserves the alert ID and never opts into live enrichment');

for(const ip of ['1.1.1.1','2606:4700:4700::1111','2001:4860:4860::8888']) {
  assert(eligibleForLookup(ip));
  await deliver(u,{...alert,ip,live_lookup:true},async(_,o)=>{
    assert.equal(o.body.get('live_lookup'),'true');
    assert.equal(o.body.get('ip'),ip);
    assert.equal(o.headers,undefined);
  });
}
for(const ip of ['203.0.113.55','10.0.0.1','192.168.0.1','100.64.1.2','127.0.0.1','224.0.0.1','::1','::ffff:192.168.0.1','fc00::1','fe80::1','2001:db8::55','3fff::1','ff02::1']) {
  assert(!eligibleForLookup(ip));
  await deliver(u,{...alert,ip,live_lookup:true},async(_,o)=>assert(!o.body.has('live_lookup')));
}
await deliver(u,{...alert,ip:'1.1.1.1'},async(_,o)=>assert(!o.body.has('live_lookup')));
console.log('PASS: only explicitly approved public IPv4/IPv6 request a lookup');
