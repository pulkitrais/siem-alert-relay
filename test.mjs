import assert from 'node:assert/strict';
import {safeWebhook,validIP,makeAlert,deliver} from './app.mjs';
const u='https://owner-team.tines.com/webhook/lab/sample_token';
assert.equal(safeWebhook(u),u);
for(const v of ['http://owner.tines.com/webhook/a/b','https://owner.tines.com.evil.test/webhook/a/b','https://owner.tines.com@evil.test/webhook/a/b','https://evil.test@owner.tines.com/webhook/a/b','https://127.0.0.1/webhook/a/b','https://owner.tines.com:555/webhook/a/b','https://owner.tines.com/api/a/b','https://owner.tines.com/webhook/a/b?x=y','https://owner.tines.com/webhook/a/b/extra'])assert.throws(()=>safeWebhook(v));
for(const a of ['203.0.113.20','1.1.1.1','2001:db8::5'])assert(validIP(a));
for(const a of ['999.0.0.0','01.0.0.0','1.0.0','::bad::','host.example'])assert(!validIP(a));
const alert=makeAlert({ip:'203.0.113.20',username:'soc.demo',type:'failed-sign-in',severity:'medium'},'demo','2026-12-04T00:00:00.000Z');
assert.equal(alert.simulation,true);assert(!Object.hasOwn(alert,"live_lookup"));assert(!JSON.stringify(alert).includes('sample_token'));
console.log('PASS: destination restrictions, IPv4 and IPv6 validation, payload, request options');

await deliver(u,{...alert,live_lookup:true},async(url,o)=>{assert.equal(url,u);assert.equal(o.method,'POST');assert.equal(o.mode,'cors');assert.equal(o.redirect,'error');assert.equal(o.headers,undefined);assert.equal(o.body.get('ip'),alert.ip);for(const [key,value] of Object.entries(alert))assert.equal(o.body.get(key),String(value)); assert.equal(o.credentials,'omit');assert.equal(o.body.get('live_lookup'),'true');return {ok:true,status:201}});
console.log('PASS: form POST preserves the alert ID and delegates IP eligibility to the Tines workflow');
