import assert from 'node:assert/strict';
import {safeWebhook,validIP,makeAlert,deliver,deliverForm} from './app.mjs';
const u='https://owner-team.tines.com/webhook/lab/sample_token';
assert.equal(safeWebhook(u),u);
for(const v of ['http://owner.tines.com/webhook/a/b','https://owner.tines.com.evil.test/webhook/a/b','https://owner.tines.com@evil.test/webhook/a/b','https://evil.test@owner.tines.com/webhook/a/b','https://127.0.0.1/webhook/a/b','https://owner.tines.com:555/webhook/a/b','https://owner.tines.com/api/a/b','https://owner.tines.com/webhook/a/b?x=y','https://owner.tines.com/webhook/a/b/extra'])assert.throws(()=>safeWebhook(v));
for(const a of ['203.0.113.20','1.1.1.1','2001:db8::5'])assert(validIP(a));
for(const a of ['999.0.0.0','01.0.0.0','1.0.0','::bad::','host.example'])assert(!validIP(a));
const alert=makeAlert({ip:'203.0.113.20',username:'soc.demo',type:'failed-sign-in',severity:'medium',live:false},'demo','2026-12-04T00:00:00.000Z');
assert.equal(alert.simulation,true);assert.equal(alert.live_lookup,false);assert(!JSON.stringify(alert).includes('sample_token'));
await deliver(u,alert,async(url,o)=>{assert.equal(url,u);assert.equal(o.method,'POST');assert.equal(o.redirect,'error');assert.equal(o.credentials,'omit');assert.deepEqual(JSON.parse(o.body),alert);return {ok:true,status:200}});
console.log('PASS: destination restrictions, IPv4 and IPv6 validation, payload, request options');

await deliverForm(u,{...alert,live_lookup:true},async(url,o)=>{assert.equal(url,u);assert.equal(o.method,'POST');assert.equal(o.mode,'cors');assert.equal(o.redirect,'error');assert.equal(o.headers,undefined);assert.equal(o.body.get('ip'),alert.ip);assert.equal(o.body.get('alert_id'),alert.alert_id);assert(!o.body.has('live_lookup'));return {ok:true,status:201}});
console.log('PASS: form POST preserves the alert ID and never opts into live enrichment');
