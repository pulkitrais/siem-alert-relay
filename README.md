# Alert Relay
A static SIEM simulator for sending test alerts to a Tines webhook you control. The browser sends an explicit POST directly to the specified HTTPS Tines tenant. There is no proxy, database, analytics, or secret in this repository. No webhook URL is serialized into the alert or stored by the application.
 
## Use
1. Create a test Webhook action in Tines. Restrict it to POST and authorize the simulator's exact origin for CORS.
2. Paste your webhook URL into Alert Relay. Leave live reputation off for synthetic events. Add only test identifiers.
3. Send and confirm the received event in Tines. If the browser cannot confirm delivery, check Events before retrying. A Personal story may require the storyboard to stay open for test webhooks.
 
Vercel can serve the source as a no-framework static project with no build or install command and root directory output. Run smoke tests with node test.mjs.
-tines;
