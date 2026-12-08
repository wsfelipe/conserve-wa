# Pilot service split

```text
Browser
  └─ Clinic API (container)
       ├─ Supabase Auth: validates the signed-in clinic user
       ├─ Clinic domain: clinics, staff, services, hours, rules, default texts, appointments
       ├─ Conversation orchestrator: decides the next step and calls deterministic domain actions
       └─ Private HTTP calls / webhooks
            └─ WhatsApp Messaging (container)
                 ├─ Baileys session sockets and QR state
                 ├─ send-message API
                 ├─ inbound message events
                 └─ encrypted auth state in existing Supabase tables

       Optional later: AI worker (container) consumes queued conversation jobs
```

## Suggested pilot boundaries

Keep auth as Supabase Auth and validate the user's token in the Clinic API. Avoid a custom auth microservice for the pilot. The Clinic API maps the signed-in user to a clinic and enforces tenant access before proxying QR/session operations to the WhatsApp service.

Keep WhatsApp connection, session lifecycle, send, and receive in one service. These functions share the same long-lived Baileys socket, credentials, and connection events, so splitting each into a container would add coordination without creating independent ownership. Keep the QR and send endpoints on that service; expose them to the browser only through authenticated Clinic API routes.

Keep clinic configuration, appointment rules, schedule, and conversation state in one Clinic API initially. This is one domain boundary and can be internally divided into modules. The AI can be a module at first; extract a worker only when it needs separate scaling, queue-based execution, or strict isolation. The AI should request availability and booking through Clinic API domain functions; it should not write appointments directly.

## Message flow

1. Patient message arrives on a Baileys socket.
2. WhatsApp Messaging posts the signed event to Clinic API, retrying in-process if delivery fails.
3. Clinic API acknowledges quickly, deduplicates by WhatsApp message ID, and processes the conversation.
4. Clinic API reads clinic rules and availability; it may call an AI module for language understanding or response drafting.
5. Clinic API commits any appointment change with normal conflict checks and asks WhatsApp Messaging to send the reply.
6. If the clinic is closed, clinic rules determine whether the conversation can complete automatically or should be queued for staff follow-up.

## Docker deployment

For the first 20 clinics, use separate containers for the Clinic API and WhatsApp Messaging, plus the existing frontend if it is deployed separately. Run one WhatsApp Messaging replica initially because each active Baileys session lives in one process. Keep Supabase as the managed auth/database service. The messaging container uses existing tables only; it does not apply migrations or add tables. Add a queue only if durable retries or independent conversation workers become necessary.

Do not split into one container per route or per message direction. Add an AI worker container when there is a concrete isolation or scaling reason. Keep inter-service credentials server-side, scope each service to its own data, and never expose a Supabase service-role key to the browser.
