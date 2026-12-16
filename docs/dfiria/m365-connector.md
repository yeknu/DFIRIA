# DFIRIA — Microsoft 365 connector

Read-only collection of Microsoft 365 logs for an investigation. The DFIRIA
backend calls Microsoft Graph with an app registration in the client's tenant;
the agents never hold the credentials. Every collection is written to the
task's evidence folder with a manifest, a call log and `SHA256SUMS`.

The connector asks for **no permission that reads mail or file content**.

## What it collects

| Source | Graph API | Look-back | Notes |
|---|---|---|---|
| `audit` | Purview Audit Log Query (`/security/auditLog/queries`, v1.0) | 180 days (Audit Standard), 1 year (Audit Premium) | SharePoint/OneDrive downloads, sync, sharing links, Exchange `Send`, `MailItemsAccessed`, inbox-rule and forwarding changes, Entra logons. Asynchronous: the query can take from minutes to hours. |
| `signins` | `/auditLogs/signIns` (v1.0) | 30 days (Entra ID P1/P2), 7 days (Free) | Interactive sign-ins. Needs Entra ID P1/P2 for API access. |
| `signins_noninteractive` | `/auditLogs/signIns` (beta) | as above | Sync clients and token refreshes. |
| `directory_audits` | `/auditLogs/directoryAudits` (v1.0) | 30 days | Changes made by or to the account. |
| `inbox_rules` | `/users/{upn}/mailFolders/inbox/messageRules` (v1.0) | current state | Forward / redirect rules. Mailbox-level forwarding (`Set-Mailbox`) is not in Graph: look for its change in the `audit` records. |
| `message_trace` | `/admin/exchange/tracing/messageTraces` (v1.0) | 90 days | Messages **sent by** the custodian: sender, recipients, subject, size, status. No body. |
| `alerts` | `/security/alerts_v2` (v1.0) | per Defender retention | Only the alerts that mention the custodian are written. DLP and (if data sharing is on) Insider Risk alerts appear here. |

**Act quickly:** Entra sign-ins and directory audits are kept for 30 days at
most. If the case may need older data, export it from the Entra portal now.

## Set-up in the client's tenant (done by the client's administrator)

1. **Check Purview Audit is on**: Microsoft Purview portal → Audit. If it says
   "Start recording user and admin activity", turn it on (it is on by default
   in most tenants, but only records from that moment).
2. **Create the app registration**: Entra admin center → App registrations →
   New registration. Name it e.g. `DFIRIA collector <case>`, single tenant, no
   redirect URI. Note the *Application (client) ID* and *Directory (tenant) ID*.
3. **Certificate** (no client secrets): create an RSA 2048+ key pair and a
   certificate, preferably issued by the client's CA. Upload the certificate
   (`.cer`/`.pem`, public part only) under *Certificates & secrets →
   Certificates*. The private key stays with whoever runs DFIRIA.
   Example with OpenSSL (self-signed, for a short engagement):

   ```bash
   openssl req -x509 -newkey rsa:3072 -nodes -days 90 \
     -subj "/CN=DFIRIA collector" -keyout dfiria-m365.key -out dfiria-m365.pem
   ```

   If you received a `.pfx`: `openssl pkcs12 -in cert.pfx -nodes -out all.pem`
   and paste the certificate and the private key blocks separately.
4. **API permissions** → Add a permission → Microsoft Graph → *Application
   permissions*, then **Grant admin consent**:

   | Permission | Used for |
   |---|---|
   | `AuditLogsQuery-SharePoint.Read.All` | audit records, SharePoint |
   | `AuditLogsQuery-OneDrive.Read.All` | audit records, OneDrive |
   | `AuditLogsQuery-Exchange.Read.All` | audit records, Exchange |
   | `AuditLogsQuery-Entra.Read.All` | audit records, Entra |
   | `AuditLog.Read.All` | sign-ins and directory audits |
   | `MailboxSettings.Read` | inbox rules |
   | `ExchangeMessageTrace.Read.All` | message trace |
   | `SecurityAlert.Read.All` | Defender / Purview alerts |

   Do **not** add `Mail.Read`, `Mail.ReadBasic.All`, `Files.Read.All`,
   `Sites.Read.All` or any `MailboxItem.*` permission: DFIRIA does not need
   mail or file content.
5. **Limit mailbox access (recommended)**: instead of granting
   `MailboxSettings.Read` tenant-wide in Entra, use Exchange *RBAC for
   Applications* to grant it only for a management scope containing the
   custodian's mailbox. Do not grant it in both places: the Entra grant would
   cancel the scoping. Changes take 30 minutes to 2 hours to apply.
6. **Message trace prerequisite**: create the service principal of the message
   trace API once per tenant (Exchange Online PowerShell /
   Microsoft Graph PowerShell):

   ```powershell
   New-MgServicePrincipal -AppId 8bd644d1-64a1-4d4b-ae52-2e0cbf64e373
   ```

   It can take a few hours before the API answers; until then `message_trace`
   reports `forbidden`.

## Set-up in DFIRIA

1. **Clients and accesses**: create the client (or select it), record its
   domains (e.g. `contoso.com`) and the LLM profiles approved for its data.
   The connector refuses accounts outside the client's domains, and the
   client's tasks only run on approved models.
2. **New access → Microsoft 365** for that client: paste the tenant ID, client
   ID, the certificate (PEM) and the private key (PEM, unencrypted). The key
   is stored encrypted and never shown again. *Test connection* requests a
   token. A client can have several Microsoft 365 accesses (several tenants);
   an access belongs to one client only.
3. **New task**: choose the client and tick the accesses its agents may use
   (they can also be granted later on the task's **Accesses** tab). Only that
   client's accesses are offered, and the server refuses any other.
4. **Task → Accesses tab → Microsoft 365**: record the authorization before
   anything is collected: who authorized it (e.g. the client's Legal or HR),
   the legal basis or reference, the custodian accounts (in the client's
   domains) and the date range. The connector refuses accounts and dates
   outside it.
5. The agents use `list_accesses`, `m365_collect` and
   `m365_collection_status`; you can also start a collection from the same
   tab. Results land in `evidence/m365/<collection>/` of the task, read-only
   for the agents. Every use of an access is recorded in its usage log.

## Privacy and proportionality

Investigating an employee's activity is processing of personal data. The
client must confirm the legal basis, proportionality and any internal
procedure (e.g. informing the works council where it applies) before the
authorization is recorded. DFIRIA records who authorized what; it does not
decide whether it is lawful.

The collected records are processed by the language model configured for the
task: use a model you are permitted to use for this client's data.

## Known limits

- The `audit` source does not filter by record type: it returns every record
  of the custodian in the range that the app's workload permissions allow.
  When a query hits Microsoft's record limit, the manifest says so: split the
  range.
- Graph API throttling (sign-ins: 5 requests per 10 seconds; message trace:
  100 requests per 5 minutes) makes large ranges slow; the collector waits and
  retries.
- Not collected: mail and file content, Teams messages, device (USB) activity.
