# Session 08 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O8.1 — Investigate cloud audit and sign-in logs for indicators of identity misuse** (Analyse).
- **O8.2 — Assess an IAM policy for least-privilege violations and recommend corrections** (Evaluate).
- **O8.3 — Explain the top risks in the OWASP Top 10 for LLM Applications and one control for each** (Understand).

**Alignment.** NICE Framework Work Roles PD-WRL-001 Defensive Cybersecurity and PD-WRL-003 Incident Response · CompTIA CySA+ CS0-004 Domain 1.0 Security Operations, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST CSF 2.0: PR.AA-01 (identities and credentials are managed), PR.AA-05 (access permissions incorporate least privilege), PR.PS-04 (log records are generated and made available for continuous monitoring) and DE.CM-03 (personnel activity and technology usage are monitored) (NIST, 2024) · OWASP Top 10 for LLM Applications 2025 · MITRE ATT&CK v19 cloud and identity techniques, introduced section by section.

**Where this session sits.** Sessions 04 and 05 followed an attacker across Windows hosts and the network. Many attacks on a modern bank never touch either: the attacker signs in with a stolen password, works through a cloud console or API, and leaves with data from a storage service. This session teaches the two log sources that record that kind of attack (the identity provider's sign-in log and the cloud provider's audit log), how to judge whether a cloud permission policy gives an identity more than its job needs, and how the same thinking applies to the AI assistants that SOCs and banks are starting to deploy. The lab uses pre-exported, synthetic logs from the fictional Gulf Meridian Bank, so nobody needs a cloud account or a credit card.

## 1. Identity is the perimeter in the cloud

In an on-premises network, an attacker must first reach a host before they can attack it, and firewalls decide who can reach what. In a public cloud, the management interface (the console and the API) is reachable from anywhere on the internet by design. What stands between an attacker and the bank's cloud account is not a network boundary but an **identity check**: a valid credential, and whatever conditions the bank attaches to it.

Cloud providers describe the split of duties with a **shared responsibility model**. AWS phrases it as the provider being responsible for "security *of* the cloud" (the data centres, hardware and the services' own software) and the customer for "security *in* the cloud" (AWS, n.d.-a). Identities, permissions, logging settings and data protection choices sit on the customer's side of the line, whichever provider is used. When a cloud breach makes the news, the root cause is usually on the customer's side: a weak or reused password, a missing second factor, an over-broad permission, or a log that was never switched on.

Three planes are useful when you investigate a cloud incident:

| Plane | What happens there | Where it is logged |
|---|---|---|
| Identity | Users and applications prove who they are and receive tokens or temporary credentials | The identity provider's sign-in logs (for example Microsoft Entra ID) |
| Control (management) | Identities create, change and delete resources: users, keys, policies, servers, logging settings | The cloud provider's audit log (for example AWS CloudTrail management events) |
| Data | Identities read and write the data itself: objects in storage, database rows, messages | Data-level logging, which is often off by default (for example CloudTrail data events) |

Many banks, Gulf Meridian Bank included, keep one identity provider for staff and **federate** it to their cloud accounts. A user signs in once to the identity provider; the provider sends the cloud a signed statement (a SAML assertion) saying who the user is; the cloud exchanges it for **temporary credentials** for a role. That design is good practice, because there are no long-lived cloud passwords to steal. It also means that the story of one attack is split across two logs: the sign-in that started it is in the identity provider, and everything done with the resulting credentials is in the cloud audit log. Investigating it means joining the two, usually on user name, source address and time.

## 2. Reading identity-provider sign-in logs

An identity provider records every attempt to sign in: who, to which application, from where, and with what result. This session uses the field names of Microsoft Entra ID sign-in logs as exposed by the Microsoft Graph API (Microsoft, 2025a); other providers record similar facts under different names.

| Field | What it holds | Investigation use |
|---|---|---|
| `createdDateTime` | When the sign-in was initiated, in UTC | Ordering, time windows |
| `userPrincipalName` | The account, in `name@domain` form, always lower case | Who was targeted |
| `appDisplayName` | The application the user signed in to | What the attacker wanted |
| `ipAddress` | The client address | Grouping attempts by source |
| `location` | City, country or region, and coordinates **of the address** | Travel analysis |
| `status.errorCode` | 0 for success; otherwise the error | Why it failed |
| `conditionalAccessStatus` | Whether access policies were applied and passed | Whether a policy blocked or allowed |
| `clientAppUsed` | Browser, modern client or a legacy protocol (IMAP, POP, SMTP and similar) | Legacy protocols are a common spray route |
| `isInteractive` | Whether a person typed something | Separating users from token refreshes |

Three error codes carry most of the weight in an identity investigation (Microsoft, 2025b):

| Code | Microsoft's name | What it tells you |
|---|---|---|
| 50126 | InvalidUserNameOrPassword | The user name or password was wrong. Expect a few of these from every real user. |
| 50074 | UserStrongAuthClientAuthNRequiredInterrupt | Strong authentication was required and the user did not pass the MFA challenge. The **password was accepted**: the sign-in stopped at the second factor. |
| 50053 | IdsLocked (among other causes) | The account is locked after too many failed attempts, or the sign-in came from a known-bad address. |

The difference between 50126 and 50074 is the most important pitfall in this session. A spray of failed sign-ins looks like a wall of failures. If one of those "failures" is a 50074 rather than a 50126, the attacker has found a working password and is now only one MFA approval away from the account. An analyst who counts failures without reading the code will miss the one row that matters.

Two cautions about `location`. First, it is the provider's geolocation of the client address, not the user's position: a VPN, a mobile carrier's gateway, a corporate proxy or a cloud-hosted desktop all move the apparent location. Second, the values are estimates and differ between geolocation databases. Treat location as evidence about the **address**, and confirm with other facts before you say anything about the person.

## 3. Identity attacks and how they look in the logs

ATT&CK v19 gives the techniques below for the attacks this session covers. Each has a different shape in the sign-in log.

| Attack | ATT&CK v19 | Shape in the sign-in log |
|---|---|---|
| Password spraying | T1110.003 Brute Force: Password Spraying | One or a few addresses; many accounts; one or two attempts per account; mostly 50126 |
| Password guessing | T1110.001 Brute Force: Password Guessing | One account; many attempts; often ends in a lockout (50053) |
| MFA fatigue (push bombing) | T1621 Multi-Factor Authentication Request Generation | Repeated 50074 for one account from an unfamiliar address within minutes, then perhaps a success |
| Use of a stolen or guessed cloud account | T1078.004 Valid Accounts: Cloud Accounts | A success that looks normal except for its context: new address, new country, odd hour, unusual application |
| Token theft and replay | T1528 Steal Application Access Token; T1550.001 Use Alternate Authentication Material: Application Access Token | Activity with no matching interactive sign-in, because the attacker skips sign-in entirely |

**Spraying.** ATT&CK describes spraying as trying a few commonly used passwords against many accounts, "to avoid account lockouts that would normally occur when brute forcing a single account with many passwords" (MITRE, n.d.-a). In the sign-in log the signal is the ratio of accounts to attempts per address: thirty accounts with one attempt each from one address in fifteen minutes is not thirty users mistyping their passwords. Group failures by `ipAddress`, count distinct `userPrincipalName`, and then read the error code of every row in that group.

**MFA fatigue.** When the password is right but MFA is required, the attacker can keep starting sign-ins so that the real user receives push notification after push notification, hoping that one is approved by mistake or out of annoyance. ATT&CK lists this as T1621 Multi-Factor Authentication Request Generation (MITRE, n.d.-b). The sign-in log shows it as a run of 50074 results for one account from one unfamiliar address, a few minutes apart. Number matching and context in the push prompt, now common in authenticator apps, are the main controls; reporting unexpected prompts is the user's part.

**The success that matters.** A spray that never succeeds is a hardening finding. The row to escalate is a success (`errorCode` 0) for an account, from an address that sprayed or that the user has never used, shortly after failures. That success is the start of T1078.004 Valid Accounts: Cloud Accounts (MITRE, n.d.-c), and from then on the attacker's actions look like the user's own.

**Legacy authentication.** Microsoft recommends blocking sign-ins over legacy protocols "that don't support multifactor authentication", and its own analysis attributes most password-spray attacks against its service to those protocols (Microsoft, 2026). In the sign-in log they show as `clientAppUsed` values such as `IMAP`, `POP`, `SMTP` or `other clients`. If a user who only ever uses a browser suddenly has legacy-protocol sign-ins, ask why.

## 4. Impossible travel, done properly

"Impossible travel" asks a simple question: could one person have signed in from both places in the time between the two sign-ins? Identity products ship this as a built-in detection (Microsoft Graph lists `unlikelyTravel` among its risk event types) (Microsoft, 2025a), and analysts often recompute it themselves to check an alert or to cover a provider that lacks it. The method has four steps:

1. Take one user's **successful** sign-ins in time order. Failures prove only that someone tried; they do not prove where the user was.
2. For each consecutive pair, skip it if both are in the same country (short internal distances produce noise, not signal), and compute the great-circle distance between the two sets of coordinates.
3. Divide the distance by the time between the sign-ins to get the implied speed.
4. Flag the pair if the speed exceeds a threshold that no real journey reaches. Long-haul airliners cruise below 1,000 km/h, so a threshold around that value leaves room for real flights.

The great-circle distance comes from the **haversine formula**, with the Earth's mean radius *R* ≈ 6,371 km and latitudes and longitudes in radians:

```text
a = sin²(Δlat / 2) + cos(lat1) · cos(lat2) · sin²(Δlon / 2)
d = 2 · R · asin(√a)
speed = d / (hours between the two sign-ins)
```

A worked example with made-up sign-ins: a user signs in from Abu Dhabi (24.45, 54.38) at 09:00 UTC and from Riyadh (24.71, 46.68) at 09:40 UTC. The distance is about 780 km, and 40 minutes is two-thirds of an hour, so the implied speed is about 1,170 km/h: flagged. The same two sign-ins five hours apart imply about 156 km/h: a short flight, not flagged. In a spreadsheet, the formula for distance in km is:

```text
=2*6371*ASIN(SQRT(SIN(RADIANS(lat2-lat1)/2)^2 + COS(RADIANS(lat1))*COS(RADIANS(lat2))*SIN(RADIANS(lon2-lon1)/2)^2))
```

A flagged pair is a lead, not a verdict. The common benign explanations are:

| Benign cause | How to recognise it | What to do |
|---|---|---|
| Corporate VPN or proxy | One side of the pair is a known company egress address | Keep a list of egress addresses and annotate pairs that involve them; do not silently suppress them |
| Mobile carrier or roaming | The address belongs to a mobile network; locations jump between sign-ins on the same day | Check the device and the application, not just the place |
| Cloud desktop or remote browser | The address belongs to a hosting provider the company uses | Treat the provider's ranges like a VPN egress |
| Real travel | Speed below the threshold; the user's calendar or travel request matches | Nothing; this is why the threshold exists |

The malicious pattern looks different: a success from a country the user has never signed in from, with no VPN involved, close to failures or MFA prompts from the same address, and often followed by activity the user would not normally do. CISA's advisory on password spraying against critical infrastructure (AA24-290A) recommends looking for impossible travel, and warns in the same breath that VPN use can make legitimate users look like impossible travellers (CISA et al., 2024). Both halves of that advice apply to every alert you triage.

Note also that one compromise can produce **two** flagged pairs: user at home, then the attacker abroad (pair one), then the user back at home (pair two). Report them as one incident.

## 5. Reading CloudTrail

AWS CloudTrail records API calls made in an AWS account, whether they come from the console, the command line, an SDK or another AWS service. Every record answers the same questions (AWS, n.d.-b):

| Field | Holds |
|---|---|
| `eventTime` | When the request completed, in UTC |
| `eventSource` | The service called; in real records the service's endpoint name, such as `iam.amazonaws.com` |
| `eventName` | The API action, such as `CreateUser` or `GetObject` |
| `userIdentity` | Who made the call (see below) |
| `sourceIPAddress` | The address the request came from |
| `userAgent` | The tool used: a browser, the AWS CLI with its version, an SDK |
| `requestParameters` | The parameters sent, for example the user name being created or the bucket and object key read |
| `responseElements` | What the service returned for create, update and delete actions, for example the ID of a new access key |
| `errorCode`, `errorMessage` | Present only when the call failed, for example `AccessDenied` |
| `readOnly`, `eventCategory` | Whether the call only read data; management or data event |

**Who made the call.** The `userIdentity` element is the heart of every cloud investigation. Its `type` tells you what kind of identity acted:

| `userIdentity.type` | Meaning | Key fields |
|---|---|---|
| `IAMUser` | A long-lived IAM user, usually with a password or access keys | `userName`, `accessKeyId` |
| `AssumedRole` | Temporary credentials from a role: a federated user, a service or a cross-account caller | `arn` (role and session name), `accessKeyId`, `sessionContext.sessionIssuer` |
| `SAMLUser` | A user federated through SAML, seen on the `AssumeRoleWithSAML` call that starts a session | `userName`, `identityProvider` |
| `Root` | The account's root user | Should almost never appear |

**Access key IDs tell you how long a credential lives.** AWS gives each access key ID a prefix that identifies its kind: IDs beginning `AKIA` are long-term access keys of IAM users, and IDs beginning `ASIA` are temporary credentials issued by the Security Token Service (AWS, n.d.-c). That makes `accessKeyId` the best single join key in CloudTrail. Two sessions of the same federated user carry the **same role ARN** in `userIdentity.arn` (the session is named after the user), but each session has its own temporary key ID. If you filter on the ARN alone, you mix the real user's work with the attacker's; filter on the session's key ID, or on the ARN together with the source address and user agent.

**Management events and data events.** Calls that manage resources (create a user, change a policy, stop a trail) are **management events**. Reading and writing data inside a resource (download an object from S3) are **data events**. Two AWS defaults matter to every investigator. CloudTrail **Event history** shows the past 90 days of management events in a Region without any setup, but it "only shows management events" and not data events (AWS, n.d.-d). And "by default, trails and event data stores do not log data events"; logging them must be configured and costs extra (AWS, n.d.-e). A bank that never enabled S3 data events on its sensitive buckets can see that an attacker had the power to download statements, but not whether they did. Session 09 returns to this as a monitoring gap.

**Where the logs live.** A trail delivers records to a storage location. An attacker with enough permissions can stop or delete a trail; ATT&CK v19 calls this T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log, under the Defense Impairment tactic, and its detection guidance names unauthorised `StopLogging` and `DeleteTrail` operations (MITRE, n.d.-d). The defence is to keep at least one trail where the account's own identities cannot touch it: an organisation trail delivered to a separate log-archive account. The lab pack was exported from such a trail, which is why it still holds events after one of the bank's trails was stopped.

## 6. Hunting identity misuse in CloudTrail

Once an attacker holds working cloud credentials, their activity tends to follow the same arc. Each stage leaves recognisable API calls.

| Stage | Typical calls | ATT&CK v19 |
|---|---|---|
| "Who am I?" | `GetCallerIdentity` (needs no permission, so it always succeeds) | — (a common first call; not malicious by itself) |
| Discovery of identities and permissions | `ListUsers`, `ListRoles`, `ListAttachedRolePolicies`, `GetAccountAuthorizationDetails` | T1087.004 Account Discovery: Cloud Account |
| Discovery of resources | `ListBuckets`, `DescribeInstances`, `DescribeDBInstances` | T1580 Cloud Infrastructure Discovery; T1619 Cloud Storage Object Discovery |
| Persistence | `CreateUser`, `CreateLoginProfile`, `CreateAccessKey` | T1136.003 Create Account: Cloud Account; T1098.001 Account Manipulation: Additional Cloud Credentials |
| Privilege escalation | `AttachUserPolicy`, `PutUserPolicy`, `CreatePolicyVersion`, `AttachRolePolicy` | T1098.003 Account Manipulation: Additional Cloud Roles |
| Defence impairment | `StopLogging`, `DeleteTrail`, `UpdateTrail`, disabling detection services | T1685.002 Disable or Modify Cloud Log |
| Collection and exfiltration | `GetObject` in bulk, snapshot sharing, database exports | T1530 Data from Cloud Storage |

ATT&CK's page for T1098.001 names the `CreateAccessKey` API as a way adversaries add credentials to an account, and the T1098.003 page names `AttachUserPolicy` and `CreatePolicyVersion` as ways to add permissions (MITRE, n.d.-e; MITRE, n.d.-f). The combination of "create a user", "give it a powerful policy" and "give it an access key" within a few minutes is one of the clearest signs of cloud persistence: the attacker is building a back door that survives a password reset of the account they first compromised.

A hunting method that works on any CloudTrail export:

1. **Anchor on the identity.** From the sign-in investigation you have a user, an address and a time. Find the session-starting call (`AssumeRoleWithSAML` for SAML federation) for that user from that address, and note the temporary access key ID it returned.
2. **Follow the key.** List every call made with that key ID, in time order, with `eventName`, `errorCode` and the important request parameters. This is the attacker's timeline in the control plane.
3. **Separate success from failure.** A call with `errorCode` `AccessDenied` shows intent but no effect. A successful call is something you must undo.
4. **Follow anything the attacker created.** A new user or a new access key starts a new trail of activity, usually from a different address and with a different user agent (for example the command line instead of a browser). Pivot to the new key ID and repeat step 2.
5. **Measure the data impact.** Count data events (object reads) by the attacker's keys, per bucket, and the time window. If data events were not logged, say so: "had permission, cannot confirm access" is an honest finding, not a failure.

Two pitfalls to avoid. First, **read-only does not mean harmless**: a burst of `List` calls by an identity that never lists anything is discovery, and discovery comes before damage. Second, **denials are not always attacks**: developers hit `AccessDenied` every day while learning what they may do. What makes a denial interesting is who, from where, and what came next.

## 7. Least privilege in IAM policies

The principle of least privilege says that each identity gets only the permissions its job needs. NIST CSF 2.0 builds it into PR.AA-05: "Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties" (NIST, 2024). In AWS, permissions are written as JSON **policies** made of statements:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadReports",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::example-reports/*"
    }
  ]
}
```

| Element | Meaning |
|---|---|
| `Effect` | `Allow` or `Deny` |
| `Action` | The API permissions, as `service:Action`; `*` and `?` are wildcards |
| `Resource` | The ARNs the statement applies to; `*` means every resource |
| `Condition` | Optional limits: source address, MFA present, tags, time |
| `Sid` | A label for the statement; it has no effect on access |

**How AWS decides.** Every request starts as an implicit deny. An `Allow` that matches the action and resource grants it, and an explicit `Deny` in any applicable policy overrides any allow (AWS, n.d.-f). That last rule is a useful safety net: a deny statement for a sensitive service still holds even if someone later adds a broad allow. An `AccessDenied` error message that mentions "an explicit deny" tells you a deny statement did its job.

**What over-privilege looks like.** Reviewing a policy against a job is a comparison, statement by statement:

| Warning sign | Example | Why it matters |
|---|---|---|
| Whole-service wildcard | `"Action": "ec2:*"` | Grants every current and future action of the service, including destructive ones |
| Resource wildcard on data actions | `"Resource": "*"` on object reads | Reaches every bucket, including ones the job never touches |
| Identity-administration actions | `CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `PassRole` | Let the holder create new identities or raise privileges: a path from "operator" to "administrator" |
| Logging-control actions | `StopLogging`, `DeleteTrail`, `UpdateTrail` | Let the holder blind the defenders |
| Wildcards on read actions in sensitive services | `List*` and `Get*` on IAM | Map the whole account for an attacker, even if they change nothing |
| `NotAction` with `Allow` | "Allow everything except …" | Grants far more than it appears to |

**A defensible review method.** Write down the job (the actions and resources the role needs, agreed with its owner), then mark every statement that grants something outside it. For each, recommend one of: remove it; narrow the action list; narrow the resource; add a condition (for example require MFA or a source address); or move the capability to a separate, tightly controlled role used only when needed (a "break-glass" or just-in-time role). Evidence of actual use helps the owner accept the change: AWS shows **last accessed information** for services and actions, and IAM Access Analyzer can generate a policy from the actions an identity actually used in CloudTrail (AWS, n.d.-g). Be careful in the other direction too: an action that was used is not automatically needed. In an incident, the attacker's calls are "used" as well.

Over-privilege rarely starts as a decision. It starts as a temporary grant to fix an urgent problem ("give operations IAM access so they can reset that key tonight"), a copied policy from another team, or a vendor's quick-start template. Reviews exist because nobody removes those grants on their own.

## 8. AI security: the OWASP Top 10 for LLM Applications

Banks, hospitals and SOCs are deploying applications built on large language models (LLMs): chat assistants for customers, copilots that summarise alerts for analysts, agents that can call tools. The OWASP GenAI Security Project publishes the **OWASP Top 10 for LLM Applications**; the current edition is the 2025 list (OWASP, n.d.). The table gives each risk with one control that addresses it.

| ID | Risk | What can go wrong | One control |
|---|---|---|---|
| LLM01:2025 | Prompt Injection | Instructions hidden in user input or in retrieved content (an email, a web page, a log line) change what the model does | Treat all input and retrieved content as untrusted, and require human approval for any high-impact action the model proposes |
| LLM02:2025 | Sensitive Information Disclosure | The model reveals personal data, credentials or confidential business data from its training data, context or connected systems | Minimise and mask sensitive data before it reaches the model, and enforce the user's own access rights on what it can retrieve |
| LLM03:2025 | Supply Chain | A third-party model, dataset, plug-in or library is tampered with or vulnerable | Use models and components only from vetted sources, with provenance records and an inventory of what is deployed |
| LLM04:2025 | Data and Model Poisoning | Training or fine-tuning data is manipulated to plant bias, back doors or wrong answers | Control and validate the sources of training data, and test the model for unexpected behaviour before release |
| LLM05:2025 | Improper Output Handling | Model output is passed unchecked to a browser, shell, database or another system | Treat model output as untrusted input: validate and encode it before any other component uses it |
| LLM06:2025 | Excessive Agency | An LLM agent has more tools, permissions or autonomy than its task needs | Give the agent the minimum tools and permissions (least privilege again) and keep a human in the loop for consequential actions |
| LLM07:2025 | System Prompt Leakage | The instructions given to the model are extracted, revealing secrets or rules the attacker can then bypass | Keep secrets out of system prompts, and enforce security rules outside the model |
| LLM08:2025 | Vector and Embedding Weaknesses | Retrieval-augmented systems leak or mix data across users, or retrieve poisoned content | Apply permission-aware retrieval, partitioning the vector store by who may see what |
| LLM09:2025 | Misinformation | The model states false information confidently, and people act on it | Cross-check outputs against trusted sources and require human review where errors matter |
| LLM10:2025 | Unbounded Consumption | Excessive or crafted requests drive cost, deny service or extract the model | Rate limits, quotas and input-size limits per user and per application |

**AI in security operations.** The same list applies when the SOC is the customer. Picture a SOC assistant that reads CloudTrail and sign-in logs, summarises an incident and can disable an account on request. Its log input is attacker-influenced (a user agent string or an object key can carry text written to manipulate the model: LLM01). Its summaries can be confidently wrong (LLM09), so an analyst must check every value against the evidence before it reaches a report. If it can disable accounts, its permissions and approval steps are an Excessive Agency question (LLM06), and an IAM question too: the assistant is an identity, and Section 7 applies to it like to any other. Used with those controls, LLM assistants help analysts with first drafts, query writing and explaining unfamiliar log formats; used without them, they add a new attack surface to the SOC.

## Case study

**Midnight Blizzard: password spray to corporate email (Microsoft, 2024).** On 12 January 2024, Microsoft's security team detected a nation-state attack on its corporate systems by the actor it tracks as Midnight Blizzard. Microsoft reported that, beginning in late November 2023, the actor used a password spray attack to compromise a legacy, non-production test tenant account and gain a foothold. The actor then used the account's permissions to access a very small percentage of Microsoft corporate email accounts, including members of the senior leadership team, and exfiltrated some emails and attached documents (Microsoft Security Response Center, 2024).

Microsoft's guidance for responders, published on 25 January 2024, added how the access was extended. The compromised test account did not have multifactor authentication enabled. The actor "leveraged their initial access to identify and compromise a legacy test OAuth application that had elevated access to the Microsoft corporate environment", created additional malicious OAuth applications, and created a new user account to grant consent in the corporate environment, which gave the applications the Office 365 Exchange Online `full_access_as_app` role, allowing access to mailboxes. The actor routed its traffic through residential proxy networks, spreading it across many IP addresses (Microsoft Threat Intelligence, 2024).

**Lessons for security operations:**

1. **A spray needs only one weak account.** The way in was a test account outside the normal controls: no MFA, not production, easy to forget. Asset and identity inventories must include test and legacy tenants and accounts.
2. **Permissions travel.** The damage came from what the compromised identities were allowed to do: an old application with elevated access, and the ability to create a user and grant consent. That is a least-privilege failure of exactly the kind this session's policy review looks for, applied to applications instead of people.
3. **Creating identities is a persistence signal.** A new user account and new applications appeared during the intrusion. In any cloud platform, the creation of identities, credentials and grants deserves an alert of its own.
4. **Address-based detection has limits.** Residential proxies spread the attack across many addresses that look like ordinary home users, so rules that count failures per address can miss it. Counting failures per account and per tenant, and watching for successes on rarely used accounts, covers the gap.

**Discussion.** If Midnight Blizzard had targeted Gulf Meridian Bank's identity provider and AWS account, which three log queries from this session would have shown the intrusion earliest, and which log setting would you check first to be sure the evidence exists?

## Key terms

| Term | Definition |
|---|---|
| Shared responsibility model | The split of security duties between the cloud provider ("of the cloud") and the customer ("in the cloud") |
| Federation (SAML) | Signing in once at an identity provider, which vouches for the user to another service such as a cloud account |
| Sign-in log | The identity provider's record of each sign-in attempt: user, application, address, location and result |
| Password spraying | A few common passwords tried against many accounts to avoid lockouts (T1110.003) |
| MFA fatigue | Repeated MFA prompts sent to a user in the hope that one is approved (T1621) |
| Impossible travel | Two successful sign-ins whose distance and time imply a speed no real journey reaches |
| CloudTrail | The AWS service that records API calls made in an account |
| Management event / data event | A call that manages resources / a call that reads or writes data inside a resource (off by default) |
| `userIdentity` | The CloudTrail element that says who made a call: type, ARN, access key ID and session details |
| Temporary credentials | Short-lived keys issued for a role session (access key IDs beginning `ASIA`) |
| Least privilege | Granting an identity only the permissions its job needs (CSF 2.0 PR.AA-05) |
| Explicit deny | A `Deny` statement, which overrides any `Allow` in AWS policy evaluation |
| Excessive Agency | OWASP LLM06:2025: an LLM application with more tools, permissions or autonomy than its task needs |
| Prompt injection | OWASP LLM01:2025: input that changes an LLM's behaviour against its intended instructions |

## Summary

- In the cloud, identity is the perimeter: the console and API are reachable from anywhere, so credentials and the conditions on them are the main control.
- An attack on a federated cloud account is split across two logs; join the identity provider's sign-in log and the cloud audit log on user, address and time.
- In Entra-style sign-in logs, 50126 is a wrong user name or password, 50074 means the password was accepted but MFA was not passed; one 50074 inside a spray is the row that matters.
- Impossible travel compares consecutive successful sign-ins in different countries using the haversine distance and the implied speed; VPNs, mobile networks and proxies cause benign alerts that you annotate, not ignore.
- In CloudTrail, `userIdentity` and its `accessKeyId` identify the actor; `AKIA` keys are long-term, `ASIA` keys temporary. Follow the session's key, then any key the attacker created.
- Event history shows 90 days of management events; data events such as object reads are not logged unless configured.
- Least privilege is checked statement by statement against the job; wildcards, identity-administration and logging-control actions are the usual excess, and an explicit deny overrides any allow.
- The OWASP Top 10 for LLM Applications (2025) lists ten risks with matching controls; for SOC assistants, prompt injection through logs, misinformation and excessive agency are the first three to address.

## References

Amazon Web Services. (n.d.-a). *Shared responsibility model*. Retrieved October 13, 2026, from https://aws.amazon.com/compliance/shared-responsibility-model/

Amazon Web Services. (n.d.-b). *CloudTrail record contents for management, data, and network activity events*. AWS CloudTrail User Guide. Retrieved October 13, 2026, from https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html

Amazon Web Services. (n.d.-c). *IAM identifiers*. AWS Identity and Access Management User Guide. Retrieved October 13, 2026, from https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html

Amazon Web Services. (n.d.-d). *Working with CloudTrail event history*. AWS CloudTrail User Guide. Retrieved October 13, 2026, from https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html

Amazon Web Services. (n.d.-e). *Logging data events*. AWS CloudTrail User Guide. Retrieved October 13, 2026, from https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html

Amazon Web Services. (n.d.-f). *Policy evaluation logic*. AWS Identity and Access Management User Guide. Retrieved October 13, 2026, from https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html

Amazon Web Services. (n.d.-g). *IAM Access Analyzer policy generation*. AWS Identity and Access Management User Guide. Retrieved October 13, 2026, from https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html

CISA, FBI, NSA, Communications Security Establishment Canada, Australian Federal Police, & Australian Signals Directorate's Australian Cyber Security Centre. (2024, October 16). *Iranian cyber actors' brute force and credential access activity compromises critical infrastructure organizations* (Cybersecurity Advisory AA24-290A). Cybersecurity and Infrastructure Security Agency. Retrieved October 13, 2026, from https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-290a

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Microsoft. (2025a). *signIn resource type* (Microsoft Graph v1.0). Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0

Microsoft. (2025b). *Microsoft Entra authentication and authorization error codes*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes

Microsoft. (2026). *Block legacy authentication with Conditional Access*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication

Microsoft Security Response Center. (2024, January 19). *Microsoft actions following attack by nation state actor Midnight Blizzard*. Retrieved October 13, 2026, from https://www.microsoft.com/en-us/msrc/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard

Microsoft Threat Intelligence. (2024, January 25). *Midnight Blizzard: Guidance for responders on nation-state attack*. Microsoft Security Blog. Retrieved October 13, 2026, from https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/

MITRE. (n.d.-a). *Brute force: Password spraying (T1110.003)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1110/003/

MITRE. (n.d.-b). *Multi-factor authentication request generation (T1621)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1621/

MITRE. (n.d.-c). *Valid accounts: Cloud accounts (T1078.004)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1078/004/

MITRE. (n.d.-d). *Disable or modify tools: Disable or modify cloud log (T1685.002)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1685/002/

MITRE. (n.d.-e). *Account manipulation: Additional cloud credentials (T1098.001)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1098/001/

MITRE. (n.d.-f). *Account manipulation: Additional cloud roles (T1098.003)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1098/003/

MITRE. (n.d.-g). *Data from cloud storage (T1530)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1530/

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

OWASP Foundation. (n.d.). *2025 Top 10 risk & mitigations for LLMs and Gen AI apps*. OWASP GenAI Security Project. Retrieved October 13, 2026, from https://genai.owasp.org/llm-top-10/
