# Session 02 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O2.1 — Explain the zero trust tenets of NIST SP 800-207 using a hybrid enterprise example** (Understand).
- **O2.2 — Analyse a network diagram to locate segmentation and trust-boundary weaknesses** (Analyse).
- **O2.3 — Justify control placement for a hybrid on-prem/cloud architecture using defence-in-depth** (Evaluate).

**Alignment.** NICE Framework Work Roles DD-WRL-001 Cybersecurity Architecture (supporting role for this session) and PD-WRL-001 Defensive Cybersecurity · CompTIA CySA+ CS0-004 Domain 1.0 Security Operations, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST SP 800-207 Zero Trust Architecture · NIST CSF 2.0 Protect function (PR).

**Where this session sits.** Session 01 ended with an intrusion that moved from a user workstation to a payments server through a firewall rule nobody remembered. That is an architecture failure as much as a detection failure. Cybersecurity 101 introduced firewalls, VLANs, VPNs and the idea of least privilege as separate controls. This session puts them together: how a bank's network is divided into zones, where the trust boundaries are, how identity and cloud services change the picture, what NIST means by zero trust, and how to argue for where a control should go. The lab is a practice exercise: you critique the fictional Gulf Meridian Bank's hybrid network from its diagram and a week of firewall flows, then propose a redesign.

## 1. Architecture is a security control

Security architecture is the arrangement of systems, networks, identities and controls so that the organisation's security requirements are met by design rather than by heroic monitoring. A SOC analyst meets architecture every day, usually without the word: "why could this workstation reach the database at all?" is an architecture question.

Two ideas carry most of this session.

A **trust boundary** is any line where the level of trust changes: between the internet and the bank, between the user network and the server network, between the bank and a supplier, between an on-premises network and a cloud tenant, and between an ordinary user and an administrator. Data and requests that cross a trust boundary must be checked; that is where firewalls, proxies, authentication prompts and inspection belong.

A **data flow** is a path along which data or requests travel between two components, with a protocol, a direction and a purpose. Architecture reviews work from flows because flows are what controls allow or deny. NIST CSF 2.0 makes keeping this view an outcome in its own right: ID.AM-03 reads "Representations of the organization's authorized network communication and internal and external network data flows are maintained" (NIST, 2024). If nobody can say which flows are authorised, nobody can say which flows are wrong.

The Protect function of CSF 2.0 groups the outcomes that architecture delivers into five categories (NIST, 2024):

| Category | ID | What it protects, in architecture terms |
|---|---|---|
| Identity Management, Authentication, and Access Control | PR.AA | Who and what may access each resource, how they prove it, and with which privileges |
| Awareness and Training | PR.AT | People who operate and use the architecture know their part |
| Data Security | PR.DS | Data at rest, in transit and in use; backups |
| Platform Security | PR.PS | Configuration, software, hardware and logging of the platforms themselves |
| Technology Infrastructure Resilience | PR.IR | Networks and environments protected from unauthorised logical access and usage; resilience and capacity |

This session lives mainly in PR.AA and PR.IR. PR.IR-01 states the network outcome plainly: "Networks and environments are protected from unauthorized logical access and usage" (NIST, 2024). Session 03 covers PR.PS (hardening), and Sessions 04 and 05 cover the Detect function that watches the boundaries you design here.

## 2. Segmentation and trust boundaries

**Segmentation** divides a network into zones that hold systems with similar trust and function, and controls the traffic between zones at **enforcement points**: firewalls, routers with access lists, cloud security groups, proxies and gateways. A VLAN on its own separates broadcast domains; it becomes a security boundary only when traffic between VLANs passes an enforcement point with a policy.

A typical bank uses zones like these:

| Zone | Holds | Trust level | Typical inbound rule |
|---|---|---|---|
| Internet | Customers, attackers, suppliers, staff at home | None | — |
| DMZ (perimeter) | Reverse proxies and web application firewalls, mail relays, VPN gateways, outbound proxies | Low: exposed by design | Only the published services, on their ports |
| User networks | Workstations in head office and branches | Medium: users browse, open email and run what they are given | Very little: user devices are clients, not servers |
| Application tier | Internet banking, APIs, internal applications, mail | Medium-high | From the DMZ and users, on application ports only |
| Data tier / core | Core banking database, card systems, payment switches | Highest | From the application tier only, on database and API ports |
| Management | Jump hosts, privileged access tools, SIEM, configuration management | Highest: it controls everything else | From administrators, through strong authentication |
| Backup | Backup servers and storage | Highest: the last line of recovery | Nothing inbound except administration; the backup server pulls |
| Cloud tenant | Cloud workloads | Set by design, enforced by security groups | Through cloud load balancers and the site-to-site link |
| Supplier access | Vendor connections | Low | Only to a controlled entry point |

Three directions of traffic need separate thought:

- **North-south** traffic crosses the edge (internet to DMZ, users to the internet through a proxy). Firewalls and proxies here are the oldest and best-understood controls.
- **East-west** traffic moves between internal zones or between hosts in the same zone. Most of an intrusion's lateral movement is east-west, which is why Session 01's adversary went from a user workstation to a payments server.
- **Management** traffic (Remote Desktop, SSH, WinRM, hypervisor and switch consoles) can change any system it reaches. It deserves its own path and its own authentication.

### Principles of good segmentation

1. **Default deny.** Traffic between zones is blocked unless a documented rule allows it, with a business owner and a reason. An "any port" or "any destination" rule between zones defeats the zone.
2. **Tiering.** Requests pass through each tier in turn: internet → DMZ → application → data. A rule that lets the DMZ or a user workstation talk directly to the database **skips a tier** and removes the application's checks (authentication, input validation, logging) from the path.
3. **Administration through one door.** Administrative protocols reach servers only from a jump host or privileged access workstation in the management zone, where strong authentication, session recording and monitoring apply. Administration straight from a user workstation exposes administrator credentials on the machine most likely to be phished.
4. **Encrypt across boundaries.** Traffic that crosses a trust boundary is encrypted, so that a compromise of one zone does not expose credentials and data in transit from another.
5. **Control egress.** Servers rarely need to start connections to the internet; when they do, the destination is known. Outbound traffic from the data tier straight to the internet is both an exfiltration path and a command-and-control path.
6. **Protect recovery.** Backup systems should pull from the systems they protect; ordinary users should not be able to reach them. Ransomware operators look for backups first.
7. **Expire exceptions.** Temporary rules (for a migration, a project, a vendor visit) carry an end date and are reviewed. Session 01's intrusion used a migration rule from the year before.

### Common weaknesses in a flow table

When you review a firewall rule set or a flow log, these patterns recur. Each is a question to ask, not an automatic verdict:

| Pattern | Why it matters | Question to ask |
|---|---|---|
| Tier skipping (DMZ or users straight to the data tier) | Removes application controls; one compromised host reaches the crown jewels | Which application should sit in the middle? |
| Administrative protocol from a user network | Admin credentials on a phishable host; bypasses the jump host's controls | Can this administration move to the jump host? |
| Cleartext protocol across a boundary | Credentials and data readable in transit | Does the protocol support encryption, or can it be tunnelled? |
| "Any" port, service or destination | The rule allows far more than its purpose | Which ports does the business purpose actually need? |
| Direct supplier path to an internal zone | The supplier's security becomes yours; usually no MFA | Can the supplier come through the controlled entry point instead? |
| Cloud workload reaching the data tier | The cloud tenant becomes part of the most sensitive zone | Can the data be served through an API with its own controls? |
| Internet exposure of administration in the cloud | A management port open to every address on the internet | Can administration go through the private link or a bastion? |
| MFA exemptions | Exceptions are where attackers look first | Who owns the exemption, and when does it end? |
| Flat zones (every host reaches every host inside a zone) | Lateral movement inside the zone is unimpeded | Do these hosts need to talk to each other at all? |

### Segmentation and regulation

Regulators and standards treat segmentation as a way to limit what an attacker can reach and what an assessment must cover. In card payments, segmenting the systems that store, process or transmit card data from the rest of the network is not itself a PCI DSS requirement, but it is how a bank keeps the scope of its PCI DSS assessment manageable, and segmentation that is relied on for scope must be shown to work (PCI Security Standards Council, 2024). Session 09 returns to how CBUAE, UAE IA and PCI DSS requirements are mapped; this session does not quote clause numbers.

## 3. Identity and access management

Cloud services, remote work and suppliers mean that much of a bank's access no longer passes through its own network. **Identity** (who or what is asking, and how sure we are) has become a boundary of its own. Identity and access management (IAM) covers:

- **Identification and authentication.** Each user, service and device has an identity bound to credentials (CSF PR.AA-01 to PR.AA-03). Multifactor authentication (MFA) combines factors from different categories; phishing-resistant methods such as FIDO2 security keys resist the push-bombing and credential-relay attacks you met in Session 01's reading on the AA24-290A advisory.
- **Federation and single sign-on (SSO).** An identity provider authenticates the user once and issues assertions (SAML, OpenID Connect) that applications trust. This concentrates both control and risk: the identity provider and its signing keys become crown jewels, and CSF PR.AA-04 requires that "identity assertions are protected, conveyed, and verified" (NIST, 2024).
- **Authorisation.** Role-based access control (RBAC) grants permissions to roles; attribute-based access control (ABAC) decides from attributes of the subject, resource and context. Either way, CSF PR.AA-05 sets the outcome: "Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties" (NIST, 2024).
- **Privileged access.** Administrator accounts are separate from everyday accounts, used only from hardened administration paths (jump hosts, privileged access workstations), granted just in time where possible, and recorded. Session 01's intrusion turned on a support engineer's privileged credentials cached on a user workstation.
- **Non-human identities.** Service accounts, API keys and cloud roles often hold more privilege than any person and never use MFA. Inventory them, give each an owner, restrict where they can log on from, and rotate their secrets.
- **Lifecycle.** Joiners get only what their role needs, movers lose what their old role needed, and leavers lose everything on their last day. Access reviews catch what the process missed.

Identity and network controls work together. A firewall rule that allows the user network to reach a jump host on port 443 is half a control; the other half is the jump host demanding MFA for every session.

## 4. Zero trust: NIST SP 800-207

NIST Special Publication 800-207, *Zero Trust Architecture*, was published in August 2020 by Rose, Borchert, Mitchell and Connelly (Rose et al., 2020). It defines the idea in its abstract: zero trust "is the term for an evolving set of cybersecurity paradigms that move defenses from static, network-based perimeters to focus on users, assets, and resources", and it "assumes there is no implicit trust granted to assets or user accounts based solely on their physical or network location (i.e., local area networks versus the internet) or based on asset ownership (enterprise or personally owned)". A zero trust architecture (ZTA) is an enterprise cybersecurity architecture based on zero trust principles and "designed to prevent data breaches and limit internal lateral movement" (Rose et al., 2020).

Zero trust is not a product. It is a set of principles applied over time to an existing estate, and the publication says plainly that the tenets "are the ideal goal" and may not all be fully implemented in their purest form (Rose et al., 2020).

### The seven tenets, with a hybrid bank example

| # | Tenet (NIST SP 800-207, section 2.1) | What it means at a hybrid bank |
|---|---|---|
| 1 | All data sources and computing services are considered resources | The core banking database, the cloud analytics tenant, the SaaS email service and the card switch are all resources with an owner and an access policy, wherever they run |
| 2 | All communication is secured regardless of network location | A request from a head-office workstation meets the same security requirements as one from the internet: encrypted, integrity-protected and authenticated. "It's on the internal network" is not a reason to trust it |
| 3 | Access to individual enterprise resources is granted on a per-session basis | Logging on to the staff portal does not open the core banking database; each resource is a separate decision, with least privilege for the task |
| 4 | Access to resources is determined by dynamic policy, including the observable state of client identity, application/service, and the requesting asset, and may include other behavioural and environmental attributes | A teller's request is allowed from a managed, patched branch device during branch hours, and challenged or refused from an unmanaged laptop at 03:00 |
| 5 | The enterprise monitors and measures the integrity and security posture of all owned and associated assets | Device health (patch level, endpoint protection running, disk encryption) feeds the access decision; a server whose endpoint agent stops reporting loses access until it is fixed |
| 6 | All resource authentication and authorization are dynamic and strictly enforced before access is allowed | MFA and authorisation checks happen before each session and are re-evaluated during it, for example on a new resource, unusual activity or elapsed time |
| 7 | The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture | Access logs, flow data and device state go to the SIEM and are used to refine policy, not only to investigate incidents |

The tenet wording in the first column is quoted or closely paraphrased from section 2.1 (Rose et al., 2020).

### Logical components

NIST describes zero trust in terms of a few logical components (Rose et al., 2020):

| Component | Role in the publication | Hybrid bank example |
|---|---|---|
| Policy engine (PE) | Makes "the ultimate decision to grant access to a resource for a given subject", using enterprise policy and external inputs in a trust algorithm, and logs the decision | The conditional-access engine of the identity provider, or the decision service of an access gateway |
| Policy administrator (PA) | Establishes or shuts down the communication path between subject and resource by commanding the PEPs, and issues session-specific credentials; executes the PE's decision | The component that tells the gateway to open or close a session |
| Policy enforcement point (PEP) | Enables, monitors and terminates connections between subject and resource | A reverse proxy or access gateway in front of the staff portal; an agent on the laptop; a micro-segmentation gateway in front of the database |

The PE and PA together form the **policy decision point** (PDP). They draw on data sources that NIST lists alongside the core components, including continuous diagnostics and mitigation (device state), industry compliance requirements, threat intelligence feeds, network and system activity logs, data access policies, enterprise public key infrastructure, identity management and SIEM (Rose et al., 2020). Beyond the PEP sits the **implicit trust zone** holding the resource; NIST's aim is to make that zone as small as possible.

### Deployment approaches

The publication describes three approaches, which real estates mix (Rose et al., 2020):

- **Enhanced identity governance:** access policy is built mainly on identity and assigned attributes. It suits SaaS and cloud services the enterprise cannot place its own gateways in front of.
- **Micro-segmentation:** individual resources or small groups sit on their own segment behind a gateway (next-generation firewall, intelligent switch or host-based agent) acting as the PEP. NIST notes this still requires an identity governance programme to function fully.
- **Network infrastructure and software-defined perimeters:** an overlay network in which the PA configures the network to admit only approved sessions.

### Maturity, not a switch

CISA's Zero Trust Maturity Model, version 2.0 (April 2023), organises the journey into five pillars (Identity, Devices, Networks, Applications and Workloads, and Data) with three cross-cutting capabilities (Visibility and Analytics, Automation and Orchestration, and Governance), and describes each pillar at four stages: Traditional, Initial, Advanced and Optimal (CISA, 2023). It was written for US federal agencies, but its structure is a useful checklist for any organisation planning where to start.

Zero trust does not make segmentation obsolete. Micro-segmentation is one of NIST's deployment approaches, and network location still feeds the trust algorithm as an attribute. What changes is that location alone never grants access.

## 5. Cloud and the shared responsibility model

When a bank runs workloads in a public cloud, security duties are split between the provider and the customer. AWS summarises the split as the provider being responsible for "security of the cloud" (the infrastructure that runs its services) and the customer for "security in the cloud", with the customer's share "determined by the AWS Cloud services that a customer selects"; for a virtual machine, the customer manages the guest operating system, its updates and security patches, the software installed on it and the firewall rules that protect it (Amazon Web Services, n.d.).

Microsoft's documentation gives the split by service model (Microsoft, 2026):

| Responsibility | On-premises | IaaS | PaaS | SaaS |
|---|---|---|---|---|
| Customer data | Customer | Customer | Customer | Customer |
| Configurations and settings | Customer | Customer | Customer | Customer |
| Identities and users | Customer | Customer | Customer | Customer |
| Client devices | Customer | Customer | Customer | Shared |
| Applications | Customer | Customer | Shared | Shared |
| Network controls | Customer | Customer | Shared | Microsoft |
| Operating system | Customer | Customer | Microsoft | Microsoft |
| Physical hosts, network and datacentre | Customer | Microsoft | Microsoft | Microsoft |

Microsoft states that for all cloud deployment types, the customer owns its data and identities, and always retains responsibility for data, endpoints, accounts and access management (Microsoft, 2026). In practice, most cloud incidents are failures on the customer's side of the line: exposed storage, administrative ports open to the internet, over-privileged roles and missing logging.

**Hybrid connectivity** adds new trust boundaries. A site-to-site VPN or private link joins the cloud tenant's virtual network to the on-premises network; cloud **security groups** and network security groups play the role of firewalls for cloud workloads; and identity federation lets on-premises identities sign in to cloud services. Each is a place to apply the segmentation principles of section 2: which on-premises zones may the cloud reach, and through what? A link that lets a cloud analytics workload query the core banking database directly has quietly made the cloud tenant part of the data tier.

## 6. Defence in depth and control placement (O2.3)

**Defence in depth** layers independent controls so that the failure of one does not mean the failure of all. "Independent" is the important word: two controls that fail for the same reason (both rely on the same password, or both are managed from the same compromised console) are one control.

Controls can be classified by what they do (preventive, detective, corrective) and by where they sit. A placement argument answers five questions:

1. **Which threat and which flow?** Name the adversary behaviour (for example, lateral movement by Remote Desktop with stolen credentials) and the path it uses.
2. **Which boundary?** Place the control at the trust boundary the path crosses, as close as practical to the resource it protects. A control at the internet edge does nothing for east-west movement.
3. **What does it stop or reveal?** State whether it prevents, detects or limits damage, and what an attacker must do to get past it.
4. **What if it fails?** Name the next layer that would stop or detect the same behaviour.
5. **What does it cost the business?** Availability, latency, user friction, operating effort. A control that people work around is not a control.

A worked example for the bank's ATM vendor, who today connects straight to an ATM switch with Remote Desktop and no MFA:

| Layer | Control and placement | Type | Why here |
|---|---|---|---|
| Identity | Named vendor accounts with phishing-resistant MFA at the jump host gateway | Preventive | Ties every session to a person; stolen passwords alone fail |
| Network | Edge rule allows the vendor only to the jump host on 443; the direct rule to the switch is removed | Preventive | Removes the bypass; one controlled entry point |
| Administration | Jump host brokers RDP to the ATM switch, with session recording and just-in-time approval | Preventive and detective | Privileged actions happen in an observed place |
| Monitoring | Jump host and switch logs to the SIEM; alert on vendor sessions outside an approved change window | Detective | Catches misuse of a valid session |
| Recovery | Switch configuration backed up and integrity-checked | Corrective | Limits the damage if the other layers fail |

Notice that each layer would still stand if the one above it failed, and that the argument names the threat, the boundary and the fallback for each. That is what "justify control placement" means in the lab.

## 7. Critiquing a network design (O2.2)

A repeatable method keeps an architecture review from turning into a list of opinions:

1. **Inventory.** List the zones, the systems in each, and how sensitive each system is (data held, business criticality, regulatory scope).
2. **Draw the boundaries.** Mark every line where trust changes, including supplier and cloud connections and the administrative plane.
3. **List the flows.** From the firewall rules, flow logs or diagram: source, destination, port, protocol, encryption, authentication, business purpose.
4. **Compare with the intended policy.** For each flow that crosses a boundary: is it approved, is it encrypted, does it authenticate strongly where it must? Flows inside one zone are outside a zone policy, but note them for the flat-network question.
5. **Rate each finding.** How likely is abuse (exposure, attacker interest) and what would it reach (sensitivity of the destination)? A tier-skipping path into the core banking database outranks cleartext syslog to the SIEM, even though both are findings.
6. **Propose a redesign.** For each finding, the change, the control placement argument (section 6) and the business impact. Where a flow is needed, the answer is usually to move it to the right path, not to delete it.
7. **Check against zero trust.** Which tenets does the redesign advance? Per-session access to the database, device posture at the jump host and strict authentication for suppliers are tenets 3, 5 and 6 in practice.

Two cautions. First, a policy violation is not automatically the worst risk: a perfectly approved flow can still be dangerous, and a flat zone may be the biggest problem in a network with no formal violations. Second, the business purpose column matters: a finding that ignores why a flow exists will be rejected, and a redesign that keeps the purpose while removing the risk will be adopted.

## Case study

**Target, 2013: a supplier credential and an under-segmented network.** In December 2013 the US retailer Target announced that attackers had stolen payment card data. In its press release of 19 December 2013, Target said: "Approximately 40 million credit and debit card accounts may have been impacted between Nov. 27 and Dec. 15, 2013" (Target Corporation, 2013).

In February 2014, the journalist Brian Krebs reported, citing sources, that the attackers first entered Target's network on 15 November 2013 using network credentials stolen from Fazio Mechanical Services, a refrigeration and HVAC contractor (Krebs, 2014a). Fazio stated that its "data connection with Target was exclusively for electronic billing, contract submission and project management" (Krebs, 2014a). In a follow-up, Krebs reported that, according to two sources, the credentials had been stolen through an email malware attack on the contractor, and noted that how the attackers moved from systems used by suppliers to the network segment holding the point-of-sale devices had not been established publicly (Krebs, 2014b).

On 26 March 2014 the majority staff of the US Senate Committee on Commerce, Science and Transportation released *A "Kill Chain" Analysis of the 2013 Target Data Breach*. As reported by Information Security Media Group, the report concluded that Target gave network access to a vendor that "did not appear to follow broadly accepted information security practices", that the attackers moved from less sensitive areas of the network to areas storing consumer data, which suggests Target "failed to properly isolate its most sensitive network assets", and that Target apparently did not respond to multiple automated warnings from its intrusion-detection software (Roman, 2014). The report itself was based on media reports and expert analyses rather than new forensic evidence (Roman, 2014).

**Lessons for architecture:**

1. **A supplier's connection is a trust boundary.** Access granted "only for billing" was still a foothold. Supplier access needs its own entry point, strong authentication and the least privilege the purpose requires (sections 3 and 6).
2. **Segmentation must hold between business functions, not only at the edge.** The path from a supplier-facing system to payment systems should have crossed several enforcement points with default-deny rules (section 2).
3. **Detection and architecture depend on each other.** Alerts that nobody acts on do not compensate for a flat path, and a well-segmented network still needs someone watching its boundaries.
4. **Zero trust tenets map directly onto the failures.** Per-session access (tenet 3) and strict authentication before access (tenet 6) would have made a billing credential useless for anything but billing.

**Discussion.** Gulf Meridian Bank's ATM vendor has a permanent direct rule to an ATM switch, and its card-switch vendor comes through the jump host with MFA. The vendor manager says both vendors are "equally trusted". Using the Target case and the tenets, argue whether the two arrangements carry the same risk, and what you would change first.

## Key terms

| Term | Definition |
|---|---|
| Trust boundary | A line where the level of trust changes; data and requests crossing it must be checked |
| Data flow | A path for data or requests between two components, with protocol, direction and purpose |
| Segmentation | Dividing a network into zones and controlling traffic between them at enforcement points |
| Enforcement point | A firewall, access list, security group, proxy or gateway that applies policy to traffic |
| North-south / east-west traffic | Traffic crossing the edge / traffic between internal zones or hosts |
| Tier skipping | A flow that bypasses an intermediate tier, such as users or the DMZ reaching the data tier directly |
| Jump host | A hardened server in the management zone through which administrators reach other systems |
| Least privilege / separation of duties | Only the access a task needs / no one person controls every step of a sensitive process |
| Zero trust | NIST: paradigms that move defences from network perimeters to users, assets and resources, with no implicit trust based on location or ownership |
| Policy engine / administrator / enforcement point | NIST SP 800-207 components that decide on access / set up or tear down the session / enable, monitor and terminate the connection |
| Shared responsibility model | The division of security duties between a cloud provider and its customer, which varies by service model |
| Defence in depth | Layered, independent controls so that one failure does not defeat the whole defence |

## Summary

- Architecture decides what an attacker can reach after the first foothold. Reviews work from trust boundaries and data flows, and CSF 2.0 expects authorised flows to be documented (ID.AM-03) and networks protected from unauthorised logical access (PR.IR-01).
- Good segmentation means default deny between zones, tiers that are not skipped, administration through one controlled door, encryption across boundaries, egress control, protected backups and expiring exceptions.
- Identity is a boundary too: MFA, federation, least privilege and separation of duties (PR.AA-05), privileged access paths and owned service accounts.
- NIST SP 800-207 defines zero trust by seven tenets, the policy engine, policy administrator and policy enforcement points, and three deployment approaches; CISA's maturity model gives five pillars and four stages for the journey.
- In the cloud, the provider secures the cloud and the customer secures what it puts in it; data, identities, endpoints and access management always stay with the customer. Hybrid links create new trust boundaries.
- Justify each control by threat, boundary, effect, fallback layer and business cost; critique a design by comparing flows with the intended policy, rating findings by exposure and sensitivity, and redesigning paths rather than deleting purposes.

## References

Amazon Web Services. (n.d.). *Shared responsibility model*. Retrieved October 13, 2026, from https://aws.amazon.com/compliance/shared-responsibility-model/

CISA. (2023). *Zero trust maturity model* (Version 2.0). Cybersecurity and Infrastructure Security Agency. Retrieved October 13, 2026, from https://www.cisa.gov/zero-trust-maturity-model

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Krebs, B. (2014a, February 5). *Target hackers broke in via HVAC company*. Krebs on Security. Retrieved October 13, 2026, from https://krebsonsecurity.com/2014/02/target-hackers-broke-in-via-hvac-company/

Krebs, B. (2014b, February 12). *Email attack on vendor set up breach at Target*. Krebs on Security. Retrieved October 13, 2026, from https://krebsonsecurity.com/2014/02/email-attack-on-vendor-set-up-breach-at-target/

Microsoft. (2026, August 24). *Shared responsibility in the cloud*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

PCI Security Standards Council. (2024). *Payment Card Industry Data Security Standard* (Version 4.0.1). Retrieved October 13, 2026, from https://www.pcisecuritystandards.org/document_library/

Roman, J. (2014, March 26). *Senate report analyzes Target breach*. BankInfoSecurity, Information Security Media Group. Retrieved October 13, 2026, from https://www.bankinfosecurity.com/senate-report-analyzes-target-breach-a-6677

Rose, S., Borchert, O., Mitchell, S., & Connelly, S. (2020). *Zero trust architecture* (NIST Special Publication 800-207). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-207

Target Corporation. (2013, December 19). *Target confirms unauthorized access to payment card data in U.S. stores* [Press release]. Retrieved October 13, 2026, from https://corporate.target.com/press/release/2013/12/target-confirms-unauthorized-access-to-payment-card-data-in-u-s-stores
