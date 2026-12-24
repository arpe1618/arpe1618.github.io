---
title: Research
icon: fas fa-flask
order: 2
---

Computer Science Freshman / Security Research

This blog contains vulnerability research, technical notes, and research logs.



## @ Open Source Contributions

### Linux Kernel KSMBD — Remote Use-After-Free 

Reported a remotely triggerable use-after-free in the KSMBD SMB2 CREATE ACL path caused by unsafe parent dentry lifetime handling. Fixed upstream and backported to stable kernel releases. Published as `CVE-2026-145918`.

[Upstream patch](https://git.kernel.org/stable/c/0383a66dabd7aa06237b9b24713c03656abeffe4)

### Linux Kernel Xen-netback — Multicast Filter Memory Corruption

Reported a race condition in concurrent multicast filter updates across network queues, allowing a guest to trigger memory corruption and host denial of service. Fixed upstream and published as `CVE-2026-145925` (`XSA-546`)

[Security advisory](https://www.openwall.com/lists/oss-security/2026/12/10/10)

### Linux Kernel Xen-netback — Hash Configuration Host DoS

Reported a stale hash configuration issue in Xen-netback control ring handling, allowing a guest to trigger a kernel BUG and host denial of service. Fixed upstream and published as `CVE-2026-145926` (`XSA-547`)

[Security advisory](https://www.openwall.com/lists/oss-security/2026/12/10/11)

### Crawl4AI — robots.txt Blind SSRF / Egress Bypass

Reported a blind SSRF in `robots.txt` fetching that bypassed Docker egress restrictions. Fixed in `0.9.4` and published as `GHSA-f77g-77vp-r96v`, `CVE-2026-109239`.

[Security advisory](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-f77g-77vp-r96v)

### Crawl4AI — Cache Freshness Blind SSRF / Egress Bypass

Reported a blind SSRF in the cache freshness check that bypassed the Docker egress proxy. Fixed in `0.9.5` and published as `GHSA-w4xc-px5p-c32w`, `CVE-2026-119122`.

[Security advisory](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-w4xc-px5p-c32w)

### Crawl4AI — Browser Context Isolation Failure / Cross-Client Data Leakage

Reported a browser context isolation failure in the Docker API server, allowing cookies and site storage to leak between API clients. Fixed in `0.9.6` and published as `GHSA-9xxj-3r64-qw54`, `CVE-2026-145591`.

[Security advisory](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-9xxj-3r64-qw54)

### OpenSSL — QUIC Stream Reassembly Memory Exhaustion

Independently reported a memory exhaustion vulnerability in QUIC stream reassembly, allowing remote denial of service. Fixed upstream and published as `CVE-2026-84785` with shared reporter credit.

[Security advisory](https://openssl-library.org/news/secadv/20261124.txt)

### Eclipse Ditto — JavaScript Payload Mapper Sandbox Escape

Reported a sandbox escape in the JavaScript payload mapper, allowing arbitrary code execution in the connectivity service. Fixed in `3.9.10` and published as `GHSA-9mpq-m32x-4q7p`, `CVE-2026-135203`.

[Security advisory](https://github.com/eclipse-ditto/ditto/security/advisories/GHSA-9mpq-m32x-4q7p)


### Eclipse Ditto — Resolved Policy View Information Disclosure

Reported an authorization bypass in the resolved policy view that exposed restricted content from imported, namespace root, and referenced policy entries. Fixed in `3.9.9` and published as `GHSA-mx63-5cwx-v3pr`, `CVE-2026-129916`.

[Security advisory](https://github.com/eclipse-ditto/ditto/security/advisories/GHSA-mx63-5cwx-v3pr)

### Eclipse Ditto — Policy Enforcer Authorization Bypass

Reported incorrect permission evaluation in multi-permission and partial permission checks, allowing revoked permissions to be treated as granted. Fixed in `3.8.15` and `3.9.9` and published as `GHSA-73pw-g56w-95h8`, `CVE-2026-129702`.

[Security advisory](https://github.com/eclipse-ditto/ditto/security/advisories/GHSA-73pw-g56w-95h8)

### Eclipse Ditto — Thing Data Disclosure via Condition Headers

Reported a missing READ authorization check when `condition` and `live-channel-condition` headers were combined, allowing disclosure of restricted Thing fields. Fixed in `3.8.15` and `3.9.9` and published as `GHSA-x88m-jq5c-jpcq`, `CVE-2026-129700`.

[Security advisory](https://github.com/eclipse-ditto/ditto/security/advisories/GHSA-x88m-jq5c-jpcq)

### Eclipse Ditto — JSON Merge Patch WRITE Authorization Bypass

Reported a regex-based deletion bypass in JSON merge patch authorization, allowing unauthorized deletion of restricted Thing fields. Fixed in `3.8.15` and `3.9.9` and published as `GHSA-5hh9-qp4v-6f56`, `CVE-2026-129699`.

[Security advisory](https://github.com/eclipse-ditto/ditto/security/advisories/GHSA-5hh9-qp4v-6f56)

### vLLM — Structured Output ReDoS / Regex Timeout Bypass

Reported a ReDoS vulnerability in the LM Format Enforcer backend, where JSON Schema pattern handling bypassed existing regex timeout protections, allowing remote denial of service. Fixed in `0.35.0` and published as `GHSA-qqw6-r66r-xhgx`.

[Security advisory](https://github.com/vllm-project/vllm/security/advisories/GHSA-qqw6-r66r-xhgx)

### MCP Rust SDK — OAuth Discovery SSRF Bypass

Independently reported an SSRF bypass in `rmcp` OAuth discovery that allowed DNS hostnames resolving to internal IP addresses to bypass existing SSRF protections. Fixed in `3.7.0` and published as `GHSA-5p52-q7pq-9fq2`.

[Security advisory](https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-5p52-q7pq-9fq2)

### watermarks-remover — ReDoS in SVG / ODT Metadata Processing

Reported a ReDoS affecting SVG and ODT metadata stripping. Fixed upstream by replacing the affected regex-based paths with linear-time processing. Fixed in 'v0.6.0'.

`GHSA-7vpp-96qp-j9wh`

[Fix PR #147](https://github.com/guillaumemeyer/watermarks-remover/pull/147)

### OpenClaw — Attachment Filename Handling

Contributed a fix for attachment filename handling when source paths ended in `.` or `..`. Merged as PR `#135135` and released in `v2026.9.1`.

[PR #135135](https://github.com/openclaw/openclaw/pull/135135)


### OpenClaw — Ambiguous Capability-Scoped Request Paths

Identified inconsistent Gateway routing caused by ambiguous capability-scoped request paths. The fix was incorporated into PR `#190863` with co-author credit and released in `v2026.11.4`.

[Original PR #146923](https://github.com/openclaw/openclaw/pull/146923) · [Merged PR #190863](https://github.com/openclaw/openclaw/pull/190863)

### OpenClaw — Terminal Bidi Spoofing in Node Pairing

Identified a bidirectional-control spoofing issue in the pending node pairing UI. The fix was incorporated into PR `#186502` with co-author credit and released in `v2026.11.5`.

[Original PR #150599](https://github.com/openclaw/openclaw/pull/150599) · [Merged PR #186502](https://github.com/openclaw/openclaw/pull/186502)

## @ Responsible Disclosure

### Nexon

Received reward from 파인더갭(Nexon) bug bounty program for reporting a security vulnerability

### SpaceXSI

Received reward from HackerOne(SpaceXSI) bug bounty program for reporting a security vulnerability

### LangChain

Received reward from Intigriti(LangChain) bug bounty program for reporting a security vulnerability

### VTubeStudio

Received reward from DenchiSoft’s bug bounty program for reporting a security vulnerability (2 items)

### VSeeFace / OpenSeeFace — Unsafe BinaryFormatter Deserialization

Reported unsafe `BinaryFormatter` deserialization in expression model loading. Fixed in VSeeFace `1.13.38c5` and OpenSeeFace `1.20.5`. 

[Write up](https://arpe1618.github.io/posts/openseeface-binaryformatter-deserialization/)
[OpenSeeFace patch](https://github.com/emilianavt/OpenSeeFace/commit/a8b4c9979b9214434aa5f1c2e063d9ebd0d49d43)

### Netis EAP930 — Undocumented Debug Backdoor (CVE-2026-112360)

Reported an undocumented debug backdoor in the Netis EAP930 access point firmware. Published as `CVE-2026-112360` 

[CVE Record](https://www.cve.org/CVERecord?id=CVE-2026-112360) 

### Little LUMI Model (꼬미) — Workshop Subscription Plugin Code Execution + 2 Additional Issues

Discovered and responsibly disclosed three security vulnerabilities affecting Workshop content and locally installed mods.

- **Workshop Plugin Code Execution:** Identified a path where subscribing to a Workshop item could lead to arbitrary Java code execution on the next application launch, without explicit user consent.

- **Unsafe Language Resource Loadin:** Discovered that locally installed mods could trigger arbitrary code execution during application startup through unsafe language resource loading.

- **XML External Entity Injection:** Identified an XXE vulnerability in the character selection XML parser that allowed locally installed mods to expose local file contents through the application UI.

They fixed in `1.3.0`.

[Patch notes — v1.3.0](https://store.steampowered.com/news/app/5075020/view/689768324345626714?l=english)


## @ Links

- [GitHub](https://github.com/arpe1618)
- [X](https://x.com/arpe1618)

## @ Personal 

[Vtuber-Related](https://docs.google.com/document/d/1UxyZq_L88SX6UWKHLOzcZJgBrb7TZpNgYPHm6CfxLfE/edit?tab=t.0)

