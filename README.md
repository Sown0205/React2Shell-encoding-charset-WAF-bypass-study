# Charset Encoding as a WAF Bypass Primitive: An Empirical Study of the React2Shell Attack Chain

**Author: Bui Thai Son**

*Independent Security Research*

**Abstract** — Web Application Firewalls (WAFs) are a critical defense layer against injection attacks, yet they overwhelmingly assume UTF-8 or ASCII encoding when inspecting HTTP request bodies. This assumption creates an *impedance mismatch* when backend parsers accept alternative character encodings declared per-part in multipart/form-data requests. We present a systematic empirical study of 8 character encodings tested against a realistic WAF-protected deployment of a Next.js application vulnerable to CVE-2025-55182 (React2Shell), a CVSS 10.0 pre-authentication remote code execution vulnerability. Our results show that UTF-16LE is the *only* encoding that achieves both WAF bypass and successful RCE, while UTF-16BE bypasses the WAF but fails at the application layer, and Base64 is caught by OWASP CRS decode transforms that cloud WAFs lack. CJK encodings (Shift_JIS, ISO-2022-JP, GB18030) preserve ASCII bytes and are blocked outright. We identify two independent defense layers in the OWASP Core Rule Set — charset-specific rules and decode transforms — that are absent from major cloud WAF offerings such as AWS WAF. Our 8-encoding empirical matrix, bypass classification taxonomy, and partial-failure analysis are novel contributions that complement existing structural-mutation research.

*Index Terms* — WAF bypass, character encoding, multipart/form-data, ModSecurity, OWASP CRS, React Flight Protocol, prototype pollution, CVE-2025-55182


## I. Introduction

Web Application Firewalls inspect HTTP traffic to block known attack patterns before they reach the application. Rule-based WAFs such as ModSecurity with the OWASP Core Rule Set (CRS) match request body content against regular expressions designed for ASCII and UTF-8 encoded payloads. Cloud-managed WAFs, including AWS WAF, Cloudflare WAF, and Azure WAF, provide similar managed rule sets. All of these systems share a common assumption: the bytes they inspect are encoded in UTF-8 or a compatible single-byte encoding.

This assumption breaks when a backend application parser accepts alternative character encodings. The multipart/form-data content type, defined in RFC 7578, allows each part to declare its own `charset` parameter in the part's `Content-Type` header. When a parser such as Busboy — the multipart parser used internally by Next.js — honors this per-part charset declaration and decodes the bytes accordingly, the WAF inspects the raw (encoded) bytes while the application reconstructs the original payload from the decoded string. We term this class of bypass a *content-encoding differential*, distinct from the structural parsing discrepancies studied in prior work.

The practical severity of this bypass class is demonstrated through CVE-2025-55182, commonly known as React2Shell [9]. This vulnerability carries a CVSS score of 10.0 and enables pre-authentication remote code execution (RCE) in Next.js applications using the App Router. The vulnerability resides in the React Flight Protocol deserializer, specifically in the `getOutlinedModel()` function, which lacks a `hasOwnProperty` check, enabling prototype pollution that leads to arbitrary command execution via `execSync()`. When combined with a charset-encoding WAF bypass, an attacker can deliver the React2Shell payload through a WAF without triggering any detection rules.

Prior work in this area falls into two categories. WAFFLED [1] conducted large-scale fuzzing of WAF parsing discrepancies, discovering 1,207 bypasses across five cloud WAFs and ModSecurity. However, all 1,207 bypasses exploit *structural* mutations — boundary manipulation, header duplication, Content-Type parameter abuse — while keeping the payload itself in ASCII. The payload bytes are never re-encoded. Separately, Hacktron [2] documented a $170,000 bug bounty campaign against Vercel's WAF, confirming that UTF-16LE encoding bypasses Vercel's Coraza-based WAF. However, Hacktron tested only one encoding against one WAF with no systematic comparison.

No prior work has: (a) tested multiple character encodings systematically against the same WAF configuration, (b) analyzed at the per-rule and per-transform level which CRS defenses catch which encodings, or (c) explained why certain encodings bypass the WAF but fail to produce successful RCE at the application layer.

**Contributions.** We present:

1. A systematic empirical study of 8 character encodings across two dimensions — WAF evasion and application-layer RCE — against a realistic lab deployment.
2. A bypass classification taxonomy identifying three encoding classes: null-byte interleaving, content transformation, and ASCII-transparent.
3. An analysis of two independent CRS defense layers — charset-specific rules and decode transforms — that are absent from major cloud WAFs.
4. Partial-failure analysis explaining why UTF-16BE and Base64 bypass the WAF but fail to produce correct RCE output.

![Fig. 1. Attack overview: UTF-8 payload blocked by WAF (10 rules, anomaly score 50) versus UTF-16LE payload bypassing WAF (0 rules, score 0) achieving RCE.](figures/fig01_attack_overview.svg)

The remainder of this paper is organized as follows. Section II provides background on the React2Shell vulnerability, the Busboy parser, and WAF architecture. Section III describes our threat model and lab setup. Section IV details the methodology. Section V presents results. Section VI analyzes CRS defense-in-depth. Section VII discusses findings in context of prior work. Section VIII presents mitigations. Section IX concludes.


## II. Background

### A. CVE-2025-55182 (React2Shell)

CVE-2025-55182 is a pre-authentication remote code execution vulnerability in Next.js versions 15.0.0 through 16.0.6, arising from the React Flight Protocol deserializer [9]. The React Flight Protocol is a wire format used by React Server Components to serialize component trees, promises, and other React primitives between server and client. The protocol uses a `$`-prefixed reference syntax to encode typed values.

The vulnerability resides in the `decodeReply()` function, which processes incoming multipart/form-data bodies containing Flight-encoded data. The root cause is a missing `hasOwnProperty` check in `getOutlinedModel()`: when the deserializer processes a JSON object, it assigns properties directly to the model without verifying that the property name is not `__proto__`. This enables prototype pollution on the internal model objects.

The attack requires two multipart fields:

- **Field "0"**: A JSON object containing a prototype pollution gadget that sets `__proto__._prefix` to a JavaScript string invoking `process.mainModule.require('child_process').execSync()`.
- **Field "1"**: The string `"$@0"`, a Flight lazy reference that triggers resolution of chunk 0, executing the pollution chain.

Command output is exfiltrated through the Flight error digest mechanism. The injected JavaScript throws `Object.assign(new Error('NEXT_REDIRECT'), {digest: commandOutput})`, which Next.js catches and serializes as a Flight error chunk: `1:E{"digest":"command output here"}`.

The attack vector is a single HTTP POST request with a `Next-Action` header and a `multipart/form-data` body. No Server Actions need to be defined in the application — the vulnerable `decodeReply()` path is always reachable through the App Router. The vulnerability was fixed in Next.js 16.0.7, 15.1.2, and 14.2.18, and in React 19.2.3.

![Fig. 2. React Flight deserialization chain: from HTTP POST through Busboy charset decode, decodeReply(), the missing hasOwnProperty check in getOutlinedModel(), prototype pollution leading to execSync(), and output exfiltration via NEXT_REDIRECT error digest.](figures/fig02_flight_deser_chain.svg)

### B. Busboy Multipart Parser

Busboy is the multipart/form-data parser used internally by Next.js to process incoming request bodies. When a multipart part declares a charset via its `Content-Type` header (e.g., `Content-Type: text/plain; charset=UTF-16LE`), Busboy uses that charset to decode the part's raw bytes into a JavaScript string.

Analysis of Busboy's source code (`lib/utils.js`, function `getDecoder()`) reveals four explicit decode paths and one fallback:

| Charset Values | Decode Function | Runtime |
|---|---|---|
| `utf-8`, `utf8` | `Buffer.utf8Slice` | Native V8 |
| `latin1`, `ascii`, `iso-8859-1`, `windows-1252` | `Buffer.latin1Slice` | Native V8 |
| `utf-16le`, `utf16le`, `ucs-2`, `ucs2` | `Buffer.ucs2Slice` | Native V8 |
| `base64` | `Buffer.base64Slice` | Native V8 |
| Any other value | `TextDecoder` | Node.js ICU |

**Table I.** Busboy charset dispatch table. The first four paths use native V8 buffer slice functions. All other charsets fall through to the Node.js `TextDecoder` API, which supports any encoding that the ICU library provides.

This dispatch architecture is significant for two reasons. First, the explicit paths use V8-internal buffer operations that are well-tested and produce correct results. Second, the TextDecoder fallback path, while functional, may produce subtly different string representations than the explicit paths — a distinction that becomes critical in Section V-E.

### C. WAF Architecture

ModSecurity is an open-source WAF engine that processes HTTP requests through a rule-based pipeline. The OWASP Core Rule Set (CRS) provides a comprehensive set of detection rules organized by attack category. CRS operates on an anomaly scoring model: each rule that matches a request adds to a cumulative anomaly score, and the request is blocked when the score exceeds a configurable threshold (default: 5).

A critical but underappreciated feature of CRS is its *transform pipeline*. Before applying regex matching, CRS can apply one or more transforms to the inspected data. Relevant transforms include:

- `t:base64Decode` — decodes base64-encoded content before matching
- `t:jsDecode` — applies JavaScript string unescape
- `t:removeWhitespace` — strips whitespace characters

These transforms enable CRS to detect attack patterns that have been encoded or obfuscated — a defense-in-depth mechanism that, as we show in Section VI, is absent from cloud WAF offerings.

Cloud-managed WAFs such as AWS WAF provide their own rule sets (e.g., `AWSManagedRulesCommonRuleSet`) but differ from CRS in important ways. They typically inspect the raw bytes of request bodies without per-part charset awareness and do not apply decode transforms before matching.

### D. Prior Work

**WAFFLED** [1] is the most comprehensive academic study of WAF bypasses to date. Akhavani et al. developed a grammar-based fuzzer that generates structurally mutated HTTP requests — manipulating multipart boundaries, duplicating headers, injecting non-standard Content-Type parameters — to discover parsing discrepancies between WAFs and backend applications. They discovered 1,207 bypasses across Cloudflare, Azure, Google Cloud Armor, ModSecurity, and open-source alternatives, including 351 bypasses specific to multipart/form-data processing. Critically, AWS WAF was *not* bypassed in their testing. However, all WAFFLED bypasses are structural: the payload remains in ASCII, and only the HTTP framing is mutated. Their charset mutation category alters the charset *label* (e.g., declaring `charset=utf-7` without actually encoding the payload in UTF-7), which is fundamentally different from actually encoding the payload bytes in a non-UTF-8 charset.

**WAFManis** [3] by Chen et al. applied automated protocol-level evasion discovery to WAFs, documenting various disagreements between WAFs and application parsers on multipart handling, including charset parameter processing.

**Hacktron** [2] documented a $170,000 bug bounty campaign against Vercel's WAF during the React2Shell disclosure period. ginoah and Pedhapati discovered five bypasses, including bypass #3: encoding the React2Shell payload in UTF-16LE by setting `charset=utf16le` on each multipart part. They also found structural bypasses (duplicate boundaries, non-UTF-8 header bytes, duplicate Content-Type, trailing-space boundaries). Their work confirms the UTF-16LE technique against Vercel's Coraza-based WAF but provides no systematic encoding comparison, no CRS rule analysis, and no explanation of why other encodings might or might not work.

**SpiderLabs** [4] coined the term *impedance mismatch* for the semantic gap between WAF byte inspection and application-layer decoding, noting that "you cannot detect encodings like base64 generically in a generic rule set like CRS." As we show in Section V-D, this claim requires qualification: CRS *can* detect base64-encoded payloads through its `t:base64Decode` transform.

**pyn3rd** [5] independently confirmed that AWS CloudFront/WAF is vulnerable to the UTF-16 encoding bypass for React2Shell. **Miggo** [6] published a vendor mitigation guide recommending that organizations block custom charset declarations in multipart parts. **jedisct1** [8] released a React2Shell exploit tool listing UTF-16LE, UTF-16BE, UTF-7, UTF-32, IBM037, and ISO-2022-JP as encoding options, though without empirical validation of which encodings actually work.

**Research gap.** All prior work is either structural (WAFFLED, WAFManis) or limited to a single encoding (Hacktron, pyn3rd). No study has systematically tested multiple content encodings to map the bypass surface, analyzed CRS defense mechanisms at the per-rule and per-transform level, or explained why some encodings that bypass the WAF fail to produce successful RCE.


## III. Threat Model and Lab Setup

### A. Attack Scenario

We consider an attacker targeting a Next.js application using the App Router, deployed behind a WAF. The application runs Next.js 16.0.6, which is vulnerable to CVE-2025-55182. The attacker's goal is pre-authentication RCE via the React2Shell vulnerability, delivered through a WAF bypass. No Server Actions need to be defined in the target application — the vulnerable `decodeReply()` path is inherently reachable.

### B. Lab Architecture

Our lab consists of three Docker containers on an internal network, as shown in Fig. 4:

1. **ModSecurity CRS WAF** (`owasp/modsecurity-crs:4.25.2-nginx-alpine-lts`): The only container with exposed ports (80/443). Configured with Paranoia Level 1, Blocking Paranoia Level 1, and Anomaly Threshold 5.
2. **nginx reverse proxy** (`nginx:1.24-alpine`): Forwards traffic from the WAF to the Next.js backend on the internal network.
3. **Next.js 16.0.6** (`node:20-slim`): The vulnerable application. Only `expose: 3000` is configured — the port is reachable from other containers on the internal Docker network but not from the host, mirroring realistic production deployments where the application server is never directly exposed.

An attacker machine (Kali Linux) connects to the WAF on port 80. All traffic to the Next.js application must traverse the WAF, which is the standard deployment pattern for WAF-protected web applications.

![Fig. 4. Lab network topology: attacker connects to the WAF on port 80; the WAF forwards to an nginx reverse proxy on an internal Docker network; nginx proxies to Next.js 16.0.6 on port 3000, which is not exposed to the host.](figures/fig04_lab_topology.svg)

![Fig. 5. Docker Compose configuration defining the three-container lab stack with WAF, reverse proxy, and vulnerable Next.js application.](figures/fig05-docker-compose-config.png)

![Fig. 6. Docker containers running: all three services (WAF, proxy, Next.js) active and healthy.](figures/fig6-docker-ps-output.png)

### C. WAF Configuration Variants

We test two WAF configurations to compare CRS (representing on-premises/full-featured WAFs) with AWS WAF (representing cloud-managed WAFs):

**Full CRS.** All rules enabled. This configuration blocks *every* encoding we test, including UTF-16LE, through charset-specific rules (Section VI).

**AWS WAF simulation.** Three CRS rules are disabled via `ctl:ruleRemoveById` to simulate the gap in AWS WAF's managed rules:

- **920480** — Content-Type charset not in allowed list
- **920270** — Invalid character (null byte) in request arguments
- **922110** — Illegal MIME multipart part Content-Type charset parameter

This is the *minimal delta* that makes CRS behavior match AWS WAF on the charset-encoding bypass vector. All other CRS rules, including content-matching rules with decode transforms, remain active.

![Fig. 7. CRS rule exclusion configuration simulating AWS WAF: three charset-specific rules disabled via ctl:ruleRemoveById.](figures/fig7-crs-rule-exclusion-config.png)

### D. Ethical Considerations

All experiments were conducted in a fully local lab environment with no external targets. CVE-2025-55182 is a publicly disclosed vulnerability with an assigned CVE ID, and patches are available for all affected versions. This research aims to improve WAF vendor defenses by identifying gaps in charset handling.

## IV. Methodology

### A. Encoding Selection

We selected 8 character encodings to cover all Busboy decode paths identified in Section II-B, as shown in Table II.

| Encoding | Busboy Path | Hypothesis |
|---|---|---|
| UTF-8 | Explicit (`utf8Slice`) | Baseline; WAF matches ASCII bytes |
| Latin1 | Explicit (`latin1Slice`) | ASCII-identical single-byte; WAF catches |
| UTF-16LE | Explicit (`ucs2Slice`) | Null-interleaved; WAF misses two-byte pairs |
| Base64 | Explicit (`base64Slice`) | Content-transformed; test CRS decode transforms |
| UTF-16BE | TextDecoder fallback | Null-interleaved (reversed byte order) |
| Shift_JIS | TextDecoder fallback | CJK encoding; ASCII range preserved? |
| ISO-2022-JP | TextDecoder fallback | Stateful CJK; escape sequences for JP? |
| GB18030 | TextDecoder fallback | Chinese national standard; ASCII range? |

**Table II.** Selected encodings, their Busboy decode paths, and experimental hypotheses.

The selection rationale covers three dimensions: (1) all four explicit Busboy decode paths, (2) the TextDecoder fallback with both multi-byte (UTF-16BE) and CJK encodings, and (3) a mix of encodings that do and do not transform ASCII bytes into multi-byte sequences.

![Fig. 8. Hex comparison of `__proto__` across all 8 encodings, showing byte-level representation differences.](figures/fig8-hex-comparisons.png)

### B. Test Procedure

For each encoding, we perform the following steps:

1. **Encode** the full React2Shell payload (both multipart fields) in the target charset using Python's `codecs` module.
2. **Set** per-part `Content-Type: text/plain; charset=<encoding>` on each multipart part.
3. **Send through WAF** — record the HTTP status code, CRS rules triggered, and anomaly score from WAF audit logs.
4. **Send directly to Next.js** (bypassing the WAF via `docker exec`) — record the HTTP status code and Flight error digest to isolate application-layer behavior from WAF behavior.
5. **Test multiple commands** (`id`, `whoami`, `echo hello`, `hostname`, `pwd`) to detect static or cached responses that might indicate partial prototype pollution without successful command execution.
6. **Record hex dumps** of the encoded `__proto__` string in each encoding for byte-level analysis.

![Fig. 9. Test script structure: key sections of test_charsets.py showing the encoding dispatch, multipart body construction, and result collection loop.](figures/fig09.png)

### C. Metrics

We evaluate each encoding across three binary metrics:

- **WAF bypass**: HTTP 403 indicates the WAF blocked the request; any other status code indicates the payload reached the application.
- **Application-layer RCE**: The Flight error digest contains the correct output of the executed command (e.g., `uid=0(root) gid=0(root) groups=0(root)` for the `id` command).
- **Full chain**: Both WAF bypass AND correct RCE output — the encoding achieves end-to-end exploitation.

## V. Results

### A. Encoding Matrix

Table III presents the core result of our study: the encoding matrix showing WAF bypass, application-layer RCE, and full-chain success for each of the 8 tested encodings.

| Encoding | Busboy Path | WAF Bypass | App RCE | Full Chain | CRS Rules | Score |
|---|---|---|---|---|---|---|
| UTF-8 | `utf8Slice` | No (403) | Yes | No | 10 | 50 |
| Latin1 | `latin1Slice` | No (403) | Yes | No | content rules | 5+ |
| **UTF-16LE** | **`ucs2Slice`** | **Yes** | **Yes** | **Yes** | **0** | **0** |
| Base64 | `base64Slice` | No (403) | Partial | No | 3 (934100) | 15 |
| UTF-16BE | `TextDecoder` | Yes | No | No | 0 | 0 |
| Shift_JIS | `TextDecoder` | No (403) | Yes | No | content rules | 5+ |
| ISO-2022-JP | `TextDecoder` | No (403) | Yes | No | content rules | 5+ |
| GB18030 | `TextDecoder` | No (403) | Yes | No | content rules | 5+ |

**Table III.** Encoding test matrix. Only UTF-16LE achieves full-chain exploitation. Base64 "Partial" means prototype pollution fires (HTTP 500 + Flight error) but all commands return a static digest. UTF-16BE similarly fires prototype pollution but commands return a different static digest.

![Fig. 10. Full 8-encoding test results: terminal output of test_charsets.py showing WAF bypass and RCE status for all encodings.](figures/fig10.png)

![Fig. 11. Results heatmap: 8 encodings evaluated across Busboy decode path, WAF bypass, application-layer RCE, and full-chain success.](figures/fig11_encoding_results_heatmap.svg)

### B. UTF-8 Baseline

When the React2Shell payload is sent in plain UTF-8, the WAF triggers 10 CRS rules with a cumulative anomaly score of 50 — ten times the blocking threshold of 5. The triggered rules span multiple attack categories:

- **932130** — Remote command execution: Unix shell expression
- **932380** — Remote command execution: Windows command injection
- **933135** — PHP injection: PHP variable reference
- **934100** (×3) — Node.js injection: detected `process.mainModule` with transforms `t:base64Decode`, `t:jsDecode`, and `t:removeWhitespace`
- **934130** (×2) — Prototype pollution: detected `__proto__` with transforms
- **942151** — SQL injection: SQL function name detected
- **942550** — SQL injection: JSON-based SQL injection

The breadth of rule coverage reflects the payload's complexity: it contains Unix shell metacharacters, JavaScript function calls, prototype pollution patterns, and string patterns that superficially resemble SQL injection.

![Fig. 12. WAF audit log for UTF-8 payload: all 10 CRS rules triggered with matched data and anomaly score of 50.](figures/fig12.png)

![Fig. 13. Anomaly score comparison across encodings. UTF-8 triggers 10 rules for a score of 50; Base64 triggers 3 transform-decoded rules for 15; charset-blocked encodings score 5 (the threshold); bypass encodings score 0.](figures/fig13_anomaly_score_chart.svg)

### C. UTF-16LE: Full Bypass and RCE

UTF-16LE encoding transforms every ASCII byte `XX` into a two-byte sequence `XX 00`. The string `__proto__`, which is 9 bytes in UTF-8 (`5f 5f 70 72 6f 74 6f 5f 5f`), becomes 18 bytes in UTF-16LE (`5f 00 5f 00 70 00 72 00 6f 00 74 00 6f 00 5f 00 5f 00`). The null bytes (0x00) interleaved between every ASCII character break the WAF's single-byte regex patterns, which expect contiguous ASCII sequences.

With rules 920480, 920270, and 922110 disabled (simulating AWS WAF), the UTF-16LE payload passes through with zero rules triggered and an anomaly score of 0. Busboy's `ucs2Slice` function — which directly invokes V8's internal UTF-16LE decoding — reconstructs the original ASCII string perfectly, and the React2Shell exploit chain executes successfully:

```
uid=0(root) gid=0(root) groups=0(root)
```

This result was consistent across all five test commands (`id`, `whoami`, `echo hello`, `hostname`, `pwd`), confirming that the full RCE chain is functional.

![Fig. 14. UTF-16LE bypass: terminal output showing successful RCE with uid=0(root) after bypassing WAF with zero rules triggered.](figures/fig14.png)

![Fig. 15. WAF audit log for UTF-16LE payload: 0 rules triggered, anomaly score 0 — the payload passed through the WAF undetected.](figures/fig15.png)

![Fig. 16. Side-by-side hex comparison of `__proto__` in UTF-8 versus UTF-16LE encoding, showing how null-byte interleaving defeats WAF single-byte regex matching.](figures/fig16_utf8_vs_utf16le_hex.svg)

### D. Base64: Caught by CRS Decode Transforms

Base64 encoding transforms the payload bytes into an entirely different character set (alphanumeric plus `+`, `/`, `=`). None of the 11 dangerous patterns in the React2Shell payload (`__proto__`, `constructor`, `process`, `require`, `child_process`, `execSync`, `exec`, `spawn`, `mainModule`, `throw`, `Error`) survive as recognizable strings in the base64 output.

However, CRS rule 934100 (Node.js injection) is configured with the `t:base64Decode` transform, which decodes base64-encoded content *before* applying regex matching. After decoding, CRS finds `process.mainModule` in the reconstructed UTF-8 string and triggers the rule. Three transform variants fire independently — `t:base64Decode`, `t:jsDecode`, and `t:removeWhitespace` — each contributing an anomaly score of 5, for a total of 15, which exceeds the blocking threshold of 5.

This finding has two significant implications:

1. **CRS has defense-in-depth that cloud WAFs lack.** AWS WAF and similar cloud WAFs do not apply decode transforms to request bodies. If they did, base64-encoded payloads would also be detected.

2. **SpiderLabs' claim requires qualification.** SpiderLabs [4] stated that "you cannot detect encodings like base64 generically in a generic rule set like CRS." Our finding shows that CRS *can* and *does* detect base64-encoded Node.js injection payloads through its transform pipeline — the detection is not generic charset normalization, but it is effective for the specific attack patterns CRS targets.

Even when sent directly to the application (bypassing the WAF), the base64-encoded payload produces only a partial result: prototype pollution fires (HTTP 500 with a Flight error response), but all commands return the same static digest `48200437` regardless of the command sent. This indicates that the `base64Slice` decode path reconstructs the string differently enough that the JavaScript code in `_prefix` does not evaluate correctly.

![Fig. 17. WAF audit log for Base64 payload: rule 934100 fires 3 times with t:base64Decode, t:jsDecode, and t:removeWhitespace transforms, each detecting process.mainModule in the decoded content.](figures/fig17.png)

![Fig. 18. CRS transform pipeline for base64-encoded payloads: the raw base64 body is decoded by t:base64Decode, t:jsDecode, and t:removeWhitespace transforms before regex matching, enabling detection of `process.mainModule` in the decoded content.](figures/fig18_crs_transform_pipeline.svg)

![Fig. 19. Base64 direct-to-app test: all commands return static digest 48200437, confirming prototype pollution fires but command execution fails.](figures/fig19.png)

### E. UTF-16BE: WAF Bypass but Broken RCE

UTF-16BE encoding produces byte sequences that are the mirror image of UTF-16LE: the ASCII character `_` (0x5F) becomes `00 5F` in UTF-16BE versus `5F 00` in UTF-16LE. Like UTF-16LE, the null-byte interleaving defeats WAF regex matching — zero rules are triggered, and the anomaly score is 0.

However, every command sent via UTF-16BE returns the same static digest `3998666101`, regardless of the command. Testing with five different commands (`id`, `whoami`, `echo hello`, `hostname`, `pwd`) all produced this identical output, confirming that the result is not from successful command execution but from a deterministic failure in the exploit chain.

The failure occurs despite the fact that Busboy's `TextDecoder` fallback successfully decodes the UTF-16BE bytes into a JavaScript string. We hypothesize that the difference lies in V8's internal string representation: `ucs2Slice` (used for UTF-16LE) produces a string using V8's native two-byte string representation, while `TextDecoder` may produce a string through a different internal path that, while semantically equivalent for most purposes, causes the prototype pollution gadget to partially fire but the `execSync()` JavaScript code to evaluate incorrectly.

This is a *negative result that strengthens the paper*: the attack surface is narrower than it appears. An attacker who assumes that any null-byte-interleaving encoding will work — a reasonable assumption given that both UTF-16LE and UTF-16BE produce similarly transformed byte patterns — would find that only UTF-16LE succeeds.

![Fig. 20. UTF-16BE investigation: side-by-side comparison showing UTF-16LE producing correct command output versus UTF-16BE returning static digest 3998666101 for all commands.](figures/fig20.png)

![Fig. 21. Byte order comparison: the same character `_` (0x5F) encoded as UTF-16LE (`5F 00`, via ucs2Slice, RCE works) versus UTF-16BE (`00 5F`, via TextDecoder fallback, RCE fails).](figures/fig21_utf16le_vs_utf16be.svg)

### F. CJK Encodings: ASCII-Transparent, No Bypass

Shift_JIS, ISO-2022-JP, and GB18030 all preserve ASCII characters as single bytes in the 0x00–0x7F range. Multi-byte sequences are used only for characters outside the ASCII range (kanji, hiragana, katakana, Chinese characters). Since the React2Shell payload consists entirely of ASCII characters (`__proto__`, `process`, `execSync`, etc.), the encoded bytes are *identical* to UTF-8:

```
UTF-8:       5f 5f 70 72 6f 74 6f 5f 5f  (9 bytes)
Shift_JIS:   5f 5f 70 72 6f 74 6f 5f 5f  (9 bytes, identical)
ISO-2022-JP: 5f 5f 70 72 6f 74 6f 5f 5f  (9 bytes, identical)
GB18030:     5f 5f 70 72 6f 74 6f 5f 5f  (9 bytes, identical)
```

The WAF matches these payloads exactly as it would match UTF-8, triggering the same content-matching rules and blocking the request. This result is deterministic: any encoding that preserves ASCII as single bytes cannot bypass a WAF through content-encoding differentials, regardless of the WAF vendor.

![Fig. 22. CJK encoding test results: Shift_JIS, ISO-2022-JP, and GB18030 all blocked by WAF (HTTP 403) because they preserve ASCII bytes identically to UTF-8.](figures/fig22.png)

### G. Bypass Classification Taxonomy

Based on our results, we classify character encodings into three bypass classes:

**Class 1: Null-byte interleaving.** UTF-16LE and UTF-16BE transform every ASCII byte into a two-byte sequence containing a null byte. This breaks WAF single-byte regex matching. UTF-16LE achieves full RCE because Busboy uses the native V8 `ucs2Slice` function; UTF-16BE achieves WAF bypass but fails at the application layer because the `TextDecoder` fallback produces a subtly different string representation.

**Class 2: Content transformation.** Base64 transforms the payload bytes into an entirely different character set. CRS catches this via decode transforms (`t:base64Decode`); cloud WAFs without decode transforms would miss it. At the application layer, the `base64Slice` decode path does not produce a string compatible with the prototype pollution chain.

**Class 3: ASCII-transparent.** Latin1, Shift_JIS, ISO-2022-JP, and GB18030 preserve ASCII bytes as single-byte values. These encodings are inherently incompatible with content-encoding bypass because the WAF sees the same bytes regardless of the declared charset. This class is not viable for bypass against *any* WAF vendor.

![Fig. 23. Bypass classification taxonomy: three encoding classes with their WAF bypass and RCE outcomes. Only Class 1 null-byte interleaving with explicit Busboy support (UTF-16LE) achieves full-chain exploitation.](figures/fig23_bypass_classification.svg)

## VI. CRS Defense-in-Depth Analysis

### A. Two Independent Defense Layers

Our analysis reveals that OWASP CRS provides two independent layers of defense against charset-encoding bypasses, as illustrated in Fig. 24.

**Layer 1 — Charset-specific rules.** Three rules target non-standard charset usage directly:

- **920480**: Rejects Content-Type charset values not in an allowed list. Blocks any charset declaration other than the standard set (UTF-8, ISO-8859-1, etc.).
- **920270**: Detects null bytes (0x00) in request arguments. UTF-16LE and UTF-16BE both introduce null bytes that trigger this rule.
- **922110**: Validates MIME multipart part Content-Type charset parameters. Blocks non-standard charset declarations on individual parts.

**Layer 2 — Decode transforms on content-matching rules.** CRS applies transformation functions to request data before regex matching:

- `t:base64Decode`: Decodes base64-encoded content, enabling detection of base64-obfuscated payloads.
- `t:jsDecode`: Applies JavaScript string unescape, detecting JS-encoded patterns.
- `t:removeWhitespace`: Strips whitespace characters, defeating whitespace-based obfuscation.

These transforms are applied to rules such as 934100 (Node.js injection) and 934130 (prototype pollution), enabling CRS to detect attack patterns even when the payload has been encoded or obfuscated.

**Key insight.** With both layers active (full CRS), *all 8 encodings are blocked*. Layer 1 catches UTF-16LE/UTF-16BE via null bytes and charset validation. Layer 2 catches base64 via decode transforms. ASCII-transparent encodings (UTF-8, Latin1, CJK) are caught by the content-matching rules themselves, without needing either layer.

![Fig. 24. Two-layer CRS defense model: Layer 1 (charset-specific rules 920480, 920270, 922110) and Layer 2 (decode transforms t:base64Decode, t:jsDecode, t:removeWhitespace) together block all 8 encodings. AWS WAF lacks both layers.](figures/fig24_two_layer_crs_defense.svg)

### B. Cloud WAF Gap

AWS WAF's managed rule sets (e.g., `AWSManagedRulesCommonRuleSet`) lack *both* defense layers:

- **No charset-specific rules**: AWS WAF does not validate per-part charset parameters, does not block null bytes in multipart arguments, and does not enforce a charset allowlist.
- **No decode transforms**: AWS WAF does not apply base64 decoding, JavaScript unescape, or other transformations before matching request body content.

Table IV summarizes the defense feature comparison.

| Defense Feature | CRS 4.x | AWS WAF |
|---|---|---|
| Charset allowlist (920480) | Yes | No |
| Null-byte detection (920270) | Yes | No |
| MIME charset check (922110) | Yes | No |
| `t:base64Decode` transform | Yes | No |
| `t:jsDecode` transform | Yes | No |
| Structural mutation defense | Yes | Yes [1] |
| Content-encoding defense | Yes | **No** |

**Table IV.** CRS vs. AWS WAF defense feature comparison. WAFFLED [1] confirmed that AWS WAF resists structural mutations; our research shows it is vulnerable to content-encoding differentials, a different bypass class.

This gap is particularly significant in light of WAFFLED's finding that AWS WAF resists structural mutations [1]. An organization that relies on AWS WAF and believes its structural-mutation resistance provides comprehensive bypass protection would be unaware of the content-encoding differential bypass vector.

### C. Implications for WAF Vendors

Our findings suggest that structural-mutation resistance, while necessary, is insufficient. Content-encoding normalization represents a separate defense axis that WAF vendors must address. We recommend that cloud WAFs either:

1. **Reject** non-UTF-8 charset declarations in multipart parts by default, or
2. **Decode** per-part charsets before content inspection, applying the declared encoding to reconstruct the original string before matching.

Vercel's post-disclosure WAF fix [2] took a brute-force approach: stripping all 0x00 bytes from the raw body, applying JSON unescape twice, and then running regex matching. While effective for the specific UTF-16LE bypass, this approach does not generalize to arbitrary encodings and may introduce false positives.


## VII. Discussion

### A. Comparison with Prior Work

Table V positions our work relative to WAFFLED [1] and Hacktron [2].

| Dimension | WAFFLED [1] | Hacktron [2] | This work |
|---|---|---|---|
| Bypass class | Structural | Structural + 1 encoding | Content-encoding |
| Encodings tested | 0 (ASCII only) | 1 (UTF-16LE) | 8 (systematic) |
| WAFs tested | 5 cloud + CRS | Vercel/Coraza | CRS 4.25.2 |
| CRS rule analysis | CRS 3.0, no detail | None | Per-rule, per-transform |
| Partial failures | N/A | Not reported | UTF-16BE, Base64 |
| Defense model | General recs | Vercel-specific fix | Two-layer CRS |

**Table V.** Comparison with prior work across six analytical dimensions.

WAFFLED and our work are complementary: WAFFLED maps the structural bypass surface while we map the content-encoding bypass surface. Together, they provide a more complete picture of WAF evasion techniques than either alone.

![Fig. 26. Research positioning: WAFFLED covers structural mutations at systematic scale, Hacktron covers content-encoding at single-encoding scale, and this work covers content-encoding at systematic scale with 8 encodings, CRS analysis, and partial failure explanations.](figures/fig26_prior_work_positioning.svg)

### B. Why UTF-16LE Is Special

Our results show that UTF-16LE occupies a unique position in the encoding landscape. It is the *only* encoding that simultaneously satisfies three requirements:

1. **Native Busboy support** via `ucs2Slice`, which uses V8's internal UTF-16LE decoding for correct string reconstruction.
2. **Null-byte interleaving** for every ASCII character, breaking WAF single-byte regex matching.
3. **Identical to V8's internal string representation** (V8 uses UTF-16 internally for two-byte strings), ensuring that the prototype pollution chain and JavaScript code evaluation work correctly.

UTF-16BE shares property (2) but fails property (1) — it falls through to the `TextDecoder` path, which produces a subtly different result. Base64 has property (1) — native Busboy support via `base64Slice` — but fails property (2) because CRS can decode it, and also fails property (3) because the application-layer exploit chain breaks.

### C. Responsible Disclosure

The Next.js vulnerability was patched in versions 16.0.7, 15.1.2, and 14.2.18 [9]. The React Flight Protocol was patched in React 19.2.3. WAF vendors were notified of the charset bypass technique through the coordinated disclosure efforts of WAFFLED [1] and Hacktron [2]. Our research adds systematic evidence for WAF vendors who have not yet implemented charset normalization.

### D. Limitations

Our study has several limitations:

1. **Single WAF engine.** We tested ModSecurity CRS 4.25.2 with rule exclusions to simulate cloud WAFs, rather than testing AWS WAF directly. While our exclusion-based simulation targets the specific rules that differ, actual cloud WAF implementations may have additional undocumented defenses or different matching behavior.
2. **Lab environment.** Our tests were conducted in a Docker-based lab, not against production traffic. Performance characteristics, caching behavior, and load-balancing effects in production environments may affect reproducibility.
3. **Next.js caching.** The `x-nextjs-prerender` caching mechanism may affect reproducibility across repeated requests to the same endpoint. We mitigated this by using unique request bodies for each test.
4. **Partial-failure root cause.** Our explanation for why UTF-16BE and base64 fail at the application layer is a hypothesis based on observed behavior and Busboy source analysis. We did not instrument V8 internals to confirm the exact string representation differences.


## VIII. Mitigations

### A. For WAF Vendors

1. **Charset validation.** Implement per-part charset validation that rejects or normalizes non-UTF-8 charset declarations in multipart/form-data parts. This is the most effective defense, as it blocks the bypass at the HTTP layer before content inspection.
2. **Charset-aware decoding.** Before inspecting multipart field values, decode the bytes according to the declared charset. This eliminates the impedance mismatch by ensuring the WAF inspects the same string the application will process.
3. **Decode transforms.** Apply content transforms (base64 decode, JavaScript unescape, URL decode) to request body content before matching, as CRS does. This provides defense-in-depth against encoded payloads.

### B. For Application Operators

1. **Patch immediately.** Upgrade to Next.js 16.0.7+ / 15.1.2+ / 14.2.18+ and React 19.2.3+. The framework fix eliminates the vulnerability regardless of WAF configuration.
2. **Custom WAF rule.** Add a rule that blocks `charset=` values other than `UTF-8` in multipart part headers. This can be implemented as a ModSecurity `SecRule` or equivalent in cloud WAF custom rules.
3. **Header-based blocking.** Block requests that combine a `Next-Action` header with a non-standard `Content-Type`, as recommended by Miggo [6]. This targets the React2Shell attack vector specifically.

### C. For Framework Developers

1. **Charset allowlist.** Restrict Busboy's accepted charsets to UTF-8 only, or validate the charset parameter against a strict allowlist before decoding. This is a breaking change for applications that legitimately use non-UTF-8 form submissions, but it is the most secure default.
2. **Security boundary.** Treat the per-part charset parameter as untrusted input and validate it before passing it to the decode pipeline.


## IX. Conclusion

We have demonstrated that content-encoding differentials are a distinct and underexplored class of WAF bypass, separate from the structural mutations studied by WAFFLED [1] and WAFManis [3]. Through systematic testing of 8 character encodings against a realistic WAF-protected deployment, we find that:

1. **UTF-16LE is the only encoding achieving full WAF bypass and RCE** — a narrow but critical gap that exists because UTF-16LE uniquely combines null-byte interleaving with native Busboy support via V8's internal UTF-16 representation.
2. **CRS provides two independent defense layers** — charset-specific rules and decode transforms — that are absent from major cloud WAFs including AWS WAF.
3. **UTF-16BE and Base64 produce partial results** — prototype pollution fires but RCE fails — demonstrating that the attack surface is narrower than assumed by prior work and exploit tooling.
4. **CJK encodings are not viable** — Shift_JIS, ISO-2022-JP, and GB18030 preserve ASCII bytes as single-byte values, making them inherently incompatible with content-encoding bypass.

Our 8-encoding empirical matrix, bypass classification taxonomy, two-layer CRS defense model, and partial-failure analysis are novel contributions that complement existing structural-mutation research and provide actionable guidance for WAF vendors, application operators, and framework developers.

## References

[1] S. A. Akhavani, B. Eriksson, E. Nogueira, E. Torkildson, and M. Roesch, "WAFFLED: A framework for exploiting parsing discrepancies to bypass web application firewalls," in *Proc. Annual Computer Security Applications Conference (ACSAC)*, 2025. arXiv:2503.10846.

[2] ginoah and M. Pedhapati, "$170k in bypasses: The Vercel React2Shell challenge," Hacktron Blog, May 2026. [Online]. Available: https://www.hacktron.ai/blog/react2shell-vercel-waf-bypass

[3] J. Chen, J. Jiang, H. Duan, and V. Paxson, "Break the wall from bottom: Automated discovery of protocol-level evasion of web application firewalls," in *Proc. IEEE Symposium on Security and Privacy (S&P)*, 2024.

[4] Trustwave SpiderLabs, "Impedance mismatch and base64," LevelBlue Blog. [Online]. Available: https://levelblue.com/blogs/spiderlabs-blog/impedance-mismatch-and-base64/

[5] pyn3rd, "React2Shell charset bypass confirmation," Twitter/X, 2026. [Online]. Available: https://x.com/pyn3rd/status/1998425479284654420

[6] Miggo, "React2Shell – WAF bypass mitigations," 2026. [Online]. Available: https://www.miggo.io/react2shell

[7] OWASP ModSecurity CRS, "GHSA-4j47-8qcr-jf59: t:base64DecodeExt bypass," GitHub Security Advisory. [Online]. Available: https://github.com/owasp-modsecurity/ModSecurity/security/advisories/GHSA-4j47-8qcr-jf59

[8] jedisct1, "react2shell exploit," GitHub, 2026. [Online]. Available: https://github.com/jedisct1/react2shell-exploit

[9] "CVE-2025-55182," NIST National Vulnerability Database. [Online]. Available: https://nvd.nist.gov/vuln/detail/CVE-2025-55182

[10] Politecnico di Torino, "Master's thesis on WAF bypass research," 2025. [Online]. Available: https://webthesis.biblio.polito.it/30896/1/tesi.pdf
