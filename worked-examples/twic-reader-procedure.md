# TSA TWIC Reader Test Procedures V4 coverage

The May 2024 procedure lists 167 numbered cases, of which 142 are active and
25 are marked deleted. The case numbers below include the section prefix to
distinguish configuration and functional suites that reuse the same test
number. Applicability is determined for each reader configuration by the
enabled mode, card generation, interface, and source of the TWIC Privacy Key
(TPK). Software results document protocol and policy behavior. Qualification
requires the applicable reader and PACS checks with the TSA cards.

[TSA V4 procedure and contents](https://www.tsa.gov/sites/default/files/3-twic-reader-test-procedures-for-twic-cards-v4.pdf#page=3) ·
[Applicability and configuration](https://www.tsa.gov/sites/default/files/3-twic-reader-test-procedures-for-twic-cards-v4.pdf#page=9)

## All case groups

| TSA section | Active subsections | Application to this proposal and remaining evidence |
|---|---|---|
| 3.1 Reader configuration | .1–.7, .9–.10, .12–.15 | Interface, TPK source, mode, and retry rules apply. Test electrical startup, hard power-cycle persistence, trust store, clock, canceled card list (CCL), certificate revocation list (CRL), logs, and PACS handoff on the configured product. |
| 3.2 Test-card registration | .1–.7, .10 | Run with PRL/PRN cards when using PACS registration to supply the TPK. Register PRL/N-10 before configuring the CCL, then enable the CCL for inspection cases. A successful OSDP key load covers only the reader-side delivery step. |
| 4.1 Unsigned CHUID | .1–.4 | Base data retrieval can carry the object. Run this workflow only if the product claims it. |
| 4.2 Signed CHUID | .1–.9 | V4 Table 2 calls for signed CHUID verification for qualification. Check the complete product workflow, including CHUID signature, signer and CA trust, expiration, and CCL. PIVGETDATA supplies the object. |
| 4.3 Unsigned CHUID with Security Object | .1–.9 | Run only if the product claims this workflow. Verify the Security Object and its trust chain at the ACU or PACS. |
| 4.4 Mode 2 Active Card Authentication (ACA) | .1–.9 | Direct coverage. See the case-specific checks below. |
| 4.5 and 4.6 Mode 3 fingerprint verification | .1–.18 in each suite | Reuse the protected data, TPK, and biometric checks. Run the corresponding signed or unsigned identity workflow only if the product claims it. |
| 4.7 Mode 4 ACA and fingerprint verification | .1–.22 | Direct coverage. Validate the signed reference before comparing and bind the result to that reference. See the case-specific checks below. |
| 4.8 and 4.9 NEXGEN picture verification | .1–.12 and .1–.16 | Reuse retrieval, TPK, and identity binding as applicable. Full tests require the claimed picture workflow and operator verification. An automated facial comparison does not establish operator picture verification. |
| 4.10 TWIC protocol | .1–.4 | Multiple-card rejection, RF removal timing, NEXGEN backward compatibility, and old Legacy signed-object compatibility. See below. |
| 5 Equipment and card tables | Prerequisites | Use the listed equipment and card variants. Record the exact card ID, claimed mode, interface, TPK source, and result for each executed case. |

The procedure contains no E-Sticker cases. The existing captured E-Sticker
read, write, and erase exchange is separate TWIC Card Specification Part 2
coverage.

## What the software checks and what remains

- **ACA, §4.4.1–9.** Use TCL/N-01 and -02 for positive operation and certificate
  identity. Exercise -10 for untrusted CA, -09 for mismatched key, -11 for
  expiration, -25 and -27 for signature-chain failures, -23 for CRL, and -24
  for cancellation by the certificate FASC-N. The software checks signed
  challenges, certified identity, and rejection for failed policy verdicts.
  The integrated ACU or PACS must supply actual path and revocation evidence.
  Case 4.4 detects a mismatched keypair. It does not settle whether a 48-byte
  P-384 digest sent to the card meets the 127-byte transmission language.
  [TSA pp. 38–42](https://www.tsa.gov/sites/default/files/3-twic-reader-test-procedures-for-twic-cards-v4.pdf#page=38)
- **Mode 4, §4.7.1–22.** Cases .1–.4 use TCL/N-01 for primary and secondary
  fingers and the two retry boundaries. Cases .5–.22 use, in order, TCL/N-02,
  -05, -10, -09, -11, -12, -13, -14, -17, -18, -19, -20, -25, -26, -27, -28,
  -21, and -23. In that range only .13 and .16 are expected to succeed.
  The software checks that -02’s identity pattern can pass ACA and fails the
  biometric binding, and that -17’s matching signed identity can pass. It
  checks signer, path, signature and hash verdicts separately and tests both
  retry boundaries. Exercise -18 and -19 with the real decoder and reject
  the unusable references. Use -20 for a usable single-view reference.
  Finger capture, matching and CMS/path verification require the full
  reader and ACU setup. [TSA pp. 64–75](https://www.tsa.gov/sites/default/files/3-twic-reader-test-procedures-for-twic-cards-v4.pdf#page=64)
- **Protocol, §4.10.1–4.** The software checks rejection with two cards in the
  field and admission at the one-second boundary. Repeat .1 and .2 on
  contactless hardware with TCL/N-01 and PRL/N-01. Run .3 with TCL-38 through
  an explicitly configured Legacy compatibility workflow. The native ACA
  route does not switch to Legacy after a failed proof. For .4, inspect the
  signed object or certificate algorithm on TCL-39 before setting verification
  policy. V4 labels this case “SHA-128,” while its introduction discusses
  SHA-1 and SHA-256. Keep the Legacy signed-data verification decision
  separate from the Auto challenge algorithms.
  [TSA pp. 92–94](https://www.tsa.gov/sites/default/files/3-twic-reader-test-procedures-for-twic-cards-v4.pdf#page=92)
