# Write-up 02: Analyzing a real phishing email with a fake Simples Nacional tax bill

**Date:** 2026-11-30
**Type:** Phishing analysis (real sample, received by a family member)
**MITRE ATT&CK:** [T1566.001 Phishing: Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) (Tactic: Initial Access), [T1656 Impersonation](https://attack.mitre.org/techniques/T1656/) (Tactic: Defense Evasion)

## Summary

A family member received an email that looked like a monthly tax bill from the Simples Nacional (the Brazilian simplified tax regime for small businesses), with a PDF attached and a total of **R$ 27,238.37** due the same day. No such tax was owed and nothing was paid.

I analyzed the headers, the sender infrastructure and the attachment inside my isolated lab VM. The PDF contains no malicious code. The attack is **payment fraud**: both payment methods in the document (a PIX QR code and a bank slip barcode) send the money to private accounts, not to the federal government.

The most useful lesson from this case: **every automated signal said "clean"**. SPF, DKIM and DMARC passed, the domain is five years old, the IPs and the file hash had no reputation history. The fraud was only visible by reading the content and understanding how a real tax payment works.

Personal data of the recipient and of the payment beneficiary is redacted in this write-up.

## The email

| Field | Value |
|---|---|
| Subject | Simples Nacional - Ref: 10/26 - Protocolo 2026112348119 |
| From | `Vanessa Santos \| Contabilidade <contabilidade@pagdasn.pentradeltd.com>` |
| Reply-To / Return-Path | `contabilidade@pagdasn.pentradeltd.com` |
| To | `[redacted]@uol.com.br` |
| Sent | Mon, 23 Nov 2026 17:38:54 +0100 |
| Delivered to the mailbox | Tue, 24 Nov 2026 16:21 (UTC-3) |
| X-Mailer | `Python SMTP Sender` |
| Attachment | `PGDAS_1512.pdf` (302,524 bytes) |

The body (Portuguese) says the tax "was generated successfully", sets the payment deadline to **23/11/2026**, warns about "interest and fines", claims the address "is linked to the CNPJ of the holder" and lists an address in Brasília as "in-person service". It also loads the Simples Nacional logo directly from the official Receita Federal website.

![The attached fake DAS, payment codes redacted](../screenshots/w02-00-fake-das.png)
*The attached PDF imitates the real DAS layout, and shows the Receita Federal as the "company name".*

## How I handled the sample

- The recipient downloaded the original message (`.eml`) from the UOL webmail without clicking links or opening the attachment.
- I read the headers as plain text and only opened the attachment **inside my lab VM** (Ubuntu Server 24.04, the same isolated environment used in write-up 01), never on my host.
- I did not visit the sender domain, the IPs or the payment link. Reputation checks were done through VirusTotal and AbuseIPDB searches, and I searched the file **hash** instead of uploading the file.

## Header analysis

### Delivery path (oldest hop first)

1. `mail.dasn.genxrs.com` [155.133.198.40] → `mail.pagdasn.pentradeltd.com`, 23 Nov 2026 17:38:54 +0100
2. `mail2.pagdasn.pentradeltd.com` [169.58.82.249] → UOL inbound server `a2-starfury10.uol.com.br` over TLS, 24 Nov 2026 16:21:04 -0300
3. Two internal UOL hops (private 10.x addresses), delivered on 24 Nov

The email reached the mailbox **one day after the deadline it announced**, which in a real campaign would push the victim to pay quickly to "avoid fines".

### Authentication results

| Check | Result |
|---|---|
| SPF | **pass** (client-ip 169.58.82.249, mailfrom `pagdasn.pentradeltd.com`) |
| DKIM | **pass** (2048-bit key, d=`pagdasn.pentradeltd.com`) |
| DMARC | **pass** (p=reject, header.from=`pagdasn.pentradeltd.com`) |

**Authentication proves the origin, not the legitimacy.** SPF, DKIM and DMARC only answer "did this email really come from `pentradeltd.com`?". It did: the attacker controls that domain and configured it correctly. None of the checks answers "is `pentradeltd.com` the Receita Federal?". Official federal communication comes from `gov.br` domains. A filter that trusts a DMARC pass would deliver this email.

Other header observations:

- `X-Mailer: Python SMTP Sender` points to a script sending in bulk, not a mail client.
- The subdomain `pagdasn` imitates **PGDAS-D**, the official Simples Nacional system, on top of an unrelated domain.

## Infrastructure and reputation

| Indicator | VirusTotal | AbuseIPDB | Owner | Hostname |
|---|---|---|---|---|
| `pentradeltd.com` | 0 detections | n/a | Registrar Name.com, registrant hidden (country IT) | n/a |
| `155.133.198.40` | 0 detections | 0 reports | Contabo GmbH (AS51167), France | `mail.dasn.genxrs.com` |
| `169.58.82.249` | 0 detections | 0 reports | Contabo GmbH (AS51167), France | `mail2.pagdasn.pentradeltd.com` |

![VirusTotal: no detections for the domain](../screenshots/w02-02-virustotal-domain.png)
![VirusTotal: origin IP hosted at Contabo, France](../screenshots/w02-03-virustotal-ip.png)
![AbuseIPDB: no reports for either IP](../screenshots/w02-06-abuseipdb.png)

Findings:

- **Zero detections does not mean safe.** The infrastructure had simply not been reported yet.
- **Domain age.** `pentradeltd.com` was created on **2021-10-06** and auto-renewed on 2026-10-06/07, about six weeks before the email. I expected a newly registered domain, which is a common phishing signal, and was wrong. Two hypotheses I could not confirm: an **aged domain** used on purpose to bypass "new domain" filters, or a **compromised domain** of a real company where the attacker added the `pagdasn` subdomain.
- **Both sending servers** are rented VPS at the same hosting provider (usage type "Data Center/Web Hosting"), consistent with the scripted mailer.
- **Campaign infrastructure.** The origin server's hostname uses a *second* domain with the same trick (`dasn.genxrs.com`), which suggests a campaign with several look-alike domains rather than an attack targeted at one person.

## Attachment analysis (inside the lab VM)

### Extraction and identification

```
munpack ../phishing.eml          # extract the attachment from the .eml
file PGDAS_1512.pdf              # PDF document, version 1.6
sha256sum PGDAS_1512.pdf
17f940858c0c5902a8c211f8a1266af8faf7ce78d608a84ff22c7d04ed2e372d
```

![File type and SHA-256 hash](../screenshots/w02-04-sha256.png)

The hash was **unknown to VirusTotal**. The PDF was created the day before the email, so it may be generated per campaign or even per victim, which defeats blocklists based on known hashes.

### Searching for active content

Part of a PDF's objects can sit inside compressed object streams, where a plain `grep` cannot see them. I decompressed the file with `qpdf` first and then counted the risky keywords:

```
qpdf --qdf --object-streams=disable PGDAS_1512.pdf aberto.pdf
for k in /JavaScript /JS /OpenAction /AA /Launch /EmbeddedFile /URI /SubmitForm; do
  echo "$k: $(grep -a -c "$k" aberto.pdf)"; done
```

![All active-content keywords returned 0](../screenshots/w02-05-pdf-static.png)

All counts were **0**: no JavaScript, automatic actions, launch actions, embedded files, links or forms. The file does not attack the computer. In a payment fraud this is an advantage for the attacker, because a "clean" PDF passes antivirus and attachment filters.

### Metadata

`pdfinfo -rawdates` showed:

- **Creator / Producer:** JasperReports / iText 2.1.7 (common report and bank-slip generators)
- **CreationDate:** `D:20261122212621-03'00'`, that is **22 Nov 2026, 21:26 in UTC-3 (Brasília time)**

Note: without `-rawdates`, `pdfinfo` converted the date to the VM's time zone (UTC) and showed 00:26 on 23 Nov. Always check which time zone a timestamp is in.

The PDF was generated on a system set to Brasília time, while the email was sent from servers in France (+0100). **Hypothesis:** the operator is in Brazil, or at least uses a Brazilian-configured system, and rents servers abroad only to send the emails. This is weak evidence, since a system time zone is trivial to change.

### The payment codes: where the money would go

I read both codes as text inside the VM (`pdfimages` + `zbarimg`), instead of scanning them with a phone, which could open a banking app on the payment screen.

![QR code and barcode decoded, beneficiary data redacted](../screenshots/w02-08-qrcode-barcode.png)

**1. PIX QR code (BR Code, Central Bank standard).** Parsing the payload fields:

| Field | Value | Meaning |
|---|---|---|
| 01 | `12` | Dynamic PIX (a charge generated for this payment) |
| 26 | `br.gov.bcb.pix` + `qr.iugu.com/...` | Charge created through **iugu**, a payment platform |
| 53 | `986` | Currency: BRL |
| 59 | `[redacted]` | Beneficiary: **an individual person** |
| 60 | `SAO PAULO` | Beneficiary city |

A federal tax is never paid to an individual. This is the strongest evidence of fraud. The beneficiary name is redacted because the account may belong to a money mule or to someone whose identity was stolen.

**2. Barcode (Interleaved 2 of 5) and its "linha digitável".** Decoding the fixed positions of the 44-digit barcode:

| Positions | Digits | Meaning |
|---|---|---|
| 1-3 | `237` | Bank code: **Bradesco** |
| 4 | `9` | Currency: BRL |
| 6-9 | `1639` | Due-date factor: **23/11/2026** |
| 10-19 | `0002723837` | Amount: **R$ 27,238.37** |
| 20-44 | `[redacted]` | Bank-specific data of the receiving account |

![The "linha digitável" in the PDF text, account data redacted](../screenshots/w02-07-linha-digitavel.png)

A real DAS is a government collection document: its code starts with **8** (collection) and the money goes to the National Treasury. This one is a **regular Bradesco bank slip** dressed in the DAS layout (four blocks of numbers). It is technically valid: amount and due date match the document, so a payment would have gone through.

## Timeline (UTC)

| Time (UTC) | Event |
|---|---|
| 2021-10-06 14:27 | `pentradeltd.com` registered |
| 2026-10-07 | Domain renewed |
| 2026-11-23 00:26 | Fake DAS PDF created (22 Nov 21:26 UTC-3) |
| 2026-11-23 16:38 | Email sent from 155.133.198.40 (17:38 +0100) |
| 2026-11-23 | Announced payment deadline |
| 2026-11-24 19:21 | Email delivered to the mailbox, after the deadline |
| 2026-11-30 | Analysis; no payment was made |

## Verdict

**Malicious: phishing with a fake tax bill, aimed at payment fraud.** No credentials were requested, no malware was found in the attachment and no payment was made. No compromise of the recipient.

## Response and recommendations

**For the recipient**

- Delete the email and do not pay. Real DAS bills are generated only by the taxpayer in the official PGDAS-D portal (gov.br) and are not sent by email.
- Before paying any PIX, check the beneficiary name shown by the bank app. For a tax, it must be a government entity, never a person.
- If a payment had been made: contact the bank immediately and request a refund through the PIX **MED** (Special Return Mechanism), and file a police report.

**Reporting the infrastructure**

- Report the email as phishing in the UOL webmail.
- Report the IPs to AbuseIPDB and to Contabo's abuse contact, and the domain to the registrar (abuse@name.com).
- Report the payment accounts to iugu and Bradesco so the receiving accounts can be investigated.

**Detection ideas for an email security team**

- Flag emails that mention tax terms (DAS, Simples Nacional, Receita Federal, DARF) and are **not** sent from `gov.br`, especially with PDF attachments.
- Do not treat a DMARC pass as a trust signal on its own; combine it with sender-domain allowlists for impersonated brands and institutions.
- Where attachments are scanned, decode payment codes: a "tax" document whose barcode does not start with 8, or whose PIX beneficiary is an individual, is a strong fraud indicator.

## Indicators of compromise

| Type | Value |
|---|---|
| Sender address | `contabilidade@pagdasn.pentradeltd.com` |
| Domain | `pagdasn.pentradeltd.com`, `pentradeltd.com` |
| Domain (origin hostname) | `mail.dasn.genxrs.com` |
| IP (origin) | `155.133.198.40` (Contabo, AS51167) |
| IP (sending MTA) | `169.58.82.249` (Contabo, AS51167) |
| Attachment name | `PGDAS_1512.pdf` |
| SHA-256 | `17f940858c0c5902a8c211f8a1266af8faf7ce78d608a84ff22c7d04ed2e372d` |
| Payment | Dynamic PIX via iugu; Bradesco bank slip (account data redacted) |

## Lessons learned

- Authentication, reputation, domain age and hash lookups all came back "clean". Automated signals reduce noise, but they do not replace reading the content.
- Understanding the business process (how a real DAS is paid) was what exposed the fraud.
- Handle samples safely: plain text first, attachments only in an isolated VM, search hashes instead of uploading files, and never scan payment codes with a banking device.
- Keep confirmed findings separate from hypotheses (domain age, operator location).

## Next steps

- Analyze a credential-phishing email (malicious link) to compare techniques.
- Re-check the indicators on VirusTotal and AbuseIPDB in a few weeks to see whether they were reported by others.
