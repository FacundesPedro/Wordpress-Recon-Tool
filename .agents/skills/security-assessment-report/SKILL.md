---
name: Security Assessment Report
description: Generate a security assessment report ("Relatório de Avaliação de Segurança") in the SOC – Data Center template from assessment artifacts (FINDINGS.md, raw/, reports/, exploits/evidence/). Use when asked to write, format, or assemble a pentest/vulnerability assessment report, turn findings into a report, or reproduce the existing report template for a new target.
---

# Security Assessment Report

Produce a security assessment report that matches the house template: SOC – Data Center, pt-BR, non-destructive language. The structure is fixed; only the content changes per target.

Supporting files:

- `templates/report.md` — the fill-in skeleton, in the exact section order.
- `references/template-spec.md` — section-by-section rules, the four fixed classification tables verbatim, the finding admission checklist, and a worked example.
- `references/docx-standard.md` — DOCX visual standard (palette, typography, table recipes, embedded figures/placeholders).
- `assets/logo-senai-cimatec.png` — cover logo used by the generator.

Read `references/template-spec.md` before assembling a report and `templates/report.md` as the base to copy.

## Ground rules (non-negotiable)

These apply to every step. If a rule conflicts with "finishing the report", the rule wins.

### 1. Be pragmatic with tools

- Read what already exists first: `FINDINGS.md`, `raw/` (raw tool stdout/stderr), `reports/` (tool reports), `exploits/evidence/`. Reuse existing artifacts instead of re-scanning.
- Use the dedicated tool for the job and batch independent calls. Run the **minimum** needed to fill a gap.
- Never re-run a scan just to look thorough. If data is missing, state that it is missing — do not pad.
- Never invent tool output, versions, commands, endpoints, or evidence paths.

### 2. Understand the context before classifying

- Characterize the target first: stack, exact version, deployment shape (internal vs public, split-horizon DNS), and the actually-reachable surface.
- Assign severity only after interpreting context. Examples of context that changes the verdict:
  - Banner version ≠ patch level (e.g. Debian backports fix CVEs without bumping the upstream version).
  - A CVE only counts if its **precondition/config** is present on the target.
  - Issues that depend on a feature that is not negotiated (e.g. HTTP/2, a module not loaded) do not apply.
  - Framework/CMS mismatch (e.g. WordPress checks against a non-WordPress app).
- Reconcile scanner output against reality. A heuristic or co-occurrence hit is **not** a confirmed finding.
- When something cannot be established from context, downgrade it or mark it explicitly as unverified.

### 3. Always have proof

- Every finding **must** cite a concrete artifact: a command plus its output snippet, and/or a file path (`raw/tools/...`, `reports/...`, `exploits/evidence/...`).
- **No proof → not a finding.** Move it to **Apêndice C – Observações e Falsos Positivos** as an observation/assumption, clearly labeled as such.
- Never claim exploitation. Proof means **non-destructive** evidence: affected version + precondition met, a reachable endpoint, a real header, a service banner.
- The proof must support the exact severity claimed. A "critical" needs evidence of both the affecting version **and** the exploited precondition.
- **Real screenshots are mandatory and must be live tool/script captures.** The figure must show the **actual command** (or its `set -x` trace) and the output/state it produced — `curl`, `openssl`, `nmap`, `wpscan`, `nuclei`, `ffuf`, a Python/hash check, etc. A capture of a summary/notes file (`cat evidence.txt`, a hand-written transcript, a re-rendered HTML page) is **not** acceptable as primary proof: it proves the summary, not the test. If the command is not visible in the capture, put the exact command in the Análise (or a short `Comando:` block) and state that the figure is its output.
- **The caption names the actual command and what it proves:** "Figura 4 – A execução de `curl -skI .../wp-login.php` mostra o `Set-Cookie` sem `SameSite`." A caption that only says "Terminal", "Evidência" or "Execução" is not acceptable.
- **Reuse figures by reference, not by re-embedding.** A finding and its `tratado` may point to the same figure number in the prose; do not insert the same image again under a new number.
- `Evidências: raw/...` path lines stay in the **.md**; they must point to **raw tool artifacts** (`raw/`, `reports/`, `exploits/evidence/`), not to a summary file written by the assessor. The client DOCX/PDF omits them (generator `--delivery`).

### 4. Exposure is not exploitability

- A reachable port, open service or exposed file is **exposure**, not a confirmed vulnerability. It caps at **Baixa (3)**, normally **Informação (0)**.
- Escalate only with **confirmed exploitability**: default/leaked credentials that actually authenticate, unauthenticated access to sensitive data, or a verified exploit precondition. State explicitly when a test was not performed.
- "It could be brute-forced" / "it might be vulnerable" is never a severity argument — see `references/template-spec.md` § *Exposure ≠ exploitability*.

### 5. Never ingest secrets into your context

- **Do not** `cat`, read in full, or paste any file that may contain secrets: config backups (`wp-config.php*`, `.env`, `*.bak`, `*.old`), credential dumps, cookie jars, database exports.
- Inspect **shape only**: grep for field names, or mask values before displaying anything (`... | sed -E "s/=.*/= ********/"`).
- The report body shows field names + `********`; the unredacted value stays only in the access-controlled raw artifact, cited by path.
- If a secret already appeared in tool output, do not repeat it — mask it immediately and treat the transcript as contaminated.
- Screenshots: redact with an opaque fill in an image editor **before** the file enters the report folder; never blur/pixelate, never draw the box in Word, and never open or OCR an unmasked screenshot of secrets.

### 6. Active tests, tool coverage and false positives

- When active/intrusive steps or external tools run, the report **must** contain a `## Cobertura de Testes Ativos` section (or an equivalent subsection in Appendix C) with: the exact commands, per-step request/finding counts, blockers (WAF 403/429/503, TLS reset), skipped steps and why, tool coverage, and the triage of every candidate.
- **A scanner "critical" is not a finding until the raw request is checked.** Confirm the URL, HTTP status, body and baseline; a 4xx/5xx, WAF/error page, or a match on an error/ID string cannot support a finding.
- Only same-origin paths extracted from HTML/JS are local parameters; external URLs (fonts, CDNs, analytics, third-party APIs) are not tested as local endpoints.
- A blocked run is a coverage limit, not a clean result: record the exact block evidence and the steps that did not run; do not claim "no findings" beyond what actually ran.

## Workflow

1. **Gather inputs.** Inventory `FINDINGS.md`, `raw/`, `reports/`, `exploits/evidence/`, and any target metadata (host, IPs, URLs, dates). Note gaps.
2. **Derive metadata.** Target host, assessment date, address(es)/URL(s), server/stack table. The cover carries **only** the title and "SOC – Data Center"; the assessment date goes under **Sumário Executivo**.
3. **Build findings.** For each candidate: understand context (rule 2), confirm the precondition, capture the proof (rule 3), then assign risk score, exploit probability, business impact, and remediation difficulty. Use the finding-detail shape in `templates/report.md`. Keep it concise: 1–2 sentences of impact, a short technical analysis, one real screenshot, and 2–3 recommendation steps ending in "como conferir".
4. **Assemble the report** by copying `templates/report.md` and replacing every `{{placeholder}}`. Keep the confidentiality notice and disclaimer boilerplate verbatim. The Sumário Executivo is lean: date, one context paragraph, a short impact paragraph and the severity table — **no headline sentence, no "O que fazer agora"/action list, no "Destaque", no "Principais riscos" list** (the findings carry the details and recommendations). Write for a non-technical reader: short sentences, one idea per sentence, explain a term before naming it; no tool names, CVE IDs, headers or config keys in the Sumário, Implicações or Recomendações. Do not describe services in Escopo; services belong only in the Serviços table, with the port/protocol in the name (for example `Portal — TCP 443 (HTTPS)`). If active/intrusive steps or external tools ran, add `## Cobertura de Testes Ativos` after the findings (or as an Appendix C subsection), with the exact commands, counts, blockers, skipped steps, coverage and candidate triage.
5. **Validate.** All of the following must hold before finishing:
   - Severity summary counts equal the findings list (and its rows match).
   - The index matches the actual headings, in order.
   - Every finding passes the **finding admission checklist** (context understood? precondition verified? proof artifact cited?).
   - Any item lacking proof is moved to Appendix C — including a finding whose screenshot contradicts the claimed behavior; the screenshot proves the real behavior.
   - The Sumário Executivo fits one page, has no jargon, no headline sentence, no action list/"Destaque" and ends after the severity table.
   - **Every finding has a real, live command/tool capture** (not a synthetic/reconstructed image and not a `cat` of a summary file) with a caption that names the command and what it proves/runs; figures are sequential and referenced by number in the Análise.
   - If active/tools ran: `Cobertura de Testes Ativos` (or Appendix C subsection) is present with exact commands, counts, WAF/block evidence, skipped steps, coverage and candidate triage; no unexecuted test is presented as clean.
   - No code block duplicates what the screenshot already shows.
   - The client copy has no Appendix C, evidence index or `Evidências:` path lines (those stay in the .md).
   - The cover has no target/date; the assessment date is under Sumário Executivo.
   - No secret value appears anywhere in the report body; masked fields keep their names; screenshot redaction was done with an opaque fill.
   - Every Recomendação ends with a "como conferir" step.
   - Language is pt-BR and non-destructive; no exploitation claims.
6. **Write the file** as `Relatório de Avaliação de Segurança - <target>.md` (the full source, keeping Appendix C, the evidence index and the `Evidências:` paths), then build the client DOCX with `--delivery` and the PDF from it (see **Output**). The Markdown is the source of truth; do not hand-edit the DOCX.

## Output

Three files per report, all in `reports/<target>/`:

1. **Markdown (source of truth)** — `Relatório de Avaliação de Segurança - <target>.md`, the full version with Appendix C, the evidence index and the `Evidências:` paths.
2. **DOCX (client deliverable)** — generated with `--delivery`, which omits Appendix C, the evidence index and the `Evidências:` path lines:
   ```bash
   python .agents/skills/utils/docx_report.py \
     --input "Relatório de Avaliação de Segurança - <target>.md" \
     --output "Relatório de Avaliação de Segurança - <target>.docx" \
     --delivery
   ```
3. **PDF (client deliverable)** — converted from the client DOCX:
   ```bash
   soffice --headless --convert-to pdf --outdir . \
     "Relatório de Avaliação de Segurança - <target>.docx"
   ```

The DOCX follows `references/docx-standard.md`: Arial/Letter, SOC palette, severity and classification tables, cover logo (`assets/logo-senai-cimatec.png`), header/footer with the blue rule and `RESTRITO` badge (`assets/restrito.png`), `Página N` footer, static TOC, and **automatically embedded evidence figures**: `![Figura N – …](path)` is embedded when the file exists, capped at 6.0 in wide; a missing file keeps the manual `[ INSERIR CAPTURA DE TELA ]` box. The cover carries only the logo, the title and "SOC – Data Center" — no target or date. Requires `python-docx>=1.2`.

The client DOCX/PDF keeps the findings and their real screenshots; it omits Appendix C (observations/false positives and the evidence index) and the raw evidence paths, which remain in the Markdown. `--delivery` is idempotent: the `.md` is never modified.

Generator (shared by both report skills): `.agents/skills/utils/docx_report.py`.

Dependencies: `python-docx` (required); LibreOffice `soffice` for the PDF and, when `pypdf` is installed, for baking real page numbers into the Índice (two-pass render). Without `soffice`/`pypdf` the Índice falls back to a Word TOC field. See `references/docx-standard.md` § Dependencies.

The four classification tables use the exact hex values in `references/docx-standard.md` §3.1 — one colour per level, reused in the summary bar, the "Risco" column and the finding detail block.

Edit the Markdown and regenerate; do not hand-edit the DOCX/PDF. Nothing else in the workspace is modified.
