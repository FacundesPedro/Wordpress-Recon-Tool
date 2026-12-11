# Report Template Spec — SOC – Data Center

Rules for filling `templates/report.md`. The section order and the classification tables are **fixed**; only the placeholder content changes.

## Language and boilerplate

- Output is **pt-BR**. Technical terms (RCE, SQL Injection, CORS, CVEs, tool names) stay as-is.
- The Aviso de Confidencialidade and Isenção de responsabilidade paragraphs are **verbatim** — never rewrite them. Only the trailing non-destructive clause may be adapted to the target.
- The report is written in a **non-destructive** voice. Never state that exploitation succeeded.

## Section-by-section

| Section | Rules |
|---------|-------|
| Title block | The cover carries only the report title and `SOC – Data Center` — no target or date. Put `Data da avaliação: **<date>**` (pt-BR, e.g. `1 de dezembro de 2026`) as the first line under **Sumário Executivo**. |
| Confidencialidade / Isenção | Verbatim, plus a one-clause non-destructive statement. |
| Índice | Must list exactly the headings actually present, in order. |
| Sumário Executivo | First line: `Data da avaliação: **<date>**`; the date appears **once**, do not repeat it in the context or on the cover. Concise and non-technical, **≤ 1 page** (~120 words excluding the table): one short context paragraph (what/when/authorization); one short business-impact paragraph (what could happen to data, operations, money or reputation); the severity table. End after the table: **no headline sentence, no "O que fazer agora"/action list, no "Destaque", no "Principais riscos" list** — the findings' Recomendações carry the actions. **KISS:** short sentences, one idea per sentence, no tool names, CVE IDs, HTTP headers or config keys; explain a term before naming it. |
| Escopo | Concise: one short paragraph (what/when/where, exposure, provenance of any client-provided host) + 3–5 bullets with the surface actually tested + one out-of-scope line. Do **not** describe services or list ports here — services belong only to the **Serviços** table. Do **not** list test types, tools or methodology — those belong to Metodologia and the findings. |
| Serviços | One row per service, with the **port/protocol in the service name** (e.g. `Portal — TCP 443 (HTTPS)`, `ONLYOFFICE — TCP 80 e 8000 (HTTP)`), then the version/detail from banners and tool output. Do not repeat the service list in Escopo. |
| Endereço | IP(s) + URL(s). Note split-horizon (internal IP vs public IP) explicitly if relevant. |
| Metodologia | Fixed 4 steps; keep as-is unless engagement type differs. |
| Classificações | Four fixed tables — copy verbatim from the template. |
| Achados (resumo) | Table row per finding, **ordered by severity (Crítica → Alta → Média → Baixa → Informação)**; the number column follows that order and must match the detail sections. In the DOCX the summary starts on a new page and the details block starts on the next page. |
| Achados (detalhes) | One `## N – Título` block per finding, in the same severity order (ties keep a stable order). See the finding format below. In the DOCX the details always start on a new page, separate from the summary. |
| Cobertura de Testes Ativos | Optional; **mandatory when active/intrusive steps or external tools ran**. Exact commands, per-step request/finding counts, blockers (WAF 403/429/503, TLS reset), skipped steps, tool coverage, candidate triage. |
| Recomendações Gerais | Numbered, ordered by priority; can reference finding numbers. |
| Apêndice A | Tools actually used, one row each. |
| Apêndice B | Acronyms actually used in the report. |
| Apêndice C | Observations, discarded false positives, and items that could not be proven. Plus the evidence index table. |

## Risk scoring rubric (Classificação de Riscos)

Pick the score from the fixed table, then the label follows from it. Do not invent intermediate labels.

| Pontuação | Risco |
|-----------|-------|
| 10 | Crítica |
| 7–9 | Alta |
| 4–6 | Média |
| 1–3 | Baixa |
| 0 | Informação |

**Ceiling rule:** an exposure without confirmed exploitability caps at **Baixa (3)** — see § *Exposure ≠ exploitability*. Do not use "Média" for an open port, an exposed file or a version banner alone.

Also assign, from the fixed tables:

- **Probabilidade de Exploração:** Provável / Possível / Improvável.
- **Impacto ao Negócio:** Maior / Moderada / Menor.
- **Dificuldade de Remediação:** Difícil / Moderada / Fácil.

## Finding detail format

````markdown
## N – Título curto do achado

**<Risco> (<score>)**

| Probabilidade de Exploração | Impacto ao Negócio | Dificuldade de Remediação |
|-----------------------------|--------------------|---------------------------|
| <Probabilidade> | <Impacto> | <Dificuldade> |

**Implicações de Segurança**

<2–3 frases em linguagem simples: o que pode acontecer e a quem. Sem jargão.>

**Análise**

<Como o achado foi encontrado (teste/comando), versão, pré-condição e raciocínio técnico.>

**Evidências**

![Figura N – <o que a figura prova> (script <nome-ou-comando>)](<caminho relativo ao .md>)

```
<comando principal — no máximo ~8 linhas, só as linhas decisivas>
```

Evidências: <caminhos — .md only; removidos da cópia do cliente por --delivery>.

**Recomendação**

1. <primeiro passo, imperativo, em linguagem simples>;
2. <próximo passo>;
3. <como conferir: o teste que comprova que a correção funcionou.>
````

The live command/tool capture is **mandatory** and is the primary proof; a `cat` of a summary file written by the assessor is not acceptable. If the figure already shows the command and the decisive output, **delete the snippet block** — do not duplicate it. The template's `{{snippet_opcional}}` is replaced by a fenced snippet only when the figure cannot show the decisive lines; otherwise delete it. Keep the snippet only for lines the figure cannot show. The `Evidências:` path line stays in the Markdown; `--delivery` removes it from the client DOCX/PDF.

### Audience split inside a finding

The report is read by managers **and** by the technical team. Each part has a different audience and a different style:

| Part | Audience | Rules |
|------|----------|-------|
| **Implicações de Segurança** | Business / non-technical | 2–3 short sentences, plain Portuguese. Say what can happen and who is affected. **Never** use tool names, HTTP header names, CVE IDs, acronyms (CSP, CSRF, SSRF…), "credential stuffing", config keys or command lines. If a technical term is unavoidable, explain it in the same sentence. |
| **Análise** | Technical | Technical detail is expected and welcome: how it was found (`test`, request, command), affected version, precondition, config value, evidence reasoning. CVE IDs, headers, flags and settings belong **here**, not above. Must state explicitly how the finding was verified. |
| **Recomendação** | Business / non-technical | Short imperative steps ("Restringir…", "Ativar…", "Revisar…"), **numbered**, ordered by priority, no code blocks, no flags and no config keys. Use as many steps as the finding requires — never pad and never truncate to hit a count. **The last step is always how to verify the fix** ("como conferir"), phrased as something the client can do. If an exact setting is essential, give it in the **Análise** and keep the recommendation at the level of "ativar o bloqueio após 5 tentativas". |

**Practical rule:** if a sentence only makes sense to an engineer, it belongs in **Análise**. Read the Implicações aloud: if it sounds like a log line, rewrite it.

**Plain-language checklist (Implicações and Recomendação):**

- No tool names, commands, flags, HTTP header names, config keys, CVE IDs or acronyms. If a term is unavoidable, explain it in the same sentence.
- **Explain before naming:** "um arquivo de backup do site que guarda a senha do banco (`wp-config.php.save`)" — never just the file name.
- One idea per sentence, active voice, aim for ≤ 20 words.
- Business terms, not security terms: data, access, money, deadline, reputation — not "CWE-200", "attack surface" or "vector".
- Numbers always with context: "8 achados, sendo 1 que permite assumir o site" instead of "8 achados".
- The context and impact paragraphs must be understandable to a non-technical reader.

Examples — the same fact, two audiences:

- Implicações (good): "Qualquer pessoa na rede interna pode baixar um arquivo de backup do site que contém a senha do banco e as chaves de acesso. Com elas, é possível entrar como administrador sem saber nenhuma senha."
- Implicações (bad): "Exposição de `wp-config.php.save` permite forjar cookies `AUTH_KEY`/`JWT_AUTH_SECRET_KEY` e obter sessões administrativas."
- Implicações (good): "É possível testar senhas de usuários sem limite, o que permite que uma pessoa mal-intencionada descubra uma senha fraca e acesse notas e dados pessoais."
- Implicações (bad): "Ausência de rate limiting permite credential stuffing e brute force contra `/login/index.php`."
- Recomendação (good): "Remover o arquivo de backup do servidor hoje e, em seguida, trocar a senha do banco e as chaves do site, pois devem ser consideradas vazadas."
- Recomendação (bad): "Rotacionar `AUTH_KEY`, `SECURE_AUTH_KEY`… e `JWT_AUTH_SECRET_KEY`."
- Como conferir (good): "Abrir o endereço do arquivo no navegador e confirmar que ele não é mais baixado (erro 404)."

## Finding admission checklist

Before a candidate becomes a finding, all four must pass. If any fails, it does **not** go in the findings list.

1. **Context understood** — the target's stack/version/deployment was checked, and the issue actually applies (feature negotiated, module loaded, app/framework matches, precondition present). Banner version alone is not enough when patch level is ambiguous.
2. **Precondition verified** — for a CVE, the specific prerequisite was confirmed on the target (not assumed).
3. **Proof artifact exists** — there is a command + output snippet or an evidence file that supports the exact severity claimed.
4. **Severity matches what was proven** — a reachable service, open port or exposed file is **exposure**, not exploitability. Exposure alone caps at **Baixa (3)**, normally **Informação (0)**. Média or above requires confirmed exploitability (see next section).

Candidates that fail go to **Apêndice C** as observations/false positives, labeled as unverified where applicable.

## Exposure ≠ exploitability (severity discipline)

Do not infer impact from what *could* happen. Classify only what the assessment **confirmed**; state explicitly when a test was not performed.

| Confirmed on the target | Maximum severity |
|-------------------------|------------------|
| Port/service reachable, no authentication attempt | **Informação (0)** / **Baixa (3)** — hardening item |
| Default or leaked credentials **authenticated successfully** (e.g. DB login with `root`/empty or a credential found in the app source) and data reached | **Alta/Crítica**, proportional to the data and privileges |
| Unauthenticated read of sensitive data / bypass proven with a real request | According to the data exposed |
| Version with a CVE but the exploit precondition **not** verified | **Baixa**, `confidence=low` — or Apêndice C |
| Only "it could be brute-forced", "it might be vulnerable", "if the network is flat…" | **Caps at Baixa** — or Apêndice C as an observation |

Worked example (from a Moodle engagement): MariaDB `3306/tcp` reachable from the internal network, **no credential test performed** → **Baixa (3)**. If `root` with a default/blank password had connected and `SHOW DATABASES` returned the LMS schema, the same exposure would be **Crítica**. The difference is a confirmed authentication, not the open port.

Apply the same logic to: open SSH, exposed admin consoles, `.git`/`.env` reachable but empty, S3 buckets listing disabled, TLS banners, and "missing header" findings.

## Evidence, figures and secrets

### Citation (mandatory)

- Prefer a real command and its real output:
  `$ nmap -oX - -Pn -sT -T4 -sV --top-ports 1000 <host>` → show only the relevant lines.
- Always finish the finding with `Evidências: <path1>, <path2>.` pointing at the artifacts in `raw/`, `reports/`, `exploits/evidence/` or the screenshots folder. This line stays in the **.md**; the client DOCX/PDF omits it (`--delivery`).
- Cite CVE/version sources (vendor advisory, Debian Security Tracker) after the evidence line when a CVE drives the finding.
- Do not cite a path that does not exist.

### Evidence provenance (live captures only)

- The primary proof is a capture of the **actual command/tool execution**: the command line (or its `set -x` trace) and the output it produced. A `cat` of a summary file written by the assessor is **not** acceptable as primary proof. A capture of a raw artifact produced by the tool itself (`raw/nuclei.stderr`, `requests.jsonl`, `wpscan.json`, `nmap.xml`) is acceptable, provided the command that generated it is in the text or in the capture.
- Every finding must name the exact command (inline or in a short block) and the tool version when applicable. If the figure already shows the command, do not duplicate it; if it does not, include the command in the Análise.
- Reuse a figure by number in prose; do not re-embed the same image under a new number.
- `Evidências:` paths must point to raw tool artifacts, not to a summary written by the assessor.
- A page that merely re-renders the command output (HTML/JS "terminal" widget) is a re-render and is not acceptable.

### Figures (real screenshots, mandatory)

Every finding must have **at least one real, live command/tool capture** (terminal or browser) showing the command and its output/state. Synthetic, re-rendered or reconstructed images are not acceptable. The capture must show the actual command or a `set -x` trace; a capture of a `cat summary.txt` is not acceptable as primary proof. The capture/cropping method is the assessor's choice — use any screenshot tool, and crop PII/window chrome as needed.

The figure is the **primary proof**; do **not** repeat the same command/output in a code block under it. Keep a short snippet only for decisive lines the figure cannot show (for example a long JSON body), and say why in the Análise.

- Preferred Markdown: `![Figura N – <o que a figura prova> (script <nome-ou-comando>)](<caminho relativo ao .md>)`. The caption names the script/command and what it proves/runs.
- The DOCX generator embeds it automatically; a missing file falls back to a placeholder box. A finding without a real capture is not ready — record the reason in Apêndice C.
- The **caption states what the figure proves**, not what it is: "Figura 5 – O script 05-ports.sh lista as portas abertas, incluindo arquivos, RDP e WinRM" — not "Figura 5 – Terminal".
- Introduce the figure in the **Análise** by number ("A Figura 3 mostra…"). Never write "a captura abaixo".
- Number figures sequentially across the whole document; never reuse a number.
- 1–2 figures per finding. Bulk output (full directory listings, long scans) goes to the raw artifact, not the finding.
- Capture with context: keep the URL/hostname (and the account, when the finding is about access) in frame, crop to the proof **in an image editor**, and keep the text legible at print size. Never crop inside Word — the full pixels stay in the file.

### Active tests and tool coverage

- When active/intrusive steps or external tools ran, `## Cobertura de Testes Ativos` is mandatory (or an equivalent subsection in Apêndice C). It carries the exact commands (container/image, tool version, flags), per-step request/finding counts, blockers (WAF status/`Retry-After`, TLS reset, connection errors), skipped steps and why, tool coverage, and the triage of every candidate.
- **Candidate triage is mandatory.** Open the raw request/response before admitting a finding: confirm the URL, HTTP status, body and baseline. A 4xx/5xx, WAF/error page, or a match on an error/ID string cannot support a finding. A scanner "critical" is a candidate until this check passes.
- External URLs extracted from HTML/JS (fonts, CDNs, analytics, third-party APIs) are **not** local parameters; only same-origin paths can be tested.
- A blocked run is a coverage limit, not a clean result. State the exact block evidence and the steps that did not run; do not claim "no findings" beyond what actually ran.

### Secrets: mask in the report, never ingest

**Do not bring secret values into your context window.** Reading a config backup, `.env`, credential dump or cookie jar contaminates the agent transcript and can leak the value into the report, a log or a later message.

- Inspect **shape, not values**: `grep -oE '^[[:space:]]*define\( *.[A-Z_]+'` or `grep -E 'DB_(NAME|USER|HOST)'` to confirm which fields exist; pipe through a masker before displaying anything, e.g. `grep -E 'DB_|AUTH_KEY|SALT|JWT' wp-config.php.save | sed -E "s/=.*/= ********/"`.
- **Never** `cat`, read in full, or paste a file that may contain secrets. Use the scanner finding (which reports field names) or the masked excerpt as evidence.
- In the report body, mask passwords, keys, tokens, salts, session cookies and personal data as `********`, keeping the **field name and syntax** visible. Full values stay only in the access-controlled raw artifact, cited by path. This is the house rule even when the secret is already considered compromised.
- Screenshots: redact with an **opaque fill in an image editor before** the file enters the report folder. Blur/pixelation are reversible and a box drawn in Word/PDF is not redaction. Never open or OCR an unmasked screenshot of secrets.
- Use the same mask/pseudonym for the same value everywhere; keep the pseudonym mapping outside the report.
- If a secret already appeared in tool output, do not repeat it — mask it immediately and treat the transcript as contaminated.
- Final check: search the finished Markdown/DOCX/PDF for the value; if it is found, the report is not ready.

## Worked example (REDCap engagement)

A complete filled instance exists in this workspace:

- `REPORT.md` — the finished report for `redcap.fieb.org.br`.
- `FINDINGS.md`, `UPDATE.md` — the raw/technical findings and tool defects.
- `raw/`, `reports/`, `exploits/evidence/` — the evidence artifacts.

Use it as the reference for tone and density. Note how Finding 1 is admitted: version `13.7.7` **and** the public-survey precondition were both evidenced — that is what justifies `Crítica (10)` — while unproven scanner hits (weak-HSTS, hardcoded-password, DOM-XSS) were discarded to Apêndice C.

## Final validation

- [ ] Severity summary counts == findings list == detail sections.
- [ ] Índice matches headings, in order.
- [ ] Every finding cites a proof artifact; every cited path exists in the .md and points to a raw tool artifact, not a summary written by the assessor.
- [ ] Every finding has a **real, live command/tool capture** (not synthetic/reconstructed, not a `cat` of a summary); the command is visible or in the Análise; captions name the command and what it proves/runs; figures are sequential and referenced by number in the Análise.
- [ ] If active/tools ran: `Cobertura de Testes Ativos` (or Appendix C subsection) is present with exact commands, counts, WAF/block evidence, skipped steps, coverage and candidate triage; no unexecuted test is presented as clean.
- [ ] No figure number is reused for a new image; a reused figure is referenced in prose, not re-embedded.
- [ ] No code block duplicates what the screenshot already shows.
- [ ] Sumário Executivo ≤ 1 page, no "Principais riscos" list, no headline sentence, no action list/"Destaque", date once as the first line.
- [ ] Cover has only the logo, title and `SOC – Data Center`; the date is under Sumário Executivo.
- [ ] Escopo does not describe services; the Serviços table names include the port/protocol.
- [ ] The client DOCX/PDF contain no Appendix C, evidence index or `Evidências:` paths; the .md keeps them.
- [ ] No secret value anywhere in the Markdown/DOCX/PDF body; masked fields keep the field name; screenshot redaction verified (opaque fill, not blur/overlay).
- [ ] Every Recomendação ends with a "como conferir" verification step.
- [ ] No exploitation claims; non-destructive language throughout.
- [ ] Appendix C (in the .md) lists every discarded/unverified candidate.
- [ ] Output files: `Relatório de Avaliação de Segurança - <target>.md` (full source), `.docx` and `.pdf` (client copies built with `--delivery`).
