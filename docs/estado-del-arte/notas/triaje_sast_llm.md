# LLM-based triage of static-analysis (SAST) findings, with dataflow/taint traces as context

Scope note: research done on 2026-11-29 with web search + arXiv abstract/HTML fetches. "Verified" means the title/authors/ID were confirmed on the arXiv/publisher page during this session. Numbers taken from search-engine snippets only (not from the paper page) are flagged "(snippet only)". Items not confirmed this session are marked UNVERIFIED.

Thesis findings being compared against:
- (a) CodeQL source→sink trace (codeFlows) in the prompt: overall accuracy unchanged (~0.69 vs ~0.69), TPR up (0.74→0.81), FPR up (0.42→0.62). Interpretation: anchoring/deference to tool output.
- (b) Lightweight RAG (imports + related functions): FP accuracy +0.20 in few-shot/CoT, slight TPR drop.
- (c) Static finding ≠ real exploit path (e.g., exploit goes through a platform-specific equivalent sink CodeQL did not flag).

## Q1. Which papers/tools use LLMs to filter or triage SAST/CodeQL/Semgrep/Infer findings (false-positive reduction)?

### Takeaway
A substantial 2023–2026 literature exists (LLift, LLM4SA, IRIS, LLM4FPM, BugLens, LLM4PFA, ZeroFalse, Memoir, Tencent industrial study, Semgrep Assistant). Almost all report large FP reductions, but they evaluate end-to-end pipelines (context + rubric + agents together); none found decomposes the outcome into TPR vs FPR as a function of the trace alone.

### Cited Findings
**LLift / "Hitchhiker's Guide" Part I** (verified)
- Haonan Li, Yu Hao, Yizhuo Zhai, Zhiyun Qian, "The Hitchhiker's Guide to Program Analysis: A Journey with Large Language Models", arXiv:2308.00245 (peer-reviewed version is the OOPSLA 2024 paper "Enhancing Static Analysis for Practical Bug Detection: An LLM-Integrated Approach" — venue/title from prior knowledge, UNVERIFIED this session). Targets use-before-initialization (UBI) warnings from a static analyzer in the Linux kernel; ~50% precision on nearly a thousand candidate UBI bugs; found 13 previously unknown bugs; LLM extracts caller-context constraints to judge path feasibility. — [arXiv 2308.00245](https://arxiv.org/abs/2308.00245)
- Relation to thesis: DOES NOT ADDRESS trace ablation; early precedent of LLM-as-post-filter for static warnings.

**BugLens / "Hitchhiker's Guide" Part II** (verified)
- "Towards More Accurate Static Analysis for Taint-style Bug Detection in Linux Kernel", ASE 2025; arXiv version "The Hitchhiker's Guide to Program Analysis, Part II: Deep Thoughts by LLMs", arXiv:2504.11711 (Zhiyun Qian's group, UC Riverside). LLM post-refinement of taint-style static findings: precision 0.10 → 0.72 (~7x); semi-automated refinement baseline 0.50; 4 previously unreported vulnerabilities. — [ASE 2025 page](https://conf.researchr.org/details/ase-2025/ase-2025-papers/15/Towards-More-Accurate-Static-Analysis-for-Taint-style-Bug-Detection-in-Linux-Kernel); [arXiv 2504.11711](https://arxiv.org/abs/2504.11711); [PDF](https://www.cs.ucr.edu/~zhiyunq/pub/ase25_buglens.pdf)
- A Part III ("Mostly Harmless LLMs", arXiv:2606.15122) exists; content NOT checked. — [arXiv 2606.15122](https://arxiv.org/pdf/2606.15122)
- Relation: closest domain (taint-style findings filtered by LLM) but C/kernel, and no with/without-trace ablation found. DOES NOT ADDRESS (a) directly.

**LLM4SA** (verified via citing papers)
- Cheng Wen et al., "Automatically Inspecting Thousands of Static Bug Warnings with Large Language Model: How Far Are We?", ACM TKDD 18(7), 2024. ZeroFalse's related work reports 81% precision / 94% recall, limited to memory-bug types. — cited in [ZeroFalse arXiv 2510.02534](https://arxiv.org/html/2510.02534)
- In the Tencent study (below), LLM4SA is described as feeding "all code around the sink in one prompt, including callers, callees, and hundreds of lines". — [arXiv 2601.18844](https://arxiv.org/html/2601.18844v1)

**Li et al. FSE 2023** (verified via citation only)
- "Assisting static analysis with large language models: A ChatGPT experiment", FSE 2023 (prompting for UBI warnings). — cited in [ZeroFalse](https://arxiv.org/html/2510.02534)

**IRIS** (verified)
- Ziyang Li, Saikat Dutta, Mayur Naik, "IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities" (arXiv HTML title "LLM-Assisted Static Analysis for Detecting Security Vulnerabilities"), arXiv:2405.17238 (v2, Nov 2024). The fetched arXiv page does not state a venue; commonly cited as ICLR 2025 — venue UNVERIFIED this session. — [arXiv 2405.17238v2](https://arxiv.org/html/2405.17238v2)
- Uses LLM to infer source/sink specs for CodeQL and then an LLM "contextual analysis" that classifies each CodeQL path as TP/FP. Context given: CWE description, ±5 lines + enclosing function/class around source and sink (line marked), intermediate path steps only as file name + line of code; long paths subsampled; JSON with explanation before verdict. — [arXiv 2405.17238v2](https://arxiv.org/html/2405.17238v2)
- Dataset CWE-Bench-Java: 120 manually vetted Java vulns (CWE-22/78/79/94). IRIS+GPT-4 detects 55/120 vs CodeQL 27/120; avg FDR 84.82% (IRIS+GPT-4) vs 90.03% (CodeQL); avg F1 0.177 vs 0.076; manual review of 50 alarms → estimated FDR ~46%. — [arXiv 2405.17238v2](https://arxiv.org/html/2405.17238v2)
- Ablation of contextual analysis (Fig. 9): improves precision/F1 for GPT-4, GPT-3.5, Llama-3-70B, but degrades smaller models; "smaller models tend to label paths 'vulnerable' more often". No ablation of how much path context is included. — [arXiv 2405.17238v2](https://arxiv.org/html/2405.17238v2)
- Relation: IRIS feeds the CodeQL path to the LLM but always does; it never compares path vs no-path. The note that weaker models over-label paths as vulnerable is consistent with (a) (path presentation → "vulnerable" bias). Partially SUPPORTS (a).

**LLM4FPM** (verified)
- Jinbao Chen et al. (USTC), "Utilizing Precise and Complete Code Context to Guide LLM in Automatic False Positive Mitigation", arXiv:2411.03079 (v2 May 2025). eCPG-Slicer (extended code property graph, line-level slices) + FARF (file reference graph, linear-time related-file discovery). Juliet: F1 > 99% across CWEs; D2A: 86% label accuracy; ~4.7 s/warning; free open-source model. Argues prior methods give snippets "cluttered with irrelevant control and data flows" and omit critical context. — [arXiv 2411.03079](https://arxiv.org/abs/2411.03079v2)
- Relation: motivates that *precise* related context (cross-file) reduces FPs → SUPPORTS (b) in spirit; no trace-only ablation.

**LLM4PFA** (verified title)
- "Minimizing False Positives in Static Bug Detection via LLM-Enhanced Path Feasibility Analysis", arXiv:2506.10322. LLM agents with self-planning context analysis + iterative constraint solving to decide interprocedural path feasibility; ablation shows both components matter; reported recall 0.93 (snippet only). — [arXiv 2506.10322](https://arxiv.org/pdf/2506.10322)

**ZeroFalse** (verified)
- Mohsen Iranmanesh, Sina Moradi Sabet, Sina Marefat, Ali Javidi Ghasr, Allison Wilson, Iman Sharafaldin, Mohammad A. Tayebi, "ZeroFalse: Improving Precision in Static Analysis with LLMs", arXiv:2510.02534 (Oct 2025; header lists JACM, placeholder DOI). — [arXiv 2510.02534](https://arxiv.org/html/2510.02534)
- Input: CodeQL SARIF alert (rule/CWE, location, message) + ordered source→sink codeFlows with per-step annotations + reconstructed code context between steps + 10–20-rule CWE micro-rubric + JSON schema. Baseline: rule ID, message, local code only (±5 lines/step), no trace, no CWE guidance. — [arXiv 2510.02534](https://arxiv.org/html/2510.02534)
- Results (F1 baseline → optimized): grok-4 OWASP 0.830→0.912, OpenVuln 0.655→0.923; gpt-5 0.758→0.811 / 0.621→0.955; gpt-oss-20b 0.690→0.884 / 0.523→0.904; gemini-2.5-pro 0.892→0.910 / 0.615→**0.372** (regression); deepseek-r1 **0.895→0.791** (regression) / 0.458→0.654; mixtral-8x7b 0.128→0.217 / 0.553→0.769. OWASP Benchmark: 1,974 cases (525 FP/1,449 TP), OpenVuln: 58 alerts (35 FP/23 TP). — [arXiv 2510.02534](https://arxiv.org/html/2510.02534)
- Crucially: trace, rubric and checklist are added **together**; no isolated trace ablation and no per-condition precision/recall/FPR reported (F1 only). — [arXiv 2510.02534](https://arxiv.org/html/2510.02534)
- Relation: the closest setup to the thesis (CodeQL SARIF codeFlows → LLM). It neither SUPPORTS nor CONTRADICTS (a) cleanly: the bundled intervention generally raises F1 but regresses for 2 of 10 models, and the trace effect is confounded with the rubric. Its use of gpt-oss-20b is a useful family-level comparison with the thesis model (gpt-oss-120b).

**Tencent industrial study** (verified)
- Xueying Du, Jiayi Feng, Yi Zou, Wei Xu, Jie Ma, Wei Zhang, Sisi Liu, Xin Peng, Yiling Lou, "Reducing False Positives in Static Bug Detection with LLMs: An Empirical Study in Industry", arXiv:2601.18844 (Jan 2026). 433 alarms (328 FP, 105 TP) from Tencent's enterprise SAT; manual inspection 10–20 min/alarm; hybrid LLM+SA eliminates 94–98% of FPs; cost 2.1–109.5 s and $0.0011–$0.12 per alarm. — [arXiv 2601.18844](https://arxiv.org/abs/2601.18844)
- Per-technique (FP elimination / TP retention): Basic — GPT-4o 0.45/0.66, Claude-Opus-4 0.26/0.83, Qwen-3-Coder 0.52/0.62, DeepSeek-R1 0.29/0.84. CoT — 0.40/0.76, 0.25/0.94, 0.38/0.79, 0.24/0.90. Few-shot — 0.43/0.64, 0.72/0.74, 0.72/0.59, 0.65/0.83. Bug-type — 0.52/0.54, 0.60/0.87, 0.65/0.64, 0.57/0.83. LLM4SA — 0.84/0.84, 0.89/0.72, 0.96/0.65, 0.92/0.86. LLM4PFA — 0.98/0.75, 0.94/0.88, 0.98/0.79, 0.95/0.86. LineVul labels everything FP (1.00/0.00). — [arXiv 2601.18844v1](https://arxiv.org/html/2601.18844v1)
- No ablation of path context; does not test anchoring on the tool report. — [arXiv 2601.18844v1](https://arxiv.org/html/2601.18844v1)
- Relation: CoT prompts give the lowest FP elimination and highest TP retention (e.g., Claude CoT 0.25/0.94) → the same "accept the warning" tilt as (a). Few-shot raises FP elimination sharply for 3/4 models. SUPPORTS the direction of (a) and of prompting-strategy effects.

**Memoir** (verified)
- Shenyuan (Shengyuan) Guan, Qiaodan Hou, Yanjun Chen, Xincheng Wen, Jia Feng, Keke Lian, Cuiyun Gao, "Memoir: Learning, Verifying, and Evolving False-Positive Memories for Static Application Security Testing Tools", arXiv:2608.09181 (Aug 2026, v2 Oct 2026). Historical FP alerts → reusable semantic memories, retrieval + consistency verification; CWE-Bench-Java F1 99.43%, recall 98.88%; industrial case: CodeQL FPs 30 → 6 (−80%) (snippet). — [arXiv 2608.09181](https://arxiv.org/abs/2608.09181)

**AdaTaint** (verified title only)
- "LLM-Driven Adaptive Source–Sink Identification and False Positive ...", arXiv:2511.04023; removing adaptive source–sink discovery reduces recall by 14% (snippet only). — [arXiv 2511.04023](https://arxiv.org/pdf/2511.04023)

**Kharkar et al. (pre-LLM, seminal)** (verified)
- Anant Kharkar et al., "Learning to Reduce False Positives in Analytic Bug Detectors", ICSE 2022, arXiv:2203.09907. Transformer classifier for FP warnings (Microsoft); +17.5% precision; training data via code transformations. — [arXiv 2203.09907](https://arxiv.org/pdf/2203.09907); [researchr](https://researchr.org/publication/KharkarMJLSCS22)
- Survey of pre-LLM actionable-warning identification: "Machine Learning for Actionable Warning Identification: A Comprehensive Survey", arXiv:2312.00324. — [arXiv 2312.00324](https://arxiv.org/pdf/2312.00324)

**Industry: Semgrep Assistant** (vendor claims, not peer-reviewed)
- On >2,000 researcher-triaged findings: 96% accuracy on true positives but only 41% agreement on false positives (first version: 25%); Semgrep says Assistant is designed to be conservative (more likely to leave an FP than dismiss a TP). — [Semgrep blog](https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/)
- "Memories": with a memory on, an example filters 588 FPs vs 18 without (vendor example). — [Semgrep blog](https://semgrep.dev/blog/2025/making-zero-false-positive-sast-a-reality-with-ai-powered-memory); [announcement](https://semgrep.dev/blog/2025/announcing-ai-noise-filtering-and-triage-memories); ~60% of incoming triage handled — [Semgrep blog](https://semgrep.dev/blog/2025/semgrep-is-confidently-handling-60-of-all-triage-for-users-without-reducing-coverage)
- Relation: industrial evidence of the same asymmetry as (a): high TP agreement, poor FP rejection. SUPPORTS (as non-academic evidence).

**LLMDFA** — UNVERIFIED this session (from prior knowledge: Chengpeng Wang et al., "LLMDFA: Analyzing Dataflow in Code with Large Language Models", NeurIPS 2024, arXiv:2402.10754). The Tencent study confirms LLMDFA exists as a technique and excluded it as not supporting their bug types. — [arXiv 2601.18844v1](https://arxiv.org/html/2601.18844v1)

### Inferences
- The thesis sits squarely in the "LLM as post-filter for CodeQL paths" line (IRIS, ZeroFalse, BugLens). Its differentiator is the within-subject trace on/off manipulation with TPR/FPR decomposition; reviewed papers report F1, precision or "FP elimination" for whole pipelines.
- Very high reported numbers (Juliet F1 > 99%, OWASP F1 ~0.91, CWE-Bench-Java F1 99%) come from synthetic or narrow benchmarks; the thesis's ~0.69 accuracy on real JS/Node findings is not directly comparable and should be framed accordingly.

### Gaps
- Could not verify IRIS's ICLR 2025 venue and LLift's OOPSLA 2024 version on the fetched pages.
- Did not find recall values or prompt texts for the Tencent study's hybrids beyond the table above.
- No paper found that triages **JavaScript/Node** CodeQL/Semgrep findings with an LLM (most are Java, C/C++).

## Q2. Does any work feed dataflow/taint paths or code slices to the LLM, and ablate including vs excluding the path?

### Takeaway
Many works feed paths/slices (IRIS, ZeroFalse, LLM4FPM, BugLens, LLM4PFA), but I found **no isolated with/without-trace ablation** that reports TPR and FPR separately. The closest is ZeroFalse (trace bundled with rubric, F1 only) and a 2026 controlled study of *static-analysis evidence* notes in C (Liu & Gao), which finds true evidence barely improves accuracy (+0.02) — consistent with the thesis's null accuracy effect.

### Cited Findings
- ZeroFalse baseline vs optimized adds codeFlows + CWE rubric + checklist at once; no trace-only ablation; F1 only; 2/10 models regress (gemini-2.5-pro OpenVuln 0.615→0.372; deepseek-r1 OWASP 0.895→0.791). — [arXiv 2510.02534](https://arxiv.org/html/2510.02534)
- IRIS always includes path context; ablates "contextual analysis" as a whole (helps large models, hurts small ones); does not isolate path detail. — [arXiv 2405.17238v2](https://arxiv.org/html/2405.17238v2)
- **Liu & Gao 2026** (verified): ZhiHong Liu, Shuyao Gao, "Trusting the Tool: Asymmetric Deference of LLM Vulnerability Auditors to Static-Analysis Evidence", arXiv:2610.32876 (Oct 2026; submitted to IEEE Access, not yet accepted). Intraprocedural C/C++ analyzer emitting proof obligations (guards/bounds, not interprocedural taint); 916 PrimeVul vulnerable/patched pairs; 11 model configs from 4 vendors; 16,572 audits; 6 conditions (C0 none, C1 all true, C2 true about fix-touched ops, C3 true about other ops, C4 false assurance on vulnerable code, C5 false alarm on patched code). — [arXiv 2610.32876](https://arxiv.org/abs/2610.32876); [HTML](https://arxiv.org/html/2610.32876)
  - True evidence changes accuracy by only ~+0.02 (C1); C2 small non-significant gain; C3 no effect. — [arXiv 2610.32876](https://arxiv.org/abs/2610.32876)
  - False assurances cut detection of real vulns by up to 19 points (e.g., deepseek-chat 0.75→0.64; 4/7 replication models drop 0.13–0.19). — [HTML](https://arxiv.org/html/2610.32876)
  - False alarms did **not** increase VULNERABLE verdicts on patched code on average (alarm shift ≈ −0.10, "backfire": model searches for the denied guard and finds it; deepseek-chat specificity 0.67→0.79). Asymmetry A = Δassurance − Δalarm = +0.16 (95% CI +0.10 to +0.24). — [HTML](https://arxiv.org/html/2610.32876)
  - Prompt instructions to be skeptical did not reliably reduce deference; per-claim verification in separate calls raised accuracy under false assurances by 12 points (p=0.002) for one model. — [arXiv 2610.32876](https://arxiv.org/abs/2610.32876)
- Tencent study: no path-context ablation; LLM4SA vs LLM4PFA comparison confounded (FP elimination GPT-4o 0.84→0.98, Claude 0.89→0.94; TP retention GPT-4o 0.84→0.75, Claude 0.72→0.88). — [arXiv 2601.18844v1](https://arxiv.org/html/2601.18844v1)

### Inferences
- Thesis (a) — no accuracy gain from the true trace — is SUPPORTED by Liu & Gao's "+0.02 accuracy from true evidence".
- Thesis (a) — trace raises FPR (more "vulnerable" verdicts on FPs) — is in TENSION with Liu & Gao, who found that fabricated *alarms* backfire (do not push toward VULNERABLE) while *assurances* push toward SAFE. Possible reconciling explanations for the thesis write-up: (i) a CodeQL codeFlow is a concrete, step-by-step source→sink narrative over real code, not a terse "check X is missing" note that the model can easily falsify; (ii) the thesis trace is *genuine tool output* on both TPs and FPs (the FP flows are real paths that are not exploitable for reasons outside the trace, e.g., sanitization, unreachable entry points), so the model cannot "find the guard" in the trace itself; (iii) different language (JS vs C) and task (finding triage vs function audit). This difference should be stated explicitly rather than claiming direct support.
- **Potential novelty**: a within-subject, trace-on/off ablation over real CodeQL codeFlows reporting TPR and FPR separately (showing a TPR↑/FPR↑ trade-off with unchanged accuracy) — no precedent found.

### Gaps
- Full text of Liu & Gao beyond 100k characters (limitations/appendix) not read.
- "How Much Does the Harness Matter, and for Whom? A Multi-Model Study of Context in LLM-Driven Vulnerability Discovery" (arXiv:2610.28802) appeared in search but was not opened — may contain context ablations. — [arXiv 2610.28802](https://arxiv.org/pdf/2610.28802)

## Q3. Evidence of LLM bias toward confirming tool output / prompt framing (anchoring, sycophancy, over-predicting "vulnerable")?

### Takeaway
Yes, strong and growing evidence: LLMs over-flag (high FPR on patched code; SecLLMHolmes), are susceptible to anchoring on "prior analysis results" and framing (Shahriar et al., S&P 2027; Alexopoulos et al., ICSE 2027), and defer to static-analysis claims (Liu & Gao 2026). Direction matters: the strongest deference documented is toward "safe" claims; evidence on "vulnerable"-direction cues is mixed.

### Cited Findings
- **Ullah et al., IEEE S&P 2024** (verified): Saad Ullah et al. (BU, IBM Research, UNSW), "LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?): A Comprehensive Evaluation, Framework, and Benchmarks", arXiv:2312.12575. SecLLMHolmes: 228 code scenarios, 8 LLMs, 8 dimensions. Non-deterministic answers; reasoning often wrong even when verdict right; confused by trivial augmentations (renaming, whitespace, related library functions); all models have high FPR and flag patched code as still vulnerable. — [arXiv 2312.12575](https://arxiv.org/abs/2312.12575v2)
  - Relation: SUPPORTS a general "vulnerable" bias (consistent with high baseline FPR 0.42 and its increase with the trace).
- **Shahriar et al., IEEE S&P 2027** (verified): Asif Shahriar, Hongyu Cai, Hadjer Benkraouda, Gang Wang, Z. Berkay Celik, "Words Speak Louder Than Code: Investigating Cognitive Heuristics in LLM-Based Code Vulnerability Detection", arXiv:2606.30587 (accepted IEEE S&P 2027). Code held fixed, context varied: halo (author attribution), framing (task objectives/consequences), **anchoring (prior analysis results)**; 8 LLMs, 3 languages; avg susceptibility framing 33.2%, anchoring 23.5%, halo 18.4%; semantic-reasoning vulns more susceptible than pattern-matched ones; models flip safe→vulnerable **without identifying the actual vulnerability**; black-box attack suppresses up to 97% of detections. — [arXiv 2606.30587](https://arxiv.org/abs/2606.30587)
  - Relation: SUPPORTS the anchoring interpretation of (a) (a prior analysis result shifting verdicts independent of code), and "flips without correct identification" mirrors accepting FP flows.
- **Alexopoulos et al., ICSE 2027** (verified): Georgios Alexopoulos, Nikolaos Alexopoulos, Diomidis Spinellis, Dimitris Mitropoulos, "When AI Agrees Too Much: Manipulating Automated Code Review via Bias Injection" (earlier title "Measuring and Exploiting Contextual Bias in LLM-Assisted Security Code Review"), arXiv:2603.18740, to appear ICSE 2027. 6 LLMs × 5 framing conditions; 33 CVEs / 20 projects; framing effect "systematic and widespread", bug-free framing strongest; template attacks ineffective/backfire on real ACR pipelines (Claude Code, CodeRabbit), LLM-refined attacks succeed 32/33 (97%). — [arXiv 2603.18740](https://arxiv.org/abs/2603.18740)
- **Liu & Gao 2026**: deference is asymmetric — false "safe" assurances move verdicts (up to −19 pts detection), false alarms backfire; instructions don't fix it. — [arXiv 2610.32876](https://arxiv.org/abs/2610.32876)
- Counter-evidence: "LLM Code Reviewers Are Harder to Fool Than You Think: Adversarial Comments Fail Where Vulnerability Patterns Succeed", arXiv:2602.16741 — adversarial comments do not significantly degrade frontier-model detection; security-themed comments correlate with higher detection (mostly selection effects) (snippet only). — [arXiv 2602.16741](https://arxiv.org/html/2602.16741v1)
- IRIS: smaller models label CodeQL paths "vulnerable" more often. — [arXiv 2405.17238v2](https://arxiv.org/html/2405.17238v2)
- Tencent: CoT prompts → lowest FP elimination, highest TP retention (Claude-Opus-4 CoT 0.25/0.94; DeepSeek-R1 CoT 0.24/0.90). — [arXiv 2601.18844v1](https://arxiv.org/html/2601.18844v1)
- PrimeVul: Yangruibo Ding et al., "Vulnerability Detection with Code Language Models: How Far Are We?", arXiv:2403.18624 (ICSE 2025 per prior knowledge — venue UNVERIFIED this session); pairwise vulnerable/patched evaluation; 7B SOTA model 68.26% F1 on BigVul vs 3.09% on PrimeVul (snippet). — [arXiv 2403.18624](https://arxiv.org/pdf/2403.18624)
- Conflicting evidence on patched-code FPs: Li et al. 2025 (CORRECT) report ~10% misclassification of patched code and that only ~9.5% of FPs stem from failing to recognize the patch; most FPs from reasoning errors; also "overthinking" biases (snippet + abstract). — [arXiv 2504.13474](https://arxiv.org/abs/2504.13474); other benchmarks report Gemini-2.5-Pro labelling both functions vulnerable in 72.4% of pairs (snippet, source paper not identified). — search result only
- "To Err is Machine: Vulnerability Detection Challenges LLM Reasoning" (Steenhoek et al., arXiv:2403.17218) — UNVERIFIED (not surfaced by search this session).

### Inferences
- The thesis's "trace convinces the model" reading aligns with anchoring (Shahriar et al.) and tool deference (Liu & Gao), but Liu & Gao's alarm-backfire result means the thesis should not claim LLMs universally defer to "vulnerable" claims; deference to a *concrete, verifiable-looking source→sink path* may differ from deference to an abstract alarm. This distinction (rich real trace vs terse note) seems not yet studied — potential novelty.
- Prompt-strategy interplay (CoT keeps more warnings in Tencent; thesis compares zero/few-shot/CoT) gives an external reference point for the thesis's strategy × trace cells.

### Gaps
- No study found that measures anchoring specifically from **CodeQL codeFlows / SARIF traces** on real (non-fabricated) findings.
- Sycophancy literature in general NLP ([13],[42] in Liu & Gao) not retrieved by title.

## Q4. Context/retrieval (RAG, interprocedural context, callers/callees) improving LLM vulnerability detection or reducing FPs; TPR/FPR trade-offs?

### Takeaway
Mixed evidence. Targeted/precise context tends to reduce FPs (LLM4FPM, LLM4SA vs basic prompts in Tencent, CORRECT, JitVul agents), while dumping raw callers/callees can add noise and even raise FPs (Lira et al. 2026, PacVD). Several results show the thesis's pattern — FP rejection up, TP retention down — for some models.

### Cited Findings
- Tencent study, Basic → LLM4SA (whole sink context incl. callers/callees): FP elimination / TP retention GPT-4o 0.45/0.66 → 0.84/0.84; Claude-Opus-4 0.26/0.83 → 0.89/**0.72**; Qwen-3-Coder 0.52/0.62 → 0.96/0.65; DeepSeek-R1 0.29/0.84 → 0.92/0.86 (confounded: LLM4SA differs in more than context). — [arXiv 2601.18844v1](https://arxiv.org/html/2601.18844v1)
  - Relation: SUPPORTS (b): more code context sharply raises FP rejection; for Claude it costs TPR (0.83→0.72), same trade-off as the thesis.
- LLM4FPM: precise (CPG slice) + complete (cross-file) context; Juliet F1 > 99%, D2A 86%. — [arXiv 2411.03079](https://arxiv.org/abs/2411.03079v2) — SUPPORTS (b) in spirit.
- CORRECT (Yue Li, Xiao Li, Hao Wu, Minghui Xu, Yue Zhang, Xiuzhen Cheng, Fengyuan Xu, Sheng Zhong), "Everything You Wanted to Know About LLM-based Vulnerability Detection But Were Afraid to Ask", arXiv:2504.13474 (Apr 2025): isolated-function evaluation ignores data-flow/execution context; 2,000 vulnerable-patched pairs, 99 CWEs, 13 LLMs; with sufficient context ~0.7 F1 / ~0.8 precision on key CWEs; scaling shows recall trade-offs. — [arXiv 2504.13474](https://arxiv.org/abs/2504.13474)
- Lira et al. (Kevin Lira, Baldoino Fonseca, Davy Baía, Márcio Ribeiro, Wesley K. G. Assunção), "Vulnerability Detection with Interprocedural Context in Multiple Languages: Assessing Effectiveness and Cost of Modern LLMs", arXiv:2604.08417 (Apr 2026): 509 ReposVul vulns, C/C++/Python, 4 models; function-only vs +callers vs +callees. Snippet: for GPT models in C, adding callers/callees reduced accuracy by up to 25%; interprocedural context does not consistently help (snippet only — not on abstract page). — [arXiv 2604.08417](https://arxiv.org/abs/2604.08417)
  - Relation: CONTRADICTS a naive "more context helps", but concerns raw caller/callee dumps for detection, not FP triage.
- JitVul benchmark (ACL 2025, "Benchmarking LLMs and LLM-based Agents in Practical Vulnerability Detection for Code Repositories", arXiv:2503.03586): ReAct agents fetching callers/callees on demand beat a fixed similar-callers/callees baseline, which may add noise (snippet only). — [ACL Anthology](https://aclanthology.org/2025.acl-long.1490.pdf); [arXiv 2503.03586](https://arxiv.org/html/2503.03586v2)
- PacVD, "Context-Enhanced Vulnerability Detection Based on Large Language Models" (ACM, DOI 10.1145/3779222): unabstracted contextual code adds noise leading to **higher FP rate**; abstracted context keeps precision high (snippet only). — [ACM DL](https://dl.acm.org/doi/10.1145/3779222)
- VulTriage (Wenxin Tang et al.), arXiv:2605.09461 (May 2026): control path (AST/CFG/DFG verbalized), knowledge path (CWE retrieval, hybrid dense-sparse), semantic path (summary); SOTA on PrimeVul pairs; ablation says each path helps; numbers not on abstract page. — [arXiv 2605.09461](https://arxiv.org/abs/2605.09461)
- Memoir: retrieval of historical FP "memories" cuts CodeQL FPs (30→6 industrial). — [arXiv 2608.09181](https://arxiv.org/abs/2608.09181); Semgrep Memories (vendor) 18 → 588 FPs filtered in an example. — [Semgrep blog](https://semgrep.dev/blog/2025/making-zero-false-positive-sast-a-reality-with-ai-powered-memory)

### Inferences
- The thesis's lightweight RAG (imports + related functions of the same file) is closer to "targeted context" than to raw interprocedural dumps; the literature supports that such context lets the model find sanitizers/guards and reject FPs, at a TPR cost for some models (Tencent Claude case).
- The combination studied by the thesis (trace pushes toward accept, RAG pushes toward reject) as two opposing levers measured in the same within-subject design was not found in prior work — potential novelty.

### Gaps
- Exact Lira et al. per-condition FPR/TPR not verified (abstract page lacks them).
- No study found on RAG context for triaging **JavaScript** SAST findings.

## Q5. SAST findings ≠ exploitable vulnerabilities; static vs dynamic disagreement; platform-specific paths; incomplete CodeQL sink coverage for JS/Node

### Takeaway
Well documented that CodeQL/static tools miss many real JS/Node and Java vulnerabilities (unresolved calls sever taint, missing sink/source specs) and that most static alerts are not exploitable. However, I found **no paper documenting the specific case of a finding in one file while the real exploit goes through a platform-specific equivalent sink** — the thesis observation (c) appears unprecedented as a reported phenomenon.

### Cited Findings
- SecBench.js (Masudul Hasan Masud Bhuiyan, Adithya Srinivas Parthasarathy, Nikos Vasilakis, Michael Pradel, Cristian-Alexandru Staicu — authors from prior knowledge), "SecBench.js: An Executable Security Benchmark Suite for Server-Side JavaScript", ICSE 2023: 600 vulnerabilities across 5 CWE classes per the paper's own figures (prior knowledge; one search snippet said "503 CVEs across 4 CWE" — conflicting, verify against the PDF). — [ICSE 2023 PDF](https://software-lab.org/publications/icse2023_SecBenchJS.pdf)
- IRIS: CodeQL alone detects only 27/120 real Java vulns, avg FDR 90.03%; source/sink spec quality drives detection (replacing LLM-inferred specs with CodeQL's cuts detections substantially). — [arXiv 2405.17238v2](https://arxiv.org/html/2405.17238v2)
- "Multi-Agent Taint Specification Extraction for Vulnerability Detection", arXiv:2601.10865: CodeQL taint does not propagate into/out of calls with unresolved callees, severing vulnerability paths; adds conservative flow rules; reports recall vs CodeQL's 0% baseline on its test set (snippet only). — [arXiv 2601.10865](https://arxiv.org/pdf/2601.10865)
- Fluffy, "Beware of the Unexpected: Bimodal Taint Analysis", ISSTA 2023, arXiv:2301.10545 — CodeQL-based, evaluated on SecBench.js-type Node.js flows (numbers not retrieved). — [arXiv 2301.10545](https://arxiv.org/pdf/2301.10545); [PDF](https://software-lab.org/publications/issta2023_Fluffy.pdf)
- LLMVD.js: Ronghao Ni, Mihai Christodorescu, Limin Jia, "Taint-Style Vulnerability Detection and Confirmation for Node.js Packages Using LLM Agent Reasoning", arXiv:2604.20179 (Apr 2026): confirmed (with PoC exploits + execution oracles) 84% of benchmark vulns vs <22% for prior program-analysis tools; on 260 new packages traditional tools produced validated exploits for ≤2, LLMVD.js for 36. — [arXiv 2604.20179](https://arxiv.org/abs/2604.20179)
- Mystra (dynamic taint), arXiv:2607.12308: 95.5% recall, zero FPs on patched versions of SecBench.js (snippet only). — [arXiv 2607.12308](https://arxiv.org/pdf/2607.12308)
- X.js: "A Live Benchmark for Node.js Taint-Style Vulnerabilities", arXiv:2610.18585 (not opened). — [arXiv 2610.18585](https://arxiv.org/pdf/2610.18585)
- Tencent industrial study: 328/433 (76%) of enterprise SAT alarms are FPs. — [arXiv 2601.18844](https://arxiv.org/abs/2601.18844)
- Prototype-pollution thesis (Polimi 2022): CodeQL and ODGen/ObjLupAnsys perform taint analysis but still miss cases. — [Polimi thesis](https://www.politesi.polimi.it/retrieve/f8cc6d41-3524-4132-b4a2-4175290df14e/2022_04_Dotti.pdf)

### Inferences
- The literature supports the general claim that a CodeQL finding's location/path can diverge from the actually exploitable path (incomplete sink models, severed taint through unresolved calls), which is the mechanism behind (c). The specific "platform-specific equivalent sink" example should be presented as a new, documented case observation (with the concrete SecBench.js case) rather than a known phenomenon.
- It also cautions that ground truth for "TP" in a finding-level triage benchmark depends on matching the finding to the exploit; mismatches inflate apparent FPs/FNs — worth stating as a threat to validity.

### Gaps
- No precise CodeQL false-negative rate on SecBench.js was retrieved (Fluffy Table 8 / taint-spec paper not read in full).
- No paper found on platform-specific (e.g., Windows vs POSIX) sink variants in Node.js static analysis.
- SecBench.js counts conflict between a snippet (503 CVEs, 4 CWEs) and prior knowledge (600 vulns, 5 classes) — check the PDF.
