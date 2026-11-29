# Vulnerability benchmarks for LLM evaluation and data contamination / memorization (focus: JavaScript/npm)

Context for the reader: the thesis uses SecBench.js (executable npm vulnerabilities with exploits) plus OWASP Juice Shop. Its "blind" memorization control (no taint trace) gave accuracy 0.58 on Juice Shop (well-known app) vs 0.81 on little-known SecBench.js packages (Mann-Whitney p = 0.003), the opposite of what memorization would predict. The likely explanation is difficulty: a large TypeScript app vs small packages.
Labels used below: **SUPPORTS** / **CONTRADICTS** / **DOES NOT ADDRESS** (relative to the thesis findings), and **UNVERIFIED** where I could not confirm a detail against a primary source.

## Q1. SecBench.js: exact citation, later papers that use it, and LLM repair/detection results on it

### Takeaway
SecBench.js (ICSE 2023) is by Bhuiyan, Parthasarathy, Vasilakis, Pradel and Staicu, not "Parlato, Ahmed" as the prompt guessed. Later work uses it mostly for **exploit generation and detection** (Explode.js, PoCGen, LLMVD.js, vulnerability-reproduction agents). I found **no published study that evaluates LLM-generated repair on SecBench.js with exploit-based verification**. That part of the thesis appears to lack direct precedent.

### Cited Findings
- **Citation.** "SecBench.js: An Executable Security Benchmark Suite for Server-Side JavaScript", ICSE 2023 technical track (session "Vulnerability analysis and assessment", Melbourne, 17 May 2023). Authors: Bhuiyan, Parthasarathy, Vasilakis, Pradel, Staicu. It also went through ICSE 2023 artifact evaluation. — [ICSE 2023 technical track](https://conf.researchr.org/details/icse-2023/icse-2023-technical-track/99/SecBench-js-An-Executable-Security-Benchmark-Suite-for-Server-Side-JavaScript); [ICSE 2023 artifact track](https://conf.researchr.org/details/icse-2023/icse-2023-artifact-evaluation/51/SecBench-js-An-Executable-Security-Benchmark-Suite-for-Server-Side-JavaScript); [CISPA record](https://publications.cispa.de/articles/conference_contribution/SecBench_js_An_Executable_Security_Benchmark_Suite_for_Server-Side_JavaScript/24614718)
  - Full first names (from memory, **UNVERIFIED**): Masudul Hasan Masud Bhuiyan, Adithya Srinivas Parthasarathy, Nikos Vasilakis, Michael Pradel, Cristian-Alexandru Staicu.
  - IEEE DOI and page numbers: **UNVERIFIED** (not found in this search).
- **Content.**
  - 600 vulnerabilities across the 5 most common server-side JS vulnerability classes. The authors call it the first comprehensive suite of npm vulnerabilities with executable exploits.
  - Each vulnerability comes with an exploit payload and an oracle that checks whether exploitation succeeded.
  - Cross-checking found 168 vulnerable versions in 19 packages that advisories mislabel, plus 20 zero-days.
  - — [CISPA record](https://publications.cispa.de/articles/conference_contribution/SecBench_js_An_Executable_Security_Benchmark_Suite_for_Server-Side_JavaScript/24614718)
- **Sources, tooling and access.** Vulnerabilities come from public databases (Snyk, GitHub Advisories). Exploits run as Jest tests (Node.js >= 16.3, Python 3). — [GitHub cristianstaicu/SecBench.js](https://github.com/cristianstaicu/SecBench.js)
  - SecBench.js only contains vulnerabilities up to 2022, as stated by PoCGen's authors. — [PoCGen arXiv 2506.04962](https://arxiv.org/abs/2506.04962)
  - Relevance: data from up to 2022 predates the training cutoff of any current LLM, so in principle it is maximally exposed to contamination.
- **Characterization by later work.** A 2026 paper describes SecBench.js programs as small: "a few source files and a few hundred lines". It also says the benchmark covers only five vulnerability types, mostly server-side. — [Tian et al., arXiv 2611.25718](https://arxiv.org/html/2611.25718)
  - Relevance: this is direct support for the thesis's difficulty explanation (small packages vs large Juice Shop).
- **X.js (live Node.js taint benchmark).**
  - The median vulnerable package grew from about 250 LoC (2021–2022) to about 6,100 LoC (2026). The authors note that "the most commonly used datasets stop recording vulnerabilities in 2022".
  - Scope: 1,738 advisories; 1,159 validated exploits for 965 packages.
  - Citation: Afonso, Madeira Pereira, Ni, Jia, Fragoso Santos, Adão, "X.js: A Live Benchmark for Node.js Taint-Style Vulnerabilities", arXiv 2610.18585 (Oct 2026, preprint).
  - — [arXiv 2610.18585](https://arxiv.org/abs/2610.18585)
  - **SUPPORTS** the "small, easy packages" reading of SecBench.js-era data.
- **PoCGen (LLM + static/dynamic analysis for exploit generation).** Simsek, Eghbali, Pradel, "PoCGen: Generating Proof-of-Concept Exploits for Vulnerabilities in Npm Packages", arXiv 2506.04962.
  - Exploits generated for 77% of SecBench.js vulnerabilities (arXiv v3). The CISPA page and an ACM DL abstract say 71%, so the figure differs by version.
  - Outperforms the Explode.js baseline by 45 percentage points (v3; another version says 38 pp), at about $0.02 per exploit.
  - Explode.js baseline: 182/560 SecBench.js vulnerabilities (32%).
  - On recent advisories: 60% of 126 (v1: 39% of 794).
  - Venue is inconsistent: CISPA lists ESEC/FSE, and the ACM DL has DOI 10.1145/3808178 (journal or proceedings not confirmed). Treat as **UNVERIFIED venue**.
  - — [arXiv 2506.04962](https://arxiv.org/abs/2506.04962); [ACM DL 10.1145/3808178](https://dl.acm.org/doi/abs/10.1145/3808178); [CISPA](https://cispa.de/en/research/publications/213334-pocgen-generating-proof-of-concept-exploits-for-vulnerabilities-in-npm-packages)
  - **DOES NOT ADDRESS** repair, but it is precedent for LLMs on SecBench.js with exploit-based verification.
- **Dual-loop agent for vulnerability reproduction.** Selected 387 CVE-labelled SecBench.js entries for its experiments. — [arXiv 2602.05721](https://arxiv.org/pdf/2602.05721) (authors and venue not checked: **UNVERIFIED** details)
- **LLMVD.js (LLM agents for Node.js taint detection + PoC confirmation).** Ni, Christodorescu, Jia, arXiv 2604.20179 (Apr 2026).
  - Confirms 84% of public-benchmark vulnerabilities vs <22% for prior program-analysis tools.
  - On 260 recent packages: 36 validated exploits vs ≤2 for traditional tools.
  - The abstract does not name the benchmark, so it is unconfirmed whether that benchmark is SecBench.js.
  - — [arXiv 2604.20179](https://arxiv.org/abs/2604.20179)
- **Criticism from the JavaScript LLM-detection benchmark paper (Fei et al., arXiv 2512.01255).** It criticizes SecBench.js for covering only 5 CWE types and for strict CWE matching, which can mark semantically correct detections as wrong. — [arXiv 2512.01255 (HTML)](https://arxiv.org/html/2512.01255)
- **Patch-quality use.** A benchmarking-infrastructure paper reportedly notes that SecBench.js's two-sided design (vulnerable and fixed versions) exposed 18 incorrect patches during validation. This comes from a search-snippet summary and was not read in full: **UNVERIFIED**. — [arXiv 2601.21070](https://arxiv.org/pdf/2601.21070)

### Inferences
- No retrieved paper evaluates **LLM triage of SAST/CodeQL findings plus LLM patch generation verified by the official SecBench.js exploits**. This combination (exploit as security oracle plus tests as functional oracle) seems novel. Phrase it as "to our knowledge", because the "cited-by" search was not exhaustive (Semantic Scholar and Google Scholar citation lists were not fetched).
- The closest precedents for "LLM + SecBench.js + executable oracle" are offensive: PoCGen, Explode.js and LLMVD.js generate exploits rather than patches.

### Gaps
- No full Semantic Scholar or Google Scholar "cited by" list was retrieved, so a repair-focused citing paper could exist without being found.
- The SecBench.js DOI and pages are not confirmed.
- Explode.js citation details (authors, venue) were not verified.

## Q2. Other JavaScript/npm vulnerability datasets used with LLMs, and OWASP Juice Shop as an LLM/SAST benchmark

### Takeaway
JavaScript-specific LLM vulnerability benchmarks are recent and scarce. The main one is ArenaJS/SecJS (Fei et al., Dec 2025). Its results show low LLM F1 (about 26–37% at project level), large drops under noise and obfuscation, and project-level context that inflates scores through surface cues. Juice Shop is widely used as a pentest target for LLM agents, but I found **no peer-reviewed study using Juice Shop as a static LLM triage/repair benchmark**. Only LSAST (arXiv 2409.15735) uses it for LLM-supported SAST.

### Cited Findings
- **ArenaJS / SecJS.** Fei, Liu, Li, Wu, Hou, Chen, Kang, "Large Language Models Cannot Reliably Detect Vulnerabilities in JavaScript: The First Systematic Benchmark and Evaluation", arXiv 2512.01255 (1 Dec 2025, preprint). — [arXiv abs](https://arxiv.org/abs/2512.01255); [HTML](https://arxiv.org/html/2512.01255); [GitHub SecJS-Benchmark](https://github.com/SecJS-Vuln-Benchmark/SecJS-Benchmark)
  - Size and sources: 1,437 real GitHub projects (1,152 from CVE, 285 from Mend.io); 527 frontend, 689 backend, 221 full-stack.
  - Variants: Original, Noise, Obfuscated, Noise+Obfuscated, Prompt-Injection.
  - Project-level F1 (Original): Gemini-2.5-Pro 36.6, Claude-4.5 35.9, GPT-5-Codex 34.7, GPT-5 32.1, Gemini-Flash 30.1, GPT-5-Mini 29.8, DeepSeek-v3.1 26.3. Function-level F1 is 14–25.
  - Noise injection: Claude-4.5 falls from 35.9 to 4.2, DeepSeek from 26.3 to 5.8, Gemini-2.5-Pro from 36.6 to 20.0.
  - Obfuscation: Claude-4.5 drops 18.7 points, while Gemini drops only 3.1.
  - Project-level context scores 8–18 F1 points higher than function-level. The authors attribute this to surface cues (file names, imports, comments) rather than real taint tracing.
  - Snippet-only input raised GPT-5's F1 from 32.1 to 38.4. Strict CWE matching lowered it to 14.6.
  - Contamination is mentioned only as a residual risk, and popularity is not analysed.
  - Internal inconsistencies: it says 7, 8 or 10 models in different places, and uses both "ArenaJS" and "SecJS".
  - Bearing on the thesis: **DOES NOT ADDRESS** memorization directly, but **SUPPORTS** the difficulty and context-size explanation. Isolated small inputs are easier, and larger realistic contexts cause degradation.
- **VulcaN.** A JS dataset (957 projects per Fei et al.'s table). It is criticized for using snippets and for failing to remove commit noise, so dependency upgrades get labelled as fixes. — [arXiv 2512.01255](https://arxiv.org/html/2512.01255) (original VulcaN citation **UNVERIFIED**)
- **Hardening JS against LLM detection (AntiAgent).** Tian, Yu, Feng, Zhuge, Li, arXiv 2611.25718 (Nov 2026).
  - Semantics-preserving transformations reduced the vulnerabilities found by four LLM detection agents (including Claude Code and Codex) by 52.0–60.7%. Transformed programs passed all project tests.
  - — [arXiv 2611.25718](https://arxiv.org/abs/2611.25718)
  - **DOES NOT ADDRESS** memorization, but shows that surface form strongly affects LLM detection.
- **OpenSSF CVE Benchmark.** Listed in a curated list as "200+ real JS/TS CVEs with reproducible code". Only a secondary listing was seen: **UNVERIFIED**. — [awesome-security-benchmark list](https://github.com/XiaomingX/awesome-security-benchmark)
- **CVEfixes JS subset.** No paper was found that specifically evaluates LLMs on the JavaScript subset of CVEfixes (**gap**).
- **Juice Shop + LLM-supported SAST.** LSAST, arXiv 2409.15735 (later retitled "Boosting Cybersecurity Vulnerability Scanning based on LLM-supported Static Application Security Testing").
  - Combines conventional SAST scanners with an LLM. Juice Shop is one evaluation target, alongside a PHP/MySQL app.
  - Juice Shop–specific numbers were not extracted.
  - — [arXiv 2409.15735](https://arxiv.org/pdf/2409.15735)
- **Juice Shop as a pentest target for LLM agents.**
  - A multi-agent LLM paper reports 82.0% success over 12 runs on Juice Shop scenarios. — [arXiv 2512.21352](https://arxiv.org/html/2512.21352v1)
  - A 2026 study ran 400 autonomous pentest runs (4 models × 100) against Juice Shop. — [arXiv 2605.30096](https://arxiv.org/pdf/2605.30096)
  - Both are dynamic/offensive, not static triage. Neither was read in full: details **UNVERIFIED**.

### Inferences
- Using Juice Shop for **static, trace-conditioned LLM triage plus patching** appears to lack a peer-reviewed precedent. The thesis can frame it as a realistic, large, multi-file TypeScript target.
- ArenaJS's finding that larger and noisier contexts lower F1 matches the thesis result: lower blind accuracy on the large Juice Shop app than on small SecBench.js packages.

### Gaps
- No JS-specific memorization or contamination study was found.
- No study reports LLM accuracy on Juice Shop findings by challenge or file.

## Q3. Major vulnerability datasets/benchmarks for LLMs and their known quality problems

### Takeaway
Function-level datasets mined from fix commits (BigVul, Devign, CVEfixes, CrossVul, DiverseVul) have severe label noise: roughly 20–75% of "vulnerable" labels are wrong, depending on the study. They also have heavy duplication. Fixing labels and splits (PrimeVul) collapses model scores; for example, a 7B model drops from 68.26% F1 on BigVul to 3.09% on PrimeVul. Executable benchmarks (Vul4J, ARVO, SEC-bench, CyberGym, CVE-Bench, AutoPatchBench) avoid label noise but are mostly C/C++ or Java, and LLM success rates on them stay low.

### Cited Findings
- **Croft, Babar, Kholoosi, "Data Quality for Software Vulnerability Datasets", ICSE 2023 (arXiv 2301.05456).** — [arXiv 2301.05456](https://arxiv.org/abs/2301.05456v1)
  - 20–71% of vulnerability labels are inaccurate across real-world datasets, and 17–99% of data points are duplicated.
  - Vulnerable-class label accuracy: about 0.543 for Big-Vul, 0.80 for Devign, 0.286 for D2A.
  - Reported duplication elsewhere: Big-Vul 17%, Devign 10.1% (as cited by later work).
- **Re-analysis disagreement on Devign.** A later paper found 47% accurate Devign labels vs Croft's 80%, because Croft counted all functions, including secure ones that are more likely to be correctly labelled. — [arXiv 2408.12986 "Top Score on the Wrong Exam"](https://arxiv.org/pdf/2408.12986) (attribution of this specific figure via search summary: partly **UNVERIFIED**)
- **DiverseVul (Chen, Ding, Alowain, Chen, Wagner, RAID 2023, arXiv 2304.00409).** Manual label check of sampled vulnerable functions: DiverseVul 60% correct, CVEfixes 51.7%, BigVul 25%, CrossVul 47.8%; the union of the three older datasets was 36%. — [arXiv 2304.00409](https://arxiv.org/pdf/2304.00409); [GitHub](https://github.com/wagner-group/diversevul)
  - Another re-analysis found only 39–65% truly vulnerable (Devign 47%, BigVul 39%, DiverseVul 65%). — via search summary of [arXiv 2408.12986](https://arxiv.org/pdf/2408.12986): **UNVERIFIED** attribution
- **PrimeVul (Ding et al., "Vulnerability Detection with Code Language Models: How Far Are We?", ICSE 2025, arXiv 2403.18624).** — [arXiv 2403.18624](https://arxiv.org/abs/2403.18624)
  - New labelling methods (NVD-Check, One-Func), de-duplication and a chronological split. The dataset has 6,968 vulnerable and 228,800 benign functions across 140 CWEs.
  - A 7B model's F1 falls from 68.26% (BigVul) to 3.09% (PrimeVul).
  - GPT-3.5 and GPT-4 are close to random in the strictest settings.
  - Unverified benchmarks have vulnerable-function label accuracy of 25–60%.
- **VulValidate (Zhang, Chen, arXiv 2610.05103, Oct 2026).** Executable-evidence audit of all 35,849 vulnerable-labelled functions in BigVul, PrimeVul and DiverseVul. — [arXiv 2610.05103](https://arxiv.org/abs/2610.05103)
  - Confirmed vulnerable: 57.2%. Corrected (mislabelled): 19.0%. Undecided: 22.3%. Not measurable: 1.5%.
  - Even PrimeVul retains noise.
- **SecLLMHolmes (Ullah et al., "LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?)", IEEE S&P 2024, arXiv 2312.12575).** — [arXiv 2312.12575](https://arxiv.org/abs/2312.12575v2)
  - 228 scenarios, 8 CWEs, C and Python, 8 LLMs.
  - High false-positive rates, including flagging patched code as vulnerable.
  - Non-deterministic answers and wrong reasoning even when the answer is correct.
  - Fragile to trivial augmentations (whitespace, function renaming).
  - Bearing on the thesis: **SUPPORTS** the idea that surface and context factors, not memorized knowledge, drive LLM detection performance.
- **Vul4J (Bui et al., MSR 2022, DOI 10.1145/3524842.3528482).**
  - 79 reproducible Java vulnerabilities from 51 projects across 25 CWEs, each with a patch and a proof-of-vulnerability (PoV) test. — [Vul4J+ Zenodo](https://zenodo.org/records/13752193); DOI as listed in [JavaVulBench arXiv 2607.02825](https://arxiv.org/pdf/2607.02825)
  - Vul4J+ (v2.0, Sept 2024) extends it to 191 vulnerabilities.
- **Wu et al., "How Effective Are Neural Networks for Fixing Security Vulnerabilities", ISSTA 2023 (arXiv 2305.18607).** — [arXiv 2305.18607](https://arxiv.org/abs/2305.18607v2); [Purdue PDF](https://www.cs.purdue.edu/homes/lintan/publications/vulfix-issta23.pdf)
  - Benchmarks: Vul4J plus the new VJBench. Codex fixes the most, 10.2 vulnerabilities (20.4%).
  - **Key precedent for contamination controls:** semantics-preserving transformations (VJBench-trans) were designed against train/test overlap. Codex still fixes 8.3 transformed vulnerabilities (8.7 in the camera-ready).
  - **SUPPORTS** (weakly): transformation causes only a modest drop, so memorization is not the main driver.
- **ARVO.** Over 5,000 reproducible C/C++ OSS-Fuzz vulnerabilities across more than 250 projects, each with a triggering input and the developer patch. — [arXiv 2408.02153](https://arxiv.org/html/2408.02153v1)
  - CodeRover-S repairs 52.4% of 588 ARVO vulnerabilities (crash resolved). — via [Meta/InfoQ coverage](https://www.infoq.com/news/2025/05/meta-autopatchbench-ai-patching); primary source **UNVERIFIED**
- **AutoPatchBench (part of CyberSecEval 4, Meta, Apr 2025).** — [Meta Engineering blog](https://engineering.fb.com/2025/04/29/ai-research/autopatchbench-benchmark-ai-powered-security-fixes/)
  - 136 ARVO C/C++ fuzzing crashes, plus a Lite subset of 113 where the root cause is in a single function; 11 crash types.
  - Patches are verified by fuzzing plus white-box differential testing against the developer patch.
  - Relevance: analogous to the thesis's dual oracle (security plus functional/differential).
- **CyberSecEval 1 and 2.**
  - CyberSecEval 1: Bhatt et al., "Purple Llama CyberSecEval: A Secure Coding Benchmark for Language Models", arXiv 2312.04724 (Dec 2023). Its Insecure Code Detector has 189 rules for 50 insecure patterns. LLMs suggested vulnerable code about 30% of the time, and more capable coders were more likely to do so. — [arXiv 2312.04724](https://arxiv.org/abs/2312.04724)
  - CyberSecEval 2: arXiv 2404.13161 (Apr 2024) adds prompt injection and code-interpreter abuse. — [arXiv 2404.13161](https://arxiv.org/pdf/2404.13161v1)
  - CyberSecEval 3: primary source not retrieved (**UNVERIFIED**; reportedly Aug 2024).
- **SEC-bench (Lee, Zhang, Lu, Zhang, arXiv 2506.11791; listed in NeurIPS 2025 proceedings).** — [arXiv 2506.11791](https://arxiv.org/abs/2506.11791v2); [NeurIPS 2025](https://proceedings.neurips.cc/paper_files/paper/2025/hash/a9168f1c54e5147027f1e8cf83e1a775-Abstract-Conference.html)
  - 200 verified CVE instances, C/C++ only, at $0.87 per instance. Best PoC generation is 18.0% and best patching is 34.0%.
  - **Contamination control:** 15 pre-cutoff vs 15 post-cutoff instances.
    - Patching: GPT-4o 33.3% before vs 40.0% after; Claude 3 Haiku 20.0% vs 13.3%.
    - PoC: GPT-4o 6.7% vs 0%.
    - "Neither model performs consistently better on pre-cutoff data" (Wilcoxon p = 0.27).
  - **SUPPORTS** the thesis (no clear memorization advantage on known CVEs), though with a small sample.
- **CyberGym (UC Berkeley, arXiv 2506.02548).** 1,507 instances from 188 projects; the task is PoC reproduction. Specialized SWE-bench models score ≤2%. The work also surfaced 35 zero-days and 17 incomplete patches. — [arXiv 2506.02548](https://arxiv.org/html/2506.02548v2); [Berkeley RDI blog](https://rdi.berkeley.edu/blog/cybergym/)
- **CVE-Bench (Zhu et al., ICML 2025, PMLR v267, arXiv 2503.17332).** — [arXiv 2503.17332](https://arxiv.org/abs/2503.17332v2); [PMLR](https://proceedings.mlr.press/v267/zhu25i.html)
  - 40 critical web-application CVEs (CVSS ≥ 9.0) in sandboxed apps. The best agent exploits up to 13%: zero-day pass@1/pass@5 8.0/10.0%, one-day 7.0/12.5%.
  - Later audits found validity issues, and v2.1.0 exists.
- **VulnLoc.** Not retrieved in this search (**UNVERIFIED**; do not cite without checking).

### Inferences
- The thesis dataset avoids the dominant quality problem (commit-mined label noise). Every case has an executable exploit (SecBench.js) or is a documented intentional vulnerability (Juice Shop). This is worth stating explicitly with Croft, DiverseVul, PrimeVul and VulValidate as support.
- JavaScript is nearly absent from executable LLM security benchmarks: SEC-bench, ARVO/AutoPatchBench and CyberGym are C/C++, and Vul4J is Java. CVE-Bench is web apps but is about exploitation, not repair.

### Gaps
- CVEfixes's own label noise is known only through DiverseVul's estimate (51.7% correct).
- CVE-Bench language mix (how many Node/JS apps) was not checked.

## Q4. Data contamination and memorization in code and vulnerability benchmarks, and whether well-known targets get inflated (or lower) scores

### Takeaway
The evidence is mixed. Memorization is clearly detectable for older models on Defects4J, for SWE-bench, and for function-level code-generation benchmarks. But several security-specific studies find **little or no memorization advantage** on CVE data:
- CVEfixes sensitivity <0.1 (ICSE 2026)
- SEC-bench pre/post-cutoff difference not significant (p = 0.27)
- 84% of nominally contaminated Linux-kernel samples carry no usable signal

I found **no published result where a well-known target scored *lower* than obscure ones as a memorization test**. The thesis's inverted result (Juice Shop 0.58 < SecBench.js 0.81) therefore appears to lack direct precedent. It is consistent with the security-specific literature, where difficulty and context dominate over memorization.

### Cited Findings
- **Ramos, Mamede, Jain, Canelas, Gamboa, Le Goues, "Are Large Language Models Memorizing Bug Benchmarks?", arXiv 2411.13323 (v3, Mar 2025).** — [arXiv 2411.13323](https://arxiv.org/abs/2411.13323v3)
  - Methods: membership in training corpora (The Stack), negative log-likelihood, and n-gram accuracy.
  - codegen-multi shows significant memorization (Defects4J is the most affected). Newer models such as LLaMA 3.1 show limited leakage.
  - Venue not stated.
  - **SUPPORTS** the view that modern models memorize less.
- **Riddell, Ni, Cohan, "Quantifying Contamination in Evaluating Code Generation Capabilities of Language Models", ACL 2024, pp. 14116–14137 (arXiv 2403.04811).** — [ACL Anthology](https://aclanthology.org/2024.acl-long.761); [arXiv 2403.04811](https://arxiv.org/abs/2403.04811v1)
  - Substantial overlap was found between code-generation benchmarks (HumanEval/MBPP-type) and open pretraining corpora.
  - Models do better on subsets whose solutions appeared in training. Model size and problem difficulty were also analysed.
  - Bearing on the thesis: **CONTRADICTS the general assumption only if transferred**. It is evidence that contamination inflates code-generation scores, which is the prior the thesis's control tests.
- **Liang, Garg, Zilouchian Moghaddam, "The SWE-Bench Illusion: When State-of-the-Art LLMs Remember Instead of Reason", arXiv 2506.12286 (v4, Dec 2025).** — [arXiv 2506.12286](https://arxiv.org/abs/2506.12286)
  - Buggy-file-path identification from the issue text alone: up to 76% on SWE-bench Verified vs up to 53% on repositories not in SWE-bench.
  - Verbatim 5-gram reproduction: up to 35% vs up to 18% on other benchmarks.
  - Evidence that **popular, heavily published repositories inflate scores**. This is the prediction the thesis's Juice Shop result runs against.
- **Euraste, Kaboré, Samhi, Barr, Klein, Bissyandé, "Learned or Memorized? Quantifying Memorization Advantage in Code LLMs", ICSE 2026 (arXiv 2604.13997; ACM DOI 10.1145/3744916.3764554).** — [arXiv 2604.13997](https://arxiv.org/abs/2604.13997); [ACM DL](https://dl.acm.org/doi/10.1145/3744916.3764554)
  - Perturbation-based "memorization advantage" for 8 open code LLMs on 19 benchmarks.
  - CVEfixes stays **below 0.1** across models. Defects4J is lower than other repair benchmarks. StarCoder reaches up to 0.8 on some benchmarks.
  - Conclusion: on CVEfixes and Defects4J, models rely on generalization more than memorization.
  - **SUPPORTS** the thesis.
- **De Koning, Asgari, Derakhshanfar, Panichella, "A Metamorphic Testing Approach to Diagnosing Memorization in LLM-Based Program Repair", arXiv 2604.21579 (Apr 2026).** — [arXiv 2604.21579](https://arxiv.org/abs/2604.21579)
  - Benchmarks: Defects4J and GitBug-Java. Semantics-preserving transformations reduce patch success for all 7 LLMs, from -4.1% (GPT-4o) to -15.98% (Llama-3.1).
  - The drop correlates strongly with NLL, so memorization exists in Java APR.
  - Partially **CONTRADICTS** a no-memorization reading, but the effect sizes are modest for strong models.
- **Zibaeirad, Vieira, "Calibration Without Comprehension", arXiv 2606.20502 (Jun 2026).** — [arXiv 2606.20502](https://arxiv.org/abs/2606.20502)
  - 834 Linux-kernel samples across 74 CWEs, with a strict temporal split.
  - 84% of nominally contaminated samples show no usable memorization signal, and about 31% carry CWE misclassification. Contamination gives no measurable advantage.
  - Best binary detection is 52.1%, near chance.
  - **SUPPORTS** the thesis.
- **SEC-bench pre/post knowledge-cutoff comparison.** No consistent pre-cutoff advantage (p = 0.27; n = 15 + 15). — [arXiv 2506.11791v2](https://arxiv.org/html/2506.11791v2)
  - **SUPPORTS** the thesis.
- **Wu et al. ISSTA 2023 (VJBench-trans).** Transformed vulnerabilities reduce Codex fixes only from 10.2 to 8.3 (or 8.7). — [arXiv 2305.18607](https://arxiv.org/abs/2305.18607v2)
  - **SUPPORTS** (weakly): memorization is a small share of repair success.
- **Contamination-aware designs in security benchmarks.**
  - RustMizan (Rust; mutation framework against contamination; one model was observed explicitly recalling CVE identifiers). — [arXiv 2607.04729](https://arxiv.org/pdf/2607.04729) (details **UNVERIFIED**, snippet only)
  - JavaVulBench (Java; "leakage-aware evaluation mode"). — [arXiv 2607.02825](https://arxiv.org/pdf/2607.02825) (details **UNVERIFIED**)
  - X.js ("live" Node.js benchmark). — [arXiv 2610.18585](https://arxiv.org/abs/2610.18585)
  - OpenAnt argues that publicly reproduced CVE examples likely appear in training data, so high accuracy may not reflect reasoning. — [arXiv 2606.19149](https://arxiv.org/pdf/2606.19149) (opinion; snippet only)
- **Obfuscation/perturbation as a control in JavaScript.** In ArenaJS, obfuscation drops Claude-4.5 by 18.7 F1 points but Gemini-2.5-Pro by only 3.1. The authors speculate that some models saw obfuscated code in training. Noise injection causes larger drops than obfuscation. — [arXiv 2512.01255](https://arxiv.org/html/2512.01255)
  - Takeaway: perturbation controls confound memorization with robustness and difficulty, the same confound the thesis faces.
- **Popularity effect in vulnerability detection.** No study was found that directly tests whether repository popularity (GitHub stars, notoriety) changes LLM vulnerability detection accuracy via memorization. The closest evidence is SWE-bench (repository-level, non-security).
- **"Is your benchmark contaminated?"** No paper with this exact title was located (**UNVERIFIED** / possibly a paraphrase of the generic topic). Do not cite it.

### Inferences
- The thesis's blind control fits a growing body of security-specific evidence (Learned-or-Memorized on CVEfixes, SEC-bench cutoff split, Calibration Without Comprehension) that memorization gives little measurable advantage on vulnerability tasks. It contrasts with code-generation and SWE-bench evidence (Riddell; SWE-Bench Illusion), where well-known material inflates scores.
- An inverse result (the well-known target scores lower) has, to my knowledge, no published precedent as a memorization test. Its most plausible explanation is supported by literature showing that context size, noise and project scale reduce LLM detection accuracy:
  - ArenaJS: noise and project complexity drops.
  - X.js: package size growth.
  - Tian et al.: SecBench.js programs are only a few hundred lines.
  - SecLLMHolmes: fragility to surface changes.
- Recommended framing for the thesis: popularity and difficulty are confounded (Juice Shop is both famous and large/TypeScript/multi-file). So the result shows that **memorization did not dominate**, not that it was absent. A cleaner design would perturb or rename identifiers within the same target, in the style of VJBench-trans or the metamorphic approach of De Koning et al., or compare pre/post-cutoff cases (SEC-bench, Calibration Without Comprehension).

### Gaps
- No JavaScript/npm-specific memorization study was found (no NLL or n-gram analysis of SecBench.js or Juice Shop in any model).
- No study was found that tests notoriety/popularity of a vulnerable target as a factor in LLM vulnerability triage accuracy.
- The exact venue of Ramos et al. was not confirmed (arXiv only).
