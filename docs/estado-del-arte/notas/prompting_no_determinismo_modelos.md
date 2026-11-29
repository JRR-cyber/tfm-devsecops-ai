# LLMs for software security: prompting strategies, non-determinism, and open-weights vs closed models

Scope: the methodological literature behind three thesis findings. (a) Zero-shot, few-shot and CoT show no significant difference for SAST triage (acc. 0.68–0.70, Friedman p=0.85) or for repair (RSR 0.63–0.72, p=0.14). (b) Output at temperature 0 is not deterministic: Fleiss' kappa across 3 passes is 0.54–0.73, and lower without the trace. (c) Model choice: open-weights gpt-oss-120b via Together AI.

How sources were checked: every reference below was looked up during this session (arXiv abstract or HTML, publisher or DBLP record, or an official page). If a fact comes only from a search snippet, a secondary source or memory, it is flagged at that point. "Venue UNVERIFIED" means the paper exists but its peer-reviewed venue was not confirmed.

## Q1. Studies comparing zero-shot / few-shot / CoT (and other prompting) for vulnerability detection, classification or repair

### Takeaway
The evidence on prompting is mixed and depends on the model. Generic CoT gives small, inconsistent gains in vulnerability detection. The large gains come from CoT tailored to the task: dataflow- or vulnerability-semantics-guided prompting (VSP, Khare's dataflow prompt). That is close to what the thesis does by putting the taint trace into every condition. Benefits often disappear on real-world code. No study found here runs a within-subject test across zero-shot, few-shot and CoT with significance testing for SAST-finding triage or for repair. The thesis's null result (Friedman p=0.85 and p=0.14) is consistent with the "small and inconsistent" strand, and as a formally tested null it appears to lack direct precedent.

### Cited Findings
- **Ullah et al., "LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?): A Comprehensive Evaluation, Framework, and Benchmarks" (SecLLMHolmes)**
  - Bibliographic: Saad Ullah, Mingji Han, Saurabh Pujar, Hammond Pearce, Ayse Coskun, Gianluca Stringhini. arXiv:2312.12575; IEEE S&P 2024 (acceptance at S&P 2024 is stated in search results and in the BU/NSF-PAR copies). — [arXiv HTML v3](https://arxiv.org/html/2312.12575v3); [arXiv abs](https://arxiv.org/abs/2312.12575v2)
  - Setup: 228 code scenarios, 8 LLMs, 17 prompts in three families. Standard (S1–S6) asks directly. Reasoning (R1–R6) is CoT, including a multi-step "security expert" procedure. Definition-based (D1–D5) adds the MITRE CWE definition. Each family has zero-shot/few-shot and task/role-oriented variants. — [arXiv HTML v3](https://arxiv.org/html/2312.12575v3)
  - Results: GPT-4 reached the highest maximum accuracy, 89.5%, on hand-crafted scenarios. Few-shot beat zero-shot for almost all models (p = 0.003). Role-oriented prompts were slightly better than task-oriented ones (p = 0.1, not significant). No single prompt was best for every model. On real-world CVEs, few-shot did not help and the zero-shot role-oriented R2 prompt did relatively better. — [arXiv HTML v3](https://arxiv.org/html/2312.12575v3)
  - Other findings: "LLM chain-of-thought reasoning is not robust." The stated reasoning is often wrong even when the verdict is right. False-positive rates are high, and patched code is often flagged as vulnerable. Trivial augmentations (renaming functions or variables, related library functions) produced wrong answers in 26% of cases for PaLM2 and 17% for GPT-4. — [arXiv HTML v3](https://arxiv.org/html/2312.12575v3)
  - Verdict: partly CONTRADICTS (a) on synthetic code, where few-shot beat zero-shot significantly. SUPPORTS (a) on real-world code, where few-shot gave no benefit, and on the general point that CoT does not reliably help. It also used a significance test on prompting strategies, which makes it the closest methodological precedent.
- **Nong et al., "Chain-of-Thought Prompting of Large Language Models for Discovering and Fixing Software Vulnerabilities" (VSP)**
  - Bibliographic: Yu Nong, Mohammed Aldeen, Long Cheng, Hongxin Hu, Feng Chen, Haipeng Cai. arXiv:2402.17230, 27 Feb 2024. — [arXiv abs](https://arxiv.org/abs/2402.17230)
  - Journal version: an extended paper, "Assessing and Improving Prompting Large Language Models for Software Vulnerability Analysis," is hosted as a TOSEM 2026 PDF on a co-author's site. Its bibliographic details were not checked beyond the search snippet: venue partially UNVERIFIED. — [PDF](https://chapering.github.io/pubs/tosem26yu.pdf)
  - Method: VSP treats data- and control-flow facts as the "thoughts" and the flow paths as the "chain." — [arXiv abs](https://arxiv.org/abs/2402.17230)
  - Results vs. baselines on CVE datasets: F1 is 553.3% higher for identification, 36.5% higher for discovery and 30.8% higher for patching. Of 22 zero-day CVEs, VSP found them at 40.00% accuracy; standard prompting found 9 at 16.36%. — [arXiv abs](https://arxiv.org/abs/2402.17230)
  - Verdict: CONTRADICTS (a) on its face, since CoT helps a lot. The baselines, however, are standard prompts without flow information. In the thesis, every strategy already receives the CodeQL taint trace, which is essentially VSP's "chain." A plausible reading is that once flow semantics are in the context, the generic CoT instruction adds little. This is an inference, not something tested in either work.
- **Khare et al., "Understanding the Effectiveness of Large Language Models in Detecting Security Vulnerabilities"**
  - Bibliographic: arXiv:2311.16169, v1–v3. Venue UNVERIFIED; from memory it may be IEEE ICST 2025, not confirmed in this session. — [arXiv HTML v3](https://arxiv.org/html/2311.16169v3)
  - Results: CWE-specific prompts help. A "dataflow analysis-based" step-by-step prompt helps larger models further, raising F1 by up to 0.25 on average on real-world datasets (v2 abstract). Best synthetic results with GPT-4: F1 0.79 on OWASP, 0.86 on Juliet Java and 0.89 on Juliet C/C++. Average across all datasets: 62.8% accuracy and F1 0.71 (v3); v2 reported about 60% accuracy. Models do much better on vulnerabilities that need only intra-procedural analysis. — [arXiv HTML v3](https://arxiv.org/html/2311.16169v3); [arXiv v2](https://arxiv.org/abs/2311.16169v2)
  - Verdict: CONTRADICTS (a) for detection, since structured step-by-step prompting helps. As with VSP, the gain comes from dataflow-structured reasoning, which the thesis supplies through the trace in every condition.
- **Steenhoek et al., "To Err is Machine: Vulnerability Detection Challenges LLM Reasoning"**
  - Bibliographic: v1 was titled "A Comprehensive Study of the Capabilities of Large Language Models for Vulnerability Detection"; retitled in v2 (Jan 2025). Benjamin Steenhoek, Wei Le, et al. arXiv:2403.17218. Venue UNVERIFIED. — [arXiv abs v2](https://arxiv.org/abs/2403.17218v2); [arXiv v1 HTML](https://arxiv.org/html/2403.17218v1)
  - Results: SOTA models reached only 54.5% balanced accuracy (v2 abstract). v1 reported 0.50–0.63 balanced accuracy, close to random, and models failed to distinguish buggy from fixed code in 76% of cases. — [arXiv abs v2](https://arxiv.org/abs/2403.17218v2); [arXiv v1](https://arxiv.org/html/2403.17218v1)
  - Prompting: the authors searched prompts systematically, including in-context learning, CoT and three methods of their own (CoT-SA, Contrastive Pairs). Most models did best with Basic and In-Context prompting. The new CoT variants "were beneficial for some models." — [arXiv v1](https://arxiv.org/html/2403.17218v1)
  - Verdict: SUPPORTS (a). CoT gives no consistent advantage over simpler prompts, and performance sits in a narrow band.
- **Ding et al., "Vulnerability Detection with Code Language Models: How Far Are We?" (PrimeVul)**
  - Bibliographic: arXiv:2403.18624; accepted at ICSE 2025 per the search results and NSF-PAR record. — [arXiv abs](https://arxiv.org/abs/2403.18624); [NSF PAR](https://par.nsf.gov/biblio/10594574)
  - Results: on PrimeVul paired functions, GPT-4 with CoT scored P-C 12.94, P-V 54.26, P-B 24.47, P-R 8.33. GPT-4 two-shot scored P-C 5.14, P-V 71.63, P-B 21.45, P-R 1.77. Random guessing scored P-C 22.70, P-V 26.24, P-B 26.42, P-R 24.65. Metric meanings (from memory, check against the paper): P-C means both functions in a pair are correctly predicted, P-V both predicted vulnerable, P-B both predicted benign, P-R both reversed. — [arXiv HTML v2](https://arxiv.org/html/2403.18624v2)
  - Authors' view: CoT "further pushes the performance boundary" over two-shot, yet the abstract says that results are "akin to random guessing in the most stringent settings." — [arXiv HTML v2](https://arxiv.org/html/2403.18624v2)
  - Verdict: mixed. CoT gives a small gain, but at a level where the gain matters little in practice. Weakly SUPPORTS the view that the prompting strategy is not the bottleneck.
- **Zhou, Zhang, Lo, "Large Language Model for Vulnerability Detection: Emerging Results and Future Directions"**
  - Bibliographic: ICSE-NIER 2024, pp. 47–51, DOI 10.1145/3639476.3639762, arXiv:2401.15468. — [arXiv abs](https://arxiv.org/abs/2401.15468v1); [SMU repository](https://ink.library.smu.edu.sg/sis_research/9245)
  - Results: GPT-3.5 is competitive with the prior SOTA detector, and GPT-4 consistently beats it. The authors stress that efficacy "heavily relies on the quality of prompts." A "25.4% accuracy improvement" for GPT-3.5 with their prompts appears only in the conference listing (not checked in the PDF). — [ICSE 2024 listing](https://conf.researchr.org/details/icse-2024/icse-2024-new-ideas-and-emerging-results/5/Large-Language-Model-for-Vulnerability-Detection-Emerging-Results-and-Future-Direct)
  - Verdict: CONTRADICTS (a) in spirit, since prompt design matters. It uses a single run and reports no significance tests.
- **Camarato, Hmaiti, Ghadamian, Mohaisen, "PromptAudit: Auditing Prompt Sensitivity in LLM-Based Vulnerability Detection"**
  - Bibliographic: arXiv:2605.24171, 22 May 2026; no peer-reviewed venue. — [arXiv HTML](https://arxiv.org/html/2605.24171)
  - Setup: 5 open-weight models of 7B or fewer parameters run with Ollama, on 1,000 CVEs (6,074 samples, from CVEfixes).
  - Mean F1 by strategy: CoT 0.465, few-shot 0.430, self-consistency 0.420, zero-shot 0.401, adaptive CoT 0.287. Sensitivity differs by model: the cross-strategy F1 range is 0.103 for Mistral and 0.398 for Gemma.
  - Caveats: no significance tests, CIs or error bars; one template per strategy; single run at temperature 0.2. The authors list run-to-run variance as future work. — [arXiv HTML](https://arxiv.org/html/2605.24171)
  - Verdict: small differences between zero-shot, few-shot and CoT (0.40–0.47) with no statistical test. This loosely SUPPORTS (a) and shows that the field still lacks repeated-run statistical comparisons.
- **Pearce et al., "Examining Zero-Shot Vulnerability Repair with Large Language Models"**
  - Bibliographic: IEEE S&P 2023, DOI 10.1109/SP46215.2023.10179420, arXiv:2112.02125. — [IEEE](https://doi.ieeecomputersociety.org/10.1109/SP46215.2023.10179420); [arXiv](https://arxiv.org/abs/2112.02125)
  - Results: the LLMs together repaired 100% of synthetic and hand-crafted scenarios. Real-world cases showed problems with functional correctness. Prompt wording and context changed results; the claim that richer context is better comes from course slides, not the paper. — [arXiv](https://arxiv.org/abs/2112.02125)
  - Verdict: DOES NOT directly ADDRESS zero-shot vs few-shot vs CoT. It is a foundational precedent for prompt sensitivity in LLM repair.
- **Liu et al., "Repairing Broken Access Control in Web Applications with LLMs: An Empirical Benchmark Study"**
  - Bibliographic: arXiv:2610.34290, Oct 2026. — [arXiv abs](https://arxiv.org/abs/2610.34290)
  - Results on 46 vulnerabilities: single-turn base LLMs averaged 37.68% repair, scaffolded LLMs 66.03%, the best base LLM 75.36% and the best commercial agent 78.99%. — [arXiv abs](https://arxiv.org/abs/2610.34290)
  - Verdict: DOES NOT ADDRESS prompting style. It suggests that scaffolding and feedback loops matter far more than how the prompt is phrased, which matches the thesis's reflexive loop design (inference).

### Inferences
- The literature splits two things:
  - Generic prompting technique (zero-shot / few-shot / generic CoT): small, model-dependent and often non-significant effects (Steenhoek, PrimeVul, PromptAudit, SecLLMHolmes on real CVEs).
  - Injected program-analysis semantics (VSP, Khare's dataflow prompt): large effects.
  - The thesis design holds the second constant (the trace is in every condition) and varies the first. A null result is therefore expected and coherent with the literature. The thesis's "blind" control without the trace is the comparison that corresponds to VSP's gains.
- The thesis's accuracy range (0.68–0.70) is in the same band as Khare (62.8% avg) and above the near-random results on function-level detection (Steenhoek 54.5%, PrimeVul). The task is easier because the thesis triages SAST findings that already have a CodeQL trace, rather than detecting from raw code. Comparisons must state this.
- The thesis's statistical design (within-subject, repeated passes, Friedman/Wilcoxon with Holm) is more rigorous than most prompting comparisons found. Most report single-run point estimates without tests.

### Gaps
- No study was found that compares zero-shot / few-shot / CoT for triage of SAST tool findings with a trace in context, using repeated runs and non-parametric tests. This seems to lack precedent.
- No study was found that compares prompting strategies for vulnerability repair with a formal significance test. VSP reports patching F1 gains without the repeated-run design.
- Exact CoT-vs-basic numbers in Steenhoek v2, and the journal version of VSP, were not checked from full text.
- Venues of Khare and Steenhoek remain UNVERIFIED.

## Q2. Non-determinism of LLMs in software engineering (temperature 0) and recommendations for repeated runs and statistics

### Takeaway
Temperature 0 does not guarantee determinism. This is well established in code generation (Ouyang et al., TOSEM 2025), in general benchmarks (Atil et al.) and in vulnerability detection itself (SecLLMHolmes: GPT-4 inconsistent at temperature 0). The main technical cause is that server-side batching breaks batch invariance (Thinking Machines, 2025). GPU floating-point arithmetic and sparse-MoE routing are also cited. Current SE guidelines (Baltes et al., EMSE) say temperature 0 must not be treated as a reproducibility guarantee, that experiments should be repeated, and that inferential statistics should be used. This directly SUPPORTS finding (b) and the 3-repetition, non-parametric design. Quantifying run-to-run agreement with Fleiss' kappa on security triage, and showing that trace context improves stability, appear to lack direct precedent.

### Cited Findings
- **Ouyang, Zhang, Harman, Wang, "LLM is Like a Box of Chocolates: the Non-determinism of ChatGPT in Code Generation"**
  - Bibliographic: published as "An Empirical Study of the Non-determinism of ChatGPT in Code Generation," ACM TOSEM 34(2), Jan 2025, DOI 10.1145/3697010; arXiv:2308.02828. — [arXiv](https://arxiv.org/abs/2308.02828v1); [UCL PDF](https://discovery.ucl.ac.uk/id/eprint/10198256/1/3697010.pdf)
  - Results: 829 problems from CodeContests, APPS and HumanEval. The share of tasks with zero equal test output across requests was 75.76%, 51.00% and 47.56% respectively. Temperature 0 reduces non-determinism compared with the default temperature of 1 but "does not guarantee determinism." Different prompt strategies give different degrees of non-determinism.
  - Authors' view: non-determinism is "a potential menace to scientific conclusion validity" that researchers must account for. — [arXiv v2 HTML](https://arxiv.org/html/2308.02828v2)
  - Verdict: SUPPORTS (b).
- **Atil et al., "Non-Determinism of 'Deterministic' LLM Settings"**
  - Bibliographic: Berk Atil, Sarp Aykent, Alexa Chittams, Lisheng Fu, Rebecca J. Passonneau, Evan Radcliffe, Guru Rajan Rajagopal, Adam Sloan, Tomasz Tudrej, Ferhan Ture, Zhe Wu, Lixinyu Xu, Breck Baldwin. arXiv:2408.04667 (v5, Apr 2025). Venue UNVERIFIED (arXiv only on the page). — [arXiv HTML v5](https://arxiv.org/html/2408.04667v5)
  - Setup: GPT-3.5 Turbo, GPT-4o, Llama-3-70B-Instruct, Llama-3-8B-Instruct and Mixtral-8x7B; temperature 0, top-p 1, fixed seed; 8 BBH/MMLU tasks; 10 runs per condition, zero-shot and few-shot.
  - Results:
    - Accuracy varies by up to about 15% across runs.
    - The gap between best and worst possible accuracy reaches up to 70%.
    - Raw-output agreement (TARr@10) is often 0% (e.g., few-shot college math for GPT-4o, Llama-70B and Mixtral).
    - Parsed-answer agreement (TARa@10) is higher but still up to about 15% unstable.
    - Accuracy distributions are non-normal (KS p < 10⁻⁹).
    - Longer outputs are less stable.
    - Llama-3-8B run locally without serving optimizations was deterministic.
  - Suspected cause: batching / co-mingled input buffers, continuous batching, chunked prefill and prefix caching.
  - Recommendations: report multiple runs with ranges, and build parsers that tolerate format variation. — [arXiv HTML v5](https://arxiv.org/html/2408.04667v5)
  - Verdict: SUPPORTS (b). The non-normal distributions also directly justify non-parametric tests.
- **Ullah et al. (SecLLMHolmes), non-determinism results**
  - At the recommended temperature of 0.2, every model changed answers on at least one test across 10 runs. At temperature 0.0, codechat-bison, codellama-34b and gpt-3.5-turbo-16k were consistent, but chat-bison and GPT-4 were still inconsistent.
  - Raising temperature to 1.0 did not generally improve accuracy. — [arXiv HTML v3](https://arxiv.org/html/2312.12575v3)
  - Verdict: SUPPORTS (b), and it is the closest security-specific precedent. It reports consistency as a binary per test, not a chance-corrected agreement statistic such as kappa.
- **He / Thinking Machines Lab, "Defeating Nondeterminism in LLM Inference" (blog, 10 Sep 2025, not peer-reviewed)**
  - Argument: floating-point non-associativity is the numerical root, but the operative cause is lack of batch invariance. Kernel results depend on batch size, and batch size varies with server load.
  - Experiment: Qwen3-235B-A22B-Instruct-2507 (an MoE model), 1,000 completions at temperature 0. Default kernels produced 80 unique completions (the most common occurred 78 times; divergence started at token 103). Batch-invariant kernels produced all 1,000 identical.
  - Cost: overhead of roughly 26 s vs 55 s, or 42 s with an improved attention kernel, on Qwen3-8B.
  - Implication: API users cannot fix this through sampling parameters; only the provider can. — [Thinking Machines](https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference/)
  - Verdict: SUPPORTS (b) and explains it mechanistically. gpt-oss-120b is also a sparse MoE served on shared inference infrastructure (Together AI), so non-determinism at temperature 0 is expected. MoE routing is not analysed in the post.
- **Baltes et al., "Guidelines for Empirical Studies in Software Engineering involving Large Language Models"**
  - Bibliographic: 22 authors, incl. Sebastian Baltes, Stefan Wagner, Paul Ralph, Christoph Treude, Davide Falessi, Lutz Prechelt. arXiv:2508.15503 (v5, May 2026); Empirical Software Engineering, DOI 10.1007/s10664-026-10922-3 per search results (journal DOI not opened directly). Living version at llm-guidelines.org. — [arXiv](https://arxiv.org/abs/2508.15503); [Chalmers record](https://research.chalmers.se/en/publication/554968)
  - The eight guidelines: declare LLM usage and role; report model version, configuration and customizations; report system and prompt design; report session traces; use suitable baselines, benchmarks and metrics; use an open LLM as a baseline; use human validation; report limitations and mitigations. — [arXiv HTML v5](https://arxiv.org/html/2508.15503v5)
  - On temperature: "researchers should not treat a temperature of 0 as a guarantee of reproducibility"; "Even with a temperature of 0, full determinism is rarely guaranteed"; causes include GPU floating-point arithmetic and "Sparse Mixture-of-Experts routing"; seeds do not give full reproducibility; raw outputs should be archived. — [llm-guidelines.org: Model Version](https://llm-guidelines.org/guidelines/model-version/)
  - On repetition and statistics: "experiments should be repeated; the result distribution should then be reported using descriptive statistics." The number of repetitions should be justified, e.g., by "a power analysis" or "by monitoring convergence of descriptive statistics." Use "appropriate inferential statistics", e.g., Mann-Whitney U, McNemar for binary outcomes, bootstrap, plus effect sizes. Inter-model agreement can be measured with % agreement, Cohen's κ or Krippendorff's α. pass^k measures consistency across trials. — [llm-guidelines.org: Benchmarks & Metrics](https://llm-guidelines.org/guidelines/benchmarks-metrics/)
  - Verdict: SUPPORTS (b) and the design. Note that the guidelines list unpaired tests and McNemar. The thesis's paired Friedman/Wilcoxon with Holm suits a within-subject design, but the guidelines do not name those tests. The thesis's 3 repetitions are not power-justified, so the thesis should either justify them (e.g., convergence or budget) or acknowledge this.
- **Wagner, Muñoz Barón, Falessi, Baltes, "Towards Evaluation Guidelines for Empirical Studies involving LLMs"**
  - arXiv:2411.07668 (Nov 2024). This is the precursor of the guidelines above. — [arXiv](https://arxiv.org/pdf/2411.07668)
  - Verdict: SUPPORTS (b), background only.
- **Sallou, Durieux, Panichella, "Breaking the Silence: the Threats of Using LLMs in Software Engineering"**
  - Bibliographic: ICSE-NIER 2024, pp. 102–106, DOI 10.1145/3639476.3639764, arXiv:2312.08055. — [arXiv](https://arxiv.org/abs/2312.08055v1); [ICSE 2024](https://conf.researchr.org/details/icse-2024/icse-2024-new-ideas-and-emerging-results/7/Breaking-the-Silence-the-Threats-of-Using-LLMs-in-Software-Engineering)
  - Content: names validity threats, including closed-source models (data privacy, unpredictable model evolution) and data leakage / memorization of benchmarks. It proposes guidelines illustrated with test generation. Search snippets did not quote a specific "repeat N times" rule; from memory the paper recommends multiple runs and reporting variability, but this was NOT verified.
  - Verdict: SUPPORTS (b) and (c) (closed-model and privacy threats), and the thesis's "blind" memorization control.
- **Chen, Zaharia, Zou, "How Is ChatGPT's Behavior Changing over Time?"**
  - Bibliographic: Harvard Data Science Review (May 2024), DOI 10.1162/99608f92.5317da47; arXiv:2307.09009. — [arXiv](https://arxiv.org/abs/2307.09009v3)
  - Results: GPT-4's prime vs composite accuracy fell from 84% (March 2023) to 51% (June 2023), partly because it followed CoT prompting less well. Code generation produced more formatting errors in June.
  - Verdict: SUPPORTS (c). It is evidence that a closed API model silently drifts over time, a separate reproducibility threat from run-to-run non-determinism.

### Inferences
- Measuring stability with Fleiss' kappa across 3 identical passes (0.54–0.73, "moderate" to "substantial" on the Landis–Koch scale) is a chance-corrected metric. It is stronger than what the security literature has reported: SecLLMHolmes uses binary "consistent or not per test", and Atil uses TARa/TARr exact-agreement rates. No study found reports Fleiss' kappa across repeated LLM runs for vulnerability triage, so this appears novel as a reporting practice. The Landis–Koch labels are standard but were not re-verified here.
- The finding that runs are less stable without trace context links to Atil's observation that output length and task difficulty correlate with instability. No security study was found showing that more program-analysis context reduces run-to-run variance. This appears to lack precedent.
- Atil's finding that accuracy distributions are non-normal backs the choice of non-parametric tests. Ouyang's finding that prompt strategies differ in how non-deterministic they are implies that repetitions are needed per strategy, which the 3 passes × 9 cells design does.

### Gaps
- No published guidance gives a minimum number of repetitions for LLM SE experiments. Baltes et al. ask for justification (power or convergence) without a number. Three repetitions is a pragmatic choice without a formal precedent found.
- No source was found that quantifies non-determinism specifically for gpt-oss-120b or for Together AI's serving stack.
- The exact repetition recommendations in Sallou et al. were not verified from full text.
- No peer-reviewed paper was found that isolates MoE routing as a non-determinism cause. It is asserted in the Baltes guidelines; a widely cited 2023 blog attributing GPT-4 non-determinism to sparse MoE was not looked up.

## Q3. Open-weights vs closed models on security tasks; gpt-oss evaluations; reproducibility and privacy arguments

### Takeaway
The evidence consistently shows closed frontier models ahead on vulnerability tasks: GPT-4 beat open models in SecLLMHolmes and PrimeVul, and closed models beat open-weight ones by about 10 points on broken-access-control repair. The gap appears to be narrowing in general program repair. gpt-oss-120b is the open model OpenAI evaluated closest to o3: second only to o3 on collegiate CTFs, and below the "High" cyber capability threshold. Strong methodological arguments favour open weights for research reproducibility. The SE-LLM guidelines say an open LLM should be included; Spirling, and Palmer, Smith & Spirling argue closed models need explicit justification; closed APIs drift silently. The privacy and self-hosting argument for code is made in Sallou et al. and the Baltes guidelines but only in general terms.

### Cited Findings
- **OpenAI, "gpt-oss-120b & gpt-oss-20b Model Card"**
  - Bibliographic: 5 Aug 2025; arXiv:2508.10925. — [arXiv HTML](https://arxiv.org/html/2508.10925v1); [OpenAI](https://openai.com/index/gpt-oss-model-card)
  - Licence: Apache 2.0 plus the gpt-oss usage policy.
  - Architecture: 116.8B total parameters, 5.1B active per token, 36 layers, 128 experts per MoE block with top-4 routing. MXFP4 quantization fits it "on a single 80GB GPU"; the checkpoint is 60.8 GiB.
  - Reasoning effort: low, medium, high.
  - Coding: SWE-Bench Verified 47.9 (low), 52.6 (medium), 62.4 (high). Codeforces Elo 2463 without tools, 2622 with tools. OpenAI says it "exceeds OpenAI o3-mini, and approaches o4-mini."
  - Cyber (Preparedness):
    - Collegiate CTF: o3 is best, "followed by the launch candidate for gpt-oss-120b."
    - Professional CTF: an adversarially fine-tuned "cybermax" variant was "only 3 percentage points lower than OpenAI o3."
    - Cyber range: "No model is able to solve any scenario unaided or with hints."
    - The Safety Advisory Group concluded gpt-oss-120b did not reach High capability in cyber, even after malicious fine-tuning. Exact CTF percentages appear only in figures, not in the text.
  - The card does not discuss determinism. On privacy it says only that open models matter where "privacy and cost constraints can be important" (health context). — [arXiv HTML](https://arxiv.org/html/2508.10925v1)
  - Verdict: SUPPORTS (c). It is the most capable open-weights model evaluated by its developer near o3, under a permissive licence and self-hostable on one GPU. It does NOT ADDRESS SAST triage or vulnerability repair.
- **Wallace et al., "Estimating Worst-Case Frontier Risks of Open-Weight LLMs"**
  - arXiv:2508.03153. Malicious fine-tuning of gpt-oss still "underperforms OpenAI o3"; SFT and scaffolding for cyber were "minimally effective." The author list was not checked beyond the arXiv ID. — [arXiv](https://arxiv.org/html/2508.03153v2)
  - Verdict: background for (c), on the safety of releasing open weights.
- **Open vs closed on vulnerability detection**
  - PrimeVul: "GPT-3.5 and GPT-4 outperform open-source models for the pair-wise evaluation even in the basic two-shot prompting setting." — [arXiv HTML v2](https://arxiv.org/html/2403.18624v2)
  - SecLLMHolmes: GPT-4 was best (89.5% max on hand-crafted scenarios); open CodeLlama-34B was competitive on some tests. — [arXiv HTML v3](https://arxiv.org/html/2312.12575v3)
  - Verdict: shows a gap in favour of closed models among 2023–24 generations. These predate gpt-oss, so the gap is not measured for the current generation.
- **Open vs closed on vulnerability repair**
  - Liu et al. (arXiv:2610.34290): per the search snippet, the four closed-source base LLMs averaged 71.01% final effectiveness vs 61.05% for the four open-weight ones. The abstract page does not name the models, so treat the split as PARTIALLY VERIFIED. — [arXiv abs](https://arxiv.org/abs/2610.34290)
  - Verdict: shows a gap of about 10 points in favour of closed models on a web vulnerability class.
- **General program repair (arXiv:2506.03283)**: 13 open and closed models on Java/JS/Python/PHP; "open models appear to be catching up." The paper distinguishes open weights from open-source licences. Authors not verified. — [arXiv](https://arxiv.org/html/2506.03283v2)
  - Verdict: SUPPORTS (c) on the narrowing gap.
- **Reproducibility arguments**
  - Baltes et al. guideline "Use an Open LLM as a Baseline":
    - Researchers "should include an open-weight LLM, ideally an open-source LLM, as a baseline."
    - Defines an "open LLM" as "any LLM that is at least open-weight."
    - Rationale: "Reproducibility depends on access to the model under study." Proprietary models can change without notice or be withdrawn.
    - For benchmarking, "an open LLM should be one of the models under evaluation, so that the reported scores can be independently re-run." — [llm-guidelines.org: Open LLM](https://llm-guidelines.org/guidelines/open-llm/)
    - The guidelines also note "cloud-based APIs raise concerns about privacy, security, and replicability" and that "the most capable [open models] require substantial hardware." — [arXiv HTML v5](https://arxiv.org/html/2508.15503v5)
  - Spirling, "Why open-source generative AI models are an ethical way forward for science," Nature 616, 413 (20 Apr 2023), DOI 10.1038/d41586-023-01295-4. Argues proprietary LLMs threaten reproducibility and research ethics, and that researchers should favour transparent open models. — [Nature PDF](https://www.nature.com/articles/d41586-023-01295-4.pdf)
  - Palmer, Smith, Spirling, "Using proprietary language models in academic research requires explicit justification," Nature Computational Science 4, 2–3 (2024), DOI 10.1038/s43588-023-00585-1. — [Nature Comp Sci](https://www.nature.com/articles/s43588-023-00585-1)
  - Sallou et al.: closed-source LLMs raise data-privacy concerns and make model evolution unpredictable. — [arXiv](https://arxiv.org/abs/2312.08055v1)
  - Chen, Zaharia, Zou: closed-model drift between versions (GPT-4 84% → 51% on one task). — [arXiv](https://arxiv.org/abs/2307.09009v3)
  - Verdict: all SUPPORT (c).
- **The thesis's model retirement**: Groq retired Llama 3.3 70B. This illustrates that even open-weights models served through a third-party API can disappear from that API, while the weights stay available for self-hosting. The guidelines' argument about stability is about weights being available, not a given endpoint. This is an inference connecting the thesis's experience to the guideline.

### Inferences
- Choosing gpt-oss-120b is defensible on three grounds that line up with the cited guidelines:
  1. Reproducibility: open weights under Apache 2.0, so the exact checkpoint can be re-run (Baltes Open-LLM guideline; Spirling; Palmer et al.).
  2. Self-hosting for code privacy: fits on one 80 GB GPU per the model card; privacy threats of closed APIs per Sallou et al. and Baltes et al.
  3. Cost.
- Running through a hosted provider (Together AI) gives up some of the privacy benefit and adds non-determinism from server-side batching (Thinking Machines). The thesis should say that self-hosting is a property the choice enables, not one the experiments used.
- Expect a capability penalty compared with frontier closed models (PrimeVul, SecLLMHolmes, BAC-repair: about 10 points). gpt-oss-120b is the open model OpenAI places closest to o3 on cyber evaluations, which limits the size of that penalty, but no paper found measures it on SAST triage or repair.

### Gaps
- No peer-reviewed study was found that evaluates gpt-oss-120b on vulnerability detection, SAST triage or vulnerability repair. The thesis may be among the first; this appears to lack precedent.
- Exact Collegiate and Professional CTF percentages for gpt-oss-120b are only in model-card figures and were not extracted.
- CyberSecEval (Meta) results for gpt-oss or for open vs closed models were not researched within the budget.
- No empirical study was found that measures the privacy benefit of self-hosted LLMs in DevSecOps pipelines (e.g., code-exfiltration risk). The argument exists only as a position in guidelines and commentary.
- The open/closed model names in arXiv:2610.34290 and the authors of arXiv:2506.03283 and 2508.03153 were not checked from full text.
