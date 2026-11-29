# Fase 5 — análisis (D12)

Datos: `experiments\phase5`. Pasadas presentes: [1, 2, 3].

- triage: 2241 llamadas; pasadas [1, 2, 3]; proveedor together (2241); modelo servido openai/gpt-oss-120b (2241); protocolo 6d2b9a8844bc45b56254cd626918c25e5b832752 (2241); dev False (2241)
- remediation: 1186 llamadas; pasadas [1, 2, 3]; proveedor together (1186); modelo servido openai/gpt-oss-120b (1186); protocolo a01efe714b6179a13b925b94b1a431eb8134291b (1186); dev False (1186)

## Preguntas de investigación

Unidad: vulnerabilidad (triaje, grupos TP + FP) o caso (remediación); puntuación = proporción de aciertos en filas × pasadas. α = 0,05; Holm dentro de cada pregunta.

**PI1. ¿La traza mejora el triaje?** (completo vs ciego)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs ciego | 69 | 0,679 | 0,696 | -0,017 [-0,101; 0,060] | 125,0 / 151,0 | -0,09 | 0,705 | 1,000 | no |
| few-shot: completo vs ciego | 69 | 0,693 | 0,696 | -0,002 [-0,065; 0,060] | 114,0 / 117,0 | -0,01 | 0,974 | 1,000 | no |
| cot: completo vs ciego | 69 | 0,698 | 0,708 | -0,010 [-0,080; 0,058] | 127,0 / 126,0 | 0,00 | 0,994 | 1,000 | no |

**PI2. ¿Qué estrategia triaja mejor?** (contexto completo)

Friedman: n = 69, χ² = 0,32, p = 0,854, W de Kendall = 0,002.

| Estrategia | Media | Rango medio |
|---|---|---|
| zero-shot | 0,679 | 2,00 |
| few-shot | 0,693 | 1,98 |
| cot | 0,698 | 2,02 |

Friedman no significativo: sin comparaciones dos a dos (D12).

**PI5. ¿El RAG mejora el triaje?** (completo vs sin RAG)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs sin RAG | 69 | 0,679 | 0,669 | 0,010 [-0,058; 0,077] | 67,5 / 68,5 | -0,01 | 0,973 | 1,000 | no |
| few-shot: completo vs sin RAG | 69 | 0,693 | 0,676 | 0,017 [-0,058; 0,094] | 98,0 / 92,0 | 0,03 | 0,914 | 1,000 | no |
| cot: completo vs sin RAG | 69 | 0,698 | 0,667 | 0,031 [-0,036; 0,104] | 94,5 / 58,5 | 0,24 | 0,406 | 1,000 | no |

**PI3. ¿Qué estrategia remedia mejor?** (con traza)

Friedman: n = 33, χ² = 3,90, p = 0,142, W de Kendall = 0,059.

| Estrategia | Media | Rango medio |
|---|---|---|
| zero-shot | 0,717 | 2,09 |
| few-shot | 0,626 | 1,85 |
| cot | 0,687 | 2,06 |

Friedman no significativo: sin comparaciones dos a dos (D12).

**PI4. ¿La traza mejora la remediación?** (con vs sin traza)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: con vs sin traza | 33 | 0,717 | 0,636 | 0,081 [0,000; 0,172] | 40,0 / 5,0 | 0,78 | 0,043 | 0,129 | no |
| few-shot: con vs sin traza | 33 | 0,626 | 0,677 | -0,051 [-0,182; 0,071] | 43,0 / 62,0 | -0,18 | 0,567 | 1,000 | no |
| cot: con vs sin traza | 33 | 0,687 | 0,667 | 0,020 [-0,071; 0,101] | 16,5 / 11,5 | 0,18 | 0,719 | 1,000 | no |

## Componentes del triaje (secundario)

### FPR: solo grupos FP

**PI1. ¿La traza mejora el triaje?** (completo vs ciego)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs ciego | 22 | 0,402 | 0,606 | -0,205 [-0,394; -0,030] | 13,5 / 64,5 | -0,65 | 0,045 | 0,135 | no |
| few-shot: completo vs ciego | 22 | 0,500 | 0,523 | -0,023 [-0,167; 0,114] | 20,0 / 25,0 | -0,11 | 0,762 | 0,844 | no |
| cot: completo vs ciego | 22 | 0,485 | 0,568 | -0,083 [-0,242; 0,076] | 19,0 / 36,0 | -0,31 | 0,422 | 0,844 | no |

**PI2. ¿Qué estrategia triaja mejor?** (contexto completo)

Friedman: n = 22, χ² = 1,68, p = 0,432, W de Kendall = 0,038.

| Estrategia | Media | Rango medio |
|---|---|---|
| zero-shot | 0,402 | 1,89 |
| few-shot | 0,500 | 2,02 |
| cot | 0,485 | 2,09 |

Friedman no significativo: sin comparaciones dos a dos (D12).

**PI5. ¿El RAG mejora el triaje?** (completo vs sin RAG)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs sin RAG | 22 | 0,402 | 0,326 | 0,076 [-0,076; 0,227] | 10,5 / 4,5 | 0,40 | 0,500 | 0,500 | no |
| few-shot: completo vs sin RAG | 22 | 0,500 | 0,303 | 0,197 [0,061; 0,364] | 21,0 / 0,0 | 1,00 | 0,031 | 0,094 | no |
| cot: completo vs sin RAG | 22 | 0,485 | 0,288 | 0,197 [0,061; 0,364] | 34,0 / 2,0 | 0,89 | 0,031 | 0,094 | no |

### TPR: solo grupos TP

**PI1. ¿La traza mejora el triaje?** (completo vs ciego)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs ciego | 47 | 0,809 | 0,738 | 0,071 [-0,000; 0,142] | 51,5 / 14,5 | 0,56 | 0,110 | 0,331 | no |
| few-shot: completo vs ciego | 47 | 0,784 | 0,777 | 0,007 [-0,057; 0,078] | 37,0 / 41,0 | -0,05 | 0,935 | 0,935 | no |
| cot: completo vs ciego | 47 | 0,798 | 0,773 | 0,025 [-0,035; 0,089] | 51,0 / 27,0 | 0,31 | 0,404 | 0,808 | no |

**PI2. ¿Qué estrategia triaja mejor?** (contexto completo)

Friedman: n = 47, χ² = 1,31, p = 0,519, W de Kendall = 0,014.

| Estrategia | Media | Rango medio |
|---|---|---|
| zero-shot | 0,809 | 2,05 |
| few-shot | 0,784 | 1,96 |
| cot | 0,798 | 1,99 |

Friedman no significativo: sin comparaciones dos a dos (D12).

**PI5. ¿El RAG mejora el triaje?** (completo vs sin RAG)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs sin RAG | 47 | 0,809 | 0,830 | -0,021 [-0,092; 0,043] | 21,5 / 44,5 | -0,35 | 0,325 | 0,445 | no |
| few-shot: completo vs sin RAG | 47 | 0,784 | 0,851 | -0,067 [-0,145; 0,007] | 22,0 / 69,0 | -0,52 | 0,097 | 0,290 | no |
| cot: completo vs sin RAG | 47 | 0,798 | 0,844 | -0,046 [-0,110; 0,011] | 11,5 / 33,5 | -0,49 | 0,223 | 0,445 | no |

## Sensibilidad

**Pasada 1 sola, binaria** (triaje por la regla de producción).

| Pregunta | Comparación | n | Resultado | p (Holm dentro de la pregunta) |
|---|---|---|---|---|
| PI1 | zero-shot: completo vs ciego | 69 | solo A 6, solo B 8 | 1,000 |
| PI1 | few-shot: completo vs ciego | 69 | solo A 7, solo B 7 | 1,000 |
| PI1 | cot: completo vs ciego | 69 | solo A 6, solo B 7 | 1,000 |
| PI5 | zero-shot: completo vs sin RAG | 69 | solo A 6, solo B 5 | 1,000 |
| PI5 | few-shot: completo vs sin RAG | 69 | solo A 5, solo B 6 | 1,000 |
| PI5 | cot: completo vs sin RAG | 69 | solo A 7, solo B 4 | 1,000 |
| PI2 | Q de Cochran, 3 estrategias | 69 | Q = 1,17 | 0,558 |
| PI3 | Q de Cochran, 3 estrategias | 33 | Q = 3,71 | 0,156 |
| PI4 | zero-shot: con vs sin traza | 33 | solo A 5, solo B 0 | 0,188 |
| PI4 | few-shot: con vs sin traza | 33 | solo A 4, solo B 3 | 1,000 |
| PI4 | cot: con vs sin traza | 33 | solo A 2, solo B 2 | 1,000 |

### Triaje por fila (75 filas TP + FP) en lugar de por grupo

**PI1. ¿La traza mejora el triaje?** (completo vs ciego)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs ciego | 75 | 0,676 | 0,684 | -0,009 [-0,089; 0,062] | 155,5 / 169,5 | -0,04 | 0,857 | 1,000 | no |
| few-shot: completo vs ciego | 75 | 0,689 | 0,680 | 0,009 [-0,053; 0,071] | 149,0 / 127,0 | 0,08 | 0,741 | 1,000 | no |
| cot: completo vs ciego | 75 | 0,698 | 0,702 | -0,004 [-0,071; 0,062] | 129,0 / 124,0 | 0,02 | 0,939 | 1,000 | no |

**PI2. ¿Qué estrategia triaja mejor?** (contexto completo)

Friedman: n = 75, χ² = 0,44, p = 0,802, W de Kendall = 0,003.

| Estrategia | Media | Rango medio |
|---|---|---|
| zero-shot | 0,676 | 2,01 |
| few-shot | 0,689 | 1,97 |
| cot | 0,698 | 2,02 |

Friedman no significativo: sin comparaciones dos a dos (D12).

**PI5. ¿El RAG mejora el triaje?** (completo vs sin RAG)

| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs sin RAG | 75 | 0,676 | 0,653 | 0,022 [-0,044; 0,089] | 83,5 / 69,5 | 0,09 | 0,758 | 1,000 | no |
| few-shot: completo vs sin RAG | 75 | 0,689 | 0,658 | 0,031 [-0,040; 0,107] | 148,0 / 128,0 | 0,07 | 0,771 | 1,000 | no |
| cot: completo vs sin RAG | 75 | 0,698 | 0,653 | 0,044 [-0,022; 0,116] | 113,5 / 57,5 | 0,33 | 0,229 | 0,687 | no |

### Grupos UNCERTAIN contados como TP (PI1)



| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs ciego | 77 | 0,677 | 0,697 | -0,019 [-0,093; 0,050] | 163,0 / 188,0 | -0,07 | 0,759 | 1,000 | no |
| few-shot: completo vs ciego | 77 | 0,703 | 0,701 | 0,002 [-0,056; 0,063] | 143,5 / 132,5 | 0,04 | 0,874 | 1,000 | no |
| cot: completo vs ciego | 77 | 0,708 | 0,703 | 0,004 [-0,063; 0,069] | 190,5 / 160,5 | 0,09 | 0,711 | 1,000 | no |

### Grupos UNCERTAIN contados como FP (PI1)



| Comparación | n | Media A | Media B | Dif. [IC 95 %] | T+ / T− | r | p | p Holm | ¿Diferencia? |
|---|---|---|---|---|---|---|---|---|---|
| zero-shot: completo vs ciego | 77 | 0,643 | 0,654 | -0,011 [-0,087; 0,061] | 168,0 / 183,0 | -0,04 | 0,857 | 1,000 | no |
| few-shot: completo vs ciego | 77 | 0,643 | 0,649 | -0,006 [-0,067; 0,054] | 130,5 / 145,5 | -0,05 | 0,828 | 1,000 | no |
| cot: completo vs ciego | 77 | 0,647 | 0,669 | -0,022 [-0,087; 0,041] | 163,5 / 187,5 | -0,07 | 0,765 | 1,000 | no |

## Descriptivos del triaje

| Celda | Acierto (TP+FP) | FPR producción | TPR producción | Respuestas UNCERTAIN | κ de Fleiss entre pasadas |
|---|---|---|---|---|---|
| zero-shot/full | 0,679 | 0,621 | 0,816 | 5/249 | 0,68 |
| zero-shot/blind | 0,696 | 0,424 | 0,738 | 14/249 | 0,57 |
| zero-shot/norag | 0,669 | 0,682 | 0,830 | 10/249 | 0,67 |
| few-shot/full | 0,693 | 0,530 | 0,787 | 5/249 | 0,69 |
| few-shot/blind | 0,696 | 0,500 | 0,780 | 17/249 | 0,54 |
| few-shot/norag | 0,676 | 0,712 | 0,851 | 14/249 | 0,73 |
| cot/full | 0,698 | 0,515 | 0,801 | 9/249 | 0,73 |
| cot/blind | 0,708 | 0,455 | 0,780 | 20/249 | 0,55 |
| cot/norag | 0,667 | 0,727 | 0,844 | 9/249 | 0,67 |

FPR sobre 22 grupos FP y TPR sobre 47 grupos TP, media de las pasadas; acierto = puntuación media por grupo.

## Descriptivos de la remediación

**RSR por condición** (ACCEPTED / casos, media de las pasadas; entre paréntesis, cada pasada).

| Condición | todos (33) (n=33) | CodeQL ≥ 7 (n=12) | NVD v3 ≥ 7 (n=24) | Juice Shop (n=3) | T1 (n=17) | T2 (n=13) |
|---|---|---|---|---|---|---|
| zero-shot/traza | 0,717 (0,79, 0,73, 0,64) | 0,750 (0,83, 0,75, 0,67) | 0,681 (0,75, 0,71, 0,58) | 0,778 (1,00, 0,67, 0,67) | 0,667 (0,71, 0,71, 0,59) | 0,769 (0,85, 0,77, 0,69) |
| zero-shot/sin traza | 0,636 (0,64, 0,67, 0,61) | 0,694 (0,67, 0,75, 0,67) | 0,625 (0,62, 0,67, 0,58) | 0,778 (0,67, 0,67, 1,00) | 0,529 (0,53, 0,59, 0,47) | 0,744 (0,77, 0,77, 0,69) |
| few-shot/traza | 0,626 (0,70, 0,61, 0,58) | 0,667 (0,75, 0,67, 0,58) | 0,625 (0,62, 0,62, 0,62) | 0,556 (0,67, 0,67, 0,33) | 0,510 (0,53, 0,53, 0,47) | 0,795 (0,92, 0,69, 0,77) |
| few-shot/sin traza | 0,677 (0,67, 0,70, 0,67) | 0,833 (0,92, 0,75, 0,83) | 0,625 (0,58, 0,67, 0,62) | 1,000 (1,00, 1,00, 1,00) | 0,490 (0,53, 0,47, 0,47) | 0,846 (0,77, 0,92, 0,85) |
| cot/traza | 0,687 (0,67, 0,64, 0,76) | 0,806 (0,75, 0,75, 0,92) | 0,639 (0,58, 0,62, 0,71) | 0,889 (1,00, 0,67, 1,00) | 0,647 (0,59, 0,59, 0,76) | 0,692 (0,69, 0,69, 0,69) |
| cot/sin traza | 0,667 (0,67, 0,70, 0,64) | 0,667 (0,67, 0,75, 0,58) | 0,639 (0,67, 0,62, 0,62) | 0,667 (0,67, 1,00, 0,33) | 0,588 (0,59, 0,59, 0,59) | 0,769 (0,77, 0,77, 0,77) |

**Convergencia, regresión, desacuerdo CodeQL–exploit, RSR de punta a punta y coste.**

| Condición | Aceptado en el intento 1 / 2 / 3 | Regresión en FIXED | FIXED con exploit vivo | NOT_FIXED con exploit bloqueado | RSR punta a punta | Tokens por bucle (mediana) | LLM s / rescan s / oráculos s por bucle (mediana) |
|---|---|---|---|---|---|---|---|
| zero-shot/traza | 45 / 17 / 9 | 52/135 | 17/135 | 11 | 0,636 | 4375 | 14 / 78 / 12 |
| zero-shot/sin traza | 38 / 14 / 11 | 65/138 | 15/138 | 19 | 0,535 | 4307 | 17 / 79 / 14 |
| few-shot/traza | 41 / 16 / 5 | 59/135 | 18/135 | 18 | 0,545 | 5556 | 16 / 81 / 14 |
| few-shot/sin traza | 39 / 18 / 10 | 62/141 | 15/141 | 12 | 0,586 | 4683 | 16 / 79 / 15 |
| cot/traza | 41 / 20 / 7 | 54/135 | 16/135 | 9 | 0,596 | 4258 | 12 / 78 / 13 |
| cot/sin traza | 41 / 21 / 4 | 65/140 | 18/140 | 13 | 0,606 | 4257 | 18 / 81 / 13 |

Regresión: hallazgo NEW o fallo funcional (T1, T2, Juice Shop) en un intento que CodeQL da por FIXED. Punta a punta: aceptado y el triaje de la misma estrategia, contexto (completo si hay traza, ciego si no) y pasada dijo TP.

## Control de memorización (exploratorio)

| Fuente | Grupos | Acierto ciego (media) | Completo − ciego (media) |
|---|---|---|---|
| juice-shop | 33 | 0,577 | -0,003 |
| secbench-js | 36 | 0,812 | -0,015 |

Mann-Whitney (acierto ciego, Juice Shop vs SecBench.js): U = 364, p = 0,003 (permutación). Exploratorio: un acierto ciego mayor en Juice Shop, conocido públicamente, sería compatible con memorización.
