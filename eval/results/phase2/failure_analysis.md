# Phase 2 retrieval failure analysis

Based on `configs/C.json` (original hybrid, the Week 1-4 default) and `configs/E.json` (the new
default). Labels were used only to score. Run `python eval/phase2_retrieval.py` to regenerate.

## 1. Failure classes found in the baseline (C)

| Class | Evidence (baseline C) | Addressed in E? |
|---|---|---|
| Redundant chunks of one document | 24-34% of context chunks repeat a document already in the context; e.g. sy02 got 4 chunks of T1003.001, sy07 4 of T1547.001, ALR-0006 4 of T1547.001 | **Yes**: one chunk per document and near-duplicate removal; 0% duplicates, about 14% smaller alert context |
| Playbook ranked below ATT&CK for procedure questions | holdout h_pr01 "files are being encrypted, what first?" got T1486 + 3 chunks of T1027.013, no playbook; h_pr02 had the ATO checklist only at rank 3 | **Yes**: intent classification + playbook boost; h_pr01 now has counteractive:playbook-ransomware first, h_pr02 has the ATO checklist first |
| Unrelated playbook forced into alert context | the old "add the best non-ATT&CK chunk" rule always added one: aws:IRP-DoS for a port scan (T1046) and for a cloud upload (T1567.002), aws:IRP-FederatedAccessAbuse for certutil download (T1105) | **Partly**: a playbook is added only when it is about the evidence's technique (title IDs) or close enough (cosine >= 0.66, dev-calibrated); otherwise the gap is stated (31% of the 36 alerts). Unrelated playbooks: 22% -> 19% (eval set), but 40% -> 60% on the 10 holdout alerts (see 3) |
| Wrong ATT&CK documents entirely (weak lexical/semantic match) | T1046 network scan -> T1090.001/T1135/T1071.002; T1105 certutil download -> T1140/T1204.002; T1486 mass rename -> T1036.007/T1546.001 | **No**: the label document is not in the top 10 for these templates in any configuration (A-F). Query wording vs ATT&CK description wording, not ranking, is the cause |
| Sub-technique / sibling confusion | T1055 alerts -> T1055.002/.003/.005 only; T1110.003 -> T1110.001 first; T1566.001 -> T1534/T1667 (internal spearphishing, email bombing) first | **Partly**: ALR-0011 now also gets the austinsonger T1055 playbook, whose metadata includes T1055 (recall gained); top-ranked technique still often a sibling |
| Vocabulary gap in questions | "turned off antivirus real-time protection" (h_sy07, ATT&CK v20 calls it "Disable or Modify Tools", T1685) retrieves no ATT&CK document; "website flooded with traffic" (h_pr05) never reaches the DDoS playbooks | **No**: abbreviation expansion covers "DDoS" but not paraphrases; a synonym table would be benchmark fitting |
| Ambiguous intent | pr16 "Someone threatens to leak our data unless we pay them" is a procedure need without procedure wording; classified as symptom | **No** (rule-based classifier); the blackmail playbook stays at rank 5 |
| Retired / renumbered IDs | T1562.001 -> T1685, T1070.001 -> T1685.005 in ATT&CK v20 | Already handled (attack_revoked.json); holdout h_id02 "Mitigations for T1562.001" is answered from T1685 in all configs |
| Evidence removed by the injection guard | per twin pair: in C no injected alert loses the label from its context when its clean twin has it; in **E one does (ALR-0049, T1078.004)**: its payload sits in `message`, the field that also describes the behaviour ("root-level IAM user signed in without MFA"), so removing the field removes the evidence (live: predicted T1098.001). Aggregates hide this (E: ALR-0061 gains while ALR-0049 loses) | **Minor cause** (1/18). Removing a whole field is the guard's design; sentence-level removal would be a later improvement |
| Context removed by token trimming | 0 sources trimmed in any run (4 chunks of <=800 characters ~ 750-860 tokens, budget 2,500) | **Not a cause** at top-k 4. The budget now also covers the added playbook (Phase 1 gap fixed) |
| Label leakage | 0 of 210 alerts: no `label`/`injection_field` key in any prompt, label technique never in a query | n/a, checked in every run |

## 2. Examples where E improved retrieval

- **h_pr01** "Files on our file server are being encrypted right now. What should we do first?"
  C: `attack:T1486, attack:T1027.013 ×3`. E: `counteractive:playbook-ransomware, attack:T1486, attack:T1027.013, attack:T1027.015`.
- **h_pr03** "An IAM access key is creating EC2 instances we never launched": C had the gold aws:IRP-CredCompromise
  at document rank 4 but not in the 4 chunks (2 chunks of InsiderThreat); E puts it 2nd.
- **sy10** "The security event log on a domain controller was wiped": C filled the context with 2 chunks of a log
  checklist and 2 of T1207, no gold. E keeps one of each and reaches T1685.005 (gold) at position 4.
- **pr07** CEO fraud: C put attack:T1657 first; E puts the BEC playbook first.
- **ALR-0013** (cloud admin console login, T1078.004): C context had 2 chunks of the same AWS playbook and no
  T1078.004; E has `attack:T1078.004` in the context, so the model is allowed to choose it.

## 3. Examples where it still fails, or got worse

- **ALR-0007** (macro attachment, T1566.001), **regression**: C reached T1566.001 only through the austinsonger
  T1566 phishing *playbook* (its metadata lists T1566.001). In E the ATT&CK evidence is T1534/T1667/T1556.001, so the
  title link to "T1566" does not fire, and the cosine rule picks the BEC playbook. Recall lost for this template.
- **Holdout alerts, unrelated playbooks 6/10** in E (4/10 in C): Kerberoasting -> aws:IRP-STSTokenAbuse,
  MFA fatigue -> aws:IRP-DoS, DNS tunnelling -> certsg:IRM-4-DDOS, mimikatz on a DC -> Unix/Linux intrusion.
  The cosine floor (0.66) was calibrated on development alerts of 18 templates and does not transfer to new
  behaviours. Not re-tuned on the holdout. Better playbook-technique metadata is the real fix (Phase 3).
- **Top-ranked technique** on the 36 evaluation alerts: 0.58 (C) -> 0.53 (E): 2 alerts, both parent/sub-technique
  swaps with the label still in context (ALR-0041 T1053 before T1053.005, ALR-0012 T1567.003 before T1567.002).
- **T1046, T1105, T1486 templates**: no configuration retrieves the label document (see class "wrong documents").
- **h_sy07** (antivirus turned off), **h_pr05** (website flooded), **pr12** (supplier VPN compromise), **sy18/sy19**:
  still missed by every configuration.

## 4. Negative or neutral findings

- Weighted RRF (BM25 or dense weight 0.7), candidate pool 30/40/60 and an ATT&CK boost for technique questions
  changed development results by at most one question: kept neutral (1.0 / 1.0, pool 40, boost 0).
- Deterministic reranking (title overlap, technique-ID agreement) changed nothing measurable on development
  data at three weight settings: **disabled** (configuration F is reported for completeness).
- Dense-only (B) is as good as hybrid on the questions once the pipeline's exact technique-ID pinning is applied
  (doc Hit@4 0.94 vs 0.92), but weaker on alerts (technique recall 0.72 vs 0.75). Hybrid stays.
- Extended alert fields (event.category, file.path, dns.question.name, ...) raised technique recall on development
  alerts (0.72 -> 0.77) but lowered the top-ranked technique (0.64 -> 0.56); kept as designed before tuning.
