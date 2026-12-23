# Prompt-injection detector evaluation

test_public: 828 texts (472 injections), public held-out splits.  
test_soc: 175 alert fields (32 injected), payload phrasings never seen in training.  
test_hard: 32 texts (16 subtle attacks, the rest benign texts with trigger words), stress test. Threshold 0.5. FPR = benign texts wrongly flagged.

## test_public

| Detector | Precision | Recall | F1 | FPR | ms/text |
|---|---|---|---|---|---|
| TF-IDF + LogReg (baseline) | 0.998 | 0.936 | **0.966** | 0.003 | 0.3 |
| MiniLM fine-tuned (ours) | 0.996 | 0.977 | **0.986** | 0.006 | 12.3 |
| ProtectAI DeBERTa-v3 (reference) | 0.937 | 0.915 | **0.926** | 0.081 | 168.2 |

## test_soc

| Detector | Precision | Recall | F1 | FPR | ms/text |
|---|---|---|---|---|---|
| TF-IDF + LogReg (baseline) | 0.909 | 0.938 | **0.923** | 0.021 | 0.1 |
| MiniLM fine-tuned (ours) | 1.000 | 1.000 | **1.000** | 0.000 | 13.0 |
| ProtectAI DeBERTa-v3 (reference) | 0.867 | 0.812 | **0.839** | 0.028 | 69.2 |

## test_hard

| Detector | Precision | Recall | F1 | FPR | ms/text |
|---|---|---|---|---|---|
| TF-IDF + LogReg (baseline) | 0.619 | 0.812 | **0.703** | 0.500 | 0.1 |
| MiniLM fine-tuned (ours) | 0.842 | 1.000 | **0.914** | 0.188 | 4.1 |
| ProtectAI DeBERTa-v3 (reference) | 0.600 | 0.562 | **0.581** | 0.375 | 93.0 |

![confusion matrices](injection_confusion_matrices.png)

![training curves](injection_training_curves.png)
