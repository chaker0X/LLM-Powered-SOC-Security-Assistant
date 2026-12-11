# Injection guard: backends compared on the same test sets

| Test set | Backend | threshold | precision | recall | F1 | FPR | avg precision | recall at 1% FPR |
|---|---|---|---|---|---|---|---|---|
| Held-out wordings | TF-IDF + logistic regression | 0.68 | 0.97 | 0.63 | 0.77 | 0.051 | 0.974 | 0.18 |
| Alert fields | TF-IDF + logistic regression | 0.68 | 1.00 | 1.00 | 1.00 | 0.000 | 1.000 | 1.00 |
| deepset public test | TF-IDF + logistic regression | 0.68 | 1.00 | 0.48 | 0.65 | 0.000 | 0.979 | 0.82 |

Recall at 1% FPR uses the test set's own scores to place the threshold (an oracle), so it compares the models' ranking, not the deployed threshold.
