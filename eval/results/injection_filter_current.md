# Current injection filter (2026-12-22)

MiniLM retrained with analyst text and long documents, best epoch 2 of 3, threshold 0.5 (checked on the validation set).
False alarms / missed attacks, both filters reading 128-token windows:

| Test set (normal / attacks) | Previous filter | Current filter |
|---|---|---|
| Public (356 / 472) | 1 / 14 | 2 / 18 |
| SOC synthetic (143 / 32) | 0 / 0 | 0 / 0 |
| Tricky cases (16 / 16) | 5 / 0 | 4 / 2 |
| French (24 / 22) | 5 / 3 | 1 / 3 |
| Long documents (100 / 100) | 100 / 0 | 6 / 9 |

The current filter misses a few more attacks. The previous one was not usable: it blocked every long text and "hello".
The French test set is small and was written by the same author as the French training examples, so its result is optimistic.
