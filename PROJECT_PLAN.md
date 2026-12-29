# Project plan

## Phase 1. Business understanding, data understanding, KPIs, and EDA

Objective: help a security analyst understand the public vulnerability landscape and compare prioritization signals.

Status: COMPLETED

Tasks:

1. Business understanding and glossary. COMPLETED
2. Dataset inspection and data quality assessment. COMPLETED
3. KPI framework. COMPLETED
4. Confirm analytical approach and KEV repair. COMPLETED
5. Exploratory data analysis notebook. COMPLETED
6. Phase 1 findings and next-phase recommendations. COMPLETED

## Phase 2. Experiment A classification

Objective: study whether public vulnerability characteristics can rank CVEs that appear in the official CISA KEV catalog.

Status: COMPLETED

Tasks:

1. Approve Experiment A methodology. COMPLETED
2. Write modeling methodology and feature dictionary. COMPLETED
3. Build features, leakage checks, stratified split, and ranking baselines. COMPLETED
4. Review validation baselines. COMPLETED
5. Train and compare original-distribution and class-weighted models. COMPLETED
6. Final test comparison, explainability, and selected model artifact. COMPLETED

## Phase 3. Experiment A robustness

Objective: test whether the Phase 2 ranking depends on technical vulnerability characteristics or mainly on historical exposure time.

Status: COMPLETED

Tasks:

1. Audit the saved Phase 2 experiment. COMPLETED
2. Measure temporal confounding on development rows. COMPLETED
3. Run feature ablation with identical development folds. COMPLETED
4. Compare publication cohorts, importance, and ranking errors. COMPLETED
5. Tune, calibrate, and compare investigation queues. COMPLETED
6. Retain a technical model and document limitations. COMPLETED

## Later phases, not started

- Decision support views. First HTML dashboard built, review pending
- Risk management screening notebook executed, review pending
- AI security analyst grounded in validated tools
- Experiment B future KEV prediction, after point-in-time inputs exist
