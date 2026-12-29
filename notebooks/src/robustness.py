# Title: Run Phase 3 robustness experiments
# Explanation: Keep ablation, folds, and scoring rules in one reviewable module.

import time

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, OrdinalEncoder

from src.config import PROCESSED_DATA_DIR
from src.features import (
    IDENTIFIER,
    ORDINAL,
    TARGET,
    add_cwe_flags,
    add_structured_features,
    choose_top_cwe_ids,
    cwe_column_name,
    load_analysis_table,
)
from src.model import RANDOM_STATE, rank_by_score

N_FOLDS = 5
CAPACITY_VALUES = [100, 500, 1000, 5000]
CAPACITY_SHARES = [0.01, 0.05, 0.10]

CVSS_NUMERIC = ["base_score", "exploitability_score", "impact_score"]
CVSS_CATEGORY = [
    "base_severity",
    "attack_vector",
    "attack_complexity",
    "privileges_required_model",
    "user_interaction_model",
    "scope_model",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
    "cvss_version_group",
]
CWE_NUMERIC = ["cwe_count", "has_cwe_placeholder"]
TEMPORAL_NUMERIC = ["vulnerability_age_days", "published_year"]
FULL_NUMERIC = [
    "base_score",
    "published_year",
    "vulnerability_age_days",
    "cwe_count",
    "has_cwe_placeholder",
]
FULL_CATEGORY = [
    "attack_vector",
    "attack_complexity",
    "privileges_required_model",
    "user_interaction_model",
    "scope_model",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
    "cvss_version_group",
    "base_severity",
]


def load_development_and_test():
    # Title: Rebuild the scored table and saved split
    # Explanation: Reuse the Phase 2 split so development and test stay isolated.
    df, _ = load_analysis_table()
    df = add_structured_features(df)
    split_ids = pd.read_csv(PROCESSED_DATA_DIR / "classification_split_ids.csv")
    df = df.merge(split_ids, on=IDENTIFIER, how="left")
    if df["split"].isna().any():
        raise ValueError("Some scored CVEs are missing a saved split label.")
    development = df.loc[df["split"].isin(["train", "validation"])].copy()
    test = df.loc[df["split"] == "test"].copy()
    return development, test


def cwe_flag_columns(cwe_ids):
    # Title: Name the CWE flag columns
    # Explanation: Keep CWE feature names identical across folds and models.
    names = []
    for cwe_id in cwe_ids:
        names.append(cwe_column_name(cwe_id))
    return names


def feature_set_columns(feature_set, cwe_ids):
    # Title: List numeric and category columns for one feature set
    # Explanation: Each ablation model must use a fixed, documented column list.
    cwe_flags = cwe_flag_columns(cwe_ids)
    if feature_set == "A_full":
        return FULL_NUMERIC + cwe_flags, FULL_CATEGORY
    if feature_set == "B_temporal":
        return list(TEMPORAL_NUMERIC), []
    if feature_set == "C_technical":
        return CVSS_NUMERIC + CWE_NUMERIC + cwe_flags, list(CVSS_CATEGORY)
    if feature_set == "D_cvss":
        return list(CVSS_NUMERIC), list(CVSS_CATEGORY)
    if feature_set == "E_cvss_cwe":
        return CVSS_NUMERIC + CWE_NUMERIC + cwe_flags, list(CVSS_CATEGORY)
    raise ValueError("Unknown feature set: " + feature_set)


def needs_cwe_flags(feature_set):
    # Title: Check whether a feature set uses CWE flags
    # Explanation: Only CWE models should choose top weakness IDs from training rows.
    return feature_set in ["A_full", "C_technical", "E_cvss_cwe"]


def build_tree_preprocessor(numeric_columns, category_columns):
    # Title: Encode categories and pass numeric columns through
    # Explanation: Fit this encoder on training rows only, including inside each fold.
    transformers = []
    if numeric_columns:
        transformers.append(("numeric", "passthrough", numeric_columns))
    nominal_columns = []
    ordinal_columns = []
    for column in category_columns:
        if column in ORDINAL:
            ordinal_columns.append(column)
        else:
            nominal_columns.append(column)
    if nominal_columns:
        transformers.append((
            "nominal",
            OneHotEncoder(handle_unknown="ignore", sparse_output=False),
            nominal_columns,
        ))
    if ordinal_columns:
        ordinal_categories = []
        for column in ordinal_columns:
            ordinal_categories.append(ORDINAL[column])
        transformers.append((
            "ordinal",
            OrdinalEncoder(categories=ordinal_categories),
            ordinal_columns,
        ))
    return ColumnTransformer(transformers)


def make_random_forest(params=None):
    # Title: Create the Phase 2 random forest
    # Explanation: Keep the reference settings fixed during the first ablation pass.
    settings = {
        "n_estimators": 100,
        "max_depth": 16,
        "min_samples_leaf": 5,
        "n_jobs": -1,
        "random_state": RANDOM_STATE,
    }
    if params:
        settings.update(params)
    return RandomForestClassifier(**settings)


def prepare_fold_frames(train_df, valid_df, feature_set):
    # Title: Add fold-specific CWE flags and select columns
    # Explanation: Top CWE IDs must come from the fold training rows only.
    train_ready = train_df.copy()
    valid_ready = valid_df.copy()
    cwe_ids = []
    if needs_cwe_flags(feature_set):
        cwe_ids = choose_top_cwe_ids(train_ready, top_n=15)
        train_ready = add_cwe_flags(train_ready, cwe_ids)
        valid_ready = add_cwe_flags(valid_ready, cwe_ids)
    numeric_columns, category_columns = feature_set_columns(feature_set, cwe_ids)
    feature_columns = numeric_columns + category_columns
    return train_ready, valid_ready, feature_columns, numeric_columns, category_columns, cwe_ids


def fit_feature_set(train_df, feature_set, params=None):
    # Title: Fit one random forest on one feature set
    # Explanation: Return the pipeline and the columns needed to score later rows.
    train_ready, _, feature_columns, numeric_columns, category_columns, cwe_ids = prepare_fold_frames(
        train_df,
        train_df,
        feature_set,
    )
    preprocessor = build_tree_preprocessor(numeric_columns, category_columns)
    pipeline = Pipeline([
        ("preprocessor", preprocessor),
        ("classifier", make_random_forest(params)),
    ])
    pipeline.fit(train_ready[feature_columns], train_ready[TARGET].astype(int))
    return pipeline, feature_columns, cwe_ids


def score_feature_set(pipeline, frame, feature_columns, cwe_ids):
    # Title: Score rows with a fitted feature-set pipeline
    # Explanation: Apply the training CWE flags before reading positive-class scores.
    scored = frame.copy()
    if cwe_ids:
        scored = add_cwe_flags(scored, cwe_ids)
    probabilities = pipeline.predict_proba(scored[feature_columns])[:, 1]
    return probabilities


def capacity_metrics(frame, score_column, k):
    # Title: Measure one review queue
    # Explanation: Count captured KEV CVEs after a stable cve_id tie-break.
    ranked = rank_by_score(frame, score_column)
    y_true = ranked[TARGET].astype(int).to_numpy()
    captured = int(y_true[:k].sum())
    positive_total = int(y_true.sum())
    prevalence = float(y_true.mean())
    precision = captured / k
    recall = captured / positive_total if positive_total else np.nan
    lift = precision / prevalence if prevalence else np.nan
    return {
        "k": k,
        "captured_positives": captured,
        "missed_positives": positive_total - captured,
        "precision_at_k": precision,
        "recall_at_k": recall,
        "lift_at_k": lift,
    }


def summarize_scores(frame, score_column):
    # Title: Compute ranking metrics for one score column
    # Explanation: Average Precision stays the primary metric for every comparison.
    y_true = frame[TARGET].astype(int)
    y_score = frame[score_column]
    summary = {
        "average_precision": average_precision_score(y_true, y_score),
        "roc_auc": roc_auc_score(y_true, y_score) if y_true.nunique() == 2 else np.nan,
        "brier_score": brier_score_loss(y_true, y_score),
        "rows": len(frame),
        "positive_count": int(y_true.sum()),
        "positive_rate": float(y_true.mean()),
    }
    return summary


def run_cross_validation(development, feature_sets):
    # Title: Run identical stratified folds for every feature set
    # Explanation: Compare models on the same development rows and keep the test set unused.
    splitter = StratifiedKFold(n_splits=N_FOLDS, shuffle=True, random_state=RANDOM_STATE)
    fold_rows = []
    oof_tables = {}
    for feature_set in feature_sets:
        oof_tables[feature_set] = development[[IDENTIFIER, TARGET, "published_year", "base_score", "exploitability_score", "epss_score", "cvss_version_group"]].copy()
        oof_tables[feature_set]["model_score"] = np.nan

    y = development[TARGET].astype(int)
    for fold_number, (train_index, valid_index) in enumerate(splitter.split(development, y), start=1):
        train_df = development.iloc[train_index].copy()
        valid_df = development.iloc[valid_index].copy()
        for feature_set in feature_sets:
            start = time.perf_counter()
            pipeline, feature_columns, cwe_ids = fit_feature_set(train_df, feature_set)
            scores = score_feature_set(pipeline, valid_df, feature_columns, cwe_ids)
            elapsed = time.perf_counter() - start
            valid_scores = valid_df[[IDENTIFIER, TARGET]].copy()
            valid_scores["model_score"] = scores
            summary = summarize_scores(valid_scores, "model_score")
            queue = capacity_metrics(valid_scores, "model_score", 1000)
            fold_rows.append({
                "feature_set": feature_set,
                "fold": fold_number,
                "average_precision": summary["average_precision"],
                "roc_auc": summary["roc_auc"],
                "precision_at_1000": queue["precision_at_k"],
                "recall_at_1000": queue["recall_at_k"],
                "lift_at_1000": queue["lift_at_k"],
                "training_seconds": elapsed,
                "n_features": len(feature_columns),
                "validation_rows": len(valid_df),
                "validation_positives": int(valid_df[TARGET].sum()),
            })
            oof_tables[feature_set].loc[valid_df.index, "model_score"] = scores
            print(feature_set, "fold", fold_number, "AP", round(summary["average_precision"], 5), "seconds", round(elapsed, 1))
    return pd.DataFrame(fold_rows), oof_tables


def summarize_cv(fold_results):
    # Title: Average fold metrics for each feature set
    # Explanation: Show mean and spread so one lucky fold cannot decide the comparison.
    rows = []
    for feature_set, group in fold_results.groupby("feature_set"):
        rows.append({
            "feature_set": feature_set,
            "n_features": int(group["n_features"].median()),
            "mean_average_precision": group["average_precision"].mean(),
            "std_average_precision": group["average_precision"].std(ddof=1),
            "mean_roc_auc": group["roc_auc"].mean(),
            "mean_precision_at_1000": group["precision_at_1000"].mean(),
            "mean_recall_at_1000": group["recall_at_1000"].mean(),
            "mean_lift_at_1000": group["lift_at_1000"].mean(),
            "mean_training_seconds": group["training_seconds"].mean(),
        })
    summary = pd.DataFrame(rows)
    summary = summary.sort_values("mean_average_precision", ascending=False)
    return summary.reset_index(drop=True)


def publication_cohort(year):
    # Title: Assign a publication cohort
    # Explanation: Group years so each cohort still has enough KEV examples to score.
    if year <= 2014:
        return "1988-2014"
    if year <= 2019:
        return "2015-2019"
    if year <= 2022:
        return "2020-2022"
    if year <= 2024:
        return "2023-2024"
    return "2025-2026"


def cohort_table(frame, score_column, strategy_name):
    # Title: Score one ranking inside each publication cohort
    # Explanation: Check whether performance depends on older or newer CVEs.
    rows = []
    work = frame.copy()
    work["cohort"] = work["published_year"].map(publication_cohort)
    for cohort, group in work.groupby("cohort"):
        summary = summarize_scores(group, score_column)
        k = min(1000, len(group))
        queue = capacity_metrics(group, score_column, k)
        rows.append({
            "cohort": cohort,
            "strategy": strategy_name,
            "cves": summary["rows"],
            "kev_count": summary["positive_count"],
            "kev_rate": summary["positive_rate"],
            "average_precision": summary["average_precision"],
            "roc_auc": summary["roc_auc"],
            "k": k,
            "precision_at_k": queue["precision_at_k"],
            "recall_at_k": queue["recall_at_k"],
            "lift_at_k": queue["lift_at_k"],
        })
    return pd.DataFrame(rows)
