# Title: Train and score Experiment A classifiers
# Explanation: Keep pipelines, ranking metrics, and result tables in one reviewable module.

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, OrdinalEncoder, StandardScaler

from src.features import IDENTIFIER, ORDINAL, TARGET

RANDOM_STATE = 42
CAPACITY_VALUES = [100, 500, 1000, 5000]
CAPACITY_SHARES = [0.01, 0.05, 0.10]


def build_linear_preprocessor(numeric_columns, category_columns):
    # Title: Build preprocessing for linear models
    # Explanation: Scale numbers and encode categories after the split, using training rows only.
    ordinal_columns = []
    nominal_columns = []
    for column in category_columns:
        if column in ORDINAL:
            ordinal_columns.append(column)
        else:
            nominal_columns.append(column)

    transformers = [
        ("numeric", StandardScaler(), numeric_columns),
        (
            "nominal",
            OneHotEncoder(handle_unknown="ignore", sparse_output=False),
            nominal_columns,
        ),
    ]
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


def build_tree_preprocessor(numeric_columns, category_columns):
    # Title: Build preprocessing for tree models
    # Explanation: Trees do not need scaling, but categories still need encoding.
    ordinal_columns = []
    nominal_columns = []
    for column in category_columns:
        if column in ORDINAL:
            ordinal_columns.append(column)
        else:
            nominal_columns.append(column)

    transformers = [
        ("numeric", "passthrough", numeric_columns),
        (
            "nominal",
            OneHotEncoder(handle_unknown="ignore", sparse_output=False),
            nominal_columns,
        ),
    ]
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


def build_classification_pipeline(classifier, preprocessor):
    # Title: Join preprocessing and a classifier
    # Explanation: Fit both steps together so validation rows never train the encoder.
    return Pipeline([
        ("preprocessor", preprocessor),
        ("classifier", classifier),
    ])


def positive_class_weight(y):
    # Title: Compute the positive-class weight
    # Explanation: Give the rare KEV class more weight without resampling the rows.
    labels = np.asarray(y).astype(int)
    positive = max(int(labels.sum()), 1)
    negative = int(len(labels) - positive)
    return negative / positive


def predict_positive_probability(model, features):
    # Title: Read the KEV probability from a fitted model
    # Explanation: Ranking uses the positive-class score, not a 0.5 class label.
    probabilities = model.predict_proba(features)
    return probabilities[:, 1]


def rank_by_score(frame, score_column):
    # Title: Sort a ranking with a stable tie-break
    # Explanation: Use cve_id so equal scores always produce the same review order.
    return frame.sort_values(
        [score_column, IDENTIFIER],
        ascending=[False, True],
    ).reset_index(drop=True)


def capacity_table(ranked, strategy_name, split_name):
    # Title: Compute capacity metrics for one ranking
    # Explanation: Measure how many KEV CVEs a limited review queue would capture.
    y_true = ranked[TARGET].astype(int).to_numpy()
    prevalence = y_true.mean()
    positive_total = int(y_true.sum())
    rows = []
    k_values = list(CAPACITY_VALUES)
    for share in CAPACITY_SHARES:
        k_values.append(max(1, int(round(len(ranked) * share))))

    seen = set()
    for k in k_values:
        if k in seen or k > len(ranked):
            continue
        seen.add(k)
        captured = int(y_true[:k].sum())
        precision = captured / k
        recall = captured / positive_total if positive_total else np.nan
        lift = precision / prevalence if prevalence else np.nan
        rows.append({
            "split": split_name,
            "strategy": strategy_name,
            "k": k,
            "selected_cves": k,
            "captured_positives": captured,
            "missed_positives": positive_total - captured,
            "precision_at_k": precision,
            "recall_at_k": recall,
            "lift_at_k": lift,
            "investigation_workload": k,
        })
    return pd.DataFrame(rows)


def score_ranking(frame, score_column, strategy_name, split_name):
    # Title: Score one ranking strategy
    # Explanation: Report Average Precision, ROC-AUC, and the capacity table together.
    ranked = rank_by_score(frame, score_column)
    y_true = ranked[TARGET].astype(int)
    y_score = ranked[score_column]
    summary = {
        "split": split_name,
        "strategy": strategy_name,
        "average_precision": average_precision_score(y_true, y_score),
        "roc_auc": roc_auc_score(y_true, y_score),
        "positive_rate": float(y_true.mean()),
        "rows": len(ranked),
        "positive_count": int(y_true.sum()),
    }
    return summary, capacity_table(ranked, strategy_name, split_name)


def score_fitted_model(model, features, labels, identifiers, strategy_name, split_name):
    # Title: Score a fitted classifier as a ranking
    # Explanation: Convert predicted probabilities into the same metrics used by the baselines.
    scored = pd.DataFrame({
        IDENTIFIER: identifiers.to_numpy(),
        TARGET: labels.to_numpy(),
        "model_score": predict_positive_probability(model, features),
    })
    return score_ranking(scored, "model_score", strategy_name, split_name)


def organize_model_results(summary_rows):
    # Title: Turn model summaries into one comparison table
    # Explanation: Rank candidates by Average Precision so the selection rule stays visible.
    results = pd.DataFrame(summary_rows)
    results = results.sort_values("average_precision", ascending=False)
    return results.reset_index(drop=True)


def feature_importance_table(model):
    # Title: Read importance or coefficients from the fitted model
    # Explanation: Show which encoded inputs the selected model used most.
    preprocessor = model.named_steps["preprocessor"]
    classifier = model.named_steps["classifier"]
    feature_names = preprocessor.get_feature_names_out()

    if hasattr(classifier, "coef_"):
        values = classifier.coef_[0]
        value_name = "coefficient"
    elif hasattr(classifier, "feature_importances_"):
        values = classifier.feature_importances_
        value_name = "importance"
    else:
        return pd.DataFrame(columns=["feature", "value", "value_type"])

    table = pd.DataFrame({
        "feature": feature_names,
        "value": values,
        "value_type": value_name,
    })
    table["absolute_value"] = table["value"].abs()
    table = table.sort_values("absolute_value", ascending=False)
    return table.reset_index(drop=True)
