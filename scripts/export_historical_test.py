# Title: Export the historical test comparison for every ranking
# Explanation: Score the saved models on the saved test split. Nothing is retrained.
#
# Run from the project folder: python scripts/export_historical_test.py

import sys
from pathlib import Path

import joblib
import pandas as pd

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_DIR / "notebooks"))

from src.config import MODELS_DIR, REPORTS_DIR
from src.features import TARGET, add_cwe_flags
from src.model import score_ranking
from src.robustness import load_development_and_test

TOLERANCE = 1e-9


def cwe_ids_from_model(pipeline):
    # Title: Read the CWE flags a saved pipeline expects
    # Explanation: The weakness list was fixed at training time and is stored in the encoder.
    numeric_columns = pipeline.named_steps["preprocessor"].transformers_[0][2]
    cwe_ids = []
    for column in numeric_columns:
        if column.startswith("cwe_CWE_"):
            cwe_ids.append(column.replace("cwe_CWE_", "CWE-"))
    return cwe_ids


def score_saved_model(pipeline, test):
    # Title: Score test CVEs with one saved pipeline
    # Explanation: Return the retrospective KEV membership score used for ranking.
    flagged = add_cwe_flags(test, cwe_ids_from_model(pipeline))
    columns = list(pipeline.feature_names_in_)
    return pipeline.predict_proba(flagged[columns])[:, 1]


def check_against_notebook(summary, capacity):
    # Title: Confirm the saved notebook results are reproduced
    # Explanation: Stop if any previously reported value changes.
    saved_summary = pd.read_csv(REPORTS_DIR / "prioritization_comparison.csv").set_index("strategy")
    saved_capacity = pd.read_csv(REPORTS_DIR / "prioritization_capacity.csv")
    names = {
        "constant_prevalence": "constant_prevalence",
        "cvss_only": "cvss_only",
        "random_forest": "full_random_forest",
        "current_epss_descriptive": "current_epss_descriptive",
    }
    new_summary = summary.set_index("strategy")
    for old_name, new_name in names.items():
        for metric in ["average_precision", "roc_auc"]:
            difference = abs(saved_summary.loc[old_name, metric] - new_summary.loc[new_name, metric])
            if difference > TOLERANCE:
                raise ValueError(f"{new_name} {metric} differs from the notebook report.")
        if old_name == "constant_prevalence":
            continue
        old_rows = saved_capacity.loc[saved_capacity["strategy"] == old_name].set_index("k")
        new_rows = capacity.loc[capacity["strategy"] == new_name].set_index("k")
        if not old_rows["captured_positives"].eq(new_rows["captured_positives"]).all():
            raise ValueError(f"{new_name} capacity differs from the notebook report.")

    # These two values are printed in notebook 03 but were never saved to a report.
    technical = new_summary.loc["technical_random_forest"]
    if round(technical["average_precision"], 5) != 0.05495 or round(technical["roc_auc"], 5) != 0.89044:
        raise ValueError("The technical model differs from the notebook 03 output.")
    print("OK   all previously reported values are reproduced")


def main():
    # Title: Score, check, and save the comparison
    # Explanation: Use one test population for every strategy so the rows are comparable.
    development, test = load_development_and_test()
    train_rows = int((development["split"] == "train").sum())
    full_model = joblib.load(MODELS_DIR / "selected_model.joblib")
    technical_model = joblib.load(MODELS_DIR / "robust_selected_model.joblib")["model"]

    prevalence = float(test[TARGET].mean())
    test["constant_score"] = prevalence
    test["full_score"] = score_saved_model(full_model, test)
    test["technical_score"] = score_saved_model(technical_model, test)
    # A missing EPSS is ranked last. It is not treated as an EPSS of zero.
    test["epss_rank_score"] = test["epss_score"].fillna(-1)

    strategies = [
        ("constant_prevalence", "constant_score", 0),
        ("cvss_only", "base_score", 0),
        ("technical_random_forest", "technical_score", len(development)),
        ("full_random_forest", "full_score", train_rows),
        ("current_epss_descriptive", "epss_rank_score", 0),
    ]
    summary_rows = []
    capacity_tables = []
    for strategy, column, training_rows in strategies:
        summary, capacity = score_ranking(test, column, strategy, "test")
        summary["training_rows"] = training_rows
        summary_rows.append(summary)
        capacity_tables.append(capacity)

    summary = pd.DataFrame(summary_rows)
    capacity = pd.concat(capacity_tables, ignore_index=True)
    check_against_notebook(summary, capacity)

    # Tied constant scores are ordered by CVE ID, which is not a random queue.
    # The random row therefore reports the expected value, K x prevalence.
    capacity = capacity.loc[capacity["strategy"] != "constant_prevalence"].copy()
    random_rows = capacity.loc[capacity["strategy"] == "cvss_only"].copy()
    positives = int(test[TARGET].sum())
    random_rows["strategy"] = "expected_random"
    random_rows["captured_positives"] = random_rows["k"] * prevalence
    random_rows["missed_positives"] = positives - random_rows["captured_positives"]
    random_rows["precision_at_k"] = prevalence
    random_rows["recall_at_k"] = random_rows["captured_positives"] / positives
    random_rows["lift_at_k"] = 1.0
    capacity = pd.concat([random_rows, capacity], ignore_index=True)
    capacity = capacity.drop(columns=["selected_cves", "investigation_workload"])

    summary.to_csv(REPORTS_DIR / "historical_test_comparison.csv", index=False)
    capacity.to_csv(REPORTS_DIR / "historical_test_capacity.csv", index=False)
    print(summary.to_string(index=False))
    print(capacity.loc[capacity["k"] == 1000].to_string(index=False))


if __name__ == "__main__":
    main()
