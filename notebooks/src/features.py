# Title: Prepare Experiment A classification features
# Explanation: Keep loading, joins, and feature rules in one reviewable module.

import ast
import json

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from src.config import CISA_KEV_CATALOG, CVE_CORPUS, CVE_ENRICHED

SNAPSHOT_DATE = pd.Timestamp("2026-12-28")
RANDOM_STATE = 42
TARGET = "cisa_kev_official"
IDENTIFIER = "cve_id"
PLACEHOLDER_CWE = ["NVD-CWE-noinfo", "NVD-CWE-Other"]

NOMINAL = [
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
ORDINAL = {
    "base_severity": ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
}
NUMERIC = [
    "base_score",
    "published_year",
    "vulnerability_age_days",
    "cwe_count",
    "has_cwe_placeholder",
]


def parse_list(value):
    # Title: Parse a stored list field
    # Explanation: Corpus lists are saved as text and must become Python lists.
    parsed = ast.literal_eval(str(value))
    if isinstance(parsed, list):
        return parsed
    return [parsed]


def first_description(value):
    # Title: Take the first description text
    # Explanation: Keep one narrative string for the leakage phrase check.
    parsed = parse_list(value)
    if parsed:
        return parsed[0]
    return ""


def has_placeholder_cwe(labels):
    # Title: Detect an NVD placeholder CWE
    # Explanation: Placeholder labels are not official weakness types and need their own flag.
    if "NVD-CWE-noinfo" in labels:
        return True
    if "NVD-CWE-Other" in labels:
        return True
    return False


def load_analysis_table():
    # Title: Load scored CVEs and attach support fields
    # Explanation: Build one row per scored CVE with CWE labels and the official KEV target.
    df_enriched = pd.read_csv(CVE_ENRICHED)
    df_corpus = pd.read_csv(CVE_CORPUS)

    with open(CISA_KEV_CATALOG, encoding="utf-8") as kev_file:
        kev_catalog = json.load(kev_file)

    df_kev = pd.DataFrame(kev_catalog["vulnerabilities"])
    df_corpus = df_corpus.copy()
    df_corpus["description_text"] = df_corpus["description_data"].map(first_description)
    df_corpus["cwe_list"] = df_corpus["cwe_data"].map(parse_list)
    df_corpus["cwe_count"] = df_corpus["cwe_list"].map(len)

    official_kev_ids = set(df_kev["cveID"])
    df = df_enriched.merge(
        df_corpus[["cve_id", "description_text", "cwe_list", "cwe_count"]],
        on="cve_id",
        how="left",
        indicator=True,
    )
    df[TARGET] = df[IDENTIFIER].isin(official_kev_ids)
    df["published_datetime"] = pd.to_datetime(df["published_date"], format="mixed")
    return df, kev_catalog


def add_structured_features(df):
    # Title: Create version, age, and missing-category fields
    # Explanation: Keep structural CVSS missingness visible instead of filling a guessed value.
    prepared = df.copy()
    prepared["cvss_version_group"] = np.where(
        prepared["privileges_required"].isna(),
        "inferred_v2",
        "v3_or_later",
    )
    prepared["published_year"] = prepared["published_datetime"].dt.year
    published_dates = prepared["published_datetime"].dt.normalize()
    prepared["vulnerability_age_days"] = (
        SNAPSHOT_DATE.normalize() - published_dates
    ).dt.days
    prepared["privileges_required_model"] = prepared["privileges_required"].fillna("MISSING")
    prepared["user_interaction_model"] = prepared["user_interaction"].fillna("MISSING")
    prepared["scope_model"] = prepared["scope"].fillna("MISSING")
    prepared["has_cwe_placeholder"] = prepared["cwe_list"].map(has_placeholder_cwe).astype(int)
    prepared["has_epss"] = prepared["epss_score"].notna()
    return prepared


def leakage_phrase_counts(df):
    # Title: Count description phrases that mention exploitation
    # Explanation: Show why description text stays out of the first structured model.
    description_text = df["description_text"].fillna("").str.lower()
    phrases = [
        "exploited in the wild",
        "actively exploited",
        "known exploited",
    ]
    rows = []
    for phrase in phrases:
        mask = description_text.str.contains(phrase)
        rows.append({
            "phrase": phrase,
            "rows": int(mask.sum()),
            "kev_rows": int((mask & df[TARGET]).sum()),
        })
    return pd.DataFrame(rows)


def split_train_validation_test(df):
    # Title: Create the stratified train, validation, and test split
    # Explanation: Keep the rare KEV rate similar and each CVE in only one split.
    train_df, temp_df = train_test_split(
        df,
        test_size=0.40,
        stratify=df[TARGET],
        random_state=RANDOM_STATE,
    )
    validation_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        stratify=temp_df[TARGET],
        random_state=RANDOM_STATE,
    )
    return train_df.copy(), validation_df.copy(), test_df.copy()


def choose_top_cwe_ids(train_df, top_n=15):
    # Title: Choose common official CWE IDs from training
    # Explanation: Validation and test rows must not decide which weakness flags exist.
    exploded = train_df[[IDENTIFIER, "cwe_list"]].explode("cwe_list")
    official = exploded[
        exploded["cwe_list"].notna()
        & (exploded["cwe_list"] != "")
        & (~exploded["cwe_list"].isin(PLACEHOLDER_CWE))
    ]
    counts = official.groupby("cwe_list")[IDENTIFIER].nunique()
    counts = counts.sort_values(ascending=False)
    return counts.head(top_n).index.tolist()


def add_cwe_flags(frame, cwe_ids):
    # Title: Add one flag per training CWE
    # Explanation: Apply the training weakness list to every split without refitting it.
    flagged = frame.copy()
    for cwe_id in cwe_ids:
        column_name = cwe_column_name(cwe_id)
        present_flags = []
        for labels in flagged["cwe_list"]:
            present_flags.append(int(cwe_id in labels))
        flagged[column_name] = present_flags
    return flagged


def cwe_column_name(cwe_id):
    # Title: Turn a CWE ID into a column name
    # Explanation: Keep flag names stable and easy to read in the model table.
    return "cwe_" + cwe_id.replace("-", "_")


def model_feature_columns(cwe_ids):
    # Title: List the first-model input columns
    # Explanation: Keep identifiers, EPSS, descriptions, and the target out of X.
    cwe_flags = []
    for cwe_id in cwe_ids:
        cwe_flags.append(cwe_column_name(cwe_id))
    numeric_columns = NUMERIC + cwe_flags
    category_columns = NOMINAL + list(ORDINAL.keys())
    return numeric_columns, category_columns
