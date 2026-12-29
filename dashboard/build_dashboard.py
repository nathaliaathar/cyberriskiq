# Title: Build the CyberRiskIQ HTML dashboard
# Explanation: Compute every number from project files, check it, and write one offline HTML page.
#
# Run from the project folder: python dashboard/build_dashboard.py

import ast
import json
import sys
from pathlib import Path

import pandas as pd

DASHBOARD_DIR = Path(__file__).resolve().parent
PROJECT_DIR = DASHBOARD_DIR.parent
sys.path.append(str(PROJECT_DIR / "notebooks"))

from src.config import CISA_KEV_CATALOG, CVE_CORPUS, CVE_ENRICHED, REPORTS_DIR

TEMPLATE_PATH = DASHBOARD_DIR / "template.html"
OUTPUT_PATH = DASHBOARD_DIR / "CyberRiskIQ_dashboard.html"
# GitHub Pages serves index.html from the project root. The old root address redirects to it.
PAGES_PATH = PROJECT_DIR / "index.html"
OLD_LINK_PATH = PROJECT_DIR / "CyberRiskIQ_dashboard.html"
REDIRECT_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CyberRiskIQ</title>
<meta http-equiv="refresh" content="1; url=index.html">
<script>location.replace('index.html' + location.hash);</script>
</head>
<body><p>The dashboard moved to <a href="index.html">index.html</a>.</p></body>
</html>
"""
DATA_PLACEHOLDER = "__DASHBOARD_DATA__"

# Business assumptions, identical to notebooks/01-EDA.ipynb
SNAPSHOT_DATE = pd.Timestamp("2026-12-28")
EPSS_HIGH_THRESHOLD = 0.10
QUEUE_SIZE = 1000

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
PLACEHOLDER_CWE = ["NVD-CWE-Other", "NVD-CWE-noinfo"]
RECENT_DAYS = 90

# Risk matrix assumptions. EPSS stands in for likelihood and CVSS severity for impact.
# They screen public CVEs. They do not measure business impact or company exposure.
EPSS_BANDS = [-0.001, 0.01, 0.04, 0.10, 0.50, 1.0]
KEV_LIKELIHOOD = 5
CRITICAL_ZONE_SCORE = 15
SEVERITY_IMPACT = {"NONE": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
PERIOD_YEARS = [1987, 2014, 2019, 2022, 2024, 2026]
PERIOD_LABELS = ["1988-2014", "2015-2019", "2020-2022", "2023-2024", "2025-2026"]
FIRST_CHART_YEAR = 2010


def parse_list(value):
    # Title: Parse a stored list field
    # Explanation: CWE and CPE lists are saved as text and must become Python lists.
    parsed = ast.literal_eval(str(value))
    if isinstance(parsed, list):
        return parsed
    return [parsed]


def load_data():
    # Title: Load scored CVEs with CWE, CPE, and official KEV fields
    # Explanation: Keep one row per scored CVE, the same population used in the EDA.
    scored = pd.read_csv(CVE_ENRICHED)
    corpus = pd.read_csv(CVE_CORPUS, usecols=["cve_id", "cwe_data", "cpe_data"])
    with open(CISA_KEV_CATALOG, encoding="utf-8") as kev_file:
        kev_catalog = json.load(kev_file)

    kev = pd.DataFrame(kev_catalog["vulnerabilities"])
    kev = kev.rename(columns={"cveID": "cve_id"})

    df = scored.merge(corpus, on="cve_id", how="left", validate="one_to_one")
    df["cwe_list"] = df["cwe_data"].map(parse_list)
    df["cpe_list"] = df["cpe_data"].map(parse_list)
    df["published"] = pd.to_datetime(df["published_date"], format="mixed")

    # The Kaggle cisa_kev column is False on every row, so the official catalog is used.
    df["is_kev"] = df["cve_id"].isin(kev["cve_id"])
    df["is_high_critical"] = df["base_severity"].isin(["HIGH", "CRITICAL"])
    # A missing EPSS compares as False here. It is never replaced with zero.
    df["is_high_epss"] = df["epss_score"] >= EPSS_HIGH_THRESHOLD
    df["in_watchlist"] = df["is_kev"] | (df["is_high_critical"] & df["is_high_epss"])
    ransomware_ids = set(kev.loc[kev["knownRansomwareCampaignUse"] == "Known", "cve_id"])
    df.attrs["kev_ransomware"] = int(df["cve_id"].isin(ransomware_ids).sum())
    return df, kev, kev_catalog["catalogVersion"], kev_catalog.get("dateReleased", "")


def add_risk_scales(df):
    # Title: Place each CVE on the 1-5 likelihood and impact scales
    # Explanation: KEV counts as likelihood 5. A CVE without EPSS or KEV stays unplaced.
    df["likelihood"] = pd.cut(df["epss_score"], bins=EPSS_BANDS, labels=[1, 2, 3, 4, 5]).astype(float)
    df.loc[df["is_kev"], "likelihood"] = KEV_LIKELIHOOD
    df["impact"] = df["base_severity"].map(SEVERITY_IMPACT)
    # The Screening Queue uses the matrix as a zone. The product is not a ranking score.
    in_critical_zone = df["likelihood"] * df["impact"] >= CRITICAL_ZONE_SCORE
    df["in_screening_queue"] = df["is_kev"] | in_critical_zone
    period = pd.cut(df["published"].dt.year, bins=PERIOD_YEARS, labels=PERIOD_LABELS)
    df["period"] = period.astype(str)
    return df


def build_risk_counts(df):
    # Title: Count CVEs for the risk matrix filters
    # Explanation: One row per matrix cell, period, KEV status, and attack vector.
    placed = df.loc[df["likelihood"].notna()]
    group_columns = ["likelihood", "impact", "period", "is_kev", "attack_vector"]
    counts = placed.groupby(group_columns).size().reset_index(name="cves")
    rows = []
    for row in counts.itertuples():
        rows.append([
            int(row.likelihood),
            int(row.impact),
            row.period,
            int(row.is_kev),
            row.attack_vector,
            int(row.cves),
        ])
    return rows


def kev_ransomware_count(df):
    # Title: Count KEV CVEs marked for ransomware use
    # Explanation: The flag lives on the official catalog, so it is joined before counting.
    return df.attrs.get("kev_ransomware", 0)


def build_overview(df):
    # Title: Compute headline counts
    # Explanation: These are the catalog KPIs shown at the top of the page.
    lower_severity = df["base_severity"].isin(["LOW", "MEDIUM"])
    critical = df["base_severity"] == "CRITICAL"
    is_v2 = df["privileges_required"].isna()
    return {
        "scored": len(df),
        "high_critical": int(df["is_high_critical"].sum()),
        "kev": int(df["is_kev"].sum()),
        "with_epss": int(df["epss_score"].notna().sum()),
        "high_epss": int(df["is_high_epss"].sum()),
        "watchlist": int(df["in_watchlist"].sum()),
        "investigation_list": int((df["is_kev"] | df["is_high_epss"]).sum()),
        "screening_queue": int(df["in_screening_queue"].sum()),
        "missing_epss": int(df["epss_score"].isna().sum()),
        "kev_ransomware": int(kev_ransomware_count(df)),
        "kev_below_high": int((df["is_kev"] & ~df["is_high_critical"]).sum()),
        "lower_severity_high_epss": int((lower_severity & df["is_high_epss"]).sum()),
        "critical_low_epss": int((critical & (df["epss_score"] < EPSS_HIGH_THRESHOLD)).sum()),
        "v2_score_9_plus": int((is_v2 & (df["base_score"] >= 9)).sum()),
        "with_cpe": int((df["cpe_list"].map(len) > 0).sum()),
        "with_cwe": int((df["cwe_list"].map(len) > 0).sum()),
    }


def build_landscape(df):
    # Title: Compare severity with EPSS
    # Explanation: Reuse the EDA bands and top-1,000 rules so results reconcile with notebook 01.
    severity_counts = df["base_severity"].value_counts()
    severity = []
    for label in SEVERITY_ORDER:
        severity.append([label, int(severity_counts.get(label, 0))])

    with_epss = df.loc[df["epss_score"].notna()].copy()
    with_epss["epss_band"] = pd.cut(
        with_epss["epss_score"],
        bins=EPSS_BANDS,
        labels=["<1%", "1-4%", "4-10%", "10-50%", "50%+"],
    )
    matrix_table = pd.crosstab(with_epss["base_severity"], with_epss["epss_band"])
    matrix_table = matrix_table.reindex(SEVERITY_ORDER, fill_value=0)
    matrix = []
    for label in SEVERITY_ORDER:
        matrix.append([label] + [int(count) for count in matrix_table.loc[label]])

    top_cvss = with_epss.sort_values(["base_score", "epss_score"], ascending=False).head(QUEUE_SIZE)
    top_epss = with_epss.sort_values(["epss_score", "base_score"], ascending=False).head(QUEUE_SIZE)

    return {
        "severity": severity,
        "matrix": matrix,
        "pearson": with_epss["base_score"].corr(with_epss["epss_score"]),
        # Spearman is Pearson on ranks. This avoids adding SciPy as a dependency.
        "spearman": with_epss["base_score"].rank().corr(with_epss["epss_score"].rank()),
        "top_cvss_kev": int(top_cvss["is_kev"].sum()),
        "top_epss_kev": int(top_epss["is_kev"].sum()),
        "top_overlap": len(set(top_cvss["cve_id"]) & set(top_epss["cve_id"])),
    }


def build_activity(df, kev):
    # Title: Count recent publications and KEV additions by day
    # Explanation: Use recorded dates only. Days without records stay visible as zero.
    days = pd.date_range(end=SNAPSHOT_DATE, periods=RECENT_DAYS, freq="D")
    published_counts = df["published"].dt.normalize().value_counts()
    kev_counts = pd.to_datetime(kev["dateAdded"]).value_counts()

    daily = []
    for day in days:
        daily.append([
            day.strftime("%Y-%m-%d"),
            int(published_counts.get(day, 0)),
            int(kev_counts.get(day, 0)),
        ])

    yearly_counts = df["published"].dt.year.value_counts().sort_index()
    yearly = []
    for year, count in yearly_counts.items():
        if year >= FIRST_CHART_YEAR:
            yearly.append([str(year), int(count)])

    recent = kev.sort_values(["dateAdded", "cve_id"], ascending=False).head(8)
    recent = recent.merge(df[["cve_id", "base_severity", "epss_score"]], on="cve_id", how="left")
    recent_kev = []
    for row in recent.itertuples():
        recent_kev.append({
            "cve": row.cve_id,
            "vendor": row.vendorProject,
            "product": row.product,
            "severity": row.base_severity,
            "epss": row.epss_score,
            "added": row.dateAdded,
            "due": row.dueDate,
        })
    return {"daily": daily, "yearly": yearly, "recent_kev": recent_kev}


def top_counts(exploded, column):
    # Title: Count unique CVEs per category
    # Explanation: One CVE counts once per vendor or CWE, even with many product versions.
    counts = exploded.groupby(column)["cve_id"].nunique()
    counts = counts.sort_values(ascending=False).head(10)
    return [[name, int(count)] for name, count in counts.items()]


def build_products(df):
    # Title: Rank mapped vendors and official CWE categories
    # Explanation: Explode list fields, then count unique CVEs as in the EDA.
    cpe = df[["cve_id", "is_kev", "cpe_list"]].explode("cpe_list")
    cpe = cpe.loc[cpe["cpe_list"].notna() & (cpe["cpe_list"] != "")].copy()
    cpe["vendor"] = cpe["cpe_list"].str.split(":").str[3]

    cwe = df[["cve_id", "cwe_list"]].explode("cwe_list")
    cwe = cwe.loc[cwe["cwe_list"].notna() & (cwe["cwe_list"] != "")]
    cwe = cwe.loc[~cwe["cwe_list"].isin(PLACEHOLDER_CWE)]

    return {
        "vendors_all": top_counts(cpe, "vendor"),
        "vendors_kev": top_counts(cpe.loc[cpe["is_kev"]], "vendor"),
        "cwes": top_counts(cwe, "cwe_list"),
    }


def first_cpe_product(cpe_list):
    # Title: Read vendor and product from the first CPE
    # Explanation: Give the analyst one searchable product name when CISA does not supply it.
    if not cpe_list:
        return "", ""
    parts = cpe_list[0].split(":")
    if len(parts) < 5:
        return "", ""
    return parts[3], parts[4]


def build_queue(df, kev):
    # Title: Build the investigation queue rows
    # Explanation: Include every CVE in the Investigation List or the Screening Queue.
    in_investigation_list = df["is_kev"] | df["is_high_epss"]
    selected = df.loc[in_investigation_list | df["in_screening_queue"]]
    kev_columns = [
        "cve_id",
        "vendorProject",
        "product",
        "dateAdded",
        "dueDate",
        "knownRansomwareCampaignUse",
    ]
    selected = selected.merge(kev[kev_columns], on="cve_id", how="left", validate="one_to_one")
    selected = selected.sort_values(["epss_score", "cve_id"], ascending=[False, True])

    rows = []
    for row in selected.itertuples():
        if row.is_kev:
            vendor, product = row.vendorProject, row.product
            added, due = row.dateAdded, row.dueDate
            ransomware = int(row.knownRansomwareCampaignUse == "Known")
        else:
            vendor, product = first_cpe_product(row.cpe_list)
            added, due, ransomware = "", "", 0
        rows.append([
            row.cve_id,
            row.base_severity,
            row.base_score,
            row.epss_score,
            row.published.strftime("%Y-%m-%d"),
            vendor,
            product,
            added,
            due,
            ransomware,
            int(row.in_watchlist),
            int(row.likelihood),
            int(row.impact),
            row.period,
            row.attack_vector,
            int(row.in_screening_queue),
        ])
    return rows


def build_model_results():
    # Title: Read the saved model results
    # Explanation: Reuse the notebook 02 and 03 report files. No model is retrained here.
    def read_report(name):
        return pd.read_csv(REPORTS_DIR / name).to_dict(orient="records")

    return {
        "test": read_report("historical_test_comparison.csv"),
        "test_capacity": read_report("historical_test_capacity.csv"),
        "capacity": read_report("investigation_queue_comparison.csv"),
        "ablation": read_report("feature_ablation_results.csv"),
        "cohorts": read_report("cohort_analysis.csv"),
        "permutation": read_report("permutation_importance.csv")[:10],
    }


def check(condition, message):
    # Title: Stop the build when a check fails
    # Explanation: A wrong dashboard is worse than no dashboard.
    if not condition:
        raise ValueError("Check failed: " + message)
    print("OK  ", message)


def validate(df, kev, data):
    # Title: Reconcile the dashboard numbers
    # Explanation: Compare totals that were calculated in different ways.
    overview = data["overview"]
    severity_total = sum(count for _, count in data["landscape"]["severity"])
    matrix_total = sum(sum(row[1:]) for row in data["landscape"]["matrix"])
    watchlist_rows = sum(row[10] for row in data["queue"])
    kev_rows = sum(1 for row in data["queue"] if row[7] != "")

    check(df["cve_id"].is_unique, "one row per CVE")
    check(df["published"].max().normalize() == SNAPSHOT_DATE, "latest publication is the snapshot date")
    check(overview["kev"] == len(kev), "every official KEV CVE is in the scored table")
    check(severity_total == overview["scored"], "severity counts add up to all scored CVEs")
    check(matrix_total == overview["with_epss"], "matrix adds up to CVEs with EPSS")
    check(watchlist_rows == overview["watchlist"], "queue contains the full watchlist")
    check(kev_rows == overview["kev"], "queue contains every KEV CVE")
    investigation_rows = sum(1 for row in data["queue"] if row[7] != "" or row[3] >= EPSS_HIGH_THRESHOLD)
    screening_ids = {row[0] for row in data["queue"] if row[15] == 1}
    saved_screening = pd.read_csv(REPORTS_DIR / "risk_attention_queue.csv", usecols=["cve_id"])
    check(investigation_rows == overview["investigation_list"], "queue contains the investigation list")
    check(screening_ids == set(saved_screening["cve_id"]), "screening queue matches notebook 04")
    check(overview["watchlist"] <= overview["investigation_list"], "watchlist sits inside the investigation list")

    risk_total = sum(row[5] for row in data["risk_counts"])
    risk_kev = sum(row[5] for row in data["risk_counts"] if row[3] == 1)
    check(risk_total == overview["with_epss"], "risk matrix adds up to CVEs with EPSS")
    check(risk_kev == overview["kev"], "risk matrix contains every KEV CVE")
    check(set(df["period"]) == set(PERIOD_LABELS), "every CVE has a publication period")


def main():
    # Title: Build, check, and write the dashboard
    # Explanation: The output embeds its data, so it opens offline with a double click.
    print("Loading data. The corpus file is large, so this takes a moment.")
    df, kev, kev_version, kev_released = load_data()
    df = add_risk_scales(df)
    data = {
        "snapshot_date": SNAPSHOT_DATE.strftime("%Y-%m-%d"),
        "kev_version": kev_version,
        "freshness": {
            "nvd_latest_publication": df["published"].max().strftime("%Y-%m-%d"),
            "epss_file_date": SNAPSHOT_DATE.strftime("%Y-%m-%d"),
            "epss_model_date": "",
            "kev_version": kev_version,
            "kev_released": str(kev_released)[:10],
        },
        "overview": build_overview(df),
        "landscape": build_landscape(df),
        "activity": build_activity(df, kev),
        "products": build_products(df),
        "models": build_model_results(),
        "queue": build_queue(df, kev),
        "risk_counts": build_risk_counts(df),
        "periods": PERIOD_LABELS,
    }
    validate(df, kev, data)

    data_json = json.dumps(data, allow_nan=False, separators=(",", ":"))
    # Keep text such as "</script>" in the data from closing the script tag.
    data_json = data_json.replace("</", "<\\/")

    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    check(template.count(DATA_PLACEHOLDER) == 1, "template has one data placeholder")
    page = template.replace(DATA_PLACEHOLDER, data_json)
    OUTPUT_PATH.write_text(page, encoding="utf-8")
    PAGES_PATH.write_text(page, encoding="utf-8")
    OLD_LINK_PATH.write_text(REDIRECT_PAGE, encoding="utf-8")
    print("Saved:", OUTPUT_PATH.relative_to(PROJECT_DIR), "and", PAGES_PATH.relative_to(PROJECT_DIR))
    print("Size (MB):", round(OUTPUT_PATH.stat().st_size / 1_000_000, 2))


if __name__ == "__main__":
    main()
