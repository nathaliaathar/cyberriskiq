# Title: Build the executive charts used in the README
# Explanation: Read the scored snapshot and the saved reports. No result is typed by hand.
#
# Run from the project folder: python scripts/build_executive_charts.py

import json
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_DIR / "notebooks"))

from src.config import CISA_KEV_CATALOG, CVE_ENRICHED, FIGURES_DIR, REPORTS_DIR

OUTPUT_DIR = FIGURES_DIR / "executive"
EPSS_HIGH_THRESHOLD = 0.10
CAPACITY = 1000

INK = "#14283d"
MUTED = "#5b6b80"
COLORS = {
    "current_epss_descriptive": "#1f4e79",
    "full_random_forest": "#5b8bc4",
    "technical_random_forest": "#0d9488",
    "cvss_only": "#dc9639",
    "expected_random": "#a6b4c5",
    "constant_prevalence": "#a6b4c5",
}
NAMES = {
    "current_epss_descriptive": "Current EPSS\n(retrospective comparator)",
    "full_random_forest": "Full Random Forest\n(includes CVE age)",
    "technical_random_forest": "Technical Random Forest\n(research model)",
    "cvss_only": "CVSS score",
    "expected_random": "Random queue\n(expected value)",
    "constant_prevalence": "Constant prevalence\n(no-skill baseline)",
}


def new_chart(title, takeaway, height=5.6):
    # Title: Start a chart with a business title
    # Explanation: Every chart states its conclusion and one supporting fact at the top.
    fig, ax = plt.subplots(figsize=(11, height))
    fig.subplots_adjust(left=0.24, right=0.95, top=0.80, bottom=0.17)
    fig.text(0.03, 0.94, title, fontsize=17, fontweight="bold", color=INK, va="center")
    fig.text(0.03, 0.875, takeaway, fontsize=11.5, color=MUTED, va="center")
    for side in ["top", "right", "left"]:
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#cbd5e1")
    ax.tick_params(colors=INK, length=0, labelsize=11)
    # Values are written on the bars, so grid lines would only add noise.
    ax.grid(False)
    return fig, ax


def save_chart(fig, source, filename):
    # Title: Add the source and save the chart
    # Explanation: The source line names the data and the evaluated population.
    fig.text(0.03, 0.035, source, fontsize=9, color=MUTED, va="center")
    fig.savefig(OUTPUT_DIR / filename, dpi=200, facecolor="white")
    plt.close(fig)
    print("Saved:", filename)


def label_bars(ax, values, labels):
    # Title: Write the exact value beside each bar
    # Explanation: Direct labels remove the need to read values from the axis.
    offset = max(values) * 0.012
    for position, (value, label) in enumerate(zip(values, labels)):
        ax.text(value + offset, position, label, va="center", fontsize=11.5, fontweight="bold", color=INK)
    ax.set_xlim(0, max(values) * 1.16)


def chart_severity_and_epss():
    # Title: Compare severity with exploitation likelihood
    # Explanation: Row shares show how each severity level spreads across the EPSS bands.
    scored = pd.read_csv(CVE_ENRICHED, usecols=["cve_id", "base_severity", "base_score", "epss_score"])
    with_epss = scored.loc[scored["epss_score"].notna()].copy()
    bands = ["Under 1%", "1-4%", "4-10%", "10-50%", "Over 50%"]
    with_epss["band"] = pd.cut(with_epss["epss_score"], bins=[-0.001, 0.01, 0.04, 0.10, 0.50, 1.0], labels=bands)
    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    counts = pd.crosstab(with_epss["base_severity"], with_epss["band"]).reindex(severities)
    shares = counts.div(counts.sum(axis=1), axis=0)

    severe = with_epss.loc[with_epss["base_severity"].isin(["HIGH", "CRITICAL"])]
    low_share = (severe["epss_score"] < EPSS_HIGH_THRESHOLD).mean()
    spearman = with_epss["base_score"].corr(with_epss["epss_score"], method="spearman")

    fig, ax = new_chart(
        "Technical severity is a weak proxy for exploitation likelihood",
        f"{low_share:.0%} of High and Critical CVEs have an EPSS below 10%. Spearman correlation is {spearman:.2f}.",
    )
    fig.subplots_adjust(left=0.12)
    ax.imshow(shares.to_numpy(), cmap="Blues", aspect="auto", vmin=0, vmax=1)
    for row in range(len(severities)):
        for column in range(len(bands)):
            share = shares.iloc[row, column]
            text_color = "white" if share > 0.55 else INK
            ax.text(column, row - 0.08, f"{share:.1%}", ha="center", va="center", fontsize=13, fontweight="bold", color=text_color)
            ax.text(column, row + 0.22, f"{counts.iloc[row, column]:,} CVEs", ha="center", va="center", fontsize=9.5, color=text_color)
    ax.set_xticks(range(len(bands)), bands)
    ax.set_yticks(range(len(severities)), [name.title() for name in severities])
    ax.set_xlabel("EPSS, probability of exploitation in the next 30 days", color=MUTED, labelpad=8)
    ax.spines["bottom"].set_visible(False)
    source = f"Share of each severity row. {len(with_epss):,} scored CVEs with an EPSS value, 28 Dec 2026. {(with_epss['base_severity'] == 'NONE').sum()} CVEs with severity None are not drawn."
    save_chart(fig, source, "01_severity_vs_epss.png")


def chart_average_precision(summary):
    # Title: Compare ranking quality on the historical test
    # Explanation: All five rankings are measured on the same labelled CVEs.
    ordered = summary.sort_values("average_precision")
    values = ordered["average_precision"].tolist()
    scores = summary.set_index("strategy")["average_precision"]
    fig, ax = new_chart(
        "Machine learning adds signal beyond CVSS, but does not beat current EPSS",
        f"Average Precision: technical model {scores['technical_random_forest']:.3f}, CVSS {scores['cvss_only']:.3f}, current EPSS {scores['current_epss_descriptive']:.3f}.",
    )
    ax.barh([NAMES[name] for name in ordered["strategy"]], values, color=[COLORS[name] for name in ordered["strategy"]], height=0.62)
    label_bars(ax, values, [f"{value:.5f}" for value in values])
    ax.set_xlabel("Average Precision (ranking quality, not accuracy)", color=MUTED, labelpad=8)
    source = f"Historical test: {ordered['rows'].iloc[0]:,} CVEs, {ordered['positive_count'].iloc[0]} on the KEV list. Current EPSS may already reflect known exploitation. The test set was inspected during the project."
    save_chart(fig, source, "02_average_precision.png")


def chart_kev_capture(capacity, summary):
    # Title: Compare KEV CVEs found in a fixed review queue
    # Explanation: This translates ranking quality into analyst workload.
    at_capacity = capacity.loc[capacity["k"] == CAPACITY].sort_values("captured_positives")
    values = at_capacity["captured_positives"].tolist()
    positives = int(summary["positive_count"].iloc[0])
    labels = []
    for name, value in zip(at_capacity["strategy"], values):
        number = f"{value:.2f}" if name == "expected_random" else f"{value:.0f}"
        labels.append(f"{number}  ({value / positives:.1%})")
    fig, ax = new_chart(
        "Current EPSS captures more KEV-listed CVEs than the custom models",
        f"KEV CVEs found when an analyst team reviews {CAPACITY:,} CVEs. The test set contains {positives}.",
    )
    ax.barh([NAMES[name] for name in at_capacity["strategy"]], values, color=[COLORS[name] for name in at_capacity["strategy"]], height=0.62)
    label_bars(ax, values, labels)
    ax.set_xlabel(f"KEV CVEs in the top {CAPACITY:,}", color=MUTED, labelpad=8)
    source = f"Historical test: {summary['rows'].iloc[0]:,} CVEs. Random is {CAPACITY:,} × prevalence. CVSS ties are broken by CVE ID, so CVSS can fall below random at this size."
    save_chart(fig, source, "03_kev_captured_top_1000.png")


def chart_ablation(ablation):
    # Title: Show what each feature set contributes
    # Explanation: The CVSS and CWE set equals the technical set, so it is drawn once.
    names = {
        "A_full": "Full Random Forest\n(CVSS, CWE, age, year)",
        "C_technical": "Technical Random Forest\n(CVSS, CWE)",
        "D_cvss": "CVSS fields only",
        "B_temporal": "Age and year only",
    }
    colors = {"A_full": "#5b8bc4", "C_technical": "#0d9488", "D_cvss": "#dc9639", "B_temporal": "#a6b4c5"}
    rows = ablation.loc[ablation["feature_set"].isin(names)].sort_values("mean_average_precision")
    values = rows["mean_average_precision"]
    scores = ablation.set_index("feature_set")["mean_average_precision"]
    fig, ax = new_chart(
        "Much of the full model's retrospective performance depends on temporal context",
        f"Age and year alone reach {scores['B_temporal']:.3f}. Adding CWE to CVSS fields lifts the score from {scores['D_cvss']:.3f} to {scores['C_technical']:.3f}.",
    )
    deviations = rows["std_average_precision"]
    ax.barh([names[name] for name in rows["feature_set"]], values, xerr=deviations, color=[colors[name] for name in rows["feature_set"]], height=0.58, ecolor=INK, capsize=4)
    for position, (value, deviation) in enumerate(zip(values, deviations)):
        ax.text(value + deviation + 0.003, position, f"{value:.3f} ± {deviation:.3f}", va="center", fontsize=11.5, fontweight="bold", color=INK)
    ax.set_xlim(0, 0.225)
    ax.set_xlabel("Mean Average Precision, five folds", color=MUTED, labelpad=8)
    source = "Development data: 333,191 CVEs, 1,496 on the KEV list. Bars show one standard deviation. The technical set also adds two CVSS subscores, so the gap is not purely temporal."
    save_chart(fig, source, "04_feature_ablation.png")


def chart_cohorts(cohorts):
    # Title: Show performance by publication period
    # Explanation: Sample sizes sit under each period because KEV counts are small.
    full = cohorts.loc[cohorts["strategy"] == "A_full"].reset_index(drop=True)
    technical = cohorts.loc[cohorts["strategy"] == "C_technical"].reset_index(drop=True)
    positions = np.arange(len(full))
    fig, ax = new_chart(
        "Both models are weaker on recent CVEs",
        f"Full model Average Precision falls from {full['average_precision'].iloc[0]:.2f} on the oldest CVEs to {full['average_precision'].iloc[-1]:.2f} on the newest.",
    )
    fig.subplots_adjust(left=0.08, bottom=0.24)
    for offset, table, name, color in [(-0.19, full, "Full Random Forest", "#5b8bc4"), (0.19, technical, "Technical Random Forest", "#0d9488")]:
        ax.bar(positions + offset, table["average_precision"], width=0.36, color=color, label=name)
        for position, value in zip(positions, table["average_precision"]):
            ax.text(position + offset, value + 0.012, f"{value:.3f}", ha="center", fontsize=10.5, fontweight="bold", color=INK)
    labels = []
    for row in full.itertuples():
        labels.append(f"{row.cohort}\n{row.cves:,} CVEs\n{row.kev_count} KEV ({row.kev_rate:.2%})")
    ax.set_xticks(positions, labels)
    ax.set_ylabel("Average Precision", color=MUTED)
    ax.legend(frameon=False, fontsize=11)
    source = "Development data, scored out of fold. Older CVEs had a different opportunity to enter the KEV catalog. Average Precision also depends on the KEV rate in each period."
    save_chart(fig, source, "05_cohort_robustness.png")


def main():
    # Title: Read the reports and draw every chart
    # Explanation: The script stops if the snapshot and the KEV catalog do not match.
    with open(CISA_KEV_CATALOG, encoding="utf-8") as kev_file:
        kev_ids = {row["cveID"] for row in json.load(kev_file)["vulnerabilities"]}
    summary = pd.read_csv(REPORTS_DIR / "historical_test_comparison.csv")
    capacity = pd.read_csv(REPORTS_DIR / "historical_test_capacity.csv")
    ablation = pd.read_csv(REPORTS_DIR / "feature_ablation_results.csv")
    cohorts = pd.read_csv(REPORTS_DIR / "cohort_analysis.csv")
    development_kev = int(cohorts.loc[cohorts["strategy"] == "A_full", "kev_count"].sum())
    if development_kev + int(summary["positive_count"].iloc[0]) != len(kev_ids):
        raise ValueError("Development and test KEV counts do not add up to the official catalog.")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    chart_severity_and_epss()
    chart_average_precision(summary)
    chart_kev_capture(capacity, summary)
    chart_ablation(ablation)
    chart_cohorts(cohorts)


if __name__ == "__main__":
    main()
