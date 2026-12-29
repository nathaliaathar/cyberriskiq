# Title: Test the data, the queues, and the saved model results
# Explanation: Recompute the published numbers from the source files.

import json
from pathlib import Path

import pandas as pd
import pytest

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = PROJECT_DIR / "reports"


@pytest.fixture(scope="module")
def scored():
    # Title: Load scored CVEs with the official KEV flag
    # Explanation: Join on CVE ID, because the source flag is false on every row.
    table = pd.read_csv(PROJECT_DIR / "data" / "cve_cisa_epss_enriched_dataset.csv")
    catalog_path = PROJECT_DIR / "data" / "raw" / "cisa_known_exploited_vulnerabilities.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    kev_ids = {row["cveID"] for row in catalog["vulnerabilities"]}
    table["is_kev"] = table["cve_id"].isin(kev_ids)
    table["is_severe"] = table["base_severity"].isin(["HIGH", "CRITICAL"])
    table["is_high_epss"] = table["epss_score"] >= 0.10
    table.attrs["catalog_size"] = len(kev_ids)
    return table


@pytest.fixture(scope="module")
def dashboard_data():
    # Title: Read the data embedded in the published page
    # Explanation: Tests check what a visitor receives, not an intermediate file.
    page = (PROJECT_DIR / "index.html").read_text(encoding="utf-8")
    start = page.index('type="application/json">') + len('type="application/json">')
    return json.loads(page[start:page.index("</script>", start)])


def test_one_row_per_cve(scored):
    # Title: Check the table grain
    # Explanation: Duplicate CVEs would inflate every KPI.
    assert len(scored) == 416_489
    assert scored["cve_id"].is_unique


def test_kev_join_repairs_the_source_flag(scored):
    # Title: Check the KEV repair
    # Explanation: The source flag finds nothing, while the official join finds every entry.
    assert scored["cisa_kev"].sum() == 0
    assert scored["is_kev"].sum() == scored.attrs["catalog_size"] == 1_870


def test_headline_results(scored):
    # Title: Check the published headline values
    # Explanation: These are the values used in the README and the overview page.
    kev_below_high = scored["is_kev"] & ~scored["is_severe"]
    assert scored["is_severe"].sum() == 208_186
    assert kev_below_high.sum() == 235
    assert round(scored["epss_score"].median(), 5) == 0.00628
    assert round(scored["base_score"].corr(scored["epss_score"]), 3) == 0.157
    ranks = scored.loc[scored["epss_score"].notna(), ["base_score", "epss_score"]].rank()
    assert round(ranks["base_score"].corr(ranks["epss_score"]), 3) == 0.255


def test_missing_epss_is_not_zero(scored):
    # Title: Check missing EPSS handling
    # Explanation: A missing value must stay missing and out of the EPSS queues.
    missing = scored["epss_score"].isna()
    assert missing.sum() == 282
    assert not scored.loc[missing, "is_high_epss"].any()
    share = scored["is_high_epss"].sum() / (~missing).sum()
    assert round(share, 3) == 0.043


def test_queue_definitions_and_overlap(scored):
    # Title: Check the three queues
    # Explanation: Counts and overlaps must match the documentation.
    investigation = set(scored.loc[scored["is_kev"] | scored["is_high_epss"], "cve_id"])
    watchlist_rule = scored["is_kev"] | (scored["is_severe"] & scored["is_high_epss"])
    watchlist = set(scored.loc[watchlist_rule, "cve_id"])
    screening = set(pd.read_csv(REPORTS_DIR / "risk_attention_queue.csv")["cve_id"])
    assert (len(investigation), len(watchlist), len(screening)) == (18_335, 14_303, 18_176)
    assert watchlist <= investigation
    assert watchlist <= screening
    assert len(investigation & screening) == 14_997


def test_dashboard_matches_the_source(scored, dashboard_data):
    # Title: Check the embedded dashboard totals
    # Explanation: The page must show the same counts as the source tables.
    overview = dashboard_data["overview"]
    assert overview["scored"] == len(scored)
    assert overview["kev"] == scored["is_kev"].sum()
    assert overview["high_critical"] == scored["is_severe"].sum()
    assert overview["watchlist"] == 14_303
    assert overview["investigation_list"] == 18_335
    assert overview["screening_queue"] == 18_176


def test_historical_test_results(dashboard_data):
    # Title: Check the historical test comparison
    # Explanation: The report, the page, and the notebook values must agree.
    summary = pd.read_csv(REPORTS_DIR / "historical_test_comparison.csv").set_index("strategy")
    expected = {
        "constant_prevalence": 0.00449,
        "cvss_only": 0.01230,
        "technical_random_forest": 0.05495,
        "full_random_forest": 0.19882,
        "current_epss_descriptive": 0.37283,
    }
    for strategy, value in expected.items():
        assert round(summary.loc[strategy, "average_precision"], 5) == value
        assert summary.loc[strategy, "rows"] == 83_298
        assert summary.loc[strategy, "positive_count"] == 374
    for row in dashboard_data["models"]["test"]:
        assert row["average_precision"] == pytest.approx(summary.loc[row["strategy"], "average_precision"])


def test_technical_result_matches_the_notebook():
    # Title: Check the technical model against notebook 03
    # Explanation: The exported value must equal the value printed when the notebook ran.
    notebook = json.loads((PROJECT_DIR / "notebooks" / "03-Model-Robustness.ipynb").read_text(encoding="utf-8"))
    printed = json.dumps([cell.get("outputs", []) for cell in notebook["cells"]])
    assert "0.05494" in printed or "0.05495" in printed
    summary = pd.read_csv(REPORTS_DIR / "historical_test_comparison.csv").set_index("strategy")
    assert summary.loc["technical_random_forest", "average_precision"] == pytest.approx(0.05494777961008147)


def test_capture_at_1000():
    # Title: Check KEV capture in the top 1,000
    # Explanation: The random queue uses K times prevalence, not a tied ordering.
    capacity = pd.read_csv(REPORTS_DIR / "historical_test_capacity.csv")
    captured = capacity.loc[capacity["k"] == 1000].set_index("strategy")["captured_positives"]
    assert captured["cvss_only"] == 2
    assert captured["technical_random_forest"] == 90
    assert captured["full_random_forest"] == 136
    assert captured["current_epss_descriptive"] == 215
    assert captured["expected_random"] == pytest.approx(1000 * 374 / 83_298)
    assert "constant_prevalence" not in captured.index
