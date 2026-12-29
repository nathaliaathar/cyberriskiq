# Title: Test the dashboard in a real browser
# Explanation: Open the published page in Chrome and use it as an analyst would.

import csv
import json
from datetime import date, timedelta
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

PROJECT_DIR = Path(__file__).resolve().parent.parent
URL = (PROJECT_DIR / "index.html").as_uri()
STORAGE_KEY = "cyberriskiq-risk-register-v1"
PAGES = [
    "overview", "activity", "risk-management", "landscape", "queue",
    "products", "model", "explain", "quality", "methodology",
]


@pytest.fixture(scope="module")
def browser():
    # Title: Start Chrome once for all browser tests
    # Explanation: Each test still receives a new and empty browser profile.
    with sync_playwright() as playwright:
        chrome = playwright.chromium.launch(channel="chrome")
        yield chrome
        chrome.close()


@pytest.fixture
def page(browser):
    # Title: Open an empty profile and collect page errors
    # Explanation: Any JavaScript error fails the test that caused it.
    context = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
    tab = context.new_page()
    errors = []
    tab.on("pageerror", lambda error: errors.append(str(error)))
    yield tab
    context.close()
    assert errors == []


def open_page(tab, name):
    # Title: Open one dashboard page
    # Explanation: Reload so the page starts from the saved browser data.
    tab.goto("about:blank")
    tab.goto(f"{URL}#{name}")
    tab.wait_for_selector(f"#{name}.active")


def save_register(tab, records):
    # Title: Store a register before the page loads it
    # Explanation: This reproduces a returning user with saved records.
    tab.goto(URL)
    tab.evaluate("([key, value]) => localStorage.setItem(key, value)", [STORAGE_KEY, json.dumps(records)])


def stored_register(tab):
    # Title: Read the saved register
    # Explanation: Check stored data, not only what the screen shows.
    return json.loads(tab.evaluate("key => localStorage.getItem(key)", STORAGE_KEY))


def make_risk(risk_id, **changes):
    # Title: Create one complete test risk
    # Explanation: Each test changes only the fields it needs.
    risk = {
        "id": risk_id, "description": "Test risk", "asset": "Test asset", "business_unit": "Test unit",
        "type": "Operational", "owner": "Owner", "treatment_owner": "Owner", "treatment": "Mitigate",
        "plan": "Test plan", "status": "Mitigation in progress", "monitor": "Not set",
        "inherent_likelihood": 4, "inherent_impact": 5, "residual_likelihood": 2, "residual_impact": 3,
        "residual_assessed": True, "example": False,
    }
    risk.update(changes)
    return risk


def card(tab, label, container="#trackerKpis"):
    # Title: Read one KPI card
    # Explanation: Return the number and the denominator note.
    box = tab.locator(f"{container} .kpi", has_text=label)
    return box.locator(".metric-num").inner_text(), box.locator(".metric-note").inner_text()


def download_rows(tab, button):
    # Title: Export and read a CSV file
    # Explanation: The test reads the real downloaded file.
    with tab.expect_download() as download:
        tab.click(button)
    with open(download.value.path(), encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def days_from_today(days):
    # Title: Build a date relative to today
    # Explanation: Tests must pass on any day.
    return (date.today() + timedelta(days=days)).isoformat()


# ---------- Navigation and layout ----------
@pytest.mark.parametrize("width", [390, 768, 1440])
def test_every_page_opens_without_overflow(page, width):
    # Title: Open every page at three screen sizes
    # Explanation: One page is visible, it has a title, and nothing scrolls sideways.
    page.set_viewport_size({"width": width, "height": 900})
    for name in PAGES:
        open_page(page, name)
        assert page.locator(".page.active").count() == 1
        assert page.locator(f"#{name} h1").count() == 1
        assert page.evaluate("document.documentElement.scrollWidth") <= width


def test_navigation_links_and_unknown_address(page):
    # Title: Test the menu and a wrong address
    # Explanation: An unknown address shows the overview, not a blank page.
    open_page(page, "overview")
    for name in PAGES:
        page.click(f".sidebar a[href='#{name}']")
        # The browser announces an address change after the click, so wait for the page.
        page.wait_for_selector(f"#{name}.active", timeout=3000)
        assert page.locator(".page.active").count() == 1
    page.goto(f"{URL}#does-not-exist")
    page.wait_for_selector("#overview.active", timeout=3000)


def test_old_address_redirects(page):
    # Title: Test the earlier dashboard file name
    # Explanation: The redirect keeps the page that was requested.
    page.goto((PROJECT_DIR / "CyberRiskIQ_dashboard.html").as_uri() + "#queue")
    page.wait_for_url("**/index.html#queue")
    assert page.locator("#queue.active").is_visible()


# ---------- Conclusion and model pages ----------
def test_conclusion_is_on_the_three_pages(page):
    # Title: Test the conclusion placement
    # Explanation: The overview, performance, and explainability pages share one text.
    texts = set()
    for name in ["overview", "model", "explain"]:
        open_page(page, name)
        texts.add(page.locator(f"#{name} [data-conclusion]").inner_text())
    assert len(texts) == 1
    assert "does not demonstrate incremental operational value over EPSS" in texts.pop()


def test_model_table_and_capacity(page):
    # Title: Test the model results shown to the user
    # Explanation: Both evaluation populations keep their own denominator.
    open_page(page, "model")
    table = page.locator("#modelScores").inner_text()
    for value in ["0.00449", "0.01230", "0.05495", "0.19882", "0.37283", "Not applicable"]:
        assert value in table
    assert "374 KEV" in page.locator("#capacityNote").inner_text()
    assert "4.5" in page.locator("#capacityRows").inner_text()
    page.select_option("#capacityPopulation", "development")
    assert "1,496 KEV" in page.locator("#capacityNote").inner_text()
    assert "262" in page.locator("#capacityRows").inner_text()


def test_explainability_names_the_right_model(page):
    # Title: Test the explainability title
    # Explanation: The chart describes the full model, not the retained technical model.
    open_page(page, "explain")
    assert page.locator("#explain h1").inner_text() == "Full Model Explainability — Why Retrospective Performance Was Higher"
    assert "retained model" not in page.locator("#explain").inner_text().lower()


# ---------- Investigation queue ----------
@pytest.mark.parametrize("view, total", [("watch", "14,303"), ("investigation", "18,335"), ("screening", "18,176"), ("kev", "1,870")])
def test_queue_filter_counts(page, view, total):
    # Title: Test the queue filters
    # Explanation: Each filter must return the documented population.
    open_page(page, "queue")
    page.select_option("#viewFilter", view)
    assert page.locator("#rowCount").inner_text().endswith(f"of {total} CVEs")


def test_recent_kev_filter_matches_the_kpi(page):
    # Title: Test the 90-day KEV window
    # Explanation: The filter and the activity KPI must use the same first day.
    open_page(page, "activity")
    page.select_option("#dayRange", "90")
    additions = page.locator("#activityKpis .kpi", has_text="KEV additions").locator(".metric-num").inner_text()
    open_page(page, "queue")
    page.select_option("#viewFilter", "recentkev")
    assert page.locator("#rowCount").inner_text().endswith(f"of {additions} CVEs")


def test_queue_search_sort_and_export(page):
    # Title: Test search, sorting, and export together
    # Explanation: The CSV must contain exactly the filtered rows.
    open_page(page, "queue")
    page.fill("#q", "CVE-2021-44228")
    assert page.locator("#cveRows tr").count() == 1
    rows = download_rows(page, "#exportBtn")
    assert [row["cve_id"] for row in rows] == ["CVE-2021-44228"]
    assert rows[0]["in_watchlist"] == "1"
    page.click("#resetBtn")
    page.select_option("#severityFilter", "MEDIUM")
    page.select_option("#sortBy", "epss")
    rows = download_rows(page, "#exportBtn")
    scores = [float(row["epss_score"]) for row in rows]
    assert {row["base_severity"] for row in rows} == {"MEDIUM"}
    assert scores == sorted(scores, reverse=True)


# ---------- Risk register rules ----------
def test_demo_register_is_labelled_and_coherent(page):
    # Title: Test the synthetic demo register
    # Explanation: A new visitor sees marked records with complete dates.
    open_page(page, "risk-management")
    assert "Synthetic demo register" in page.locator("#sampleNotice").inner_text()
    rows = download_rows(page, "#exportRisks")
    assert 10 <= len(rows) <= 15
    assert all(row["example"] == "true" for row in rows)
    for row in rows:
        assert (row["status"] == "Closed") == bool(row["completed_date"])
        assert int(row["residual_likelihood"]) <= int(row["inherent_likelihood"])


def test_risk_level_boundaries(page):
    # Title: Test the risk level limits
    # Explanation: Scores 4, 5, 14, and 15 sit on the edges of the levels.
    open_page(page, "risk-management")
    levels = page.evaluate("[1, 4, 5, 14, 15, 25].map(levelOf)")
    assert levels == ["Low", "Low", "Medium", "Medium", "Critical", "Critical"]


def test_unassessed_residual_is_not_confirmed(page):
    # Title: Test copied residual scores
    # Explanation: A legacy score stays visible but outside the residual KPIs and matrix.
    legacy = {"id": "RISK-900", "description": "Legacy", "asset": "A", "owner": "O", "likelihood": 5, "impact": 5, "treatment": "Mitigate", "plan": "P", "status": "Under review"}
    save_register(page, [legacy, make_risk("RISK-901", residual_likelihood=3, residual_impact=5)])
    open_page(page, "risk-management")
    assert card(page, "Critical residual risks") == ("1", "Of 1 open and assessed")
    assert card(page, "Residual assessment pending")[0] == "1"
    assert "Of 2 open risks" in card(page, "Residual assessment pending")[1]
    assert page.locator("[data-cell='residual:5:5'] strong").inner_text() == "–"
    assert page.locator("[data-cell='inherent:5:5'] strong").inner_text() == "1"
    assert "25, unconfirmed" in page.locator("#registerRows").inner_text()


def test_overdue_upcoming_and_accepted(page):
    # Title: Test deadline rules
    # Explanation: Accepted and closed risks are never overdue. Today is not overdue.
    save_register(page, [
        make_risk("RISK-901", due_date=days_from_today(-1)),
        make_risk("RISK-902", due_date=days_from_today(0)),
        make_risk("RISK-903", due_date=days_from_today(-9), status="Accepted", next_review=days_from_today(200)),
        make_risk("RISK-904", due_date=days_from_today(-9), status="Closed", completed_date=days_from_today(-10)),
        make_risk("RISK-905"),
    ])
    open_page(page, "risk-management")
    assert card(page, "Overdue treatments") == ("1", "Of 2 open with a due date")
    assert "RISK-901" in page.locator("#overdueList").inner_text()
    upcoming = page.locator("#upcomingDeadlines").inner_text()
    assert "RISK-902" in upcoming
    assert "RISK-901" not in upcoming
    assert card(page, "Risk closure") == ("20%", "1 closed of 5. Accepted is not closed")


def test_operational_date_changes_overdue(page):
    # Title: Test the operational date
    # Explanation: Overdue follows the selected date, not the data snapshot.
    save_register(page, [make_risk("RISK-901", due_date=days_from_today(10))])
    open_page(page, "risk-management")
    assert card(page, "Overdue treatments")[0] == "0"
    page.fill("#asOfDate", days_from_today(11))
    page.dispatch_event("#asOfDate", "change")
    assert card(page, "Overdue treatments")[0] == "1"


def test_acceptance_review_rule(page):
    # Title: Test accepted risks that need review
    # Explanation: Past, near, and missing review dates count. Distant dates do not.
    save_register(page, [
        make_risk("RISK-901", status="Accepted", next_review=days_from_today(-3)),
        make_risk("RISK-902", status="Accepted", next_review=days_from_today(30)),
        make_risk("RISK-903", status="Accepted", next_review=""),
        make_risk("RISK-904", status="Accepted", next_review=days_from_today(31)),
    ])
    open_page(page, "overview")
    assert card(page, "Acceptances to review", "#orgKpis")[0] == "3"


def test_appetite_threshold_is_configurable(page):
    # Title: Test the appetite setting
    # Explanation: Appetite changes with the threshold. The Critical level does not.
    save_register(page, [make_risk("RISK-901", residual_likelihood=3, residual_impact=4)])
    open_page(page, "risk-management")
    assert card(page, "Above risk appetite")[0] == "0"
    page.select_option("#appetiteScore", "10")
    assert card(page, "Above risk appetite")[0] == "1"
    assert card(page, "Critical residual risks")[0] == "0"


def test_on_time_needs_both_dates(page):
    # Title: Test on-time completion
    # Explanation: A closed risk without both dates leaves the denominator.
    save_register(page, [
        make_risk("RISK-901", status="Closed", due_date="2026-01-10", completed_date="2026-01-09"),
        make_risk("RISK-902", status="Closed", due_date="2026-01-10", completed_date="2026-01-12"),
        make_risk("RISK-903", status="Closed", due_date="2026-01-10"),
    ])
    open_page(page, "risk-management")
    text = page.locator("#treatmentStats").inner_text()
    assert "Of 2 closed risks with both dates" in text
    assert card(page, "Overdue treatments")[0] == "Unavailable"


# ---------- Saved records ----------
def test_owner_edit_does_not_assess_residual(page):
    # Title: Test an edit that is not an assessment
    # Explanation: Changing the owner must keep the residual score pending.
    save_register(page, [make_risk("RISK-901", residual_assessed=False)])
    open_page(page, "risk-management")
    page.click("[data-edit='RISK-901']")
    page.fill("#riskForm [name=owner]", "New owner")
    page.click("#riskForm button[type=submit]")
    saved = stored_register(page)[0]
    assert saved["owner"] == "New owner"
    assert saved["residual_assessed"] is False
    page.click("[data-edit='RISK-901']")
    page.select_option("#riskForm [name=residual_impact]", "2")
    page.click("#riskForm button[type=submit]")
    assert stored_register(page)[0]["residual_assessed"] is True


def test_add_risk_persists_after_reload(page):
    # Title: Test saving a new risk
    # Explanation: The record must survive a reload in the same browser.
    open_page(page, "risk-management")
    page.click("[data-action=add]")
    for field, value in {"description": "Saved risk", "asset": "Asset", "owner": "Owner"}.items():
        page.fill(f"#riskForm [name={field}]", value)
    page.click("#riskForm button[type=submit]")
    open_page(page, "risk-management")
    page.fill("#riskSearch", "Saved risk")
    assert page.locator("#registerRows tr").count() == 1
    assert "Not assessed" in page.locator("#registerRows").inner_text()


def test_loading_never_changes_saved_records(page):
    # Title: Test migration safety
    # Explanation: Opening the new version must not rewrite an older register.
    old = [{"id": "RISK-005", "description": "My own risk", "asset": "A", "owner": "Me", "likelihood": 2, "impact": 2, "status": "Under review", "treatment": "Mitigate"}]
    save_register(page, old)
    open_page(page, "risk-management")
    assert stored_register(page) == old
    assert "My own risk" in page.locator("#registerRows").inner_text()
    assert "DEMO-01" not in page.locator("#registerRows").inner_text()


def test_demo_restore_keeps_user_records(page):
    # Title: Test the demo restore button
    # Explanation: It asks first, then keeps every added or edited record.
    save_register(page, [
        make_risk("RISK-901", description="Mine"),
        make_risk("DEMO-01", description="Edited demo", example=True, edited=True),
        make_risk("RISK-001", description="Untouched old example", example=True, residual_assessed=False),
    ])
    open_page(page, "risk-management")
    page.once("dialog", lambda dialog: dialog.dismiss())
    page.click("#resetDemo")
    assert len(stored_register(page)) == 3
    page.once("dialog", lambda dialog: dialog.accept())
    page.click("#resetDemo")
    saved = {risk["id"]: risk["description"] for risk in stored_register(page)}
    assert saved["RISK-901"] == "Mine"
    assert saved["DEMO-01"] == "Edited demo"
    assert "RISK-001" not in saved
    assert len(saved) == 13


def test_unreadable_register_is_kept(page):
    # Title: Test a damaged saved register
    # Explanation: The original text must be copied before the page continues.
    page.goto(URL)
    page.evaluate("key => localStorage.setItem(key, '{broken')", STORAGE_KEY)
    open_page(page, "risk-management")
    assert page.evaluate("key => localStorage.getItem(key + '-unreadable')", STORAGE_KEY) == "{broken"


# ---------- Unsafe input ----------
def test_html_input_is_shown_as_text(page):
    # Title: Test HTML typed into a risk
    # Explanation: Typed markup must appear as text and never run.
    attack = "<img src=x onerror=\"window.hacked = true\">"
    save_register(page, [make_risk("RISK-901", description=attack, asset=attack, owner=attack, treatment_owner=attack, due_date=days_from_today(-1))])
    open_page(page, "risk-management")
    page.click("#registerRows [data-open='RISK-901']")
    page.wait_for_timeout(200)
    assert page.evaluate("window.hacked") is None
    assert "<img" in page.locator("#drawerBody").inner_text()


def test_csv_formulas_are_neutralized(page):
    # Title: Test spreadsheet formulas in the export
    # Explanation: Risky text gets an apostrophe. Numbers and normal text stay unchanged.
    save_register(page, [make_risk("RISK-901", description="=HYPERLINK(\"http://bad\")", asset="+1", owner="@SUM(A1)", plan="  -2+3", controls="Normal, \"quoted\" text")])
    open_page(page, "risk-management")
    row = download_rows(page, "#exportRisks")[0]
    assert row["description"] == "'=HYPERLINK(\"http://bad\")"
    assert row["asset"] == "'+1"
    assert row["owner"] == "'@SUM(A1)"
    assert row["plan"] == "'  -2+3"
    assert row["controls"] == "Normal, \"quoted\" text"
    assert row["inherent_score"] == "20"
