# Title: Test the published files and the documentation
# Explanation: Broken links or stale copies would damage the first impression.

import re
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
CONCLUSION_START = "Technical vulnerability characteristics contain meaningful information"
CONCLUSION_END = "unvalidated operational risk score."


def read(name):
    # Title: Read one project text file
    # Explanation: All project text files use UTF-8.
    return (PROJECT_DIR / name).read_text(encoding="utf-8")


def conclusion_in(text):
    # Title: Extract the project conclusion
    # Explanation: Remove quote marks and line breaks before comparing.
    start = text.index(CONCLUSION_START)
    end = text.index(CONCLUSION_END, start) + len(CONCLUSION_END)
    return " ".join(text[start:end].replace("\n> ", " ").split())


def test_published_page_matches_the_canonical_build():
    # Title: Check the live page copy
    # Explanation: GitHub Pages must serve the same file the builder wrote.
    assert read("index.html") == read("dashboard/CyberRiskIQ_dashboard.html")


def test_page_was_built_from_the_current_template():
    # Title: Check that the page is not stale
    # Explanation: Text around the data placeholder must equal the template.
    before, after = read("dashboard/template.html").split("__DASHBOARD_DATA__")
    page = read("index.html")
    assert page.startswith(before)
    assert page.endswith(after)


def test_old_root_link_redirects():
    # Title: Check the old dashboard address
    # Explanation: Links shared before this release must keep working.
    assert "url=index.html" in read("CyberRiskIQ_dashboard.html")


def test_local_links_and_images_exist():
    # Title: Check documentation links
    # Explanation: Every relative link and image must point to a real file.
    missing = []
    documents = list(PROJECT_DIR.glob("*.md")) + list((PROJECT_DIR / "docs").glob("*.md"))
    for document in documents:
        targets = re.findall(r"\]\(([^)]+)\)", document.read_text(encoding="utf-8"))
        for target in targets:
            path = target.split("#")[0].strip()
            if not path or path.startswith(("http", "mailto")):
                continue
            if not (document.parent / path).exists():
                missing.append(f"{document.name}: {target}")
    assert missing == []


def test_readme_images_have_alt_text():
    # Title: Check image descriptions
    # Explanation: Screen readers and broken connections depend on alt text.
    images = re.findall(r"!\[([^\]]*)\]\(", read("README.md"))
    assert len(images) >= 6
    assert all(len(text) > 20 for text in images)


def test_conclusion_is_identical_everywhere():
    # Title: Check the project conclusion
    # Explanation: The README, status, and dashboard must state the same result.
    readme = read("README.md")
    expected = conclusion_in(read("dashboard/template.html"))
    assert readme.count(CONCLUSION_START) == 2
    first = conclusion_in(readme)
    second = conclusion_in(readme[readme.rindex(CONCLUSION_START):])
    assert first == second == expected
    assert conclusion_in(read("PROJECT_STATUS.md")) == expected


def test_no_secret_patterns():
    # Title: Scan text files for credentials
    # Explanation: Look for common key formats before the project is published.
    pattern = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{30,}|BEGIN [A-Z ]*PRIVATE KEY")
    suffixes = {".py", ".md", ".ipynb", ".html", ".txt", ".yml", ".csv"}
    skipped = {"cve_corpus.csv", "test_repository.py"}
    found = []
    for path in PROJECT_DIR.rglob("*"):
        if ".git" in path.parts or path.suffix not in suffixes or path.name in skipped:
            continue
        if pattern.search(path.read_text(encoding="utf-8", errors="ignore")):
            found.append(path.name)
    assert found == []
