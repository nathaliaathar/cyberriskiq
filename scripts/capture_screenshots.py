# Title: Capture the dashboard pages used in the README
# Explanation: Open the built page in Chrome and save real screenshots.
#
# Run from the project folder: python scripts/capture_screenshots.py

from pathlib import Path

from playwright.sync_api import sync_playwright

PROJECT_DIR = Path(__file__).resolve().parent.parent
DASHBOARD_URL = (PROJECT_DIR / "index.html").as_uri()
OUTPUT_DIR = PROJECT_DIR / "reports" / "screenshots"

PAGES = {
    "overview": 1000,
    "queue": 900,
    "model": 1000,
    "risk-management": 1000,
}


def main():
    # Title: Save one image per page
    # Explanation: A new browser profile shows the synthetic demo register, never saved user records.
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome")
        for page_name, height in PAGES.items():
            page = browser.new_page(
                viewport={"width": 1440, "height": height},
                device_scale_factor=2,
            )
            page.goto(f"{DASHBOARD_URL}#{page_name}")
            page.wait_for_selector(f"#{page_name}.active")
            page.screenshot(path=OUTPUT_DIR / f"{page_name}.png")
            page.close()
            print("Saved:", page_name)
        browser.close()


if __name__ == "__main__":
    main()
