# Title: Store project data and report paths
# Explanation: Keep file locations in one module so notebooks load the same snapshot.

from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = PROJECT_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"

# set the path to your project's data files below
CVE_CORPUS = DATA_DIR / "cve_corpus.csv"
CVE_ENRICHED = DATA_DIR / "cve_cisa_epss_enriched_dataset.csv"
CISA_KEV_CATALOG = RAW_DATA_DIR / "cisa_known_exploited_vulnerabilities.json"

# set the path to your project's model files below
MODELS_DIR = PROJECT_DIR / "models"

# add any other paths you need below
REPORTS_DIR = PROJECT_DIR / "reports"
IMAGES_DIR = REPORTS_DIR / "images"
FIGURES_DIR = REPORTS_DIR / "figures"
