import json
from pathlib import Path
import urllib.request

KEV_SOURCES = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
OUT_FILE = Path("data/kev.json")


def fetch_kev_json() -> dict:
    last_err = None
    for url in KEV_SOURCES:
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MITRE-MAPPING-site-kev-updater"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Impossible de récupérer CISA KEV : {last_err}")


def main() -> None:
    raw = fetch_kev_json()
    vulns = raw.get("vulnerabilities") or []

    compact = {
        "title": raw.get("title", "CISA Known Exploited Vulnerabilities Catalog"),
        "catalogVersion": raw.get("catalogVersion", ""),
        "dateReleased": raw.get("dateReleased", ""),
        "count": len(vulns),
        "vulnerabilities": [
            {
                "cveID": str(v["cveID"]).strip().upper(),
                "vendorProject": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "dateAdded": v.get("dateAdded", ""),
                "knownRansomwareCampaignUse": v.get("knownRansomwareCampaignUse", ""),
            }
            for v in vulns
            if v.get("cveID")
        ],
    }

    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(
        json.dumps(compact, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    print(f"Écrit {OUT_FILE} ({compact['count']} CVE)")


if __name__ == "__main__":
    main()
