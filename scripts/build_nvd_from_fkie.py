from datetime import datetime, timezone
import json
import lzma
from pathlib import Path
import shutil
import urllib.request

BASE_RELEASE_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download"
TEMP_DIR = Path("temp_nvd_xz")
OUTPUT_DIR = Path("data/nvd_summary")

RCE_CWES = {
    "CWE-77", "CWE-78", "CWE-94", "CWE-119", "CWE-120",
    "CWE-121", "CWE-122", "CWE-416", "CWE-434", "CWE-502",
    "CWE-787", "CWE-917",
}
LPE_CWES = {
    "CWE-250", "CWE-264", "CWE-269", "CWE-276", "CWE-284",
    "CWE-416", "CWE-732", "CWE-862", "CWE-863",
}


def download_xz(asset_name: str) -> Path:
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    url = f"{BASE_RELEASE_URL}/{asset_name}"
    dest = TEMP_DIR / asset_name
    req = urllib.request.Request(url, headers={"User-Agent": "MITRE-MAPPING-site"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out)
    return dest


def extract_cvss(cve: dict) -> tuple[float, str, str]:
    metrics = cve.get("metrics") or {}
    for key, ver in (
        ("cvssMetricV40", "v4.0"),
        ("cvssMetricV31", "v3.1"),
        ("cvssMetricV30", "v3.0"),
        ("cvssMetricV2", "v2.0"),
    ):
        arr = metrics.get(key) or []
        if arr:
            data = (arr[0] or {}).get("cvssData") or {}
            score = data.get("baseScore")
            return (
                float(score) if isinstance(score, (int, float)) else 0.0,
                data.get("vectorString") or "N/A",
                ver,
            )
    return 0.0, "N/A", "N/A"


def extract_cwes(cve: dict) -> list[str]:
    cwes = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = (d.get("value") or "").strip().upper()
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)
    return cwes


def extract_cpes(cve: dict) -> list[str]:
    cpes = []
    for cfg in cve.get("configurations") or []:
        stack = list(cfg.get("nodes") or [])
        while stack:
            node = stack.pop()
            for m in node.get("cpeMatch") or []:
                if m.get("vulnerable") is not False and m.get("criteria"):
                    crit = m["criteria"]
                    if crit not in cpes:
                        cpes.append(crit)
            stack.extend(node.get("children") or [])
    return cpes


def compact_cve(cve: dict) -> dict:
    cve_id = cve.get("id", "")
    score, vector, version = extract_cvss(cve)
    cwes = extract_cwes(cve)
    cpes = extract_cpes(cve)
    cwe_hay = " ".join(cwes).lower()

    desc_list = cve.get("descriptions") or []
    desc_en = next((d.get("value", "") for d in desc_list if d.get("lang") == "en"), "")
    desc_low = desc_en.lower()

    vec_up = vector.upper()
    is_net = ("AV:N" in vec_up) or ("AV:A" in vec_up)
    is_loc = "AV:L" in vec_up
    has_poc_ref = any("Exploit" in (r.get("tags") or []) for r in (cve.get("references") or []))

    is_rce = is_net and (
        any(k in desc_low for k in ("remote code execution", "arbitrary code", "command injection", "buffer overflow"))
        or any(c.lower() in cwe_hay for c in RCE_CWES)
        or score >= 9.0
    )
    is_lpe = is_loc and (
        any(k in desc_low for k in ("privilege escalation", "elevation of privilege", "gain privileges"))
        or any(c.lower() in cwe_hay for c in LPE_CWES)
    )
    is_auto = all(tok in vec_up for tok in ("AV:N", "AC:L", "PR:N", "UI:N"))
    role = (
        "RCE / Accès Initial" if is_rce
        else "LPE / Élévation" if is_lpe
        else "Exposition Réseau / Pivot" if is_net
        else "Local / Autre"
    )

    return {
        "id": cve_id,
        "cvssScore": score,
        "cvssVector": vector,
        "cvssVersion": version,
        "desc": desc_en[:320],
        "isRCE": is_rce,
        "isLPE": is_lpe,
        "isAutomatable": is_auto,
        "role": role,
        "cwes": cwes,
        "cpes": cpes[:40],  # borne pour garder des JSON raisonnables
        "hasPocRef": has_poc_ref,
    }


def load_feed_cves(asset_name: str) -> list[dict]:
    xz_path = download_xz(asset_name)
    with lzma.open(xz_path, "rt", encoding="utf-8") as f:
        payload = json.load(f)
    if isinstance(payload, dict):
        if isinstance(payload.get("vulnerabilities"), list):
            return [v.get("cve", v) for v in payload["vulnerabilities"] if isinstance(v, dict)]
        if isinstance(payload.get("CVE_items"), list):
            return payload["CVE_items"]
    return []


def build_summaries(years: list[int], include_recent_modified: bool = True):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    by_year: dict[str, dict[str, dict]] = {}

    for year in years:
        asset = f"CVE-{year}.json.xz"
        try:
            cves = load_feed_cves(asset)
            bucket = by_year.setdefault(str(year), {})
            for cve in cves:
                cve_id = cve.get("id")
                if cve_id:
                    bucket[cve_id] = compact_cve(cve)
            print(f"{asset} -> {len(bucket)} CVE")
        except Exception as exc:
            print(f"Ignoré {asset} ({exc})")

    if include_recent_modified:
        for feed in ("CVE-Recent.json.xz", "CVE-Modified.json.xz"):
            try:
                cves = load_feed_cves(feed)
                merged = 0
                for cve in cves:
                    cve_id = cve.get("id") or ""
                    parts = cve_id.split("-")
                    year = parts[1] if len(parts) > 1 and parts[1].isdigit() else "other"
                    bucket = by_year.setdefault(year, {})
                    bucket[cve_id] = compact_cve(cve)
                    merged += 1
                print(f"{feed} -> {merged} CVE fusionnées")
            except Exception as exc:
                print(f"Ignoré {feed} ({exc})")

    manifest = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "source": "fkie-cad/nvd-json-data-feeds",
        "files": {},
    }

    for year, items in sorted(by_year.items()):
        out_file = OUTPUT_DIR / f"cve_{year}.json"
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, separators=(",", ":"))
        manifest["files"][year] = {"file": out_file.name, "count": len(items)}

    with open(OUTPUT_DIR / "manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)


def clean_up():
    if TEMP_DIR.exists():
        shutil.rmtree(TEMP_DIR)


if __name__ == "__main__":
    # Exemple : années récentes + flux 8 jours ; élargissez la plage si besoin
    target_years = list(range(2017, 2027))
    try:
        build_summaries(target_years, include_recent_modified=True)
    finally:
        clean_up()
