import csv
import io
import os
from collections import Counter, defaultdict
import requests
import yaml

ATTACK_URLS = {
    "Enterprise": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "ICS": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
    "Mobile": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
}

D3FEND_CANDIDATE_URLS = [
    "https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings.json",
    "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.json",
    "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.csv",
]

TARGET_PLATFORMS = {
    "Linux",
    "Android",
    "Network Devices",
    "Containers",
    "IaaS",
    "SaaS",
    "Field Controller/RTU/PLC/IED",
    "Embedded",
    "Safety Instrumented System/Protection Relay",
}

OCSF_RULES = [
    (["network", "traffic", "connection"], {"category_uid": 4, "class_uid": 4001, "name": "Network Activity"}),
    (["process", "api execution"], {"category_uid": 1, "class_uid": 1007, "name": "Process Activity"}),
    (["file", "module", "driver"], {"category_uid": 1, "class_uid": 1001, "name": "File System Activity"}),
    (["account", "logon", "session"], {"category_uid": 3, "class_uid": 3002, "name": "Authentication"}),
    (["firmware", "service", "config"], {"category_uid": 5, "class_uid": 5002, "name": "Device Config State"}),
    (["application log", "command"], {"category_uid": 6, "class_uid": 6002, "name": "Application Lifecycle"}),
]


def infer_ocsf_class(dc_name: str):
    name_low = dc_name.lower()
    for keywords, ocsf_cls in OCSF_RULES:
        if any(kw in name_low for kw in keywords):
            return ocsf_cls, False
    return {"category_uid": 0, "class_uid": 0, "name": "TO_DEFINE"}, True


def _get_val(row, key, is_json=True):
    if is_json:
        return (row.get(key, {}) or {}).get("value", "").strip()
    return (row.get(key) or "").strip()


def load_d3fend_mappings():
    """Charge les mappings D3FEND (SPARQL JSON ou CSV) et indexe par ID ATT&CK."""
    d3f_by_tech = defaultdict(lambda: {"artifacts": Counter(), "detects": Counter()})

    for url in D3FEND_CANDIDATE_URLS:
        print(f"Téléchargement des mappings D3FEND : {url}")
        try:
            resp = requests.get(url, timeout=90)
            if resp.status_code == 404:
                continue
            resp.raise_for_status()

            is_json = url.endswith(".json")
            rows = (
                resp.json().get("results", {}).get("bindings", [])
                if is_json
                else csv.DictReader(io.StringIO(resp.text))
            )

            for row in rows:
                tech_id = _get_val(row, "off_tech_id", is_json) or _get_val(row, "attack_id", is_json)
                tactic = _get_val(row, "def_tactic_label", is_json)
                def_tech_id = _get_val(row, "def_tech_id", is_json)
                def_tech_label = _get_val(row, "def_tech_label", is_json)
                artifact = _get_val(row, "def_artifact_label", is_json) or _get_val(row, "off_artifact_label", is_json)

                if not tech_id:
                    continue
                if artifact:
                    d3f_by_tech[tech_id]["artifacts"][artifact] += 1
                if tactic.lower() == "detect" and def_tech_id:
                    d3f_by_tech[tech_id]["detects"][f"{def_tech_id} ({def_tech_label})"] += 1

            print(f"D3FEND chargé avec succès ({len(d3f_by_tech)} techniques ATT&CK indexées).")
            return d3f_by_tech
        except Exception as e:
            print(f"[WARN] Échec sur {url} : {e}")

    raise RuntimeError("Impossible de télécharger les mappings D3FEND depuis les URLs candidates.")


def extract_attack_data():
    """Extrait Data Components -> Techniques ATT&CK (compatibilité pré et post-v18)."""
    dc_catalog = defaultdict(lambda: {"matrices": set(), "techniques": set()})

    for matrix, url in ATTACK_URLS.items():
        print(f"Téléchargement ATT&CK {matrix}...")
        resp = requests.get(url, timeout=90)
        resp.raise_for_status()
        objects = resp.json().get("objects", [])

        dcs = {o["id"]: o for o in objects if o.get("type") == "x-mitre-data-component" and not o.get("revoked")}
        analytics = {o["id"]: o for o in objects if o.get("type") == "x-mitre-analytic" and not o.get("revoked")}
        strategies = {o["id"]: o for o in objects if o.get("type") == "x-mitre-detection-strategy" and not o.get("revoked")}
        techs = {
            o["id"]: o
            for o in objects
            if o.get("type") == "attack-pattern"
            and not o.get("revoked")
            and (set(o.get("x_mitre_platforms", [])) & TARGET_PLATFORMS or matrix == "ICS")
        }

        def get_tech_ext_id(tech_obj):
            return next(
                (r["external_id"] for r in tech_obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                None,
            )

        for obj in objects:
            if obj.get("type") == "relationship" and obj.get("relationship_type") == "detects":
                src, tgt = obj.get("source_ref"), obj.get("target_ref")

                # 1. Liens directs historiques
                if src in dcs and tgt in techs:
                    ext_id = get_tech_ext_id(techs[tgt])
                    dc_catalog[dcs[src]["name"]]["matrices"].add(matrix)
                    if ext_id:
                        dc_catalog[dcs[src]["name"]]["techniques"].add(ext_id)

                # 2. Liens ATT&CK v18+ (Detection Strategy -> Analytic -> Data Component)
                if src in strategies and tgt in techs:
                    ext_id = get_tech_ext_id(techs[tgt])
                    if not ext_id:
                        continue
                    for analytic_id in strategies[src].get("x_mitre_analytic_refs", []):
                        analytic = analytics.get(analytic_id, {})
                        for log_src in analytic.get("x_mitre_log_source_references", []):
                            dc_ref = log_src.get("x_mitre_data_component_ref")
                            if dc_ref in dcs:
                                dc_name = dcs[dc_ref]["name"]
                                dc_catalog[dc_name]["matrices"].add(matrix)
                                dc_catalog[dc_name]["techniques"].add(ext_id)

    return dc_catalog


def build_bridge():
    d3f_by_tech = load_d3fend_mappings()
    dc_catalog = extract_attack_data()
    bridge_entries = []

    for dc_name, meta in sorted(dc_catalog.items()):
        ocsf_cls, ocsf_review = infer_ocsf_class(dc_name)

        agg_artifacts = Counter()
        agg_detects = Counter()
        for tech_id in meta["techniques"]:
            if tech_id in d3f_by_tech:
                agg_artifacts.update(d3f_by_tech[tech_id]["artifacts"])
                agg_detects.update(d3f_by_tech[tech_id]["detects"])

        top_artifact = agg_artifacts.most_common(1)[0][0] if agg_artifacts else "TO_DEFINE_ICS_ARTIFACT"
        top_detects = [item[0] for item in agg_detects.most_common(3)]
        d3f_review = top_artifact == "TO_DEFINE_ICS_ARTIFACT"

        bridge_entries.append({
            "attck_data_component": dc_name,
            "attck_matrices": sorted(meta["matrices"]),
            "linked_techniques_count": len(meta["techniques"]),
            "d3fend_artifact": top_artifact,
            "d3fend_artifact_candidates": [a[0] for a in agg_artifacts.most_common(3)],
            "d3fend_detect": top_detects,
            "ocsf_class": ocsf_cls,
            "needs_review": (ocsf_review or d3f_review),
        })

    output_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dc_bridge_draft.yaml")
    with open(output_path, "w", encoding="utf-8") as f:
        yaml.dump({"data_components_bridge": bridge_entries}, f, sort_keys=False, allow_unicode=True)
    print(f"Terminé : {output_path} généré ({len(bridge_entries)} Data Components)")


if __name__ == "__main__":
    build_bridge()
