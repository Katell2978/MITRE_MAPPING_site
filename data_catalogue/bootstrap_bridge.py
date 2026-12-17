import os
import yaml
import requests
from collections import Counter, defaultdict

ATTACK_URLS = {
    "Enterprise": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "ICS": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
    "Mobile": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
}

D3FEND_VERSION = os.getenv("D3FEND_VERSION", "1.6.0")
D3FEND_MAPPINGS_JSON_URL = (
    f"https://d3fend.mitre.org/ontologies/d3fend/{D3FEND_VERSION}/d3fend-full-mappings.json"
)

TARGET_PLATFORMS = {
    "Linux", "Android", "Network Devices", "Containers", "IaaS", "SaaS",
    "Field Controller/RTU/PLC/IED", "Embedded", "Safety Instrumented System/Protection Relay"
}

OCSF_RULES = [
    (["network", "traffic", "connection"], {"category_uid": 4, "class_uid": 4001, "name": "Network Activity"}),
    (["process", "api execution"],          {"category_uid": 1, "class_uid": 1007, "name": "Process Activity"}),
    (["file", "module", "driver"],         {"category_uid": 1, "class_uid": 1001, "name": "File System Activity"}),
    (["account", "logon", "session"],      {"category_uid": 3, "class_uid": 3002, "name": "Authentication"}),
    (["firmware", "service", "config"],    {"category_uid": 5, "class_uid": 5002, "name": "Device Config State"}),
    (["application log", "command"],       {"category_uid": 6, "class_uid": 6002, "name": "Application Lifecycle"}),
]


def infer_ocsf_class(dc_name: str):
    name_low = dc_name.lower()
    for keywords, ocsf_cls in OCSF_RULES:
        if any(kw in name_low for kw in keywords):
            return ocsf_cls, False
    return {"category_uid": 0, "class_uid": 0, "name": "TO_DEFINE"}, True


def _binding_val(row: dict, *keys: str) -> str:
    """Extrait la valeur d une variable SPARQL JSON depuis plusieurs clés candidates."""
    for key in keys:
        if key in row and isinstance(row[key], dict):
            val = (row[key].get("value") or "").strip()
            if val:
                return val
    return ""


def load_d3fend_mappings():
    """Charge d3fend-full-mappings.json (SPARQL JSON) et indexe par ID Technique ATT&CK."""
    print(f"Téléchargement des mappings D3FEND ({D3FEND_VERSION})...")
    resp = requests.get(D3FEND_MAPPINGS_JSON_URL, timeout=60)
    resp.raise_for_status()
    data = resp.json()

    bindings = data.get("results", {}).get("bindings", [])
    d3f_by_tech = defaultdict(lambda: {"artifacts": Counter(), "detects": Counter()})

    for row in bindings:
        tech_id = _binding_val(row, "off_tech_id", "attack_id")
        tactic = _binding_val(row, "def_tactic_label")
        def_tech_raw = _binding_val(row, "def_tech_id", "def_tech")
        def_tech_id = def_tech_raw.split("#")[-1] if "#" in def_tech_raw else def_tech_raw
        def_tech_label = _binding_val(row, "def_tech_label")
        artifact = _binding_val(row, "def_artifact_label", "off_artifact_label")

        if not tech_id:
            continue
        if artifact:
            d3f_by_tech[tech_id]["artifacts"][artifact] += 1
        if tactic.lower() == "detect" and (def_tech_id or def_tech_label):
            label = f"{def_tech_id} ({def_tech_label})" if def_tech_id and def_tech_label else (def_tech_label or def_tech_id)
            d3f_by_tech[tech_id]["detects"][label] += 1

    return d3f_by_tech


def extract_attack_data():
    """Extrait Data Components -> Techniques ATT&CK (compatibilité pré et post-v18)."""
    dc_catalog = defaultdict(lambda: {"matrices": set(), "techniques": set()})

    for matrix, url in ATTACK_URLS.items():
        print(f"Téléchargement ATT&CK {matrix}...")
        bundle = requests.get(url, timeout=60).json()
        objects = bundle.get("objects", [])

        dcs = {o["id"]: o for o in objects if o.get("type") == "x-mitre-data-component" and not o.get("revoked")}
        analytics = {o["id"]: o for o in objects if o.get("type") == "x-mitre-analytic" and not o.get("revoked")}
        strategies = {o["id"]: o for o in objects if o.get("type") == "x-mitre-detection-strategy" and not o.get("revoked")}
        techs = {
            o["id"]: o for o in objects
            if o.get("type") == "attack-pattern"
            and not o.get("revoked")
            and (set(o.get("x_mitre_platforms", [])) & TARGET_PLATFORMS or matrix == "ICS")
        }

        def get_tech_ext_id(tech_obj):
            return next(
                (r["external_id"] for r in tech_obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                None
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
        d3f_review = (top_artifact == "TO_DEFINE_ICS_ARTIFACT")

        bridge_entries.append({
            "attck_data_component": dc_name,
            "attck_matrices": sorted(meta["matrices"]),
            "linked_techniques_count": len(meta["techniques"]),
            "d3fend_artifact": top_artifact,
            "d3fend_artifact_candidates": [a[0] for a in agg_artifacts.most_common(3)],
            "d3fend_detect": top_detects,
            "ocsf_class": ocsf_cls,
            "needs_review": (ocsf_review or d3f_review)
        })

    output_path = os.path.join(os.path.dirname(__file__), "dc_bridge_draft.yaml")
    with open(output_path, "w", encoding="utf-8") as f:
        yaml.dump({"data_components_bridge": bridge_entries}, f, sort_keys=False, allow_unicode=True)
    print(f"Terminé : {output_path} généré ({len(bridge_entries)} Data Components)")


if __name__ == "__main__":
    build_bridge()
