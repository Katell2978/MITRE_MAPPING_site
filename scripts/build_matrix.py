import argparse
import json
from pathlib import Path


DEFENSIVE_VERBS = [
    "d3f:authenticates",
    "d3f:verifies",
    "d3f:filters",
    "d3f:monitors",
    "d3f:encrypts",
    "d3f:isolates",
    "d3f:analyzes",
    "d3f:maps",
    "d3f:hardens",
]

OFFENSIVE_VERBS = [
    "d3f:modifies",
    "d3f:executes",
    "d3f:blocks",
    "d3f:produces",
    "d3f:accesses",
    "d3f:impairs",
]

ARTIFACT_DC_DEFAULTS = {
    "d3f:DigitalMessage": ["Network Traffic: Network Traffic Content"],
    "d3f:OTProtocolMessage": [
        "Network Traffic: Network Traffic Content",
        "Network Traffic: Network Traffic Flow",
    ],
    "d3f:NetworkTraffic": [
        "Network Traffic: Network Traffic Flow",
        "Network Traffic: Network Connection Creation",
    ],
    "d3f:ExecutableBinary": ["File: File Creation", "Process: Process Creation"],
    "d3f:ProcessMemory": ["Process: OS API Execution"],
}


def extract_iris(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        if "@id" in value:
            return [value["@id"]]
        if "@list" in value:
            return extract_iris(value["@list"])
    if isinstance(value, list):
        iris = []
        for item in value:
            iris.extend(extract_iris(item))
        return iris
    return []


def infer_tactic(node_id: str, parents_map: dict[str, list[str]], label_map: dict[str, str], visited=None) -> str:
    if visited is None:
        visited = set()
    if node_id in visited:
        return "Other"
    visited.add(node_id)

    label = label_map.get(node_id, "")
    for known in ("Model", "Harden", "Detect", "Isolate", "Evict", "Verify"):
        if known.lower() in label.lower() or known.lower() in node_id.lower():
            return known

    for parent in parents_map.get(node_id, []):
        tactic = infer_tactic(parent, parents_map, label_map, visited)
        if tactic != "Other":
            return tactic
    return "Other"


def load_attack_stix(paths: list[Path]) -> tuple[dict[str, dict], dict[str, list[str]]]:
    """Charge les bundles STIX dans l'ordre de priorité fourni (Mobile, ICS, Enterprise)."""
    techniques: dict[str, dict] = {}
    tech_to_dc: dict[str, set[str]] = {}

    for path in paths:
        if not path or not path.exists():
            continue
        with path.open("r", encoding="utf-8") as f:
            bundle = json.load(f)

        objects = bundle.get("objects", [])
        data_sources = {
            obj["id"]: obj.get("name", "")
            for obj in objects
            if obj.get("type") == "x-mitre-data-source"
        }
        data_components = {}
        for obj in objects:
            if obj.get("type") == "x-mitre-data-component":
                ds_name = data_sources.get(obj.get("x-mitre-data-source_ref", ""), "")
                dc_name = obj.get("name", "")
                full_name = f"{ds_name}: {dc_name}".strip(": ")
                data_components[obj["id"]] = full_name

        stix_id_to_attack_id: dict[str, str] = {}
        for obj in objects:
            if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
                ext_id = next(
                    (
                        ref.get("external_id")
                        for ref in obj.get("external_references", [])
                        if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack")
                    ),
                    None,
                )
                if not ext_id:
                    continue
                stix_id_to_attack_id[obj["id"]] = ext_id
                tactics = [
                    phase.get("phase_name", "").replace("-", " ").title()
                    for phase in obj.get("kill_chain_phases", [])
                    if phase.get("phase_name")
                ]
                if ext_id not in techniques:
                    techniques[ext_id] = {
                        "name": obj.get("name", ext_id),
                        "tactic": " / ".join(tactics) if tactics else "ATT&CK",
                        "description": obj.get("description", ""),
                    }

        for obj in objects:
            if obj.get("type") == "relationship" and obj.get("relationship_type") == "detects":
                dc_label = data_components.get(obj.get("source_ref", ""))
                att_id = stix_id_to_attack_id.get(obj.get("target_ref", ""))
                if dc_label and att_id:
                    tech_to_dc.setdefault(att_id, set()).add(dc_label)

    return techniques, {k: sorted(v) for k, v in tech_to_dc.items()}


def generate_matrix(d3fend_path: Path, output_path: Path, attack_paths: list[Path]) -> None:
    with d3fend_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    graph = data.get("@graph", [])
    parents_map: dict[str, list[str]] = {}
    label_map: dict[str, str] = {}
    node_by_id: dict[str, dict] = {}

    for item in graph:
        node_id = item.get("@id")
        if node_id:
            node_by_id[node_id] = item
            if "rdfs:label" in item:
                label_map[node_id] = str(item["rdfs:label"])
            parents_map[node_id] = extract_iris(item.get("rdfs:subClassOf"))

    stix_techs, tech_to_dc = load_attack_stix(attack_paths)

    d3fend_techniques: dict[str, dict] = {}
    attack_techniques: dict[str, dict] = {}
    artifact_to_attack: dict[str, list[dict]] = {}

    for item in graph:
        node_id = item.get("@id", "")
        if "d3f:d3fend-id" in item:
            d3_id = item["d3f:d3fend-id"]
            pivot_artifacts = []
            for verb in DEFENSIVE_VERBS:
                if verb in item:
                    pivot_artifacts.extend(extract_iris(item[verb]))

            explicit_counters = []
            for c_ref in extract_iris(item.get("d3f:counters")):
                target_node = node_by_id.get(c_ref, {})
                att_id = target_node.get("d3f:attack-id")
                if att_id:
                    explicit_counters.append(att_id)

            d3fend_techniques[d3_id] = {
                "d3fend_id": d3_id,
                "d3fend_label": item.get("rdfs:label", d3_id),
                "tactic": infer_tactic(node_id, parents_map, label_map),
                "definition": item.get("d3f:definition", ""),
                "d3fend_uri": node_id,
                "pivot_artifacts": sorted(set(pivot_artifacts)),
                "_explicit_counters": set(explicit_counters),
                "countered_attack_techniques": [],
            }

        elif "d3f:attack-id" in item:
            att_id = item["d3f:attack-id"]
            stix_info = stix_techs.get(att_id, {})
            attack_entry = {
                "attack_id": att_id,
                "attack_name": stix_info.get("name") or item.get("rdfs:label", att_id),
                "tactic": stix_info.get("tactic") or infer_tactic(node_id, parents_map, label_map),
                "description": stix_info.get("description") or item.get("d3f:definition", ""),
                "artifacts": [],
            }
            for verb in OFFENSIVE_VERBS:
                if verb in item:
                    for art_id in extract_iris(item[verb]):
                        attack_entry["artifacts"].append(art_id)
                        artifact_to_attack.setdefault(art_id, []).append(attack_entry)

            attack_techniques[att_id] = attack_entry

    for d3_id, d3_data in d3fend_techniques.items():
        matched: dict[str, dict] = {}

        for art in d3_data["pivot_artifacts"]:
            for att in artifact_to_attack.get(art, []):
                aid = att["attack_id"]
                matched[aid] = {
                    "attack_id": aid,
                    "attack_name": att["attack_name"],
                    "tactic": att["tactic"],
                    "relationship": "counters",
                    "via_artifact": art,
                    "description": att["description"],
                }

        for aid in d3_data.pop("_explicit_counters"):
            if aid not in matched:
                stix_info = stix_techs.get(aid, {})
                graph_att = attack_techniques.get(aid, {})
                matched[aid] = {
                    "attack_id": aid,
                    "attack_name": stix_info.get("name") or graph_att.get("attack_name", aid),
                    "tactic": stix_info.get("tactic") or graph_att.get("tactic", "ATT&CK"),
                    "relationship": "counters",
                    "via_artifact": d3_data["pivot_artifacts"][0] if d3_data["pivot_artifacts"] else "",
                    "description": stix_info.get("description") or graph_att.get("description", ""),
                }

        direct_dcs = []
        indirect_dcs = []
        if d3_data["tactic"] == "Detect":
            for art in d3_data["pivot_artifacts"]:
                for dc in ARTIFACT_DC_DEFAULTS.get(art, []):
                    if dc not in direct_dcs:
                        direct_dcs.append(dc)
            for aid in matched:
                for dc in tech_to_dc.get(aid, []):
                    if dc not in direct_dcs and dc not in indirect_dcs:
                        indirect_dcs.append(dc)

        d3_data["data_components_direct"] = direct_dcs
        d3_data["data_components_indirect"] = indirect_dcs
        d3_data["countered_attack_techniques"] = list(matched.values())

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(d3fend_techniques, f, indent=2, ensure_ascii=False)

    print(f"Matrice générée : {output_path} ({len(d3fend_techniques)} techniques D3FEND)")


if __name__ == "__main__":
    data_dir = Path("DATA")
    parser = argparse.ArgumentParser(description="Génère DATA/d3fend_attack_matrix.json depuis D3FEND et ATT&CK.")
    parser.add_argument("--d3fend", type=Path, default=data_dir / "d3fend (1).json")
    parser.add_argument("--output", type=Path, default=data_dir / "d3fend_attack_matrix.json")
    parser.add_argument("--mobile", type=Path, default=data_dir / "mobile-attack.json")
    parser.add_argument("--ics", type=Path, default=data_dir / "ics-attack.json")
    parser.add_argument("--enterprise", type=Path, default=data_dir / "enterprise-attack.json")
    args = parser.parse_args()

    generate_matrix(
        d3fend_path=args.d3fend,
        output_path=args.output,
        attack_paths=[args.mobile, args.ics, args.enterprise],
    )
