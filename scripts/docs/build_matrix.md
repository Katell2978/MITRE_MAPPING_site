# Documentation technique — Script ETL `build_matrix.py`

## 1. Objectif

`build_matrix.py` réalise la phase **ETL** (Extraction, Transformation, Chargement) hors-ligne permettant de consolider l'ontologie défensive **MITRE D3FEND** (et sa *Digital Artifact Ontology*) avec les référentiels offensifs **MITRE ATT&CK** afin de produire le fichier statique `DATA/d3fend_attack_matrix.json` consommé par l'interface Web (`index.html`).

---

## 2. Entrées et sortie attendues

Tous les fichiers sources et la sortie par défaut sont localisés dans le répertoire `DATA/` :

| Type | Fichier par défaut | Rôle dans le traitement |
| :--- | :--- | :--- |
| **Entrée D3FEND** | `DATA/d3fend (1).json` | Graphe ontologique (`@graph`) contenant les techniques défensives (`d3f:d3fend-id`), artefacts numériques, verbes d'action et liens `d3f:counters`. |
| **Entrée ATT&CK (priorité 1)** | `DATA/mobile-attack.json` | Bundle STIX 2.1 *Mobile* (optionnel si absent) pour enrichir techniques, tactiques et relations `detects` $\rightarrow$ *Data Components*. |
| **Entrée ATT&CK (priorité 2)** | `DATA/ics-attack.json` | Bundle STIX 2.1 *ICS* (optionnel si absent) pour enrichir techniques, tactiques et *Data Components*. |
| **Entrée ATT&CK (priorité 3)** | `DATA/enterprise-attack.json` | Bundle STIX 2.1 *Enterprise* (optionnel si absent) pour compléter les techniques, tactiques et *Data Components*. |
| **Sortie consolidée** | `DATA/d3fend_attack_matrix.json` | Dictionnaire JSON indexé par `d3fend_id` prêt pour le chargement `fetch("./DATA/d3fend_attack_matrix.json")` dans le navigateur. |

---

## 3. Étapes de fonctionnement

1. **Indexation du graphe D3FEND (`@graph`)**
   * Construit les tables de correspondance des identifiants (`@id`), libellés (`rdfs:label`) et hiérarchies (`rdfs:subClassOf`) via `extract_iris()`.
   * Détermine la tactique D3FEND (`Model`, `Harden`, `Detect`, `Isolate`, `Evict`, `Verify`, ou `Other`) en remontant récursivement `rdfs:subClassOf` (`infer_tactic()`).

2. **Chargement prioritaire des bundles STIX ATT&CK (`load_attack_stix()`)**
   * Parcourt les fichiers dans l'ordre `mobile-attack.json`, `ics-attack.json`, puis `enterprise-attack.json` (le premier bundle définissant un `attack_id` conserve la priorité).
   * Reconstitue le nom complet des *Data Components* au format `Data Source: Data Component` à partir des objets `x-mitre-data-source` et `x-mitre-data-component`.
   * Associe chaque technique (`attack-pattern` non révoquée) à ses *Data Components* via les relations STIX `relationship_type == "detects"`.

3. **Extraction des techniques défensives et offensives**
   * **Techniques D3FEND (`d3f:d3fend-id`) :** collecte les artefacts pivots associés aux verbes défensifs (`DEFENSIVE_VERBS` : `d3f:authenticates`, `d3f:verifies`, `d3f:filters`, `d3f:monitors`, `d3f:encrypts`, `d3f:isolates`, `d3f:analyzes`, `d3f:maps`, `d3f:hardens`) ainsi que les cibles explicites de `d3f:counters`.
   * **Techniques ATT&CK dans le graphe D3FEND (`d3f:attack-id`) :** indexe les artefacts manipulés selon les verbes offensifs (`OFFENSIVE_VERBS` : `d3f:modifies`, `d3f:executes`, `d3f:blocks`, `d3f:produces`, `d3f:accesses`, `d3f:impairs`) et enrichit les métadonnées avec les données STIX si disponibles.

4. **Corrélation et résolution des Data Components**
   * Rapproche chaque technique D3FEND des techniques ATT&CK partageant un artefact pivot commun, puis ajoute les liens explicites `d3f:counters` non encore présents.
   * Pour les techniques de tactique `Detect`, renseigne :
     * `data_components_direct` : projection directe depuis les artefacts pivots (`ARTIFACT_DC_DEFAULTS`).
     * `data_components_indirect` : *Data Components* liés aux techniques ATT&CK contrées via les relations STIX `detects` (sans doublon avec les directs).

5. **Sérialisation JSON**
   * Crée le dossier parent si nécessaire et écrit `DATA/d3fend_attack_matrix.json` en UTF-8 indenté.

---

## 4. Exécution

```bash
python build_matrix.py
