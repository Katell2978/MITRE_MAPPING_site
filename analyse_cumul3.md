### Fonctionnement d'analyse_cumul3.html (v3 / v4) 

Ce document décrit comment fonctionne la page analyse_cumul3.html

## 1. Architecture des données
La page utilise NVD et cisagov/vulnrichment pour l'enrichissement CISA, et CISA KEV

# CISA Vulnrichment (data/vulnrichment_summary/)
Résumés annuels cve_AAAA.json (conteneurs ADP CISA, métriques, problemTypes / CWE, signaux d'exploitation active) téléchargés par scirpts
Lecture prioritaire en chemin relatif (./data/vulnrichment_summary/cve_AAAA.json sur HTTP/GitHub Pages)

# NVD (script/build_nvd_from_fkie.py + .github/workflows/update-nvd-summary.yml)
Script Python qui télécharge les archives .json.xz depuis les releases fkie-cad/nvd-json-data-feeds 
Workflow planifié tous les jours à 03:00 UTC (et déclenchable manuellement via workflow_dispatch avec recent ou full).

# CISA KEV
 Chargement au démarrage avec repli sur le cache local localStorage (kevCacheV4) si le réseau ou CORS bloque la source distante.
==> A faire évoluer 

# SBOM & VEX
Import local (CycloneDX, SPDX, CSV, JSON cpeList ; OpenVEX / JSON VEX). 
Neutralisation des états not_affected, fixed, false_positive, non_applicable lorsque le filtre VEX est actif.

## 2- Flux d'exécution dans analyse_cumul3.html
# Initialisation (DOMContentLoaded)
Préremplit la Liste Rouge Root si non chargée (a remplacer par liste en dur).
Charge le catalogue CISA KEV (ou son cache local) et met à jour l'indicateur VEX.
Chargement des entrées
SBOM et/ou VEX via les sélecteurs de fichiers (ou bouton Charger SBOM de démo).

Option Clé API NVD v2.0 (optionnelle pour les requêtes live résiduelles) et Seuil CVSS minimal.

# Audit SBOM (runAudit)
Parcourt les composants SBOM et récupère les CVE correspondantes (avec pagination resultsPerPage=2000, 
déduplication id::component et garde-fou anti faux-positifs isCpeActuallyVulnerableInCve sur vulnerable:false).
Enrichit les CVE uniques via fetchCisaEnrichment(cveId) (1 chargement par année mise en cache), fusionne les CWE et met à jour les indicateurs RCE / LPE / PoC.

# Qualification, paniers & SSVC (assignBasketsAndSsvc)
Croise KEV, VEX, rôle Root/RCE/LPE et automatisabilité pour affecter les paniers P1A, P1B, P2A, P2B, P3, P4 (ou VEX_EXCLUDED) et calculer la décision SSVC.

# Restitution & exports
Met à jour les KPI, la cartographie des chemins d'attaque, l'analyse cumulée, le panier unitaire, la matrice AFR et le tableau paginé (filtres recherche, panier, SSVC, KEV, masquage VEX).

# Exporte les résultats en CSV ou JSON.
 Pas encore testé
Taille des fichiers Git : sur fkie-cad/nvd-json-data-feeds, privilégier recent en routine quotidienne et surveiller le poids des cve_AAAA.json avant de pousser un full dans Git.

Bascule complète NVD hors-API : pour supprimer totalement les appels live à services.nvd.nist.gov pendant runAudit, branchez nvdLookup et nvdLookupByCve sur le cache annuel data/nvd_summary/cve_AAAA.json produit par le workflow.
