# CVE Batch & Attack Path Analyzer

L'outil aide à **trier des CVE, identifier des primitives RCE/LPE et suggérer des chemins d'attaque**. 
Les résultats sont des **heuristiques de préqualification**, et non une preuve d'exploitabilité ni une TARA.

## 1. Présentation de la page

Application Web **monopage**, analyse un lot d'identifiants CVE en combinant les données NVD, le catalogue CISA KEV et des résumés locaux de CISA Vulnrichment. 

Elle affiche :

1. **Saisie et import** de CVE, seuil de score CVSS, hypothèse d'exposition publique (PE), configuration des services « root » ;
2. **Indicateurs** : nombre de CVE, répartition CVSS v4/v3, KEV/Vulnrichment, RCE/LPE, types de CPE réseau/OS/matériel ;
3. **Synthèse par panier d'attaque** (1A, 1B, 2A, 2B, 3, 4), avec nombre de CVE et nombre « automatisables » pour les quatre premiers paniers ;
4. **Tableau détaillé** par CVE : CWE, CPE, CVSS, KEV, Vulnrichment, RCE/LPE, automatisabilité, résultat SSVC, panier et description ;
5. **Répartition par CWE**, avec compteurs CVE, automatisables, RCE, LPE et KEV.

Les lignes des tableaux peuvent être filtrées par recherche textuelle, type CPE, primitive/statut, panier et CWE ; le tableau détaillé propose aussi des tris par CVSS, panier, KEV ou identifiant CVE.

## 2. Technologies, imports et dépendances

### Imports front-end

| Élément | Mode | Usage |
|---|---|---|
| Tailwind CSS | `<script src="https://cdn.tailwindcss.com">` | Mise en forme, grilles, composants, mode sombre et couleurs personnalisées |
| Google Fonts | `@import` de `Inter` et `JetBrains Mono` | Typographie |
| JavaScript natif | Script embarqué dans la page | Requêtes `fetch`, analyse, calculs, filtres, export |
| API du navigateur | `FileReader`, `localStorage`, `AbortController`, `Blob`, `URL.createObjectURL` | Import de fichiers, cache KEV, délais réseau et téléchargement JSON |

Il n'y a **ni framework JavaScript applicatif**, ni module `import` ES, ni dépendance Node/npm, ni serveur applicatif dans ce fichier. Une connexion réseau reste nécessaire pour les CDN et les sources de données distantes.

### Fichiers et arborescence attendus

```text
site/
├── cvelist-2-corrige.html
└── data/
    └── vulnrichment_summary/
        ├── cve_2017.json
        ├── cve_2021.json
        ├── cve_2024.json
        └── cve_<ANNEE>.json  # un fichier par année de CVE consultée
```

Les fichiers `data/vulnrichment_summary/cve_<ANNEE>.json` **ne sont pas embarqués** dans le HTML et doivent être publiés à côté de la page si l'enrichissement local est souhaité. Leur présence effective n'est pas vérifiable à partir du seul HTML. Les entrées attendues sont indexées par identifiant CVE (`"CVE-YYYY-NNNN"`) et contiennent soit un conteneur ADP CISA, soit un objet avec `adp`, soit une structure `containers.adp`.

**Exécution recommandée :** servir le dossier via un serveur HTTP(S) statique, puis ouvrir l'URL de la page. Une ouverture directe en `file://` peut empêcher les requêtes `fetch` vers les JSON locaux selon les règles du navigateur. L'accès NVD/KEV dépend aussi des politiques CORS, des proxys, des restrictions réseau et de la disponibilité des services.

## 3. Sources de données consultées

| Source | URL / chemin appelé | Informations utilisées | Remarques |
|---|---|---|---|
| **NVD (NIST), API CVE 2.0** | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE-ID>` | Description, date de publication, CVSS, CWE, CPE, références marquées `Exploit` | Une requête par CVE ; API sans clé dans le code |
| **CISA KEV**, source prioritaire | `https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json` | Ensemble des `cveID` du catalogue | Téléchargement du catalogue complet au chargement de la page |
| **CISA KEV**, secours | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Même information | Utilisée si la première source échoue |
| **CISA Vulnrichment**, résumé local | `data/vulnrichment_summary/cve_<ANNEE>.json` | Conteneur ADP : options SSVC, CVSS, CWE, date de mise à jour | **Aucun appel direct** au dépôt distant `cisagov/vulnrichment` |

### Disponibilité et cache

- **KEV :** essai séquentiel des deux URL, avec délai maximal de **20 s par tentative** ; si elles échouent, utilisation possible du dernier catalogue enregistré dans `localStorage` sous la clé `kevIdsCacheV1`. Le badge indique source en ligne, cache daté ou indisponibilité. Le cache n'a **pas de durée d'expiration imposée**.
- **Vulnrichment :** chargement à la demande du fichier correspondant à l'année de chaque CVE. Les promesses sont mises en cache en mémoire par année. En cas d'absence/erreur du fichier ou de l'entrée CVE, l'enrichissement est considéré absent.
- **NVD :** temporisation d'au moins **6,5 s entre les départs de requêtes**, délai d'abandon de **30 s**, jusqu'à **3 essais**, avec attente de **35 s entre essais**. Les codes HTTP 400/404 sont traités comme « pas de fiche » ; après échec définitif, les champs NVD restent indisponibles.
- Les données NVD et Vulnrichment d'une CVE sont demandées **en parallèle** ; les CVE du lot sont traitées **successivement**.
- **Point de vigilance :** si KEV est inaccessible et sans cache, une CVE peut être affichée « hors KEV » faute de données ; cela ne démontre pas son absence du catalogue.

## 4. Saisie, import et export

### Saisie manuelle et import

- Saisir/coller des CVE séparées par espaces, virgules, points-virgules ou retours à la ligne.
- **Importer un fichier** `.txt`, `.csv` ou `.json` via `FileReader.readAsText`. Le contenu est analysé comme du **texte brut** : le code **ne parse pas** les colonnes CSV ni la structure JSON ; il extrait simplement les identifiants correspondant à l'expression `CVE-\d{4}-\d{4,}`.
- Les identifiants sont convertis en majuscules et **dédupliqués**, dans l'ordre de première apparition.
- **Charger Exemple Multi-Cibles** préremplit : `CVE-2017-14491`, `CVE-2021-3493`, `CVE-2020-11292`, `CVE-2024-3094`, `CVE-2023-41913`.
- **Effacer** vide la zone de saisie ; cela ne purge pas explicitement les résultats d'une analyse précédente.

### Export

Après une analyse, **Exporter Résultats (JSON)** télécharge `cve_analyse_YYYY-MM-DD.json` :

```json
{
  "generatedAt": "horodatage ISO 8601",
  "totalEvaluated": 0,
  "results": []
}
```

Chaque entrée de `results` comprend notamment l'identifiant CVE, la description, les CWE/CPE, le score/vecteur CVSS, les indicateurs KEV/Vulnrichment, les références d'exploit NVD, les indicateurs RCE/LPE/root, les points SSVC et le panier. **L'export contient `allResults`**, donc toutes les CVE traitées, et **pas seulement les lignes filtrées ou au-dessus du seuil**. Les paniers ne sont recalculés que pour les CVE au-dessus du seuil actif : les paniers exportés pour les autres peuvent donc être des valeurs initiales ou anciennes.

## 5. Chaîne de traitement et règles de qualification

1. **Normaliser** et dédupliquer la liste des CVE.
2. **Charger/relire KEV**, si nécessaire.
3. Pour chaque CVE, **interroger NVD** et **lire le résumé Vulnrichment local** correspondant à son année.
4. **Extraire et fusionner** les CWE NVD + ADP CISA ; ignorer `NVD-CWE-NOINFO` et `NVD-CWE-OTHER`.
5. **Sélectionner le CVSS** selon la priorité réelle du code :
   1. CVSS **v4.0 Vulnrichment** ;
   2. CVSS **v4.0 NVD** ;
   3. CVSS **v3.1/v3.0 Vulnrichment** ;
   4. CVSS **v3.1 NVD** ;
   5. CVSS **v3.0 NVD** ;
   6. CVSS Vulnrichment sans version reconnue ;
   7. à défaut, **score 0**, version `N/A`.
6. **Extraire les CPE** des configurations NVD (`cpeMatch` dont `vulnerable` n'est pas `false`) ; classer les cibles à l'aide du type CPE (`o` pour OS, `h` pour matériel) et de mots-clés dans les CPE/descriptions. Les catégories **NETWORK**, **OS**, **HARDWARE** peuvent se cumuler ; **APP** est la catégorie par défaut.
7. **Inférer RCE/LPE/root** :
   - **RCE** : vecteur d'attaque `NETWORK` ou adjacent **et** (impact confidentialité/intégrité élevé **ou** termes d'exécution de code/injection/débordement **ou** CWE sélectionnées : 119, 120, 122, 787, 78, 94, 416, 502).
   - **LPE** : vecteur `LOCAL` **ou** CPE noyau Linux, **et** (mots-clés d'élévation de privilèges **ou** CWE 269, 264, 284, 732, 416 **ou** noyau Linux).
   - **Root** : présence d'un mot-clé configurable dans les CPE ou la description ; valeurs initiales : `linux_kernel`, `mdm9628`, `dnsmasq`, `dhcpcd`, `strongswan`, `wpa_supplicant`, `busybox`, `dlt-daemon`.
8. **Évaluer SSVC** (section 7), puis **attribuer les paniers** sur l'ensemble des CVE au-dessus du seuil CVSS sélectionné.
9. **Mettre à jour** KPI, tableaux, filtres et synthèse CWE.

Le bouton **Services Root** permet de modifier la liste des mots-clés et de recalculer les résultats déjà chargés. Le bouton **Exposition (PE)** modifie le point de décision SSVC pour **toutes** les CVE de l'analyse ; il ne mesure pas l'exposition réelle de chaque actif.

### Automatisabilité

Le code déclare une CVE **automatisable** uniquement si les quatre conditions CVSS suivantes sont réunies :

- `AV = NETWORK` (ou `N`) ;
- `AC = LOW` (ou `L`) ;
- `PR = NONE` (ou `N`) ;
- `UI = NONE` (ou `N`).

C'est un **proxy basé sur CVSS**, non une démonstration d'automatisation. La qualification dépend de la présence et de la normalisation des métriques dans la source choisie.

## 6. Paniers d'attaque : définition et priorité

Les paniers sont attribués **dans l'ordre ci-dessous** : la première règle satisfaite gagne. `Signal` signifie `SSVC.E != None` (KEV, exploitation active/PoC Vulnrichment ou référence NVD marquée `Exploit`). Les prédicats « existe une RCE/LPE » sont évalués **sur tout le lot au-dessus du seuil**, et non sur un même équipement ou une chaîne démontrée.

| Panier | Libellé affiché | Conditions d'affectation dans le code | Interprétation |
|---|---|---|---|
| **1A** | RCE Root Directe (KEV) | CVE **RCE + Root + KEV** | Hypothèse d'exécution distante sur un composant identifié comme root, avec exploitation connue KEV |
| **1B** | RCE Root Directe (PoC/Exploit) | CVE **RCE + Root + Signal**, hors 1A | Hypothèse d'accès root direct avec signal d'exploit, sans satisfaire 1A |
| **2A** | Chaîne RCE + LPE (KEV) | **RCE non-root + Signal**, existence d'une **LPE avec Signal** dans le lot, et (**RCE KEV** ou présence d'une **LPE KEV**) ; **ou** CVE **LPE + Signal**, existence d'une **RCE avec Signal**, et (**LPE KEV** ou présence d'une **RCE KEV**) | Chaîne hypothétique comportant au moins un élément KEV |
| **2B** | Chaîne RCE + LPE (PoC) | **RCE non-root + Signal** et existence d'une **LPE avec Signal** ; **ou** **LPE + Signal** et existence d'une **RCE avec Signal**, hors 2A | Chaîne hypothétique RCE/LPE avec signaux d'exploit, sans condition KEV de 2A |
| **3** | Primitive Isolée | CVE **RCE ou LPE**, avec **Signal**, hors paniers précédents | Primitive identifiée sans chaîne retenue |
| **4** | Menaces Latentes / Hygiène | Tous les autres cas | Pas de primitive avec signal suffisant selon ces règles |

**Attention :** une CVE LPE et une CVE RCE sur **des produits sans lien** peuvent former artificiellement un panier 2A/2B. Le code ne vérifie **ni la compatibilité des CPE**, ni l'ordre des étapes, ni les prérequis, ni les privilèges obtenus. Les libellés « Root » et « chaîne » sont donc **indicatifs**.

Dans la synthèse, la colonne **« Dont automatisables »** est affichée uniquement pour **1A, 1B, 2A et 2B** ; elle compte les CVE dont `ssvc.isAutomatable` est vrai. Son absence pour 3 et 4 ne signifie pas qu'aucune CVE de ces paniers n'est automatisable.

## 7. Arbre de décision SSVC implémenté

La page utilise une **table de correspondance « CISA Coordinator » codée en dur** (`CISA_COORDINATOR_MAPPING`) avec **quatre points de décision** et **quatre sorties**. Il s'agit du **modèle effectivement implémenté dans cette page**, pas d'une validation formelle de conformité à toutes les variantes de SSVC.

### 7.1 Points de décision

| Point | Valeurs | Calcul dans la page |
|---|---|---|
| **E — Exploitation** | `Active`, `PoC`, `None` | `Active` si CVE dans KEV, sinon si Vulnrichment indique Active ; `PoC` si Vulnrichment indique PoC, sinon si NVD possède au moins une référence avec tag `Exploit` ; sinon `None`. **Priorité : KEV > Vulnrichment Active > Vulnrichment PoC > références NVD > aucune preuve**. |
| **A — Automatable** | `Yes`, `No` | `Yes` si AV réseau + AC faible + PR aucun + UI aucune ; sinon `No`. |
| **TI — Technical Impact** | `Total`, `Partial` | `Total` seulement si impacts CVSS **C = HIGH, I = HIGH et A = HIGH** simultanément ; sinon `Partial`. |
| **PE — Public Exposure** | `High`, `Low` | Valeur du commutateur global **Exposition (PE)** : coché (par défaut) = `High`, décoché = `Low`. |

### 7.2 Arbre logique complet (24 feuilles)

Lire de gauche à droite : **E → A → TI → PE → décision**. Les lignes `High / Low` correspondent aux deux branches PE. La table ci-dessous reproduit exactement les **24 combinaisons** présentes dans le JavaScript.

| E | A | TI | PE = High | PE = Low |
|---|---|---|---|---|
| Active | Yes | Total | **Act** | **Act** |
| Active | Yes | Partial | **Act** | **Attend** |
| Active | No | Total | **Act** | **Attend** |
| Active | No | Partial | **Attend** | **Attend** |
| PoC | Yes | Total | **Act** | **Attend** |
| PoC | Yes | Partial | **Attend** | **Track\*** |
| PoC | No | Total | **Attend** | **Track\*** |
| PoC | No | Partial | **Track\*** | **Track** |
| None | Yes | Total | **Attend** | **Track\*** |
| None | Yes | Partial | **Track\*** | **Track** |
| None | No | Total | **Track\*** | **Track** |
| None | No | Partial | **Track** | **Track** |

**Sens opérationnel indicatif des sorties :**

- **Act** : traiter prioritairement, déclencher une action de remédiation/mitigation adaptée.
- **Attend** : organiser une prise en charge et un suivi rapproché.
- **Track\*** : suivi renforcé, avec réévaluation en cas d'évolution des preuves ou de l'exposition.
- **Track** : surveillance et gestion selon le cycle de vulnérabilités habituel.

Ces descriptions sont des **interprétations opérationnelles** : le HTML affiche les étiquettes mais ne définit ni SLA ni délai de remédiation. Un repli est codé si aucune ligne ne correspond, mais les 24 combinaisons nominales sont couvertes.

### 7.3 Exemple de parcours

Une CVE présente dans KEV (`E=Active`), avec AV réseau/AC faible/PR aucun/UI aucune (`A=Yes`), des impacts C/I/A tous élevés (`TI=Total`) et le commutateur PE coché (`PE=High`) produit **Act**. Si le commutateur PE est décoché, cette combinaison reste **Act**.

## 8. Filtres, seuil et recalcul

- Le **seuil CVSS** propose `≥ 0`, `≥ 4`, `≥ 7` et `≥ 9`. Il s'applique aux KPI, paniers, synthèse CWE et tableau détaillé ; les CVE traitées sous le seuil restent dans `allResults` et dans l'export JSON.
- Les filtres du **tableau détaillé** (recherche, CPE, RCE/LPE/automatisable/KEV/Vulnrichment, panier) ne changent pas les KPI ni la synthèse par panier.
- Cliquer sur une ligne de la **synthèse par panier** applique le filtre correspondant au tableau détaillé ; cliquer sur une **CWE** place ce code dans la recherche textuelle.
- Changer le seuil, le commutateur PE ou la liste des services root déclenche un **recalcul local**, sans nouvelle interrogation NVD/Vulnrichment.

## 9. Limites, précautions et pistes d'amélioration

1. **RCE/LPE/root inférés par heuristiques** : faux positifs/négatifs possibles. Le simple mot-clé `linux_kernel` peut qualifier « root » ou LPE sans prouver le niveau de privilège réellement acquis.
2. **Chaînes RCE + LPE inter-CVE** : pas de corrélation par ECU, version, architecture, CPE commun ou prérequis ; ne pas présenter les paniers 2A/2B comme des chemins d'attaque validés.
3. **SSVC simplifié** : `TI` réduit à trois impacts CVSS élevés, `PE` global, `A` calculé à partir de quatre métriques CVSS. Les champs SSVC Vulnrichment autres que l'exploitation ne pilotent pas directement la décision.
4. **Références NVD** : toute référence portant le tag `Exploit` entraîne `E=PoC`, même sans vérification de la qualité ou de la disponibilité du code d'exploitation.
5. **Échec de source ≠ absence de vulnérabilité** : NVD, KEV et résumés locaux peuvent être indisponibles, incomplets ou obsolètes. Le score `0` peut signifier **donnée CVSS absente**, pas gravité nulle.
6. **CVSS v4/v3** : les métriques v4 peuvent être représentées différemment des champs v3 ; les tests de `RCE`, `LPE`, `A` et `TI` doivent être vérifiés sur des cas réels v4. Le code n'analyse pas systématiquement le vecteur `vectorString` pour reconstruire tous les champs.
7. **Import JSON/CSV textuel** : aucune validation de schéma, aucune extraction structurée de colonnes, aucun contrôle de taille de fichier.
8. **Cache et traçabilité** : dater/versionner les résumés Vulnrichment, exposer la fraîcheur des sources et distinguer « absent » de « non consultable ».
9. **Export** : recalculer tous les paniers avant export, ou préciser leur état pour les CVE sous le seuil ; envisager un export limité aux résultats filtrés en option.
10. **Sécurité et confidentialité** : les identifiants CVE sont envoyés à l'API NVD depuis le navigateur ; le catalogue KEV et les CDN sont téléchargés depuis des domaines tiers. Aucune liste d'actifs internes n'est requise par le code actuel.

## 10. Fonctions JavaScript principales

| Fonction | Rôle |
|---|---|
| `parseCveList` | Extraction et déduplication des CVE |
| `loadKevCatalog` | Chargement KEV et cache local |
| `getLocalVulnrichmentYear`, `fetchVulnrichment` | Lecture des résumés ADP annuels |
| `fetchNvdCve`, `nvdThrottle` | Requêtes NVD, régulation et nouvelles tentatives |
| `extractBestCvss` | Sélection du CVSS prioritaire |
| `extractCpesFromNvd`, `classifyCpeTypes` | Extraction/classification CPE |
| `checkRCE`, `checkLPE`, `isRootTarget` | Heuristiques des primitives et cibles root |
| `evaluateSSVC` | Calcul E/A/TI/PE et décision SSVC |
| `assignBaskets` | Affectation des six paniers |
| `analyzeCveList`, `recomputeAll` | Orchestration et recalcul |
| `renderTable`, `renderBasketSummary`, `renderCweBreakdown`, `updateKpis` | Restitution |


**Périmètre de cette documentation :** comportement constaté dans le **code source** de `cvelist-2-corrige.html`. Elle ne certifie ni le fonctionnement des endpoints à l'instant de lecture, ni la disponibilité des fichiers JSON locaux, ni l'exactitude des qualifications de sécurité obtenues pour des CVE réelles.
