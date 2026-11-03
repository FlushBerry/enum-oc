#!/bin/bash
# ============================================================================
#
#   ██████╗  ██████╗    ███████╗███╗   ██╗██╗   ██╗███╗   ███╗
#  ██╔═══██╗██╔════╝    ██╔════╝████╗  ██║██║   ██║████╗ ████║
#  ██║   ██║██║         █████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
#  ██║   ██║██║         ██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║
#  ╚██████╔╝╚██████╗    ███████╗██║ ╚████║╚██████╔╝██║  ╚═╝ ██║
#   ╚═════╝  ╚═════╝    ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝
#
#  OC_ENUM v2.1 — OpenShift / Kubernetes Security Enumeration & Audit
#  Inspired by LinPEAS/WinPEAS methodology
#
#  Usage:
#    ./oc_enum.sh                         # Tous les checks passifs
#    ./oc_enum.sh -p 1,2,3                # Familles spécifiques
#    ./oc_enum.sh -n my-namespace         # Namespace cible
#    ./oc_enum.sh --intrusive             # Inclut les tests intrusifs
#    ./oc_enum.sh --generate-pod          # Génère le YAML du pod d'audit
#    ./oc_enum.sh -h                      # Aide
#
#  Familles de checks :
#    0  — Prérequis & Environnement
#    1  — Contexte & Identité
#    2  — RBAC & Permissions
#    3  — Pods & Workloads
#    4  — Secrets & ConfigMaps
#    5  — Variables d'environnement
#    6  — Réseau, Routes & Services
#    7  — SCC (SecurityContextConstraints)
#    8  — Stockage (PV/PVC)
#    9  — Logs & Fuites de credentials
#    10 — Images & Registries
#    11 — CRDs & Opérateurs
#    12 — Quotas, Limits & ResourceQuotas
#    13 — Audit & Compliance
#    14 — Cloud Metadata & SSRF
#    15 — ServiceAccounts & Tokens
#    16 — Certificats & TLS
#    17 — OAuth & Identity Providers
#    18 — Cluster Infrastructure (si admin)
#    19 — Points positifs de sécurité
#    20 — [INTRUSIF] Création pod d'audit
#
# ============================================================================

set -o pipefail
# Les rapports peuvent contenir des credentials décodés.
umask 077

# ============================================================================
# CONSTANTES & CONFIG
# ============================================================================
VERSION="2.1"
SCRIPT_NAME="oc_enum"

# Couleurs
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
WHITE='\033[1;37m'
ORANGE='\033[0;33m'
GRAY='\033[0;90m'
NC='\033[0m'
BOLD='\033[1m'
UNDERLINE='\033[4m'
DIM='\033[2m'

# Niveaux de criticité (style PEASS)
CRIT_ICON="💀"
HIGH_ICON="🔴"
MED_ICON="🟠"
LOW_ICON="🟡"
INFO_ICON="🔵"
OK_ICON="🟢"
HINT_ICON="💡"

# Config par défaut
NS=""
INTRUSIVE=false
GENERATE_POD=false
FAMILIES_FILTER=""
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTDIR=""
LOGFILE=""
ROLE=""
CURRENT_USER=""
CURRENT_TOKEN=""
CLUSTER_URL=""
OC_VERSION=""
K8S_VERSION=""

# Compteurs globaux
TOTAL_CRITICAL=0
TOTAL_HIGH=0
TOTAL_MEDIUM=0
TOTAL_LOW=0
TOTAL_INFO=0
TOTAL_OK=0

# ============================================================================
# FONCTIONS UTILITAIRES
# ============================================================================

usage() {
  cat <<EOF
${BOLD}OC_ENUM v${VERSION}${NC} — OpenShift Security Enumeration & Audit

${BOLD}Usage:${NC}
  $0 [OPTIONS]

${BOLD}Options:${NC}
  -n, --namespace NS        Namespace de départ (défaut: projet courant ; phases 2/4 multi-namespace)
  -p, --parts FAMILIES      Familles à exécuter, séparées par des virgules
                             Ex: -p 1,2,3,4
  -i, --intrusive           Active les tests intrusifs (création de pods, etc.)
  -g, --generate-pod        Génère le YAML du pod d'audit + commandes
  -o, --output DIR          Répertoire de sortie (défaut: oc_enum_TIMESTAMP)
  -q, --quiet               Réduit la verbosité
  -h, --help                Affiche cette aide

${BOLD}Familles de checks :${NC}
  ${CYAN} 0${NC}  — Prérequis & Environnement
  ${CYAN} 1${NC}  — Contexte & Identité
  ${CYAN} 2${NC}  — RBAC & Permissions
  ${CYAN} 3${NC}  — Pods & Workloads
  ${CYAN} 4${NC}  — Secrets & ConfigMaps
  ${CYAN} 5${NC}  — Variables d'environnement
  ${CYAN} 6${NC}  — Réseau, Routes & Services
  ${CYAN} 7${NC}  — SCC (SecurityContextConstraints)
  ${CYAN} 8${NC}  — Stockage (PV/PVC)
  ${CYAN} 9${NC}  — Logs & Fuites de credentials
  ${CYAN}10${NC}  — Images & Registries
  ${CYAN}11${NC}  — CRDs & Opérateurs
  ${CYAN}12${NC}  — Quotas, Limits & ResourceQuotas
  ${CYAN}13${NC}  — Audit & Compliance
  ${CYAN}14${NC}  — Cloud Metadata & SSRF
  ${CYAN}15${NC}  — ServiceAccounts & Tokens
  ${CYAN}16${NC}  — Certificats & TLS
  ${CYAN}17${NC}  — OAuth & Identity Providers
  ${CYAN}18${NC}  — Cluster Infrastructure (si admin)
  ${CYAN}19${NC}  — Points positifs de sécurité
  ${CYAN}20${NC}  — ${RED}[INTRUSIF]${NC} Création pod d'audit (requiert --intrusive)

${BOLD}Exemples :${NC}
  $0                                  # Tous les checks passifs
  $0 -n myproject -p 1,2,4            # Checks 1,2,4 sur myproject
  $0 --intrusive -p 20                # Créer le pod d'audit
  $0 --generate-pod                   # Affiche le YAML du pod sans le créer

${BOLD}Notes :${NC}
  - Par défaut, aucun test intrusif n'est exécuté
  - Les résultats sont sauvegardés dans un répertoire horodaté
  - Le script nécessite 'oc' installé et une session authentifiée

EOF
  exit 0
}

# --- Parsing des arguments ---
parse_args() {
  while [[  $# -gt 0 ]]; do
    case "$1" in
      -n|--namespace)
        NS="$2"
        shift 2
        ;;
      -p|--parts)
        FAMILIES_FILTER="$2"
        shift 2
        ;;
      -i|--intrusive)
        INTRUSIVE=true
        shift
        ;;
      -g|--generate-pod)
        GENERATE_POD=true
        shift
        ;;
      -o|--output)
        OUTDIR="$2"
        shift 2
        ;;
      -q|--quiet)
        QUIET=true
        shift
        ;;
      -h|--help)
        usage
        ;;
      *)
        echo -e "${RED}Option inconnue:  $1 ${NC}"
        usage
        ;;
    esac
  done
}

# --- Vérifier si une famille est dans le filtre ---
should_run() {
  local family="$1"
  if [ -z "$FAMILIES_FILTER" ]; then
    # Pas de filtre → tout exécuter sauf intrusif
    if [ "$family" -eq 20 ] && [ "$INTRUSIVE" = false ]; then
      return 1
    fi
    return 0
  fi
  echo ", $FAMILIES_FILTER," | grep -q ", $family,"
}

# --- Affichage ---
print_banner() {
  echo -e "${MAGENTA}${BOLD}"
  cat <<'BANNER'

   ██████╗  ██████╗    ███████╗███╗   ██╗██╗   ██╗███╗   ███╗
  ██╔═══██╗██╔════╝    ██╔════╝████╗  ██║██║   ██║████╗ ████║
  ██║   ██║██║         █████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
  ██║   ██║██║         ██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║
  ╚██████╔╝╚██████╗    ███████╗██║ ╚████║╚██████╔╝██║  ╚═╝ ██║
   ╚═════╝  ╚═════╝    ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝

BANNER
  echo -e "${NC}"
  echo -e "  ${CYAN}${BOLD}OpenShift Security Enumeration v${VERSION}${NC}"
  echo -e "  ${CYAN}Inspiré par LinPEAS/WinPEAS${NC}"
  echo -e "  ${DIM} $(date) ${NC}"
  echo ""
}

family_banner() {
  local num="$1"
  local title="$2"
  local icon="${3:-╋}"
  echo ""
  echo -e "${MAGENTA}${BOLD}╔══════════════════════════════════════════════════════════════════╗${NC}"
  echo -e "${MAGENTA}${BOLD}║ ${icon}  FAMILLE ${num} — ${title}$(printf '%*s' $((43 - ${#num} - ${#title})) '')║${NC}"
  echo -e "${MAGENTA}${BOLD}╚══════════════════════════════════════════════════════════════════╝${NC}"
  echo ""
}

section() {
  echo ""
  echo -e "  ${CYAN}${BOLD}━━━  $1 ━━━ ${NC}"
  echo ""
}

subsection() {
  echo -e "  ${BLUE}${BOLD}──  $1 ${NC}"
}

# Niveaux de finding
critical() {
  echo -e "  ${RED}${BOLD}${CRIT_ICON} [CRITICAL]  $1 ${NC}"
  TOTAL_CRITICAL=$((TOTAL_CRITICAL + 1))
  echo "[CRITICAL]  $1" >> "$LOGFILE"
}

high() {
  echo -e "  ${RED}${HIGH_ICON} [HIGH]  $1 ${NC}"
  TOTAL_HIGH=$((TOTAL_HIGH + 1))
  echo "[HIGH]  $1" >> "$LOGFILE"
}

medium() {
  echo -e "  ${ORANGE}${MED_ICON} [MEDIUM]  $1 ${NC}"
  TOTAL_MEDIUM=$((TOTAL_MEDIUM + 1))
  echo "[MEDIUM]  $1" >> "$LOGFILE"
}

low() {
  echo -e "  ${YELLOW}${LOW_ICON} [LOW]  $1 ${NC}"
  TOTAL_LOW=$((TOTAL_LOW + 1))
  echo "[LOW]  $1" >> "$LOGFILE"
}

info() {
  echo -e "  ${BLUE}${INFO_ICON} [INFO]  $1 ${NC}"
  TOTAL_INFO=$((TOTAL_INFO + 1))
  echo "[INFO]  $1" >> "$LOGFILE"
}

ok() {
  echo -e "  ${GREEN}${OK_ICON} [OK]  $1 ${NC}"
  TOTAL_OK=$((TOTAL_OK + 1))
  echo "[OK]  $1" >> "$LOGFILE"
}

hint() {
  echo -e "  ${YELLOW}${HINT_ICON} ${DIM}Commande: ${1}${NC}"
}

print_result() {
  local data="$1"
  local max_lines="${2:-30}"
  if [ -n "$data" ]; then
    echo "$data" | head -"$max_lines" | sed 's/^/      /'
    local total_lines
    total_lines=$(echo "$data" | wc -l)
    if [ "$total_lines" -gt "$max_lines" ]; then
      echo -e "      ${DIM}... (${total_lines} lignes au total, tronqué à ${max_lines})${NC}"
    fi
  fi
}

# --- Exécution de commande avec capture ---
run_cmd() {
  local desc="$1"
  shift
  local cmd="$*"
  local result
  result=$(eval "$cmd" 2>&1)
  local rc=$?

  if [  $rc -eq 0 ] && [ -n "$result" ] && ! echo "$result" | grep -qiE '^(error|forbidden|cannot|no resources)'; then
    info "$desc"
    print_result "$result"
    printf "\n=== %s ===\n%s\n" "$desc" "$result" >> "$LOGFILE"
    return 0
  else
    return 1
  fi
}

# --- can-i wrapper ---
can_i() {
  local result
  local verb="$1" resource="$2"
  shift 2
  case "$resource" in
    pods/exec|pods/attach|pods/log|pods/portforward|nodes/proxy|serviceaccounts/token|imagestreams/layers)
      result=$(oc auth can-i "$verb" "${resource%%/*}" --subresource="${resource#*/}" "$@" 2>/dev/null)
      ;;
    *) result=$(oc auth can-i "$verb" "$resource" "$@" 2>/dev/null) ;;
  esac
  local can_rc=$?
  CAN_I_STATE=unknown
  if [ "$can_rc" -eq 0 ] && [ "$result" = yes ]; then
    CAN_I_STATE=yes
    return 0
  fi
  if [[ "$result" == no || "$result" == "no - "* ]]; then
    CAN_I_STATE=no
    return 1
  fi
  return 2
}

# Capture sans perdre le code retour ni confondre stderr et données.
# Appeler directement : oc_capture variable oc get ... (pas dans $(...)).
oc_capture() {
  local _capture_dest="$1"
  shift
  local _capture_errfile _capture_output _capture_rc _capture_error
  _capture_errfile=$(mktemp "${TMPDIR:-/tmp}/oc-enum-error.XXXXXX") || return 1
  _capture_output=$("$@" 2>"$_capture_errfile")
  _capture_rc=$?
  _capture_error=$(cat "$_capture_errfile")
  rm -f "$_capture_errfile"
  printf -v "$_capture_dest" '%s' ''
  OC_CHECK_STATE=unknown
  if [ "$_capture_rc" -eq 0 ]; then
    printf -v "$_capture_dest" '%s' "$_capture_output"
    OC_CHECK_STATE=success
    return 0
  fi
  if printf '%s' "$_capture_error" | grep -qiE 'forbidden|(^|[^0-9])403([^0-9]|$)'; then
    OC_CHECK_STATE=denied
    info "NON VÉRIFIABLE : $* — accès refusé (403/Forbidden), aucune absence déduite"
  elif printf '%s' "$_capture_error" | grep -qiE 'NotFound|not found|doesn.t have a resource type|could not find the requested resource'; then
    OC_CHECK_STATE=unavailable
    info "NON VÉRIFIABLE : $* — objet ou API indisponible"
  else
    info "NON VÉRIFIABLE : $* — erreur de requête (code ${_capture_rc})"
  fi
  printf 'state=%s rc=%s command=%q detail=%q\n' "$OC_CHECK_STATE" "$_capture_rc" "$*" "$_capture_error" >> "${OUTDIR}/check_errors.log"
  return 1
}

# Une liste vide n'est confirmée que par une réponse JSON valide avec items=[].
oc_list_json() {
  local _list_dest="$1" _list_count_dest="$2"
  shift 2
  local _list_data _list_count
  printf -v "$_list_dest" '%s' ''
  printf -v "$_list_count_dest" '%s' ''
  oc_capture _list_data oc get "$@" -o json || return 1
  if ! _list_count=$(printf '%s' "$_list_data" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert isinstance(d,dict) and d.get("kind") != "Status" and isinstance(d.get("items"),list); print(len(d["items"]))' 2>/dev/null); then
    OC_CHECK_STATE=unknown
    info "NON VÉRIFIABLE : oc get $* — réponse JSON invalide ou python3 indisponible"
    return 1
  fi
  printf -v "$_list_dest" '%s' "$_list_data"
  printf -v "$_list_count_dest" '%s' "$_list_count"
}

# Valider aussi les objets avant de conclure sur un champ absent.
oc_object_json() {
  local _object_dest="$1"
  shift
  local _object_data
  printf -v "$_object_dest" '%s' ''
  oc_capture _object_data oc get "$@" -o json || return 1
  if ! printf '%s' "$_object_data" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert isinstance(d,dict) and isinstance(d.get("metadata"),dict) and d.get("kind") != "Status"' 2>/dev/null; then
    OC_CHECK_STATE=unknown
    info "NON VÉRIFIABLE : oc get $* — objet JSON invalide ou python3 indisponible"
    return 1
  fi
  printf -v "$_object_dest" '%s' "$_object_data"
}

check_network_policies() {
  section "NetworkPolicies"
  local policy_json policy_count
  hint "oc get networkpolicies -n ${NS} -o yaml"
  hint "oc get networkpolicies --all-namespaces -o yaml"
  if oc_list_json policy_json policy_count networkpolicies -n "$NS"; then
    printf '%s\n' "$policy_json" > "${OUTDIR}/networkpolicies.json"
    if [ "$policy_count" -eq 0 ]; then
      medium "Absence confirmée de NetworkPolicy dans ${NS} ; isolation réseau à vérifier avec les autres contrôles du cluster"
    else
      info "${policy_count} NetworkPolicies observées dans ${NS} ; leur présence seule ne prouve pas l'isolation"
      # Analyser chaque règle sans déduire la politique globale d'une seule policy.
      printf '%s' "$policy_json" | python3 -c '
import json,sys
for p in json.load(sys.stdin)["items"]:
    name=p["metadata"]["name"]
    spec=p.get("spec",{})
    print("      Policy: " + name)
    print("        podSelector=" + json.dumps(spec.get("podSelector",{})))
    types=spec.get("policyTypes")
    if types is None:
        types=["Ingress"] + (["Egress"] if spec.get("egress") else [])
    print("        policyTypes=" + ",".join(types))
    for direction,peer in (("ingress","from"),("egress","to")):
        for idx,rule in enumerate(spec.get(direction,[])):
            if not rule.get(peer):
                print("        " + direction + " règle " + str(idx) + ": pairs non restreints, ports=" + json.dumps(rule.get("ports",[])))
' 
    fi
  fi

  section "EgressNetworkPolicy (OpenShift)"
  hint "oc get egressnetworkpolicies.network.openshift.io -n ${NS} -o yaml"
  hint "oc get egressnetworkpolicies.network.openshift.io --all-namespaces -o yaml"
  if oc_list_json policy_json policy_count egressnetworkpolicies.network.openshift.io -n "$NS"; then
    printf '%s\n' "$policy_json" > "${OUTDIR}/egressnetworkpolicies.json"
    if [ "$policy_count" -eq 0 ]; then
      info "Aucune EgressNetworkPolicy observée dans ${NS} (liste vide confirmée) ; dépend du plugin réseau utilisé"
    else
      info "EgressNetworkPolicies observées dans ${NS}: ${policy_count}"
      print_result "$policy_json" 60
    fi
  fi
}

check_registry() {
  section "Registry interne OpenShift"
  local registry_json registry_count
  if oc_list_json registry_json registry_count services -n openshift-image-registry; then
    if [ "$registry_count" -gt 0 ]; then
      info "Services observés dans openshift-image-registry: ${registry_count}"
      print_result "$registry_json"
    else
      info "Liste des services vide dans openshift-image-registry"
    fi
  fi
  hint "oc get routes.route.openshift.io -n openshift-image-registry -o yaml"
  if oc_list_json registry_json registry_count routes.route.openshift.io -n openshift-image-registry; then
    printf '%s\n' "$registry_json" > "${OUTDIR}/registry_routes.json"
    if [ "$registry_count" -eq 0 ]; then
      info "Aucune route observée dans openshift-image-registry (liste vide confirmée)"
    else
      local route_name route_host route_tls route_insecure route_backend route_admitted
      while IFS=$'\t' read -r route_name route_host route_tls route_insecure route_backend route_admitted; do
        [ -z "$route_name" ] && continue
        info "Route observée ${route_name}: host=${route_host}, service=${route_backend}, TLS=${route_tls}, HTTP=${route_insecure}, admitted=${route_admitted}"
        case "$route_backend" in
          image-registry|docker-registry)
            if [ "$route_host" != '-' ] && { [ "$route_tls" = none ] || [ "$route_insecure" = Allow ]; }; then
              medium "Route du registry ${route_name} (${route_host}) : HTTP sans chiffrement autorisé par la configuration ; accessibilité/authentification non testées"
            fi
            ;;
        esac
      done < <(printf '%s' "$registry_json" | python3 -c '
import json,sys
for r in json.load(sys.stdin)["items"]:
    s=r.get("spec",{}); tls=s.get("tls") or {}
    admitted=any(c.get("type")=="Admitted" and c.get("status")=="True" for i in r.get("status",{}).get("ingress",[]) for c in i.get("conditions",[]))
    print("\t".join((r["metadata"]["name"],s.get("host") or "-",tls.get("termination") or "none",tls.get("insecureEdgeTerminationPolicy") or "None",s.get("to",{}).get("name") or "-",str(admitted))))
')
    fi
  fi
  if can_i get imagestreams/layers -n openshift; then
    info "Permission effective de lecture imagestreams/layers dans openshift ; aucune image récupérée et aucune vulnérabilité démontrée"
    hint "oc image info <registry>/<namespace>/<image>:<tag>"
  elif [ "$CAN_I_STATE" = unknown ]; then
    info "NON VÉRIFIABLE : permission de lecture imagestreams/layers dans openshift"
  fi
}


# --- Grep sensible dans du texte ---
SENSITIVE_PATTERN='(password|passwd|pwd|secret|token|jwt|id[_-]?token|refresh[_-]?token|session[_-]?token|api[_-]?key|x-api-key|credential|private[_-]?key|access[_-]?key|secret[_-]?key|jdbc|connection[_-]?string|database[_-]?url|db[_-]?url|db[_-]?pass|mongodb|redis|rabbitmq|smtp|bearer|authorization|oauth|webhook|slack[_-]?token|github[_-]?token|gitlab[_-]?token|aws[_-]?(access|secret)|azure[_-]?|gcp[_-]?|service[_-]?account|client[_-]?secret|signing[_-]?key|encryption[_-]?key|ssh[_-]?key|kubeconfig|admin[_-]?pass|root[_-]?pass|master[_-]?key|bootstrap[_-]?token|private[[:space:]_-]?key|pem)'
JWT_PATTERN='eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
PRIVATE_KEY_PATTERN='-----BEGIN (RSA |EC |OPENSSH |DSA |)?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----'
BASE64_SENSITIVE_PATTERN='(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|authorization|credential|private[_-]?key)[^[:alnum:]\n]{0,20}[A-Za-z0-9+/]{16,}={0,2}'

grep_sensitive() {
  local input
  local primary
  local advanced

  input=$(cat)
  primary=$(echo "$input" | grep -iE "$SENSITIVE_PATTERN" 2>/dev/null || true)
  advanced=$(echo "$input" | grep -E "$JWT_PATTERN|$PRIVATE_KEY_PATTERN|$BASE64_SENSITIVE_PATTERN" 2>/dev/null || true)
  printf "%s\n%s\n" "$primary" "$advanced" | sed '/^$/d' | awk '!seen[$0]++'
}

# --- Normaliser un compteur en entier (évite les cas "0\n0") ---
to_int() {
  local raw="$1"
  local n
  n=$(echo "$raw" | tr -cd '0-9\n' | tail -n1)
  if [ -n "$n" ]; then
    echo "$n"
  else
    echo "0"
  fi
}

# --- Décodage base64 des secrets ---
decode_secret_data() {
  local secret_name="$1"
  local ns="$2"
  local json
  json=$(oc get secret "$secret_name" -n "$ns" -o json 2>/dev/null)
  if [ -z "$json" ]; then
    return 1
  fi

  local stype
  stype=$(echo "$json" | python3 -c "import sys,json; print(json.load(sys.stdin).get('type','unknown'))" 2>/dev/null || echo "unknown")

  echo -e "      ${BOLD}Secret: ${secret_name}${NC} (type: ${stype})"

  if command -v python3 &>/dev/null; then
    echo "$json" | python3 -c "
import sys, json, base64
try:
    d = json.load(sys.stdin).get('data', {})
    if not d:
        print('      (vide)')
    for k, v in sorted(d.items()):
        try:
            decoded = base64.b64decode(v).decode('utf-8', errors='replace')
            # Tronquer les valeurs très longues
            if len(decoded) > 200:
                decoded = decoded[:200] + '...[TRONQUÉ]'
            print(f'      {k} = {decoded}')
        except Exception:
            print(f'      {k} = [données binaires]')
except Exception as e:
    print(f'      [erreur: {e}]')
" 2>/dev/null
  elif command -v base64 &>/dev/null; then
    echo "$json" | python3 -c "
import sys, json
d = json.load(sys.stdin).get('data', {})
for k in sorted(d.keys()):
    print(k + ':' + d[k])
" 2>/dev/null | while IFS=: read -r key val; do
      local decoded
      decoded=$(echo "$val" | base64 -d 2>/dev/null) || decoded="[binary]"
      echo "      ${key} = ${decoded}"
    done
  fi
}

# ============================================================================
# FAMILLE 0 — PRÉREQUIS & ENVIRONNEMENT
# ============================================================================
family_0_prereqs() {
  family_banner "0" "PRÉREQUIS & ENVIRONNEMENT" "🔧"

  # --- oc installé ? ---
  section "Vérification des outils"

  if ! command -v oc &>/dev/null; then
    critical "'oc' n'est pas installé ou pas dans le PATH"
    echo ""
    echo -e "  ${YELLOW}Pour installer oc :${NC}"
    echo -e "    ${DIM}# Via le miroir OpenShift${NC}"
    echo -e "    curl -LO https://mirror.openshift.com/pub/openshift-v4/clients/ocp/latest/openshift-client-linux.tar.gz"
    echo -e "    tar xzf openshift-client-linux.tar.gz"
    echo -e "    sudo mv oc kubectl /usr/local/bin/"
    echo ""
    echo -e "    ${DIM}# Via brew (macOS)${NC}"
    echo -e "    brew install openshift-cli"
    echo ""
    echo -e "    ${DIM}# Vérification${NC}"
    echo -e "    oc version"
    exit 1
  else
    ok "'oc' trouvé :  $(command -v oc)"
    OC_VERSION=$(oc version --client 2>/dev/null | head -1)
    info "Version oc client: ${OC_VERSION}"
  fi

  if command -v kubectl &>/dev/null; then
    ok "'kubectl' disponible :  $(command -v kubectl)"
  else
    low "'kubectl' non trouvé (optionnel, 'oc' suffit)"
  fi

  # Outils additionnels
  for tool in curl wget jq python3 nmap dig nslookup; do
    if command -v "$tool" &>/dev/null; then
      ok "'${tool}' disponible"
    else
      info "'${tool}' non disponible"
    fi
  done

  # --- Authentification ---
  section "Vérification de l'authentification"

  CURRENT_USER=$(oc whoami 2>/dev/null)
  if [ -z "$CURRENT_USER" ]; then
    critical "Non authentifié auprès du cluster"
    echo ""
    echo -e "  ${YELLOW}Pour s'authentifier :${NC}"
    echo ""
    echo -e "    ${DIM}# Login interactif${NC}"
    echo -e "    oc login https://<cluster-api>:6443 -u <user> -p <password>"
    echo ""
    echo -e "    ${DIM}# Login avec token (copié depuis la console web)${NC}"
    echo -e "    oc login --token=<token> --server=https://<cluster-api>:6443"
    echo ""
    echo -e "    ${DIM}# Login avec certificat${NC}"
    echo -e "    oc login https://<cluster-api>:6443 --certificate-authority=ca.crt"
    echo ""
    echo -e "    ${DIM}# Via kubeconfig${NC}"
    echo -e "    export KUBECONFIG=/path/to/kubeconfig"
    echo -e "    oc whoami"
    echo ""
    echo -e "    ${DIM}# Depuis la console web OpenShift :${NC}"
    echo -e "    1. Ouvrir la console web → cliquer sur votre nom → 'Copy login command'"
    echo -e "    2. Copier/coller la commande 'oc login --token=...' dans le terminal"
    echo ""
    exit 1
  else
    ok "Authentifié en tant que : ${CURRENT_USER}"
  fi

  CURRENT_TOKEN=$(oc whoami -t 2>/dev/null || echo "(token non récupérable)")
  if [ "$CURRENT_TOKEN" != "(token non récupérable)" ]; then
    info "Token disponible (longueur: ${#CURRENT_TOKEN} chars)"
    # Vérifier si c'est un SA token
    if echo "$CURRENT_USER" | grep -q "^system:serviceaccount:"; then
      medium "Exécution en tant que ServiceAccount: ${CURRENT_USER}"
      hint "oc describe sa $(echo $CURRENT_USER | cut -d: -f4) -n $(echo  $CURRENT_USER | cut -d: -f3)"
    fi
  fi

  # --- Cluster info ---
  section "Informations cluster"

  CLUSTER_URL=$(oc whoami --show-server 2>/dev/null || echo "inconnu")
  info "API Server: ${CLUSTER_URL}"

  K8S_VERSION=$(oc version 2>/dev/null | grep -i "server" | head -1 || echo "inconnue")
  info "Version serveur: ${K8S_VERSION}"

  local console_url
  console_url=$(oc whoami --show-console 2>/dev/null || echo "")
  if [ -n "$console_url" ]; then
    info "Console web: ${console_url}"
  fi

  local cluster_version
  cluster_version=$(oc get clusterversion version -o jsonpath='{.status.desired.version}' 2>/dev/null || echo "")
  if [ -n "$cluster_version" ]; then
    info "OpenShift version: ${cluster_version}"
    # Vérifier si version EOL ou connue vulnérable
    local major minor
    major=$(echo "$cluster_version" | cut -d. -f1)
    minor=$(echo "$cluster_version" | cut -d. -f2)
    if [ "${major:-0}" -eq 4 ] && [ "${minor:-0}" -lt 12 ]; then
      medium "Version OpenShift ${cluster_version} — vérifier si des CVE critiques s'appliquent"
      hint "oc adm upgrade"
    fi
  fi

  # --- Namespace ---
  section "Configuration du namespace"

  if [ -z "$NS" ]; then
    NS=$(oc project -q 2>/dev/null || echo "default")
  fi
  info "Namespace cible: ${NS}"

  # Vérifier que le namespace existe et est accessible
  if oc get namespace "$NS" &>/dev/null; then
    ok "Namespace ' ${NS}' accessible"
    local ns_labels
    ns_labels=$(oc get namespace "$NS" -o jsonpath='{.metadata.labels}' 2>/dev/null)
    if [ -n "$ns_labels" ]; then
      info "Labels du namespace: ${ns_labels}"
    fi
    local ns_annotations
    ns_annotations=$(oc get namespace "$NS" -o jsonpath='{.metadata.annotations}' 2>/dev/null)
    if echo "$ns_annotations" | grep -qi "openshift.io/sa.scc"; then
      info "SCC annotations:  $(echo "$ns_annotations" | grep -o 'openshift.io/sa.scc[^,}]*')"
    fi
  else
    info "Namespace '${NS}' non vérifiable directement ; aucune conclusion sur sa sécurité"
  fi

  # --- Kubeconfig ---
  section "Kubeconfig"

  local kubeconfig="${KUBECONFIG:- $HOME/.kube/config}"
  if [ -f "$kubeconfig" ]; then
    info "Kubeconfig: ${kubeconfig}"
    local perms
    perms=$(stat -c '%a' "$kubeconfig" 2>/dev/null || stat -f '%p' "$kubeconfig" 2>/dev/null)
    if [ -n "$perms" ]; then
      # Vérifier permissions trop larges
      if echo "$perms" | grep -qE '(666|664|644|777|775|755)'; then
        medium "Kubeconfig a des permissions larges: ${perms}"
        hint "chmod 600 ${kubeconfig}"
      else
        ok "Permissions kubeconfig: ${perms}"
      fi
    fi
    # Combien de contextes
    local ctx_count
    ctx_count=$(oc config get-contexts --no-headers 2>/dev/null | wc -l)
    info "Nombre de contextes configurés: ${ctx_count}"
    if [ "$ctx_count" -gt 1 ]; then
      info "Contextes disponibles:"
      oc config get-contexts --no-headers 2>/dev/null | sed 's/^/      /'
    fi
  fi

  # --- Init output ---
  section "Initialisation output"
  if [ -z "$OUTDIR" ]; then
    OUTDIR="oc_enum_${TIMESTAMP}"
  fi
  mkdir -p "$OUTDIR"
  LOGFILE="${OUTDIR}/full_report.txt"
  touch "$LOGFILE"
  ok "Répertoire de sortie: ${OUTDIR}/"

  printf "=== OC_ENUM v%s — %s ===\n" "$VERSION" "$(date)" >> "$LOGFILE"
  printf "User: %s\nCluster: %s\nNamespace: %s\n\n" "$CURRENT_USER" "$CLUSTER_URL" "$NS" >> "$LOGFILE"
}

# ============================================================================
# DÉTECTION DU RÔLE
# ============================================================================
detect_role() {
  section "Détection automatique du rôle"

  local can_secrets=false can_create_pods=false can_nodes=false
  local can_admin=false can_exec=false can_create_ns=false
  local can_get_scc=false can_list_projects=false

  can_i get secrets -n "$NS" && can_secrets=true
  can_i create pods -n "$NS" && can_create_pods=true
  can_i create pods/exec -n "$NS" && can_exec=true
  can_i get nodes && can_nodes=true
  can_i create namespaces && can_create_ns=true
  can_i get scc && can_get_scc=true
  can_i '*' '*' --all-namespaces && can_admin=true

  if $can_admin; then
    ROLE="cluster-admin"
    critical "RÔLE DÉTECTÉ: cluster-admin — accès total au cluster"
  elif $can_secrets && $can_create_pods && $can_nodes; then
    ROLE="admin"
    high "RÔLE DÉTECTÉ: admin (namespace + lecture cluster)"
  elif $can_secrets && $can_create_pods; then
    ROLE="admin-ns"
    medium "RÔLE DÉTECTÉ: admin namespace"
  elif $can_create_pods; then
    ROLE="edit"
    info "RÔLE DÉTECTÉ: edit"
  elif $can_exec; then
    ROLE="edit-limited"
    info "RÔLE DÉTECTÉ: edit limité (exec mais pas create pods)"
  else
    ROLE="view"
    info "RÔLE DÉTECTÉ: view / readonly"
  fi

  echo ""
  echo -e "  ${BOLD}Récapitulatif des capacités :${NC}"
  $can_admin         && echo -e "    ${RED}✓ Wildcard (*/*)${NC}"       || echo -e "    ${GREEN}✗ Wildcard (*/*)${NC}"
  $can_nodes         && echo -e "    ${YELLOW}✓ Lire les nodes${NC}"   || echo -e "    ${GREEN}✗ Lire les nodes${NC}"
  $can_secrets       && echo -e "    ${YELLOW}✓ Lire les secrets${NC}" || echo -e "    ${GREEN}✗ Lire les secrets${NC}"
  $can_create_pods   && echo -e "    ${YELLOW}✓ Créer des pods${NC}"   || echo -e "    ${GREEN}✗ Créer des pods${NC}"
  $can_exec          && echo -e "    ${YELLOW}✓ Exec dans pods${NC}"   || echo -e "    ${GREEN}✗ Exec dans pods${NC}"
  $can_create_ns     && echo -e "    ${YELLOW}✓ Créer namespaces${NC}" || echo -e "    ${GREEN}✗ Créer namespaces${NC}"
  $can_get_scc       && echo -e "    ${YELLOW}✓ Lire les SCC${NC}"     || echo -e "    ${GREEN}✗ Lire les SCC${NC}"
  echo ""

  echo "$ROLE" > "${OUTDIR}/detected_role.txt"
}

# ============================================================================
# FAMILLE 1 — CONTEXTE & IDENTITÉ
# ============================================================================
family_1_context() {
  family_banner "1" "CONTEXTE & IDENTITÉ" "👤"

  section "Identité courante"
  run_cmd "Utilisateur courant" "oc whoami"
  run_cmd "Serveur API" "oc whoami --show-server"
  run_cmd "Console web" "oc whoami --show-console"

  # Token — attention à l'affichage
  local token
  token=$(oc whoami -t 2>/dev/null)
  if [ -n "$token" ]; then
    info "Token courant disponible (sha256:  $(echo -n "$token" | sha256sum | cut -d' ' -f1 | head -c 16)...)"
    # Décoder le JWT si possible
    if command -v python3 &>/dev/null && echo "$token" | grep -q '\.'; then
      local jwt_payload
      jwt_payload=$(echo "$token" | cut -d. -f2 | python3 -c "
import sys, base64, json
try:
    data = sys.stdin.read().strip()
    # Ajouter padding
    data += '=' * (4 - len(data) % 4)
    decoded = base64.urlsafe_b64decode(data)
    j = json.loads(decoded)
    for k, v in j.items():
        print(f'      {k}: {v}')
except:
    pass
" 2>/dev/null)
      if [ -n "$jwt_payload" ]; then
        info "Contenu du token JWT:"
        echo "$jwt_payload"
      fi
    fi
    echo "$token" > "${OUTDIR}/current_token.txt"
    hint "oc whoami -t"
  fi

  section "Contextes"
  run_cmd "Contexte courant" "oc config current-context"
  run_cmd "Tous les contextes" "oc config get-contexts"

  section "Version & Status"
  run_cmd "Version oc / serveur" "oc version"
  run_cmd "Status du projet" "oc status -n ${NS}"

  section "Projets accessibles"
  local projects
  projects=$(oc projects -q 2>/dev/null)
  if [ -n "$projects" ]; then
    local proj_count
    proj_count=$(echo "$projects" | wc -l)
    info "Nombre de projets accessibles: ${proj_count}"
    if [ "$proj_count" -gt 1 ]; then
      echo "$projects" | sed 's/^/      /'
      echo "$projects" > "${OUTDIR}/accessible_projects.txt"
      # Projets intéressants
      local interesting
      interesting=$(echo "$projects" | grep -iE '(kube-system|openshift-.*|default|infra|monitoring|logging|istio|vault|cert-manager|ingress|admin)')
      if [ -n "$interesting" ]; then
        medium "Projets système/infrastructure accessibles:"
        echo "$interesting" | sed 's/^/      /'
      fi
    fi
  fi

  section "Groups"
  run_cmd "Groupes de l'utilisateur" "oc get groups 2>/dev/null | grep -i '${CURRENT_USER}'"
  local user_groups
  user_groups=$(oc auth can-i --list 2>/dev/null | head -5)
  if [ -n "$user_groups" ]; then
    hint "oc auth can-i --list -n ${NS}"
  fi
}

# ============================================================================
# FAMILLE 2 — RBAC & PERMISSIONS
# ============================================================================
# Audit multi-namespace autonome : le fichier distribué reste un unique .sh.
# Python ne sert qu'au parsing JSON/regex et aux appels oc sans eval.
cross_namespace_audit() {
  local mode="$1"
  if ! command -v python3 >/dev/null 2>&1; then
    high "Audit ${mode} multi-namespace incomplet : python3 requis pour analyser les réponses JSON"
    return 1
  fi
  python3 - "$mode" "$NS" "$OUTDIR" "$NAMESPACE_ONLY" "$EXTRA_NAMESPACES" <<'PY_AUDIT' | tee -a "${LOGFILE:-${OUTDIR}/full_report.txt}"
import base64
import json
import pathlib
import re
import subprocess
import sys

mode, seed, output, namespace_only, extra = sys.argv[1:]
out = pathlib.Path(output) / "cross_namespace"
out.mkdir(mode=0o700, parents=True, exist_ok=True)
out.chmod(0o700)
errors = out / "coverage_errors.jsonl"
findings = []
cache = {}

def emit(level, message, **evidence):
    entry = dict(severity=level, message=message, **evidence)
    findings.append(entry)
    # JSON escaping prevents terminal escapes/newlines in untrusted object content.
    print("  [" + level + "] " + json.dumps(message, ensure_ascii=False), flush=True)

def save(name, value):
    path = out / name
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n")
    path.chmod(0o600)

def oc(*args, payload=None):
    try:
        result = subprocess.run(["oc", "--request-timeout=10s", *args],
                                input=json.dumps(payload) if payload is not None else None,
                                capture_output=True, text=True, timeout=15)
        return result.returncode, result.stdout, result.stderr
    except (subprocess.TimeoutExpired, OSError) as exc:
        return 2, "", str(exc)

def problem(operation, detail):
    with errors.open("a") as stream:
        stream.write(json.dumps(dict(mode=mode, operation=operation, detail=detail[:1000])) + "\n")

def get(resource, ns=None, name=None, all_ns=False):
    key = (resource, ns, name, all_ns)
    if key in cache:
        return cache[key]
    args = ["get", resource]
    if name:
        args.append(name)
    if ns:
        args += ["-n", ns]
    elif all_ns:
        args.append("--all-namespaces")
    rc, text, err = oc(*args, "-o", "json")
    data = None
    if rc == 0:
        try:
            data = json.loads(text)
        except ValueError:
            err = "Réponse JSON invalide"
    if data is None:
        problem(" ".join(args), err)
    cache[key] = data
    return data

def items(data):
    if data is None:
        return []
    return data.get("items", []) if "items" in data else [data]

permissions = []
def allowed(verb, resource, ns=None, all_ns=False):
    subresources = {"pods/exec", "pods/attach", "pods/log", "pods/portforward", "nodes/proxy", "serviceaccounts/token"}
    if resource in subresources:
        parent, subresource = resource.split("/", 1)
        args = ["auth", "can-i", verb, parent, "--subresource=" + subresource]
    else:
        args = ["auth", "can-i", verb, resource]
    if ns:
        args += ["-n", ns]
    else:
        # Empty namespace is required for cluster resources too.
        args.append("--all-namespaces")
    rc, text, err = oc(*args)
    answer = text.strip()
    state = "yes" if rc == 0 and answer == "yes" else "no" if answer == "no" or answer.startswith("no - ") else "unknown"
    permissions.append(dict(namespace=ns, all_namespaces=all_ns, verb=verb,
                            resource=resource, allowed=state, detail=err or (answer if state != "yes" else "")))
    if state == "unknown":
        problem(" ".join(args), err or text)
    return state == "yes"

# Lists can be denied even when a named GET or access to another project works.
# Use independent discovery sources; never stop at the first forbidden result.
namespaces = {seed}
if extra:
    namespaces.update(extra.split(","))
bindings = []
roles = {}
if namespace_only != "true":
    for resource in ("namespaces", "projects.project.openshift.io"):
        for obj in items(get(resource)):
            namespaces.add(obj.get("metadata", {}).get("name", ""))
    rc, text, err = oc("config", "view", "-o", "json")
    if rc == 0:
        try:
            for ctx in json.loads(text).get("contexts", []):
                namespaces.add(ctx.get("context", {}).get("namespace", ""))
        except ValueError:
            problem("config view", "JSON invalide")
    for resource in ("rolebindings.rbac.authorization.k8s.io", "clusterrolebindings.rbac.authorization.k8s.io"):
        data = get(resource, all_ns=resource.startswith("rolebindings."))
        bindings.extend(items(data))
        for binding in items(data):
            namespaces.add(binding.get("metadata", {}).get("namespace", ""))
            for subject in binding.get("subjects", []):
                if subject.get("kind") == "ServiceAccount":
                    namespaces.add(subject.get("namespace", ""))
    # A global LIST is independent of permission to list Namespace objects.
    for resource in (("secrets", "configmaps", "pods") if mode == "secrets" else ("roles.rbac.authorization.k8s.io",)):
        for obj in items(get(resource, all_ns=True)):
            namespaces.add(obj.get("metadata", {}).get("namespace", ""))

namespaces = sorted(n for n in namespaces if re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", n) and len(n) <= 63)
save("namespaces_" + mode + ".json", namespaces)
emit("INFO", "Namespaces candidats : " + ", ".join(namespaces))
emit("INFO", "Couverture limitée aux namespaces découverts/indiqués ; un refus de découverte ne prouve pas une absence de droits.")

for ns in namespaces:
    bindings.extend(items(get("rolebindings.rbac.authorization.k8s.io", ns)))
if not any(b.get("kind") == "ClusterRoleBinding" for b in bindings):
    bindings.extend(items(get("clusterrolebindings.rbac.authorization.k8s.io")))
# Deduplicate objects and fetch referenced roles individually if LIST is denied.
bindings = list({(b.get("kind"), b.get("metadata", {}).get("namespace"), b.get("metadata", {}).get("name")): b for b in bindings}.values())
for ns in namespaces:
    for role in items(get("roles.rbac.authorization.k8s.io", ns)):
        roles[("Role", ns, role["metadata"]["name"])] = role
for role in items(get("clusterroles.rbac.authorization.k8s.io")):
    roles[("ClusterRole", None, role["metadata"]["name"])] = role
for b in bindings:
    ref = b.get("roleRef", {})
    kind, name = ref.get("kind"), ref.get("name")
    ns = b.get("metadata", {}).get("namespace") if kind == "Role" else None
    key = (kind, ns, name)
    if key not in roles and kind in ("Role", "ClusterRole") and name:
        role = get("roles.rbac.authorization.k8s.io" if kind == "Role" else "clusterroles.rbac.authorization.k8s.io", ns, name)
        if role:
            roles[key] = role
save("bindings_" + mode + ".json", bindings)
save("roles_" + mode + ".json", list(roles.values()))

rules_by_ns = {}
for ns in namespaces:
    review = dict(apiVersion="authorization.k8s.io/v1", kind="SelfSubjectRulesReview", spec=dict(namespace=ns))
    rc, text, err = oc("create", "--raw", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", "-f", "-", payload=review)
    status = {}
    if rc == 0:
        try:
            status = json.loads(text).get("status", {})
        except ValueError:
            problem("SelfSubjectRulesReview " + ns, "JSON invalide")
    else:
        problem("SelfSubjectRulesReview " + ns, err)
    rules_by_ns[ns] = status.get("resourceRules", [])
    save("rules_" + ns + ".json", status)
    if status.get("incomplete") or status.get("evaluationError"):
        emit("INFO", "Inventaire des règles incomplet dans " + ns + " ; vérification individuelle par can-i.")

# Rules are matched by apiGroup AND resource, preserving resourceNames limits.
def matches(rule, group, resource, verbs):
    groups, resources, granted = (rule.get(k, []) for k in ("apiGroups", "resources", "verbs"))
    return (group in groups or "*" in groups) and (resource in resources or "*" in resources) and bool(set(verbs) & set(granted) or "*" in granted)

def risks(rule):
    result = []
    if "*" in rule.get("verbs", []) or "*" in rule.get("resources", []) or "*" in rule.get("apiGroups", []):
        result.append(("HIGH", "wildcard RBAC : périmètre très large, y compris de futures ressources"))
    if matches(rule, "", "secrets", {"get", "list", "watch"}):
        result.append(("HIGH", "lecture de secrets : exposition de credentials et tokens"))
    if any(matches(rule, "rbac.authorization.k8s.io", r, {"bind", "escalate"}) for r in ("roles", "clusterroles")):
        result.append(("CRITICAL", "bind/escalate : risque d'élévation RBAC selon les droits complémentaires"))
    if any(matches(rule, "rbac.authorization.k8s.io", r, {"create", "update", "patch"}) for r in ("rolebindings", "clusterrolebindings", "roles", "clusterroles")):
        result.append(("MEDIUM", "écriture RBAC : risque conditionnel, protections bind/escalate à vérifier"))
    if any(matches(rule, "", r, {"impersonate"}) for r in ("users", "groups", "serviceaccounts")):
        result.append(("HIGH", "impersonation : accès possible avec les droits d'une autre identité"))
    if matches(rule, "", "serviceaccounts/token", {"create"}):
        result.append(("HIGH", "émission de tokens de ServiceAccount : risque d'usurpation d'identité"))
    if any(matches(rule, "", r, {"create", "get"}) for r in ("pods/exec", "pods/attach")):
        result.append(("HIGH", "exec/attach : accès aux credentials montés dans les conteneurs"))
    if matches(rule, "", "pods", {"create"}) or any(matches(rule, group, r, {"create", "update", "patch"}) for group, r in (("apps", "deployments"), ("apps", "daemonsets"), ("apps", "statefulsets"), ("batch", "jobs"), ("batch", "cronjobs"))):
        result.append(("HIGH", "écriture workloads : accès indirect possible aux secrets/SA du namespace, selon admission/SCC"))
    if matches(rule, "", "nodes/proxy", {"get", "create"}):
        result.append(("CRITICAL", "nodes/proxy : accès au kubelet et risque de compromission de workloads"))
    return result

if mode == "rbac":
    for key, role in roles.items():
        attached = [b for b in bindings if b.get("roleRef", {}).get("kind") == key[0] and b.get("roleRef", {}).get("name") == key[2] and (key[0] == "ClusterRole" or b.get("metadata", {}).get("namespace") == key[1])]
        if any(risks(rule) for rule in role.get("rules", [])):
            for binding in attached:
                for subject in binding.get("subjects", []):
                    group = subject.get("name", "")
                    if subject.get("kind") == "Group" and (group in ("system:unauthenticated", "system:authenticated", "system:serviceaccounts") or group.startswith("system:serviceaccounts:")):
                        emit("HIGH", "Rôle sensible attribué au groupe large " + group,
                             role=key, binding=binding, effective_for_current_identity="unconfirmed")
        for rule in role.get("rules", []):
            for level, risk in risks(rule):
                emit(level, "Règle observée " + "/".join(str(k) for k in key) + " : " + risk,
                     rule=rule, bindings=[dict(name=b.get("metadata", {}).get("name"), namespace=b.get("metadata", {}).get("namespace"), kind=b.get("kind"), subjects=b.get("subjects", [])) for b in attached],
                     effective_for_current_identity="unconfirmed")
    checks = [("get", "secrets"), ("list", "secrets"), ("watch", "secrets"),
              ("create", "pods"), ("create", "pods/exec"), ("get", "pods/exec"),
              ("create", "pods/attach"), ("create", "serviceaccounts/token"),
              ("impersonate", "serviceaccounts"), ("create", "deployments.apps"),
              ("patch", "deployments.apps"), ("create", "jobs.batch"),
              ("create", "rolebindings.rbac.authorization.k8s.io"),
              ("bind", "roles.rbac.authorization.k8s.io"), ("escalate", "roles.rbac.authorization.k8s.io")]
    for ns in namespaces:
        for verb, resource in checks:
            if allowed(verb, resource, ns):
                level = "MEDIUM" if "rolebindings" in resource else "HIGH"
                emit(level, "Permission effective dans " + ns + " : " + verb + " " + resource + " ; risque à contextualiser avec les admissions et droits complémentaires")
        for rule in rules_by_ns[ns]:
            for name in rule.get("resourceNames", []):
                for resource, group in (("secrets", ""), ("roles", "rbac.authorization.k8s.io"), ("rolebindings", "rbac.authorization.k8s.io")):
                    verbs = ("get",) if resource == "secrets" else ("bind", "escalate", "patch", "update")
                    for verb in verbs:
                        if matches(rule, group, resource, {verb}):
                            target = resource + ("." + group if group else "") + "/" + name
                            if allowed(verb, target, ns):
                                emit("HIGH", "Permission nominative effective " + ns + " : " + verb + " " + target)
    for verb, resource in (("get", "secrets"), ("list", "secrets"), ("watch", "secrets")):
        if allowed(verb, resource, all_ns=True):
            emit("CRITICAL", "Lecture de secrets autorisée sur tous les namespaces : " + verb)
    for verb, resource in (("get", "clusterroles.rbac.authorization.k8s.io"), ("list", "clusterroles.rbac.authorization.k8s.io"), ("bind", "clusterroles.rbac.authorization.k8s.io"), ("escalate", "clusterroles.rbac.authorization.k8s.io"), ("create", "clusterrolebindings.rbac.authorization.k8s.io"), ("impersonate", "users"), ("impersonate", "groups"), ("get", "nodes/proxy")):
        if allowed(verb, resource):
            level = "INFO" if verb in ("get", "list") and "clusterroles" in resource else "HIGH"
            emit(level, "Permission effective sur ressource cluster : " + verb + " " + resource)
else:
    key_re = re.compile(r"password|passwd|secret|token|credential|api[_-]?key|private[_-]?key|client[_-]?secret|connection[_-]?string|database[_-]?url|kubeconfig|dockerconfig|authorization|access[_-]?key", re.I)
    value_patterns = {
        "JWT": re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        "provider-token": re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}"),
        "credential-assignment": re.compile(r"(?:password|passwd|client_secret|api_key|token)\s*[=:]\s*[^\s]{4,}|[a-z][a-z0-9+.-]*://[^\s:/]+:[^\s@]+@", re.I),
    }
    for ns in namespaces:
        candidates = {"secrets": set(), "configmaps": set()}
        for rule in rules_by_ns[ns]:
            for resource in candidates:
                if matches(rule, "", resource, {"get"}):
                    candidates[resource].update(rule.get("resourceNames", []))
        # Observed roles provide candidate names only; they do not imply access.
        for role in roles.values():
            for rule in role.get("rules", []):
                for resource in candidates:
                    if matches(rule, "", resource, {"get"}):
                        candidates[resource].update(rule.get("resourceNames", []))
        def references(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key in ("secretKeyRef", "secretRef") and isinstance(child, dict) and child.get("name"):
                        candidates["secrets"].add(child["name"])
                    if key == "secret" and isinstance(child, dict) and child.get("secretName"):
                        candidates["secrets"].add(child["secretName"])
                    if key in ("secretName",) and isinstance(child, str):
                        candidates["secrets"].add(child)
                    if key in ("imagePullSecrets", "secrets") and isinstance(child, list):
                        candidates["secrets"].update(c["name"] for c in child if isinstance(c, dict) and c.get("name"))
                    if key in ("configMapKeyRef", "configMapRef", "configMap") and isinstance(child, dict) and child.get("name"):
                        candidates["configmaps"].add(child["name"])
                    references(child)
            elif isinstance(value, list):
                for child in value:
                    references(child)
        for resource in ("pods", "serviceaccounts", "deployments.apps", "statefulsets.apps", "daemonsets.apps", "jobs.batch", "cronjobs.batch"):
            references(get(resource, ns))
        for resource in candidates:
            # GET and LIST are separate rights. A successful LIST already returns data.
            can_get = allowed("get", resource, ns)
            can_list = allowed("list", resource, ns)
            allowed("watch", resource, ns)  # No unbounded watch is started.
            global_data = cache.get((resource, None, None, True))
            data = get(resource, ns) if global_data is None else {"items": [obj for obj in items(global_data) if obj.get("metadata", {}).get("namespace") == ns]}
            objects = {obj["metadata"]["name"]: obj for obj in items(data)}
            for name in sorted(candidates[resource] - objects.keys()):
                if can_get or allowed("get", resource + "/" + name, ns):
                    obj = get(resource, ns, name)
                    if obj:
                        objects[name] = obj
            if data is None:
                emit("INFO", ns + "/" + resource + " : LIST indisponible ; GET ciblés sur " + str(len(candidates[resource])) + " noms connus. Couverture partielle.")
            elif not objects:
                emit("INFO", ns + "/" + resource + " : liste accessible mais vide.")
            for name, obj in objects.items():
                decoded = dict(obj.get("data", {}))
                if resource == "secrets":
                    for key, value in list(decoded.items()):
                        try:
                            decoded[key] = base64.b64decode(value, validate=True).decode("utf-8", errors="replace")
                        except (ValueError, TypeError):
                            decoded[key] = "[invalid base64]"
                    decoded.update(obj.get("stringData", {}))
                    emit("HIGH", "Secret lisible " + ns + "/" + name + " (" + obj.get("type", "Opaque") + ") : risque d'exposition de credentials")
                else:
                    for key, value in obj.get("binaryData", {}).items():
                        try:
                            decoded[key] = base64.b64decode(value, validate=True).decode("utf-8", errors="replace")
                        except (ValueError, TypeError):
                            pass
                # Namespace separation prevents collisions. Full values stay in private files.
                directory = out / ns / resource
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                save(str(pathlib.Path(ns) / resource / (name + ".json")), dict(object=obj, decoded=decoded))
                for key, value in decoded.items():
                    signals = [label for label, pattern in value_patterns.items() if pattern.search(str(value))]
                    if key_re.search(key):
                        signals.append("sensitive-key")
                    if signals:
                        emit("HIGH" if resource == "secrets" else "MEDIUM", "Indice sensible " + ns + "/" + resource + "/" + name + " clé=" + key + " (" + ", ".join(signals) + ") [valeur masquée]", namespace=ns, resource=resource, name=name, key=key, signals=signals)

save("permissions_" + mode + ".json", permissions)
save("findings_" + mode + ".json", findings)
emit("INFO", "Résultats : " + str(out) + " ; refus/erreurs détaillés dans coverage_errors.jsonl lorsqu'ils existent.")
PY_AUDIT
}

family_2_rbac() {
  family_banner "2" "RBAC & PERMISSIONS MULTI-NAMESPACE" "🔑"
  cross_namespace_audit rbac
}

# ============================================================================
# FAMILLE 3 — PODS & WORKLOADS
# ============================================================================
family_3_pods() {
  family_banner "3" "PODS & WORKLOADS" "📦"

  # --- Pods dans le namespace ---
  section "Pods dans ${NS}"
  local pods
  pods=$(oc get pods -n "$NS" -o wide 2>/dev/null)
  if [ -n "$pods" ]; then
    info "Pods:"
    print_result "$pods" 60
  else
    info "Aucun pod trouvé ou accès refusé"
  fi

  # --- Pods all-namespaces ---
  section "Pods dans tous les namespaces"
  local all_pods
  all_pods=$(oc get pods --all-namespaces -o wide 2>/dev/null)
  if [ -n "$all_pods" ]; then
    local total_pods
    total_pods=$(echo "$all_pods" | wc -l)
    info "Total pods visibles (all-namespaces): ${total_pods}"
    echo "$all_pods" > "${OUTDIR}/all_pods.txt"

    # Pods intéressants
    local interesting_pods
    interesting_pods=$(echo "$all_pods" | grep -iE '(etcd|api-?server|controller|scheduler|coredns|vault|consul|grafana|prometheus|elastic|kibana|jenkins|gitlab|argocd|harbor|registry|keycloak|ldap|mysql|postgres|mongo|redis|rabbitmq|kafka)' || true)
    if [ -n "$interesting_pods" ]; then
      medium "Pods d'infrastructure/services détectés:"
      print_result "$interesting_pods" 30
    fi
  fi

  # --- Analyse sécurité des pods ---
  section "Analyse sécurité des pods"
  info "Recherche de configurations dangereuses..."

  local pods_json
  pods_json=$(oc get pods -n "$NS" -o json 2>/dev/null)
  if [ -n "$pods_json" ] && command -v python3 &>/dev/null; then
    python3 -c "
import json, sys

data = json.loads(''' $(echo "$pods_json" | sed "s/'''/\\'\\'\\'/" )''')

for pod in data.get('items', []):
    name = pod['metadata']['name']
    spec = pod.get('spec', {})
    findings = []

    # Pod-level
    if spec.get('hostPID'):
        findings.append(('CRITICAL', 'hostPID: true'))
    if spec.get('hostNetwork'):
        findings.append(('CRITICAL', 'hostNetwork: true'))
    if spec.get('hostIPC'):
        findings.append(('CRITICAL', 'hostIPC: true'))

    sa = spec.get('serviceAccountName', 'default')
    automount = spec.get('automountServiceAccountToken', True)

    # Volumes
    for vol in spec.get('volumes', []):
        if 'hostPath' in vol:
            hp = vol['hostPath'].get('path', '')
            if hp in ['/', '/etc', '/var', '/root', '/home']:
                findings.append(('CRITICAL', f'hostPath: {hp}'))
            else:
                findings.append(('HIGH', f'hostPath: {hp}'))

    # Container-level
    for c in spec.get('containers', []) + spec.get('initContainers', []):
        cname = c.get('name', 'unknown')
        sc = c.get('securityContext', {})

        if sc.get('privileged'):
            findings.append(('CRITICAL', f'container {cname}: privileged'))
        if sc.get('runAsUser') == 0:
            findings.append(('HIGH', f'container {cname}: runAsUser=0'))
        if sc.get('allowPrivilegeEscalation', True) and sc.get('privileged'):
            findings.append(('HIGH', f'container {cname}: allowPrivilegeEscalation'))

        caps = sc.get('capabilities', {})
        add_caps = caps.get('add', [])
        dangerous_caps = ['SYS_ADMIN', 'SYS_PTRACE', 'NET_ADMIN', 'NET_RAW',
                         'DAC_OVERRIDE', 'SETUID', 'SETGID', 'SYS_MODULE',
                         'SYS_RAWIO', 'SYS_CHROOT', 'AUDIT_WRITE', 'ALL']
        for cap in add_caps:
            if cap in dangerous_caps:
                findings.append(('HIGH', f'container {cname}: capability {cap}'))

        # Image
        img = c.get('image', '')
        if ':latest' in img or ':' not in img.split('/')[-1]:
            findings.append(('LOW', f'container {cname}: image tag latest ou absent'))

        # Ports hostPort
        for port in c.get('ports', []):
            if port.get('hostPort'):
                findings.append(('HIGH', f'container {cname}: hostPort {port[\"hostPort\"]}'))

    if findings:
        print(f'  Pod: {name} (SA: {sa}, automount: {automount})')
        for sev, msg in findings:
            print(f'    [{sev}] {msg}')
        print()
" 2>/dev/null
  else
    # Fallback sans python3
    for POD in  $(oc get pods -n "$NS" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
      local spec
      spec=$(oc get pod "$POD" -n "$NS" -o json 2>/dev/null)
      [ -z "$spec" ] && continue

      local flags=""
      echo "$spec" | grep -q '"privileged": true' && flags="${flags} PRIVILEGED"
      echo "$spec" | grep -q '"hostPID": true' && flags="${flags} hostPID"
      echo "$spec" | grep -q '"hostNetwork": true' && flags="${flags} hostNetwork"
      echo "$spec" | grep -q '"hostIPC": true' && flags="${flags} hostIPC"
      echo "$spec" | grep -q '"hostPath"' && flags="${flags} hostPath"
      echo "$spec" | grep -q '"runAsUser": 0' && flags="${flags} runAsRoot"

      if [ -n "$flags" ]; then
        high "Pod: ${POD} →${flags}"
      fi
    done
  fi

  # --- Workloads ---
  section "Deployments"
  run_cmd "Deployments dans ${NS}" "oc get deployments -n ${NS} -o wide"

  section "DeploymentConfigs"
  run_cmd "DeploymentConfigs dans ${NS}" "oc get dc -n ${NS} -o wide"

  section "DaemonSets"
  local ds
  ds=$(oc get daemonsets -n "$NS" -o wide 2>/dev/null)
  if [ -n "$ds" ]; then
    info "DaemonSets:"
    print_result "$ds"
    medium "DaemonSets présents — s'exécutent sur chaque noeud"
    hint "oc describe ds <name> -n ${NS}"
  fi

  section "StatefulSets"
  run_cmd "StatefulSets" "oc get statefulsets -n ${NS} -o wide"

  section "ReplicaSets"
  run_cmd "ReplicaSets" "oc get rs -n ${NS} -o wide"

  section "Jobs & CronJobs"
  run_cmd "Jobs" "oc get jobs -n ${NS}"

  local cronjobs
  cronjobs=$(oc get cronjobs -n "$NS" 2>/dev/null)
  if [ -n "$cronjobs" ]; then
    info "CronJobs:"
    print_result "$cronjobs"
    low "CronJobs présents — vérifier les images et permissions"
    hint "oc get cronjob <name> -n ${NS} -o yaml"
  fi

  # --- Images ---
  section "Images utilisées"
  local images
  images=$(oc get pods -n "$NS" -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' 2>/dev/null | sort -u)
  if [ -n "$images" ]; then
    info "Images des conteneurs:"
    echo "$images" | sed 's/^/      /'
    echo "$images" > "${OUTDIR}/images.txt"

    # Vérifier images externes / non fiables
    local external_images
    external_images=$(echo "$images" | grep -vE '(registry\.redhat\.io|quay\.io/openshift|image-registry\.openshift)' | awk '{print  $2}' | sort -u || true)
    if [ -n "$external_images" ]; then
      low "Images provenant de registries externes:"
      echo "$external_images" | sed 's/^/      /'
    fi
  fi

  # --- Pod restart counts (crashloop = intéressant) ---
  section "Pods en erreur / restart"
  local problem_pods
  problem_pods=$(oc get pods -n "$NS" --field-selector='status.phase!=Running,status.phase!=Succeeded' 2>/dev/null)
  if [ -n "$problem_pods" ] && ! echo "$problem_pods" | grep -q "No resources"; then
    low "Pods en erreur ou non-running:"
    print_result "$problem_pods"
  fi

  local high_restart
  high_restart=$(oc get pods -n "$NS" -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{range .status.containerStatuses[*]}{.restartCount}{"\n"}{end}{end}' 2>/dev/null | awk -F'\t' '$2 > 5 {print  $0}' || true)
  if [ -n "$high_restart" ]; then
    low "Pods avec nombre élevé de restarts (>5):"
    echo "$high_restart" | sed 's/^/      /'
  fi
}

# ============================================================================
# FAMILLE 4 — SECRETS & CONFIGMAPS
# ============================================================================
family_4_secrets() {
  family_banner "4" "SECRETS & CONFIGMAPS MULTI-NAMESPACE" "🔐"
  cross_namespace_audit secrets
}

# ============================================================================
# FAMILLE 5 — VARIABLES D'ENVIRONNEMENT
# ============================================================================
family_5_env() {
  family_banner "5" "VARIABLES D'ENVIRONNEMENT" "📋"

  section "Recherche de credentials dans les variables d'environnement"

  local pod_list
  pod_list=$(oc get pods -n "$NS" --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)

  if [ -z "$pod_list" ]; then
    info "Aucun pod running ou accès refusé"
    return
  fi

  for POD in  $pod_list; do
    local containers
    containers=$(oc get pod "$POD" -n "$NS" -o jsonpath='{.spec.containers[*].name}' 2>/dev/null)
    for CONTAINER in  $containers; do
      # D'abord essayer via le spec (non intrusif)
      local env_spec
      env_spec=$(oc get pod "$POD" -n "$NS" -o jsonpath="{.spec.containers[?(@.name==\"${CONTAINER}\")].env[*]}" 2>/dev/null)

      # Puis essayer via exec (si autorisé)
      local env_data
      env_data=$(oc exec "$POD" -n "$NS" -c "$CONTAINER" -- env 2>/dev/null || true)

      local combined="${env_spec}\n${env_data}"
      local sensitive
      sensitive=$(echo -e "$combined" | grep_sensitive | head -15)
      if [ -n "$sensitive" ]; then
        high "Credentials dans env — Pod: ${POD} / Container: ${CONTAINER}"
        echo "$sensitive" | sed 's/^/      /'
        hint "Collecte globale (spec): oc get pod ${POD} -n ${NS} -o jsonpath='{.spec.containers[?(@.name==\"${CONTAINER}\")].env[*]}'"
        hint "Collecte globale (runtime): oc exec ${POD} -n ${NS} -c ${CONTAINER} -- env"
        hint "PoC finding: oc exec ${POD} -n ${NS} -c ${CONTAINER} -- env | grep -iE '${SENSITIVE_PATTERN}'"
        printf "\n=== ENV %s/%s ===\n%s\n" "$POD" "$CONTAINER" "$sensitive" >> "${OUTDIR}/env_secrets.txt"
      fi
    done
  done

  # --- Vérifier les envFrom dans les specs ---
  section "Références envFrom (secrets/configmaps montés en env)"
  for POD in  $pod_list; do
    local envfrom
    envfrom=$(oc get pod "$POD" -n "$NS" -o json 2>/dev/null | python3 -c "
import json, sys
try:
    pod = json.load(sys.stdin)
    for c in pod.get('spec',{}).get('containers',[]):
        for ef in c.get('envFrom', []):
            if 'secretRef' in ef:
                print(f'  secretRef: {ef[\"secretRef\"][\"name\"]}')
            if 'configMapRef' in ef:
                print(f'  configMapRef: {ef[\"configMapRef\"][\"name\"]}')
        for e in c.get('env', []):
            vf = e.get('valueFrom', {})
            if 'secretKeyRef' in vf:
                print(f'  env {e[\"name\"]} ← secret: {vf[\"secretKeyRef\"][\"name\"]}/{vf[\"secretKeyRef\"][\"key\"]}')
            if 'configMapKeyRef' in vf:
                print(f'  env {e[\"name\"]} ← configmap: {vf[\"configMapKeyRef\"][\"name\"]}/{vf[\"configMapKeyRef\"][\"key\"]}')
except:
    pass
" 2>/dev/null)
    if [ -n "$envfrom" ]; then
      info "Pod ${POD} — références env:"
      echo "$envfrom" | sed 's/^/      /'
    fi
  done
}

# ============================================================================
# FAMILLE 6 — RÉSEAU, ROUTES & SERVICES
# ============================================================================
family_6_network() {
  family_banner "6" "RÉSEAU, ROUTES & SERVICES" "🌐"

  # --- Services ---
  section "Services dans ${NS}"
  local svcs
  svcs=$(oc get svc -n "$NS" -o wide 2>/dev/null)
  if [ -n "$svcs" ]; then
    info "Services:"
    print_result "$svcs" 40

    # Chercher services de type NodePort ou LoadBalancer (exposés)
    local exposed_svcs
    exposed_svcs=$(echo "$svcs" | grep -iE '(NodePort|LoadBalancer)' || true)
    if [ -n "$exposed_svcs" ]; then
      medium "Services exposés externalement (NodePort/LoadBalancer):"
      echo "$exposed_svcs" | sed 's/^/      /'
      hint "oc describe svc <name> -n ${NS}"
    fi

    # Services sans sélecteur (peuvent pointer n'importe où)
    local no_selector
    no_selector=$(oc get svc -n "$NS" -o json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    for item in data.get('items', []):
        sel = item.get('spec', {}).get('selector')
        if not sel:
            name = item['metadata']['name']
            print(f'  {name} — pas de sélecteur (peut pointer vers un endpoint arbitraire)')
except:
    pass
" 2>/dev/null)
    if [ -n "$no_selector" ]; then
      medium "Services sans sélecteur:"
      echo "$no_selector" | sed 's/^/      /'
    fi
  fi

  # --- Services all-namespaces ---
  section "Services dans tous les namespaces"
  local all_svcs
  all_svcs=$(oc get svc --all-namespaces -o wide 2>/dev/null)
  if [ -n "$all_svcs" ]; then
    local svc_count
    svc_count=$(echo "$all_svcs" | wc -l)
    info "Total services visibles: ${svc_count}"
    echo "$all_svcs" > "${OUTDIR}/all_services.txt"

    # Services intéressants
    local interesting_svcs
    interesting_svcs=$(echo "$all_svcs" | grep -iE '(etcd|api|vault|consul|grafana|prometheus|elastic|kibana|jenkins|gitlab|argocd|harbor|registry|keycloak|ldap|mysql|postgres|mongo|redis|rabbitmq|kafka|dashboard|admin|phpmyadmin|minio)' || true)
    if [ -n "$interesting_svcs" ]; then
      medium "Services d'infrastructure/sensibles détectés:"
      print_result "$interesting_svcs" 30
    fi
  fi

  # --- Routes ---
  section "Routes dans ${NS}"
  local routes
  routes=$(oc get routes -n "$NS" -o wide 2>/dev/null)
  if [ -n "$routes" ]; then
    info "Routes:"
    print_result "$routes" 40
    oc get routes -n "$NS" -o yaml > "${OUTDIR}/routes.yaml" 2>/dev/null

    # Analyse des routes
    local route_details
    route_details=$(oc get routes -n "$NS" -o json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    for r in data.get('items', []):
        name = r['metadata']['name']
        host = r.get('spec', {}).get('host', 'N/A')
        tls = r.get('spec', {}).get('tls', {})
        tls_term = tls.get('termination', 'NONE') if tls else 'NONE'
        insecure = tls.get('insecureEdgeTerminationPolicy', 'None') if tls else 'Redirect'
        svc = r.get('spec', {}).get('to', {}).get('name', 'N/A')
        port = r.get('spec', {}).get('port', {}).get('targetPort', 'N/A')

        print(f'  Route: {name}')
        print(f'    Host: {host}')
        print(f'    Service: {svc}:{port}')
        print(f'    TLS: {tls_term}')
        print(f'    InsecureEdge: {insecure}')

        if tls_term == 'NONE':
            print(f'    ⚠️  PAS DE TLS — trafic en clair')
        if insecure == 'Allow':
            print(f'    ⚠️  HTTP non redirigé vers HTTPS')
        print()
except:
    pass
" 2>/dev/null)
    if [ -n "$route_details" ]; then
      echo "$route_details" | sed 's/^/    /'

      # Routes sans TLS
      local no_tls_routes
      no_tls_routes=$(echo "$route_details" | grep -c "PAS DE TLS" || true)
      if [ "${no_tls_routes:-0}" -gt 0 ]; then
        high "Routes sans TLS détectées: ${no_tls_routes}"
      fi

      # Routes avec HTTP autorisé
      local allow_http
      allow_http=$(echo "$route_details" | grep -c "HTTP non redirigé" || true)
      if [ "${allow_http:-0}" -gt 0 ]; then
        medium "Routes autorisant HTTP non chiffré: ${allow_http}"
      fi
    fi
  fi

  # --- Routes all-namespaces ---
  local all_routes
  all_routes=$(oc get routes --all-namespaces -o wide 2>/dev/null)
  if [ -n "$all_routes" ]; then
    info "Routes dans tous les namespaces:"
    echo "$all_routes" > "${OUTDIR}/all_routes.txt"
    print_result "$all_routes" 30

    # Extraire les hostnames uniques
    local hosts
    hosts=$(echo "$all_routes" | awk 'NR>1 {print  $3}' | sort -u)
    if [ -n "$hosts" ]; then
      info "Hostnames uniques exposés:"
      echo "$hosts" | sed 's/^/      /'
      echo "$hosts" > "${OUTDIR}/hostnames.txt"
    fi
  fi

  # --- Ingress ---
  section "Ingress"
  local ingress
  ingress=$(oc get ingress -n "$NS" -o wide 2>/dev/null)
  if [ -n "$ingress" ] && ! echo "$ingress" | grep -q "No resources"; then
    info "Ingress:"
    print_result "$ingress"
  fi

  local all_ingress
  all_ingress=$(oc get ingress --all-namespaces -o wide 2>/dev/null)
  if [ -n "$all_ingress" ] && ! echo "$all_ingress" | grep -q "No resources"; then
    info "Ingress (all-namespaces):"
    print_result "$all_ingress" 20
  fi

  check_network_policies

  # --- Endpoints ---
  section "Endpoints"
  local endpoints
  endpoints=$(oc get endpoints -n "$NS" 2>/dev/null)
  if [ -n "$endpoints" ]; then
    info "Endpoints:"
    print_result "$endpoints" 30
  fi

  # --- DNS interne ---
  section "Résolution DNS interne"
  info "Services accessibles via DNS interne:"
  echo -e "      ${DIM}<service>.<namespace>.svc.cluster.local${NC}"
  hint "oc exec <pod> -- nslookup <service>.${NS}.svc.cluster.local"
  hint "oc exec <pod> -- cat /etc/resolv.conf"

  # --- Port-forwards possibles ---
  section "Port-forward capabilities"
  if can_i create pods/portforward -n "$NS"; then
    medium "Port-forward autorisé — accès aux services internes possible"
    hint "oc port-forward svc/<service> <local-port>:<remote-port> -n ${NS}"
    # Lister les services cibles intéressants
    local pf_targets
    pf_targets=$(oc get svc -n "$NS" -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{range .spec.ports[*]}{.port}{","}{end}{"\n"}{end}' 2>/dev/null)
    if [ -n "$pf_targets" ]; then
      info "Cibles port-forward possibles:"
      echo "$pf_targets" | sed 's/^/      /'
    fi
  fi
}

# ============================================================================
# FAMILLE 7 — SCC (SecurityContextConstraints)
# ============================================================================
family_7_scc() {
  family_banner "7" "SCC (SecurityContextConstraints)" "🛡️"

  section "Liste des SCC"
  local scc_list
  scc_list=$(oc get scc 2>/dev/null)
  if [ -n "$scc_list" ] && ! echo "$scc_list" | grep -qiE '(forbidden|cannot)'; then
    info "SCC disponibles:"
    print_result "$scc_list"
    oc get scc -o yaml > "${OUTDIR}/scc_full.yaml" 2>/dev/null
  else
    info "SCC non listables (permissions insuffisantes)"
    hint "oc get scc"
    hint "oc describe scc restricted"
    return
  fi

  # --- Analyse détaillée de chaque SCC ---
  section "Analyse des SCC"
  local scc_names
  scc_names=$(oc get scc -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)
  for SCC in  $scc_names; do
    local scc_json
    scc_json=$(oc get scc "$SCC" -o json 2>/dev/null)
    if [ -z "$scc_json" ]; then
      continue
    fi

    if command -v python3 &>/dev/null; then
      python3 -c "
import json, sys
try:
    scc = json.loads(''' $(echo "$scc_json" | sed "s/'''/___/g")''')
    name = scc['metadata']['name']
    findings = []

    if scc.get('allowPrivilegedContainer'):
        findings.append('CRITICAL: allowPrivilegedContainer=true')
    if scc.get('allowHostNetwork'):
        findings.append('CRITICAL: allowHostNetwork=true')
    if scc.get('allowHostPID'):
        findings.append('CRITICAL: allowHostPID=true')
    if scc.get('allowHostIPC'):
        findings.append('CRITICAL: allowHostIPC=true')
    if scc.get('allowHostPorts'):
        findings.append('HIGH: allowHostPorts=true')

    hd = scc.get('allowHostDirVolumePlugin')
    if hd:
        findings.append('CRITICAL: allowHostDirVolumePlugin=true')

    run_as = scc.get('runAsUser', {}).get('type', 'MustRunAsRange')
    if run_as == 'RunAsAny':
        findings.append('HIGH: runAsUser=RunAsAny (root possible)')

    se_linux = scc.get('seLinuxContext', {}).get('type', 'MustRunAs')
    if se_linux == 'RunAsAny':
        findings.append('MEDIUM: seLinuxContext=RunAsAny')

    fs_group = scc.get('fsGroup', {}).get('type', 'MustRunAs')
    if fs_group == 'RunAsAny':
        findings.append('LOW: fsGroup=RunAsAny')

    caps = scc.get('allowedCapabilities', [])
    if caps:
        if 'ALL' in caps or '*' in caps:
            findings.append(f'CRITICAL: allowedCapabilities includes ALL')
        else:
            dangerous = [c for c in caps if c in ['SYS_ADMIN','NET_ADMIN','SYS_PTRACE','NET_RAW','DAC_OVERRIDE','SETUID','SETGID']]
            if dangerous:
                findings.append(f'HIGH: allowedCapabilities: {dangerous}')

    required_drops = scc.get('requiredDropCapabilities', [])
    if 'ALL' in required_drops:
        findings.append('OK: requiredDropCapabilities=ALL')
    elif not required_drops:
        findings.append('MEDIUM: aucune capability droppée par défaut')

    volumes = scc.get('volumes', [])
    if '*' in volumes:
        findings.append('HIGH: tous types de volumes autorisés')

    users = scc.get('users', [])
    groups = scc.get('groups', [])

    if findings:
        print(f'  SCC: {name}')
        for f in findings:
            print(f'    {f}')
        if users:
            print(f'    Users: {users[:10]}')
        if groups:
            print(f'    Groups: {groups[:10]}')
        print()
except Exception as e:
    print(f'  Erreur analyse SCC: {e}')
" 2>/dev/null
    fi
  done

  # --- Qui peut utiliser quelles SCC ---
  section "Assignation SCC → ServiceAccounts"

  for dangerous_scc in privileged anyuid hostaccess hostmount-anyuid hostnetwork nonroot-v2; do
    local who_can
    who_can=$(oc adm policy who-can use "scc/ ${dangerous_scc}" 2>/dev/null | grep -E '(system:serviceaccount|Users|Groups)' || true)
    if [ -n "$who_can" ]; then
      local sev="info"
      case "$dangerous_scc" in
        privileged|hostaccess|hostmount-anyuid|hostnetwork) sev="high" ;;
        anyuid) sev="medium" ;;
      esac
      case "$sev" in
        high)   high "Qui peut utiliser SCC ' ${dangerous_scc}':" ;;
        medium) medium "Qui peut utiliser SCC '${dangerous_scc}':" ;;
        *)      info "Qui peut utiliser SCC '${dangerous_scc}':" ;;
      esac
      echo "$who_can" | head -20 | sed 's/^/      /'
    fi
  done

  # --- SCC assignées aux SA du namespace ---
  section "SCC utilisées par les pods du namespace"
  local pod_scc
  pod_scc=$(oc get pods -n "$NS" -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.annotations.openshift\.io/scc}{"\n"}{end}' 2>/dev/null)
  if [ -n "$pod_scc" ]; then
    info "SCC utilisées par pod:"
    echo "$pod_scc" | sed 's/^/      /'

    # Alerte si SCC dangereuse utilisée
    local dangerous_used
    dangerous_used=$(echo "$pod_scc" | grep -iE '(privileged|anyuid|hostaccess|hostmount|hostnetwork)' || true)
    if [ -n "$dangerous_used" ]; then
      high "Pods utilisant des SCC dangereuses:"
      echo "$dangerous_used" | sed 's/^/      /'
    fi
  fi
}

# ============================================================================
# FAMILLE 8 — STOCKAGE (PV/PVC)
# ============================================================================
family_8_storage() {
  family_banner "8" "STOCKAGE (PV/PVC)" "💾"

  section "PersistentVolumeClaims dans ${NS}"
  local pvcs
  pvcs=$(oc get pvc -n "$NS" -o wide 2>/dev/null)
  if [ -n "$pvcs" ] && ! echo "$pvcs" | grep -q "No resources"; then
    info "PVCs:"
    print_result "$pvcs"
  fi

  section "PersistentVolumes (cluster)"
  local pvs
  pvs=$(oc get pv -o wide 2>/dev/null)
  if [ -n "$pvs" ]; then
    info "PVs:"
    print_result "$pvs" 40

    # PVs avec hostPath
    local hostpath_pvs
    hostpath_pvs=$(oc get pv -o json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    for pv in data.get('items', []):
        name = pv['metadata']['name']
        spec = pv.get('spec', {})
        if 'hostPath' in spec:
            path = spec['hostPath'].get('path', 'N/A')
            print(f'  {name}: hostPath={path}')
        if 'nfs' in spec:
            server = spec['nfs'].get('server', 'N/A')
            path = spec['nfs'].get('path', 'N/A')
            print(f'  {name}: NFS={server}:{path}')
        if 'local' in spec:
            path = spec['local'].get('path', 'N/A')
            print(f'  {name}: local={path}')
except:
    pass
" 2>/dev/null)
    if [ -n "$hostpath_pvs" ]; then
      high "PVs avec accès au filesystem hôte:"
      echo "$hostpath_pvs" | sed 's/^/      /'
    fi
  fi

  # --- StorageClasses ---
  section "StorageClasses"
  local sc
  sc=$(oc get storageclass 2>/dev/null)
  if [ -n "$sc" ]; then
    info "StorageClasses:"
    print_result "$sc"
  fi

  # --- Montages sensibles dans les pods ---
  section "Montages de volumes dans les pods"
  local pod_list
  pod_list=$(oc get pods -n "$NS" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)
  for POD in  $pod_list; do
    local vol_info
    vol_info=$(oc get pod "$POD" -n "$NS" -o json 2>/dev/null | python3 -c "
import json, sys
try:
    pod = json.load(sys.stdin)
    spec = pod.get('spec', {})
    volumes = {v['name']: v for v in spec.get('volumes', [])}
    findings = []
    for c in spec.get('containers', []):
        for vm in c.get('volumeMounts', []):
            vname = vm['name']
            mpath = vm.get('mountPath', '')
            ro = vm.get('readOnly', False)
            vol = volumes.get(vname, {})

            if 'hostPath' in vol:
                hp = vol['hostPath'].get('path', '')
                findings.append(f'  [{\"RO\" if ro else \"RW\"}] hostPath:{hp} → {mpath}')
            elif 'secret' in vol:
                sname = vol['secret'].get('secretName', '')
                findings.append(f'  [{\"RO\" if ro else \"RW\"}] secret:{sname} → {mpath}')
            elif 'configMap' in vol:
                cmname = vol['configMap'].get('name', '')
                findings.append(f'  [{\"RO\" if ro else \"RW\"}] configMap:{cmname} → {mpath}')
            elif 'projected' in vol:
                findings.append(f'  projected volume → {mpath}')
            elif 'emptyDir' in vol:
                medium_type = vol['emptyDir'].get('medium', '')
                if medium_type == 'Memory':
                    findings.append(f'  emptyDir(Memory) → {mpath}')
    if findings:
        print(f'Pod: {pod[\"metadata\"][\"name\"]}')
        for f in findings:
            print(f)
except:
    pass
" 2>/dev/null)
    if [ -n "$vol_info" ]; then
      info "$vol_info"
    fi
  done
}

# ============================================================================
# FAMILLE 9 — LOGS & FUITES DE CREDENTIALS
# ============================================================================
family_9_logs() {
  family_banner "9" "LOGS & FUITES DE CREDENTIALS" "📜"

  section "Recherche de credentials dans les logs"

  local pod_list
  pod_list=$(oc get pods -n "$NS" --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)

  local count=0
  local max_pods=15

  for POD in $pod_list; do
    [ $count -ge  $max_pods ] && break

    local logs
    logs=$(oc logs "$POD" -n "$NS" --tail=500 2>/dev/null) || true
    if [ -z "$logs" ]; then
      continue
    fi

    # Recherche de patterns sensibles
    local sensitive
    sensitive=$(echo "$logs" | grep_sensitive | head -10)
    if [ -n "$sensitive" ]; then
      high "Données sensibles dans les logs de ${POD}:"
      echo "$sensitive" | sed 's/^/      /'
      printf "\n=== LOGS %s ===\n%s\n" "$POD" "$sensitive" >> "${OUTDIR}/log_secrets.txt"
    fi

    # Recherche d'IPs, URLs internes
    local urls
    urls=$(echo "$logs" | grep -oE 'https?://[a-zA-Z0-9._/-]+' | sort -u | head -10 || true)
    if [ -n "$urls" ]; then
      info "URLs trouvées dans les logs de ${POD}:"
      echo "$urls" | sed 's/^/      /'
    fi

    # Recherche de stack traces / erreurs intéressantes
    local errors
    errors=$(echo "$logs" | grep -iE '(exception|stack.?trace|panic|fatal|unauthorized|forbidden|connection.?refused|authentication.?fail)' | head -5 || true)
    if [ -n "$errors" ]; then
      low "Erreurs/exceptions dans les logs de ${POD}:"
      echo "$errors" | sed 's/^/      /'
    fi

    count=$((count + 1))
  done

  if [ $count -eq 0 ]; then
    info "Aucun log accessible ou aucun pod running"
  else
    info "Logs analysés: ${count} pods"
  fi

  # --- Logs des conteneurs précédents (crash) ---
  section "Logs des conteneurs crashés (--previous)"
  count=0
  for POD in $pod_list; do
    [  $count -ge 5 ] && break
    local prev_logs
    prev_logs=$(oc logs "$POD" -n "$NS" --previous --tail=200 2>/dev/null) || true
    if [ -n "$prev_logs" ]; then
      local prev_sensitive
      prev_sensitive=$(echo "$prev_logs" | grep_sensitive | head -5)
      if [ -n "$prev_sensitive" ]; then
        high "Credentials dans logs previous de ${POD}:"
        echo "$prev_sensitive" | sed 's/^/      /'
      fi
    fi
    count=$((count + 1))
  done

  # --- Events ---
  section "Events du namespace"
  local events
  events=$(oc get events -n "$NS" --sort-by='.lastTimestamp' 2>/dev/null | tail -30)
  if [ -n "$events" ]; then
    info "Derniers events:"
    print_result "$events" 30

    # Events intéressants
    local failed_events
    failed_events=$(echo "$events" | grep -iE '(failed|error|backoff|unhealthy|kill|oom|evict|forbidden)' || true)
    if [ -n "$failed_events" ]; then
      low "Events d'erreur/échec:"
      echo "$failed_events" | sed 's/^/      /'
    fi
  fi
}

# ============================================================================
# FAMILLE 10 — IMAGES & REGISTRIES
# ============================================================================
family_10_images() {
  family_banner "10" "IMAGES & REGISTRIES" "🐳"

  section "ImageStreams"
  local is
  is=$(oc get imagestreams -n "$NS" 2>/dev/null)
  if [ -n "$is" ] && ! echo "$is" | grep -q "No resources"; then
    info "ImageStreams dans ${NS}:"
    print_result "$is"
  fi

  local all_is
  all_is=$(oc get imagestreams --all-namespaces 2>/dev/null | head -40)
  if [ -n "$all_is" ]; then
    info "ImageStreams (all-namespaces, extrait):"
    print_result "$all_is" 30
  fi

  check_registry

  # --- Images avec tags dangereux ---
  section "Analyse des tags d'images"
  local all_images
  all_images=$(oc get pods -n "$NS" -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' 2>/dev/null | sort -u)
  if [ -n "$all_images" ]; then
    echo "$all_images" | while IFS= read -r img; do
      local tag
      [[ "$img" == *@sha256:* ]] && continue
      tag="${img##*/}"
      if [[ "$tag" != *:* || "${tag##*:}" == latest ]]; then
        low "Image avec tag :latest ou sans tag: ${img}"
      fi
      # Vérifier digest pinning
      if ! echo "$img" | grep -q "@sha256:"; then
        info "Image sans digest pin: ${img}"
      fi
    done
  fi

  # --- ImagePolicy ---
  section "Image Policy"
  local image_policy registries_blocked
  if oc_object_json image_policy images.config.openshift.io cluster; then
    registries_blocked=$(printf '%s' "$image_policy" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("spec",{}).get("registrySources",{})))')
    if [ "$registries_blocked" != '{}' ]; then
      info "Configuration registrySources observée: ${registries_blocked}"
    else
      info "Aucune restriction registrySources explicite ; les autres contrôles ne sont pas évalués ici"
    fi
  fi

  # --- Pull secrets ---
  section "Pull Secrets"
  local pull_secrets
  pull_secrets=$(oc get secrets -n "$NS" -o jsonpath='{range .items[?(@.type=="kubernetes.io/dockerconfigjson")]}{.metadata.name}{"\n"}{end}' 2>/dev/null)
  if [ -n "$pull_secrets" ]; then
    for ps in $pull_secrets; do
      high "Docker pull secret: ${ps}"
      hint "oc get secret ${ps} -n ${NS} -o jsonpath='{.data.\\.dockerconfigjson}' | base64 -d | jq '.auths | keys'"
    done
  fi

  # Builder secrets
  local builder_secrets
  builder_secrets=$(oc get secrets -n "$NS" -o jsonpath='{range .items[?(@.type=="kubernetes.io/dockercfg")]}{.metadata.name}{"\n"}{end}' 2>/dev/null)
  if [ -n "$builder_secrets" ]; then
    for bs in $builder_secrets; do
      medium "Docker cfg secret (legacy): ${bs}"
    done
  fi
}

# ============================================================================
# FAMILLE 11 — CRDs & OPÉRATEURS
# ============================================================================
family_11_crds() {
  family_banner "11" "CRDs & OPÉRATEURS" "🧩"

  section "Custom Resource Definitions"
  local crds
  crds=$(oc get crds -o name 2>/dev/null | head -80)
  if [ -n "$crds" ]; then
    local crd_count
    crd_count=$(echo "$crds" | wc -l)
    info "CRDs accessibles: ${crd_count}"
    echo "$crds" > "${OUTDIR}/crds_list.txt"

    # CRDs intéressantes
    local interesting_crds
    interesting_crds=$(echo "$crds" | grep -iE '(vault|cert|secret|auth|identity|oauth|policy|security|backup|credential|token|key|certificate|istio|service.?mesh|jaeger|tekton|pipeline|argocd|gitops)' || true)
    if [ -n "$interesting_crds" ]; then
      medium "CRDs liées à la sécurité/secrets/auth:"
      echo "$interesting_crds" | sed 's/^/      /'
    fi
  else
    info "CRDs non accessibles"
  fi

  # --- Opérateurs ---
  section "Opérateurs installés"
  local csv
  csv=$(oc get csv -n "$NS" 2>/dev/null)
  if [ -n "$csv" ] && ! echo "$csv" | grep -q "No resources"; then
    info "ClusterServiceVersions dans ${NS}:"
    print_result "$csv"
  fi

  local all_csv
  all_csv=$(oc get csv --all-namespaces 2>/dev/null | head -40)
  if [ -n "$all_csv" ]; then
    info "Tous les opérateurs installés (extrait):"
    print_result "$all_csv" 30
    echo "$all_csv" > "${OUTDIR}/operators.txt"
  fi

  # --- Subscriptions ---
  local subs
  subs=$(oc get subscriptions --all-namespaces 2>/dev/null)
  if [ -n "$subs" ] && ! echo "$subs" | grep -q "No resources"; then
    info "Subscriptions OLM:"
    print_result "$subs" 20
  fi

  # --- Recherche de secrets dans les CRDs ---
  section "Recherche de credentials dans les CRs"
  if [ -n "$crds" ]; then
    local security_crds
    security_crds=$(echo "$crds" | grep -iE '(vault|secret|credential|cert|oauth|auth)' | head -10)
    for crd_full in  $security_crds; do
      local resource
      resource=$(echo "$crd_full" | sed 's|customresourcedefinition.apiextensions.k8s.io/||')
      local plural
      plural=$(oc get crd "$resource" -o jsonpath='{.spec.names.plural}' 2>/dev/null)
      if [ -n "$plural" ]; then
        local cr_data
        cr_data=$(oc get "$plural" -n "$NS" -o yaml 2>/dev/null)
        if [ -n "$cr_data" ]; then
          local matches
          matches=$(echo "$cr_data" | grep_sensitive | head -10)
          if [ -n "$matches" ]; then
            high "Credentials dans CR ${plural}:"
            echo "$matches" | sed 's/^/      /'
            printf "\n=== CR: %s ===\n%s\n" "$plural" "$matches" >> "${OUTDIR}/cr_secrets.txt"
          fi
        fi
      fi
    done
  fi
}

# ============================================================================
# FAMILLE 12 — QUOTAS, LIMITS & RESOURCEQUOTAS
# ============================================================================
family_12_quotas() {
  family_banner "12" "QUOTAS, LIMITS & RESOURCEQUOTAS" "📊"

  local quota_json quota_count quota_resource
  for quota_resource in resourcequotas limitranges; do
    section "$quota_resource"
    hint "oc get ${quota_resource} -n ${NS} -o yaml"
    if oc_list_json quota_json quota_count "$quota_resource" -n "$NS"; then
      printf '%s\n' "$quota_json" > "${OUTDIR}/${quota_resource}.json"
      if [ "$quota_count" -eq 0 ]; then
        medium "Absence confirmée de ${quota_resource} dans ${NS} ; limites effectives à vérifier avec les autres contrôles"
      else
        info "${quota_resource} observées dans ${NS}: ${quota_count}"
        print_result "$quota_json"
      fi
    fi
  done

  # --- Pods sans requests/limits ---
  section "Pods sans limits de ressources"
  local no_limits
  no_limits=$(oc get pods -n "$NS" -o json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    for pod in data.get('items', []):
        name = pod['metadata']['name']
        for c in pod.get('spec', {}).get('containers', []):
            res = c.get('resources', {})
            limits = res.get('limits', {})
            requests = res.get('requests', {})
            issues = []
            if not limits.get('cpu'):
                issues.append('no CPU limit')
            if not limits.get('memory'):
                issues.append('no memory limit')
            if not requests.get('cpu'):
                issues.append('no CPU request')
            if not requests.get('memory'):
                issues.append('no memory request')
            if issues:
                print(f'  {name}/{c[\"name\"]}: {\" | \".join(issues)}')
except:
    pass
" 2>/dev/null)
  if [ -n "$no_limits" ]; then
    low "Conteneurs sans limits de ressources:"
    echo "$no_limits" | head -20 | sed 's/^/      /'
  fi

  # --- ClusterResourceQuota ---
  section "ClusterResourceQuota"
  local crq
  crq=$(oc get clusterresourcequota 2>/dev/null)
  if [ -n "$crq" ] && ! echo "$crq" | grep -q "No resources"; then
    info "ClusterResourceQuotas:"
    print_result "$crq"
  fi

  # --- AppliedClusterResourceQuota ---
  local acrq
  acrq=$(oc get appliedclusterresourcequota -n "$NS" 2>/dev/null)
  if [ -n "$acrq" ] && ! echo "$acrq" | grep -q "No resources"; then
    info "AppliedClusterResourceQuota dans ${NS}:"
    print_result "$acrq"
  fi
}

# ============================================================================
# FAMILLE 13 — AUDIT & COMPLIANCE
# ============================================================================
family_13_audit() {
  family_banner "13" "AUDIT & COMPLIANCE" "📋"

  section "Pod Security Standards / Admission"

  # PSA labels sur le namespace
  local ns_labels namespace_object
  ns_labels=""
  if oc_object_json namespace_object namespace "$NS"; then
    ns_labels=$(printf '%s' "$namespace_object" | python3 -c "
import json, sys
try:
    ns = json.load(sys.stdin)
    labels = ns.get('metadata', {}).get('labels', {})
    psa_labels = {k: v for k, v in labels.items() if 'pod-security' in k}
    if psa_labels:
        for k, v in psa_labels.items():
            print(f'  {k} = {v}')
    else:
        print('  Aucun label Pod Security Admission')
except:
    pass
" 2>/dev/null)
  fi
  if [ -n "$ns_labels" ]; then
    if echo "$ns_labels" | grep -q "Aucun"; then
      info "Aucun label PSA explicite sur ${NS} ; admission effective à vérifier avec les SCC et la configuration globale"
    else
      ok "PSA labels configurés:"
      echo "$ns_labels" | sed 's/^/      /'
    fi
  fi

  # --- Audit Policy ---
  section "Audit logging"
  local audit_config audit_object
  if oc_object_json audit_object apiservers.config.openshift.io cluster; then
    audit_config=$(printf '%s' "$audit_object" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("spec",{}).get("audit",{})))')
    if [ "$audit_config" != '{}' ]; then
      info "Configuration audit observée: ${audit_config}"
    else
      info "Aucune configuration audit explicite ; profil effectif par défaut à vérifier"
    fi
  fi
  hint "oc get apiservers.config.openshift.io cluster -o yaml"

  # --- AdmissionWebhooks ---
  section "Admission Webhooks"
  local mwc
  mwc=$(oc get mutatingwebhookconfigurations 2>/dev/null)
  if [ -n "$mwc" ]; then
    info "MutatingWebhookConfigurations:"
    print_result "$mwc" 20
  fi

  local vwc
  vwc=$(oc get validatingwebhookconfigurations 2>/dev/null)
  if [ -n "$vwc" ]; then
    info "ValidatingWebhookConfigurations:"
    print_result "$vwc" 20
  fi

  # --- OAuth Server ---
  section "Configuration OAuth"
  local oauth_config
  oauth_config=$(oc get oauth cluster -o yaml 2>/dev/null)
  if [ -n "$oauth_config" ]; then
    info "OAuth cluster config:"
    local idp_types
    idp_types=$(echo "$oauth_config" | grep -A3 "identityProviders" | grep "type:" || true)
    if [ -n "$idp_types" ]; then
      echo "$idp_types" | sed 's/^/      /'
    fi
    echo "$oauth_config" > "${OUTDIR}/oauth_config.yaml"
  fi

  # --- Security annotations sur les pods ---
  section "Annotations de sécurité"
  local sec_annotations
  sec_annotations=$(oc get pods -n "$NS" -o json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    for pod in data.get('items', []):
        name = pod['metadata']['name']
        annotations = pod.get('metadata', {}).get('annotations', {})
        scc = annotations.get('openshift.io/scc', 'N/A')
        sa = pod.get('spec', {}).get('serviceAccountName', 'default')
        automount = pod.get('spec', {}).get('automountServiceAccountToken', True)
        print(f'  {name}: SCC={scc} SA={sa} automount={automount}')
except:
    pass
" 2>/dev/null)
  if [ -n "$sec_annotations" ]; then
    info "Annotations sécurité des pods:"
    echo "$sec_annotations" | sed 's/^/    /'
  fi

  # --- Compliance Operator ---
  section "Compliance Operator"
  local compliance
  compliance=$(oc get compliancescan --all-namespaces 2>/dev/null)
  if [ -n "$compliance" ] && ! echo "$compliance" | grep -qiE '(error|not found|No resources)'; then
    ok "Compliance Operator actif:"
    print_result "$compliance"
    hint "oc get compliancecheckresult --all-namespaces"
  else
    info "Compliance Operator non détecté"
    hint "oc get csv --all-namespaces | grep compliance"
  fi
}

# ============================================================================
# FAMILLE 14 — CLOUD METADATA & SSRF
# ============================================================================
family_14_metadata() {
  family_banner "14" "CLOUD METADATA & SSRF" "☁️"

  section "Détection du cloud provider"

  local cloud_provider="unknown"
  local nodes_json
  nodes_json=$(oc get nodes -o json 2>/dev/null)
  if [ -n "$nodes_json" ]; then
    if echo "$nodes_json" | grep -qi "aws"; then
      cloud_provider="AWS"
    elif echo "$nodes_json" | grep -qi "azure"; then
      cloud_provider="Azure"
    elif echo "$nodes_json" | grep -qi "gce\|google\|gcp"; then
      cloud_provider="GCP"
    elif echo "$nodes_json" | grep -qi "vsphere\|vmware"; then
      cloud_provider="vSphere"
    elif echo "$nodes_json" | grep -qi "openstack"; then
      cloud_provider="OpenStack"
    elif echo "$nodes_json" | grep -qi "bare.?metal\|none"; then
      cloud_provider="BareMetal"
    fi
  fi

  local infra_info
  infra_info=$(oc get infrastructure cluster -o jsonpath='{.status.platformStatus.type}' 2>/dev/null)
  if [ -n "$infra_info" ]; then
    cloud_provider="$infra_info"
  fi

  info "Cloud provider détecté: ${cloud_provider}"

  # --- Metadata endpoints par cloud ---
  section "Endpoints metadata par cloud"

  local metadata_urls=()
  case "$cloud_provider" in
    AWS|aws)
      info "AWS détecté — endpoints metadata:"
      metadata_urls=(
        "http://169.254.169.254/latest/meta-data/"
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
        "http://169.254.169.254/latest/user-data"
        "http://169.254.169.254/latest/dynamic/instance-identity/document"
      )
      echo -e "      ${DIM}IMDSv2 (protégé):${NC}"
      hint "TOKEN=\ $(curl -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600')"
      hint "curl -H \"X-aws-ec2-metadata-token: \ $TOKEN\" http://169.254.169.254/latest/meta-data/"
      ;;
    Azure|azure)
      info "Azure détecté — endpoints metadata:"
      metadata_urls=(
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/"
      )
      hint "curl -H 'Metadata:true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'"
      ;;
    GCP|gcp|GCE)
      info "GCP détecté — endpoints metadata:"
      metadata_urls=(
        "http://metadata.google.internal/computeMetadata/v1/"
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/"
        "http://169.254.169.254/computeMetadata/v1/"
      )
      hint "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/"
      ;;
    *)
      info "Cloud non-standard ou bare-metal — test générique"
      metadata_urls=(
        "http://169.254.169.254/latest/meta-data/"
        "http://169.254.169.254/metadata/instance"
      )
      ;;
  esac

  # --- Test depuis les pods (non intrusif : on ne fait que curl, pas de modification) ---
  section "Test d'accès metadata depuis les pods"
  info "Vérification de l'accessibilité du service metadata depuis les pods..."

  local test_pods
  test_pods=$(oc get pods -n "$NS" --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)

  local count=0
  local max_test=3
  for POD in $test_pods; do
    [ $count -ge $max_test ] && break

    info "Test depuis ${POD}..."

    for url in "${metadata_urls[@]}"; do
      local result="" metadata_rc=1
      if oc_capture result oc exec "$POD" -n "$NS" -- curl -fsS --max-time 3 --connect-timeout 2 "$url"; then
        metadata_rc=0
      elif oc_capture result oc exec "$POD" -n "$NS" -- wget -qO- --timeout=3 "$url"; then
        metadata_rc=0
      fi
      if [ "$metadata_rc" -eq 0 ] && [ -n "$result" ]; then
        high "Réponse HTTP réussie depuis ${POD} vers le service metadata ${url} ; contenu sensible à confirmer"
        printf "\n=== METADATA %s from %s ===\n%s\n" "$url" "$POD" "$result" >> "${OUTDIR}/metadata_leak.txt"
      else
        info "Accès metadata non confirmé depuis ${POD}: ${url} ; aucun contrôle de protection déduit"
      fi
    done

    count=$((count + 1))
  done

  # --- CredentialsRequest (OpenShift cloud credentials) ---
  section "CredentialsRequest (Cloud Credentials Operator)"
  local cred_requests
  cred_requests=$(oc get credentialsrequest --all-namespaces 2>/dev/null)
  if [ -n "$cred_requests" ] && ! echo "$cred_requests" | grep -q "No resources"; then
    info "CredentialsRequests:"
    print_result "$cred_requests" 20
    hint "oc get credentialsrequest -n openshift-cloud-credential-operator -o yaml"
  fi

  # --- Cloud credentials secrets ---
  section "Secrets cloud credentials"
  for cloud_ns in kube-system openshift-cloud-credential-operator openshift-machine-api openshift-cluster-csi-drivers; do
    local cloud_secrets
    cloud_secrets=$(oc get secrets -n "$cloud_ns" 2>/dev/null | grep -iE '(aws|azure|gcp|cloud|credential)' || true)
    if [ -n "$cloud_secrets" ]; then
      high "Secrets cloud dans ${cloud_ns}:"
      echo "$cloud_secrets" | sed 's/^/      /'
      hint "oc get secret <name> -n ${cloud_ns} -o yaml"
    fi
  done
}

# ============================================================================
# FAMILLE 15 — SERVICEACCOUNTS & TOKENS
# ============================================================================
family_15_serviceaccounts() {
  family_banner "15" "SERVICEACCOUNTS & TOKENS" "🎫"

  section "ServiceAccounts dans ${NS}"
  local sas
  sas=$(oc get sa -n "$NS" 2>/dev/null)
  if [ -n "$sas" ]; then
    info "ServiceAccounts:"
    print_result "$sas"
  fi

  # --- Analyse détaillée de chaque SA ---
  section "Analyse des ServiceAccounts"
  local sa_names
  sa_names=$(oc get sa -n "$NS" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)
  for SA in  $sa_names; do
    local sa_json
    sa_json=$(oc get sa "$SA" -n "$NS" -o json 2>/dev/null)
    if [ -z "$sa_json" ]; then
      continue
    fi

    local secrets_attached
    secrets_attached=$(echo "$sa_json" | python3 -c "
import json, sys
try:
    sa = json.load(sys.stdin)
    secrets = sa.get('secrets', [])
    img_pull = sa.get('imagePullSecrets', [])
    automount = sa.get('automountServiceAccountToken', True)
    print(f'automount={automount}')
    for s in secrets:
        print(f'  secret: {s.get(\"name\",\"?\")}')
    for s in img_pull:
        print(f'  imagePullSecret: {s.get(\"name\",\"?\")}')
except:
    pass
" 2>/dev/null)
    if [ -n "$secrets_attached" ]; then
      info "SA ${SA}:"
      echo "$secrets_attached" | sed 's/^/      /'
    fi
  done

  # --- Tokens montés dans les pods ---
  section "Tokens SA montés dans les pods"
  local pod_list
  pod_list=$(oc get pods -n "$NS" --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)

  local count=0
  for POD in $pod_list; do
    [  $count -ge 10 ] && break

    # Vérifier si automountServiceAccountToken est true
    local automount
    automount=$(oc get pod "$POD" -n "$NS" -o jsonpath='{.spec.automountServiceAccountToken}' 2>/dev/null)
    local sa_name
    sa_name=$(oc get pod "$POD" -n "$NS" -o jsonpath='{.spec.serviceAccountName}' 2>/dev/null)

    if [ "$automount" != "false" ]; then
      # Essayer de lire le token
      local token
      token=$(oc exec "$POD" -n "$NS" -- cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null) || true
      if [ -n "$token" ]; then
        local token_preview="${token:0:50}..."
        medium "Token SA monté dans ${POD} (SA: ${sa_name}): ${token_preview}"

        # Décoder le JWT pour voir les claims
        if command -v python3 &>/dev/null; then
          local jwt_info
          jwt_info=$(python3 -c "
import base64, json, sys
token = ' ${token}'
parts = token.split('.')
if len(parts) >= 2:
    payload = parts[1]
    # Fix padding
    payload += '=' * (4 - len(payload) % 4)
    try:
        decoded = json.loads(base64.urlsafe_b64decode(payload))
        ns = decoded.get('kubernetes.io/serviceaccount/namespace', 'N/A')
        sa = decoded.get('kubernetes.io/serviceaccount/service-account.name', 'N/A')
        exp = decoded.get('exp', 'N/A')
        print(f'  namespace={ns} sa={sa} exp={exp}')
    except:
        print('  [impossible de décoder le JWT]')
" 2>/dev/null)
          if [ -n "$jwt_info" ]; then
            echo "$jwt_info" | sed 's/^/      /'
          fi
        fi

        # Tester les permissions du token
        local sa_perms
        if oc_capture sa_perms oc exec "$POD" -n "$NS" -- sh -c '
          token_path=/var/run/secrets/kubernetes.io/serviceaccount
          token=$(cat "$token_path/token") || exit 1
          curl -fsS --max-time 5 --cacert "$token_path/ca.crt" \
            -H "Authorization: Bearer $token" \
            "https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT:-443}/api/v1/namespaces/$1/secrets"
        ' sh "$NS"; then
          if printf '%s' "$sa_perms" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("kind")=="SecretList" and isinstance(d.get("items"),list)' 2>/dev/null; then
            critical "Token SA dans ${POD} : accès LIST aux secrets confirmé par une réponse SecretList valide dans ${NS}"
          else
            info "NON VÉRIFIABLE : réponse API du token SA dans ${POD} différente d'une SecretList valide"
          fi
        fi
      fi
    else
      ok "Pod ${POD}: automountServiceAccountToken=false"
    fi

    count=$((count + 1))
  done

  # --- Tokens longs durée / non expirés ---
  section "Tokens de longue durée"
  local sa_token_secrets
  sa_token_secrets=$(oc get secrets -n "$NS" -o jsonpath='{range .items[?(@.type=="kubernetes.io/service-account-token")]}{.metadata.name}{"\n"}{end}' 2>/dev/null)
  if [ -n "$sa_token_secrets" ]; then
    local token_count
    token_count=$(echo "$sa_token_secrets" | wc -l)
    if [ "$token_count" -gt 0 ]; then
      low "Tokens SA de longue durée: ${token_count} (les tokens non-expirants sont dépréciés depuis K8s 1.24)"
      echo "$sa_token_secrets" | head -20 | sed 's/^/      /'
      hint "oc get secret <name> -n ${NS} -o jsonpath='{.metadata.annotations}'"
    fi
  fi
}

# ============================================================================
# FAMILLE 16 — CERTIFICATS & TLS
# ============================================================================
family_16_certs() {
  family_banner "16" "CERTIFICATS & TLS" "🔒"

  section "Secrets TLS dans ${NS}"
  local tls_secrets
  local tls_list_readable=false
  if oc_capture tls_secrets oc get secrets -n "$NS" -o jsonpath='{range .items[?(@.type=="kubernetes.io/tls")]}{.metadata.name}{"\n"}{end}'; then
    tls_list_readable=true
  fi

  if [ -n "$tls_secrets" ]; then
    for secret in $tls_secrets; do
      info "TLS Secret: ${secret}"
      # Décoder et analyser le certificat
      if command -v openssl &>/dev/null; then
        local cert_data
        cert_data=$(oc get secret "$secret" -n "$NS" -o jsonpath='{.data.tls\.crt}' 2>/dev/null | base64 -d 2>/dev/null)
        if [ -n "$cert_data" ]; then
          local cert_info
          cert_info=$(echo "$cert_data" | openssl x509 -text -noout 2>/dev/null | grep -E '(Subject:|Issuer:|Not Before|Not After|DNS:|IP:)' || true)
          if [ -n "$cert_info" ]; then
            echo "$cert_info" | sed 's/^/      /'

            # Vérifier expiration
            local not_after
            not_after=$(echo "$cert_data" | openssl x509 -enddate -noout 2>/dev/null | cut -d= -f2)
            if [ -n "$not_after" ]; then
              local exp_epoch
              exp_epoch=$(date -d "$not_after" +%s 2>/dev/null || date -j -f "%b %d %T %Y %Z" "$not_after" +%s 2>/dev/null)
              local now_epoch
              now_epoch=$(date +%s)
              if [ -n "$exp_epoch" ] && [ "$exp_epoch" -lt "$now_epoch" ]; then
                high "Certificat ${secret} EXPIRÉ: ${not_after}"
              elif [ -n "$exp_epoch" ] && [ "$exp_epoch" -lt $((now_epoch + 2592000)) ]; then
                medium "Certificat ${secret} expire dans moins de 30 jours: ${not_after}"
              fi
            fi

            # Vérifier les SANs
            local sans
            sans=$(echo "$cert_data" | openssl x509 -text -noout 2>/dev/null | grep -A1 "Subject Alternative Name" | tail -1 || true)
            if [ -n "$sans" ]; then
              info "  SANs: ${sans}"
            fi

            # Vérifier la taille de la clé
            local key_size
            key_size=$(echo "$cert_data" | openssl x509 -text -noout 2>/dev/null | grep "Public-Key:" || true)
            if echo "$key_size" | grep -qE '(1024|512)'; then
              high "Certificat ${secret} utilise une clé faible: ${key_size}"
            fi
          fi
        fi
      else
        hint "openssl non disponible pour analyser les certificats"
      fi
    done
  elif $tls_list_readable; then
    info "Aucun secret TLS observé dans ${NS} (requête réussie)"
  fi

  # --- Certificats dans les namespaces système ---
  section "Certificats système (OpenShift)"
  for cert_ns in openshift-config openshift-ingress openshift-authentication openshift-apiserver; do
    local ns_tls
    ns_tls=$(oc get secrets -n "$cert_ns" -o jsonpath='{range .items[?(@.type=="kubernetes.io/tls")]}{.metadata.name}{"\n"}{end}' 2>/dev/null)
    if [ -n "$ns_tls" ]; then
      info "Secrets TLS dans ${cert_ns}:"
      echo "$ns_tls" | sed 's/^/      /'
    fi
  done

  # --- cert-manager ---
  section "cert-manager"
  local cert_manager
  cert_manager=$(oc get pods --all-namespaces 2>/dev/null | grep cert-manager || true)
  if [ -n "$cert_manager" ]; then
    ok "cert-manager détecté:"
    echo "$cert_manager" | sed 's/^/      /'

    local certificates
    certificates=$(oc get certificates --all-namespaces 2>/dev/null)
    if [ -n "$certificates" ] && ! echo "$certificates" | grep -q "No resources"; then
      info "Certificates (cert-manager):"
      print_result "$certificates" 20
    fi

    local issuers
    issuers=$(oc get clusterissuers 2>/dev/null)
    if [ -n "$issuers" ] && ! echo "$issuers" | grep -q "No resources"; then
      info "ClusterIssuers:"
      print_result "$issuers"
    fi
  else
    info "cert-manager non détecté"
  fi

  # --- Ingress/Router TLS config ---
  section "Configuration TLS du Router/Ingress"
  local ingress_controller
  ingress_controller=$(oc get ingresscontroller default -n openshift-ingress-operator -o yaml 2>/dev/null)
  if [ -n "$ingress_controller" ]; then
    local tls_profile
    tls_profile=$(echo "$ingress_controller" | grep -A10 "tlsSecurityProfile" || true)
    if [ -n "$tls_profile" ]; then
      info "TLS Security Profile du router:"
      echo "$tls_profile" | sed 's/^/      /'
    fi

    # Vérifier si le profil est Old (faible)
    if echo "$tls_profile" | grep -qi "old"; then
      high "TLS profile 'Old' — ciphers faibles autorisés"
    fi
  fi

  # --- API Server TLS ---
  section "API Server TLS"
  local api_tls
  api_tls=$(oc get apiserver cluster -o jsonpath='{.spec.tlsSecurityProfile}' 2>/dev/null)
  if [ -n "$api_tls" ] && [ "$api_tls" != "{}" ]; then
    info "API Server TLS profile: ${api_tls}"
  fi
}

# ============================================================================
# FAMILLE 17 — OAUTH & IDENTITY PROVIDERS
# ============================================================================
family_17_oauth() {
  family_banner "17" "OAUTH & IDENTITY PROVIDERS" "🔐"

  section "Configuration OAuth"
  local oauth
  oauth=$(oc get oauth cluster -o yaml 2>/dev/null)
  if [ -n "$oauth" ]; then
    echo "$oauth" > "${OUTDIR}/oauth_config.yaml"

    # Analyser les Identity Providers
    if command -v python3 &>/dev/null; then
      python3 -c "
import yaml, sys
try:
    data = yaml.safe_load(open('${OUTDIR}/oauth_config.yaml'))
    spec = data.get('spec', {})
    idps = spec.get('identityProviders', [])
    if not idps:
        print('  Aucun Identity Provider configuré')
    for idp in idps:
        name = idp.get('name', 'N/A')
        idp_type = idp.get('type', 'N/A')
        print(f'  IDP: {name} (type: {idp_type})')

        if idp_type == 'HTPasswd':
            print('    ⚠️  HTPasswd — fichier local, pas de MFA, pas de lockout')
            secret = idp.get('htpasswd', {}).get('fileData', {}).get('name', '')
            if secret:
                print(f'    Secret contenant le htpasswd: {secret}')

        elif idp_type == 'LDAP':
            ldap = idp.get('ldap', {})
            url = ldap.get('url', '')
            insecure = ldap.get('insecure', False)
            print(f'    URL: {url}')
            if insecure:
                print('    ⚠️  LDAP insecure=true — connexion non chiffrée')
            bind_dn = ldap.get('bindDN', '')
            if bind_dn:
                print(f'    BindDN: {bind_dn}')
                bind_secret = ldap.get('bindPassword', {}).get('name', '')
                if bind_secret:
                    print(f'    ⚠️  Bind password secret: {bind_secret}')

        elif idp_type == 'OpenID':
            oidc = idp.get('openID', {})
            issuer = oidc.get('issuer', '')
            print(f'    Issuer: {issuer}')
            secret = oidc.get('clientSecret', {}).get('name', '')
            if secret:
                print(f'    Client Secret: {secret}')

        elif idp_type == 'GitHub':
            gh = idp.get('github', {})
            orgs = gh.get('organizations', [])
            print(f'    Organizations: {orgs}')
            if not orgs:
                print('    ⚠️  Pas de restriction organisation GitHub — tout le monde peut se connecter')

        elif idp_type == 'Google':
            google = idp.get('google', {})
            hd = google.get('hostedDomain', '')
            if not hd:
                print('    ⚠️  Pas de hostedDomain — tout compte Google peut se connecter')

        elif idp_type == 'BasicAuth':
            print('    ⚠️  BasicAuth — credentials envoyés en clair (si pas TLS)')

        print()
except Exception as e:
    print(f'  Erreur parsing: {e}')
" 2>/dev/null
    else
      # Fallback sans python
      local idp_types
      idp_types=$(echo "$oauth" | grep -E '^\s+type:' || true)
      if [ -n "$idp_types" ]; then
        info "Types d'IDP configurés:"
        echo "$idp_types" | sed 's/^/      /'
      fi
    fi
  else
    info "Configuration OAuth non accessible"
    hint "oc get oauth cluster -o yaml"
  fi

  # --- OAuthClients ---
  section "OAuthClients"
  local oauth_clients
  oauth_clients=$(oc get oauthclients 2>/dev/null)
  if [ -n "$oauth_clients" ] && ! echo "$oauth_clients" | grep -qiE '(forbidden|cannot)'; then
    info "OAuthClients:"
    print_result "$oauth_clients" 20

    # Analyser chaque OAuthClient
    local oc_names
    oc_names=$(oc get oauthclients -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)
    for OC_CLIENT in $oc_names; do
      local oc_json
      oc_json=$(oc get oauthclient "$OC_CLIENT" -o json 2>/dev/null)
      if [ -n "$oc_json" ] && command -v python3 &>/dev/null; then
        python3 -c "
import json
try:
    client = json.loads('''$(echo "$oc_json" | sed "s/'''/___/g")''')
    name = client['metadata']['name']
    redirect_uris = client.get('redirectURIs', [])
    grant_method = client.get('grantMethod', 'auto')
    secret = client.get('secret', '')

    print(f'  OAuthClient: {name}')
    print(f'    Grant method: {grant_method}')
    if grant_method == 'auto':
        print('    ⚠️  Auto-grant — pas de confirmation utilisateur')

    for uri in redirect_uris:
        print(f'    Redirect: {uri}')
        if '*' in uri:
            print('    ⚠️  Wildcard dans redirect URI — open redirect possible')
        if uri.startswith('http://'):
            print('    ⚠️  Redirect HTTP non sécurisé')

    if secret:
        print(f'    ⚠️  Secret: {secret[:20]}...')
    print()
except:
    pass
" 2>/dev/null
      fi
    done
  fi

  # --- OAuthAccessTokens ---
  section "OAuthAccessTokens actifs"
  local token_count
  token_count=$(oc get oauthaccesstokens 2>/dev/null | wc -l || true)
  token_count=$(to_int "$token_count")
  if [ "${token_count:-0}" -gt 1 ]; then
    info "Tokens OAuth actifs: $((token_count - 1))"
    hint "oc get oauthaccesstokens"
    hint "oc get oauthaccesstokens -o jsonpath='{range .items[*]}{.metadata.name}{\"\\t\"}{.userName}{\"\\t\"}{.clientName}{\"\\n\"}{end}'"
  fi

  # --- Users & Groups ---
  section "Users & Groups"
  local users
  users=$(oc get users 2>/dev/null)
  if [ -n "$users" ] && ! echo "$users" | grep -qiE '(forbidden|cannot)'; then
    info "Users:"
    print_result "$users" 30
    echo "$users" > "${OUTDIR}/users.txt"
  fi

  local groups
  groups=$(oc get groups 2>/dev/null)
  if [ -n "$groups" ] && ! echo "$groups" | grep -qiE '(forbidden|cannot)'; then
    info "Groups:"
    print_result "$groups" 20
    echo "$groups" > "${OUTDIR}/groups.txt"
  fi

  # --- Identities ---
  local identities
  identities=$(oc get identities 2>/dev/null)
  if [ -n "$identities" ] && ! echo "$identities" | grep -qiE '(forbidden|cannot)'; then
    info "Identities:"
    print_result "$identities" 30
  fi
}

# ============================================================================
# FAMILLE 18 — CLUSTER INFRASTRUCTURE
# ============================================================================
family_18_infrastructure() {
  family_banner "18" "CLUSTER INFRASTRUCTURE" "🏗️"

  if [ "$ROLE" != "cluster-admin" ] && [ "$ROLE" != "admin" ]; then
    info "Vérification des éléments cluster accessibles..."
  fi

  # --- Nodes ---
  section "Nodes"
  local nodes
  nodes=$(oc get nodes -o wide 2>/dev/null)
  if [ -n "$nodes" ] && ! echo "$nodes" | grep -qiE '(forbidden|cannot)'; then
    info "Nodes:"
    print_result "$nodes"
    echo "$nodes" > "${OUTDIR}/nodes.txt"

    # Versions des nodes
    local node_versions
    node_versions=$(oc get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.nodeInfo.kubeletVersion}{"\t"}{.status.nodeInfo.containerRuntimeVersion}{"\t"}{.status.nodeInfo.osImage}{"\n"}{end}' 2>/dev/null)
    if [ -n "$node_versions" ]; then
      info "Versions des nodes:"
      echo "$node_versions" | sed 's/^/      /'

      # Vérifier cohérence des versions
      local unique_versions
      unique_versions=$(echo "$node_versions" | awk '{print $2}' | sort -u)
      local ver_count
      ver_count=$(echo "$unique_versions" | wc -l)
      if [ "$ver_count" -gt 1 ]; then
        medium "Versions kubelet hétérogènes détectées — possible problème de mise à jour"
        echo "$unique_versions" | sed 's/^/      /'
      fi
    fi

    # Conditions des nodes
    local node_conditions
    node_conditions=$(oc get nodes -o json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    for node in data.get('items', []):
        name = node['metadata']['name']
        for cond in node.get('status', {}).get('conditions', []):
            if cond['type'] == 'Ready' and cond['status'] != 'True':
                print(f'  ⚠️  {name}: NotReady')
            if cond['type'] in ['MemoryPressure', 'DiskPressure', 'PIDPressure'] and cond['status'] == 'True':
                print(f'  ⚠️  {name}: {cond[\"type\"]}')
except:
    pass
" 2>/dev/null)
    if [ -n "$node_conditions" ]; then
      medium "Problèmes de santé des nodes:"
      echo "$node_conditions" | sed 's/^/    /'
    fi

    # Labels des nodes (recherche d'infos sensibles)
    local node_labels
    node_labels=$(oc get nodes --show-labels 2>/dev/null)
    if [ -n "$node_labels" ]; then
      echo "$node_labels" > "${OUTDIR}/node_labels.txt"
      local interesting_labels
      interesting_labels=$(echo "$node_labels" | grep -iE '(zone|region|instance|topology|role)' | head -10 || true)
      if [ -n "$interesting_labels" ]; then
        info "Labels intéressants des nodes:"
        echo "$interesting_labels" | sed 's/^/      /'
      fi
    fi
  else
    info "Nodes non accessibles"
  fi

  # --- Namespaces ---
  section "Namespaces"
  local namespaces
  namespaces=$(oc get namespaces 2>/dev/null)
  if [ -n "$namespaces" ] && ! echo "$namespaces" | grep -qiE '(forbidden|cannot)'; then
    info "Namespaces:"
    print_result "$namespaces" 40
    echo "$namespaces" > "${OUTDIR}/namespaces.txt"

    # Namespaces intéressants
    local interesting_ns
    interesting_ns=$(echo "$namespaces" | grep -viE '(openshift-|kube-|default)' | grep -vE '^NAME' || true)
    if [ -n "$interesting_ns" ]; then
      info "Namespaces non-système (potentiellement applicatifs):"
      echo "$interesting_ns" | sed 's/^/      /'
    fi
  fi

  # --- ClusterVersion ---
  section "Version du cluster"
  local cv
  cv=$(oc get clusterversion 2>/dev/null)
  if [ -n "$cv" ]; then
    info "ClusterVersion:"
    print_result "$cv"

    local cv_detail
    cv_detail=$(oc get clusterversion version -o json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    version = data.get('status', {}).get('desired', {}).get('version', 'N/A')
    channel = data.get('spec', {}).get('channel', 'N/A')
    upstream = data.get('spec', {}).get('upstream', 'N/A')
    conditions = data.get('status', {}).get('conditions', [])

    print(f'  Version: {version}')
    print(f'  Channel: {channel}')
    print(f'  Upstream: {upstream}')
    for c in conditions:
        if c.get('status') != 'False' or c.get('type') in ['Available', 'Progressing', 'Degraded']:
            print(f'  {c[\"type\"]}: {c[\"status\"]} — {c.get(\"message\",\"\")[:100]}')
except:
    pass
" 2>/dev/null)
    if [ -n "$cv_detail" ]; then
      echo "$cv_detail" | sed 's/^/    /'
    fi
  fi

  # --- ClusterOperators ---
  section "ClusterOperators"
  local co
  co=$(oc get clusteroperators 2>/dev/null)
  if [ -n "$co" ]; then
    echo "$co" > "${OUTDIR}/clusteroperators.txt"

    # Opérateurs dégradés
    local degraded
    degraded=$(echo "$co" | awk '$4=="True" || $5=="True" {print}')
    if [ -n "$degraded" ]; then
      medium "ClusterOperators dégradés ou en progression:"
      echo "$degraded" | sed 's/^/      /'
    fi

    info "Total ClusterOperators: $(echo "$co" | wc -l)"
  fi

  # --- MachineConfigs ---
  section "MachineConfigs"
  local mc
  mc=$(oc get machineconfigs 2>/dev/null)
  if [ -n "$mc" ] && ! echo "$mc" | grep -qiE '(forbidden|cannot)'; then
    info "MachineConfigs (premières 20):"
    echo "$mc" | head -20 | sed 's/^/      /'

    # MachineConfigPools
    local mcp
    mcp=$(oc get machineconfigpool 2>/dev/null)
    if [ -n "$mcp" ]; then
      info "MachineConfigPools:"
      print_result "$mcp"
    fi
  fi

  # --- Machines ---
  section "Machines"
  local machines
  machines=$(oc get machines -n openshift-machine-api 2>/dev/null)
  if [ -n "$machines" ] && ! echo "$machines" | grep -qiE '(forbidden|cannot)'; then
    info "Machines:"
    print_result "$machines" 20
  fi

  # --- etcd health (si accessible) ---
  section "etcd"
  local etcd_pods
  etcd_pods=$(oc get pods -n openshift-etcd -l app=etcd 2>/dev/null)
  if [ -n "$etcd_pods" ] && ! echo "$etcd_pods" | grep -qiE '(forbidden|cannot)'; then
    info "Pods etcd:"
    print_result "$etcd_pods"

    # Vérifier le chiffrement etcd
    local etcd_encryption etcd_api_object
    if oc_object_json etcd_api_object apiservers.config.openshift.io cluster; then
      etcd_encryption=$(printf '%s' "$etcd_api_object" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("spec",{}).get("encryption",{}).get("type", "default"))')
      case "$etcd_encryption" in
        identity) medium "Chiffrement API configuré avec type identity ; données concernées non chiffrées par cette configuration" ;;
        default|'') info "Type de chiffrement non explicite ; état effectif du chiffrement etcd non déterminé" ;;
        *) info "Type de chiffrement API configuré: ${etcd_encryption} ; migration effective non vérifiée" ;;
      esac
    fi
    hint "oc get apiservers.config.openshift.io cluster -o yaml"
  fi

  # --- Proxy ---
  section "Proxy configuration"
  local proxy
  proxy=$(oc get proxy cluster -o yaml 2>/dev/null)
  if [ -n "$proxy" ] && ! echo "$proxy" | grep -qiE '(forbidden|cannot)'; then
    local proxy_http
    proxy_http=$(echo "$proxy" | grep -E '(httpProxy|httpsProxy|noProxy)' || true)
    if [ -n "$proxy_http" ]; then
      info "Proxy cluster:"
      echo "$proxy_http" | sed 's/^/      /'
    fi
  fi

  # --- DNS ---
  section "DNS configuration"
  local dns_config
  dns_config=$(oc get dns.operator cluster -o yaml 2>/dev/null)
  if [ -n "$dns_config" ] && ! echo "$dns_config" | grep -qiE '(forbidden|cannot)'; then
    info "DNS Operator config sauvegardée dans ${OUTDIR}/dns_config.yaml"
    echo "$dns_config" > "${OUTDIR}/dns_config.yaml"
  fi
}

# ============================================================================
# FAMILLE 19 — POINTS POSITIFS DE SÉCURITÉ
# ============================================================================
family_19_positives() {
  family_banner "19" "POINTS POSITIFS DE SÉCURITÉ" "✅"
  if can_i '*' '*' --all-namespaces; then
    critical "Permission globale */* confirmée"
  elif [ "$CAN_I_STATE" = no ]; then
    info "Permission globale */* non accordée ; les droits spécifiques restent à examiner"
  else
    info "NON VÉRIFIABLE : permission globale */* (évaluation d'autorisation indisponible)"
  fi

  local verb resource
  for resource in secrets pods pods/exec rolebindings serviceaccounts deployments; do
    verb=create
    [ "$resource" = secrets ] && verb=get
    if can_i "$verb" "$resource" -n "$NS"; then
      :
    elif [ "$CAN_I_STATE" = no ]; then
      info "Permission ${verb} ${resource} non accordée dans ${NS} pour l'identité courante"
    else
      info "NON VÉRIFIABLE : permission ${verb} ${resource} dans ${NS}"
    fi
  done

  local observed_json observed_count
  for resource in nodes namespaces; do
    if oc_list_json observed_json observed_count "$resource"; then
      info "${resource} listables (${observed_count}) ; aucun contrôle de sécurité déduit"
    fi
  done

  if oc_list_json observed_json observed_count pods -n "$NS"; then
    if [ "$observed_count" -eq 0 ]; then
      info "Aucun pod observé dans ${NS} ; aucun contrôle de sécurité des pods évalué"
    else
      # Compter les propriétés JSON, indépendamment des espaces/retours à la ligne.
      local priv_count hostpid_count hostnet_count root_count no_automount
      read -r priv_count hostpid_count hostnet_count root_count no_automount < <(printf '%s' "$observed_json" | python3 -c '
import json,sys
pods=json.load(sys.stdin)["items"]
cs=[c for p in pods for c in p.get("spec",{}).get("containers",[])+p.get("spec",{}).get("initContainers",[])+p.get("spec",{}).get("ephemeralContainers",[])]
print(sum(c.get("securityContext",{}).get("privileged") is True for c in cs), sum(p.get("spec",{}).get("hostPID") is True for p in pods), sum(p.get("spec",{}).get("hostNetwork") is True for p in pods), sum(p.get("spec",{}).get("securityContext",{}).get("runAsUser")==0 for p in pods)+sum(c.get("securityContext",{}).get("runAsUser")==0 for c in cs),sum(p.get("spec",{}).get("automountServiceAccountToken") is False for p in pods))
')
      [ "$priv_count" = 0 ] && ok "Aucun conteneur explicitement privileged=true dans les pods observés de ${NS}"
      [ "$hostpid_count" = 0 ] && ok "Aucun hostPID=true dans les pods observés de ${NS}"
      [ "$hostnet_count" = 0 ] && ok "Aucun hostNetwork=true dans les pods observés de ${NS}"
      [ "$root_count" = 0 ] && info "Aucun runAsUser=0 explicite dans les pods observés ; UID effectif non vérifié"
      [ "${no_automount:-0}" -gt 0 ] && ok "automountServiceAccountToken=false explicite sur ${no_automount} pods observés"
    fi
  fi

  for resource in networkpolicies resourcequotas limitranges; do
    if oc_list_json observed_json observed_count "$resource" -n "$NS" && [ "$observed_count" -gt 0 ]; then
      info "${resource} présentes dans ${NS}: ${observed_count} ; efficacité non déduite de leur seule présence"
    fi
  done
  return 0
}

# ============================================================================
# FAMILLE 20 — [INTRUSIF] CRÉATION POD D'AUDIT
# ============================================================================
family_20_intrusive() {
  family_banner "20" "[INTRUSIF] CRÉATION POD D'AUDIT" "⚠️"

  if ! $INTRUSIVE; then
    info "Mode intrusif désactivé. Utilisez --intrusive pour activer."
    info "Utilisez --generate-pod pour obtenir le YAML du pod d'audit."
    echo ""
    return
  fi

  warn "MODE INTRUSIF ACTIVÉ — création de ressources dans le cluster"
  echo ""

  local pod_name="oc-enum-audit-$(date +%s)"
  local pod_ns="$NS"

  # --- Tentative 1: Pod avec outils d'audit ---
  section "Création du pod d'audit"
  info "Tentative de création du pod d'audit: ${pod_name}"

  local yaml_audit
  yaml_audit=$(generate_audit_pod_yaml "$pod_name" "$pod_ns")

  local create_result
  create_result=$(echo "$yaml_audit" | oc apply -n "$pod_ns" -f - 2>&1)
  local create_rc=$?

  if [ $create_rc -eq 0 ] && ! echo "$create_result" | grep -qiE '(forbidden|denied|error|cannot)'; then
    ok "Pod d'audit créé: ${pod_name}"

    info "Attente du démarrage (max 60s)..."
    local waited=0
    while [ $waited -lt 60 ]; do
      local status
      status=$(oc get pod "$pod_name" -n "$pod_ns" -o jsonpath='{.status.phase}' 2>/dev/null)
      if [ "$status" = "Running" ]; then
        break
      fi
      sleep 5
      waited=$((waited + 5))
    done

    local final_status
    final_status=$(oc get pod "$pod_name" -n "$pod_ns" -o jsonpath='{.status.phase}' 2>/dev/null)
    info "Status final: ${final_status}"

    if [ "$final_status" = "Running" ]; then
      ok "Pod d'audit en cours d'exécution"
      echo ""
      echo -e "  ${CYAN}${BOLD}Commandes pour interagir avec le pod :${NC}"
      echo ""
      echo -e "  ${WHITE}# Shell interactif${NC}"
      echo -e "  ${GREEN}oc exec -it ${pod_name} -n ${pod_ns} -- /bin/bash${NC}"
      echo ""
      echo -e "  ${WHITE}# Scan réseau depuis le pod${NC}"
      echo -e "  ${GREEN}oc exec ${pod_name} -n ${pod_ns} -- nmap -sT -T4 \$(oc get svc -n ${pod_ns} -o jsonpath='{.items[0].spec.clusterIP}') ${NC}"
      echo ""
      echo -e "  ${WHITE}# Enumération DNS interne${NC}"
      echo -e "  ${GREEN}oc exec ${pod_name} -n ${pod_ns} -- dig +short SRV *.*.svc.cluster.local${NC}"
      echo ""
      echo -e "  ${WHITE}# Test metadata cloud${NC}"
      echo -e "  ${GREEN}oc exec ${pod_name} -n ${pod_ns} -- curl -s http://169.254.169.254/latest/meta-data/${NC}"
      echo ""
      echo -e "  ${WHITE}# Enumération kubernetes API interne${NC}"
      echo -e "  ${GREEN}oc exec ${pod_name} -n ${pod_ns} -- sh -c 'TOKEN=\$(cat /var/run/secrets/kubernetes.io/serviceaccount/token); curl -sk -H \"Authorization: Bearer \$TOKEN\" https://\$KUBERNETES_SERVICE_HOST:\$KUBERNETES_SERVICE_PORT/api/v1/namespaces'${NC}"
      echo ""
      echo -e "  ${WHITE}# Scanner les services du namespace${NC}"
      echo -e "  ${GREEN}oc exec ${pod_name} -n ${pod_ns} -- nmap -sT -p- -T4 <service-ip>${NC}"
      echo ""
      echo -e "  ${WHITE}# Supprimer le pod après audit${NC}"
      echo -e "  ${RED}oc delete pod ${pod_name} -n ${pod_ns} --force --grace-period=0${NC}"
      echo ""

      # --- Tests automatiques depuis le pod ---
      section "Tests automatiques depuis le pod"

      run "Token SA" "oc exec ${pod_name} -n ${pod_ns} -- cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null | head -c 80"
      run "Env" "oc exec ${pod_name} -n ${pod_ns} -- env | grep -iE '(KUBERNETES|SERVICE|HOST)'"
      run "DNS resolv.conf" "oc exec ${pod_name} -n ${pod_ns} -- cat /etc/resolv.conf"
      run "ID" "oc exec ${pod_name} -n ${pod_ns} -- id"
      run "Hostname" "oc exec ${pod_name} -n ${pod_ns} -- hostname"
      run "Fichiers /proc" "oc exec ${pod_name} -n ${pod_ns} -- ls -la /proc/1/root/ 2>/dev/null | head -10"
      run "Mount" "oc exec ${pod_name} -n ${pod_ns} -- mount | head -20"

      # Network scan
      info "Scan des services internes..."
      local svc_ips
      svc_ips=$(oc get svc -n "$pod_ns" -o jsonpath='{range .items[*]}{.spec.clusterIP}{" "}{end}' 2>/dev/null)
      for SVC_IP in $svc_ips; do
        if [ "$SVC_IP" != "None" ] && [ -n "$SVC_IP" ]; then
          local scan_result
          scan_result=$(oc exec "$pod_name" -n "$pod_ns" -- nmap -sT -T4 --top-ports 100 "$SVC_IP" 2>/dev/null) || true
          if [ -n "$scan_result" ]; then
            info "Scan ${SVC_IP}:"
            echo "$scan_result" | grep -E '(open|filtered)' | sed 's/^/      /' || true
          fi
        fi
      done

      # Metadata test
      run "Metadata AWS" "oc exec ${pod_name} -n ${pod_ns} -- curl -s --max-time 3 http://169.254.169.254/latest/meta-data/ 2>/dev/null"
      run "Metadata Azure" "oc exec ${pod_name} -n ${pod_ns} -- curl -s --max-time 3 -H 'Metadata:true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01' 2>/dev/null"
      run "Metadata GCP" "oc exec ${pod_name} -n ${pod_ns} -- curl -s --max-time 3 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/ 2>/dev/null"

    else
      warn "Pod créé mais pas en Running (status: ${final_status})"
      run "Events du pod" "oc describe pod ${pod_name} -n ${pod_ns} | tail -20"
    fi

    # Ne pas supprimer automatiquement — laisser l'utilisateur décider
    warn "Le pod ${pod_name} est toujours actif. Pensez à le supprimer après audit :"
    echo -e "  ${RED}oc delete pod ${pod_name} -n ${pod_ns} --force --grace-period=0${NC}"

  else
    warn "Impossible de créer un pod d'audit — SCC ou RBAC bloquent"
    info "Résultat: ${create_result}"

    # Essai avec un pod plus restreint (sans outils spéciaux)
    section "Tentative avec pod minimaliste"
    local pod_name_min="${pod_name}-min"
    local yaml_min
    yaml_min=$(cat <<ENDOFYAML
apiVersion: v1
kind: Pod
metadata:
  name: ${pod_name_min}
  labels:
    app: oc-enum-audit
    purpose: security-audit
spec:
  containers:
  - name: audit
    image: registry.access.redhat.com/ubi8/ubi-minimal:latest
    command: ["sleep", "600"]
    resources:
      requests:
        memory: "64Mi"
        cpu: "50m"
      limits:
        memory: "128Mi"
        cpu: "100m"
  automountServiceAccountToken: false
  restartPolicy: Never
ENDOFYAML
)
    local create_result2
    create_result2=$(echo "$yaml_min" | oc apply -n "$pod_ns" -f - 2>&1)
    if ! echo "$create_result2" | grep -qiE '(forbidden|denied|error|cannot)'; then
      ok "Pod minimaliste créé: ${pod_name_min}"
      info "Attente démarrage..."
      sleep 15

      local status2
      status2=$(oc get pod "$pod_name_min" -n "$pod_ns" -o jsonpath='{.status.phase}' 2>/dev/null)
      info "Status: ${status2}"

      if [ "$status2" = "Running" ]; then
        echo -e "  ${GREEN}oc exec -it ${pod_name_min} -n ${pod_ns} -- /bin/bash${NC}"
      fi

      warn "Pod ${pod_name_min} actif. Suppression :"
      echo -e "  ${RED}oc delete pod ${pod_name_min} -n ${pod_ns} --force --grace-period=0${NC}"
    else
      ok "Création de pods bloquée (RBAC/SCC fonctionnent correctement)"
    fi
  fi
}

# --- Fonction de génération YAML du pod d'audit ---
generate_audit_pod_yaml() {
  local name="${1:-oc-enum-audit}"
  local ns="${2:-default}"

  cat <<'ENDOFYAML'
# ============================================================================
# OC_ENUM Audit Pod
# Pod conçu pour l'audit de sécurité OpenShift
# Compatible SCC restricted / restricted-v2 (pas de privilèges élevés)
#
# Outils inclus (installés au démarrage) :
#   - nmap (scan réseau)
#   - dig/nslookup (DNS)
#   - curl/wget (HTTP)
#   - tcpdump (si autorisé)
#   - python3 (scripting)
#   - jq (JSON parsing)
#   - openssl (TLS/cert analysis)
#   - netcat (nc)
#   - socat
#   - traceroute
#   - ip / ss (réseau)
#
# Usage :
#   oc apply -f audit-pod.yaml -n <namespace>
#   oc exec -it oc-enum-audit -n <namespace> -- /bin/bash
#   # Après audit :
#   oc delete pod oc-enum-audit -n <namespace> --force --grace-period=0
# ============================================================================
apiVersion: v1
kind: Pod
metadata:
ENDOFYAML

  cat <<ENDOFYAML
  name: ${name}
  namespace: ${ns}
  labels:
    app: oc-enum-audit
    purpose: security-audit
    created-by: oc-enum-script
  annotations:
    description: "Pod d'audit de sécurité — à supprimer après utilisation"
ENDOFYAML

  cat <<'ENDOFYAML'
spec:
  containers:
  - name: audit
    # Image Red Hat UBI — compatible avec la plupart des registries OpenShift
    image: registry.access.redhat.com/ubi8/ubi:latest
    command:
    - /bin/bash
    - -c
    - |
      echo "=== OC_ENUM Audit Pod ==="
      echo "Installation des outils d'audit..."

      # Détection du gestionnaire de paquets
      if command -v dnf &>/dev/null; then
        PKG="dnf"
      elif command -v yum &>/dev/null; then
        PKG="yum"
      elif command -v apt-get &>/dev/null; then
        PKG="apt-get update && apt-get"
      elif command -v apk &>/dev/null; then
        PKG="apk add"
      else
        echo "Pas de gestionnaire de paquets — outils limités"
        PKG=""
      fi

      if [ -n "$PKG" ]; then
        # Installer les outils réseau et d'audit
        $PKG install -y \
          nmap \
          nmap-ncat \
          bind-utils \
          net-tools \
          iproute \
          iputils \
          traceroute \
          tcpdump \
          socat \
          openssl \
          curl \
          wget \
          jq \
          python3 \
          procps-ng \
          strace \
          hostname \
          findutils \
          vim-minimal \
          tar \
          gzip \
          2>/dev/null || echo "Certains paquets n'ont pas pu être installés"
      fi

      echo ""
      echo "=== Outils disponibles ==="
      for tool in nmap nc dig nslookup curl wget jq python3 openssl socat traceroute tcpdump ip ss; do
        if command -v $tool &>/dev/null; then
          echo "  [✔] $tool"
        else
          echo "  [✘] $tool"
        fi
      done

      echo ""
      echo "=== Informations système ==="
      echo "ID: $(id)"
      echo "Hostname: $(hostname)"
      echo "Kernel: $(uname -a)"
      echo ""
      echo "=== Réseau ==="
      cat /etc/resolv.conf
      echo ""
      ip addr 2>/dev/null || ifconfig 2>/dev/null
      echo ""
      echo "=== Token SA ==="
      if [ -f /var/run/secrets/kubernetes.io/serviceaccount/token ]; then
        echo "Token présent ($(wc -c < /var/run/secrets/kubernetes.io/serviceaccount/token) bytes)"
        echo "Namespace: $(cat /var/run/secrets/kubernetes.io/serviceaccount/namespace)"
      else
        echo "Pas de token SA monté"
      fi
      echo ""
      echo "=== Pod prêt pour audit ==="
      echo "Connectez-vous avec: oc exec -it $(hostname) -- /bin/bash"
      echo ""

      # Garder le pod en vie
      exec sleep 3600
    resources:
      requests:
        memory: "128Mi"
        cpu: "100m"
      limits:
        memory: "512Mi"
        cpu: "500m"
    securityContext:
      # Pas de privilèges élevés — compatible SCC restricted
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      seccompProfile:
        type: RuntimeDefault
      capabilities:
        drop:
          - ALL
  # automountServiceAccountToken true pour tester les permissions du SA
  automountServiceAccountToken: true
  restartPolicy: Never
  terminationGracePeriodSeconds: 5
  # TTL pour auto-nettoyage (si le cluster le supporte)
  activeDeadlineSeconds: 3600
ENDOFYAML
}

# --- Fonction generate-pod (sortie YAML uniquement) ---
do_generate_pod() {
  echo -e "${CYAN}${BOLD}=== OC_ENUM — Génération du pod d'audit ===${NC}"
  echo ""
  echo -e "${YELLOW}# Pod d'audit pour namespace: ${NS}${NC}"
  echo -e "${YELLOW}# Sauvegarder dans un fichier:${NC}"
  echo -e "${YELLOW}#   ./oc_enum.sh --generate-pod -n ${NS} > audit-pod.yaml${NC}"
  echo -e "${YELLOW}# Appliquer:${NC}"
  echo -e "${YELLOW}#   oc apply -f audit-pod.yaml -n ${NS}${NC}"
  echo -e "${YELLOW}# Se connecter:${NC}"
  echo -e "${YELLOW}#   oc exec -it oc-enum-audit -n ${NS} -- /bin/bash${NC}"
  echo -e "${YELLOW}# Supprimer:${NC}"
  echo -e "${YELLOW}#   oc delete pod oc-enum-audit -n ${NS} --force --grace-period=0${NC}"
  echo ""
  echo "---"
  generate_audit_pod_yaml "oc-enum-audit" "$NS"
}

# ============================================================================
# RÉSUMÉ FINAL
# ============================================================================
summary() {
  family_banner "∞" "RÉSUMÉ DE L'AUDIT" "📊"

  echo -e "  ${BOLD}Namespace de départ:${NC} ${NS} (phases 2/4 : voir cross_namespace/namespaces_*.json)"
  echo -e "  ${BOLD}Rôle:${NC}         ${ROLE}"
  echo -e "  ${BOLD}User:${NC}         $(oc whoami 2>/dev/null || echo 'N/A')"
  echo -e "  ${BOLD}Cluster:${NC}      $(oc whoami --show-server 2>/dev/null || echo 'N/A')"
  echo -e "  ${BOLD}Date:${NC}         $(date)"
  echo -e "  ${BOLD}Durée:${NC}        $((SECONDS / 60))m $((SECONDS % 60))s"
  echo -e "  ${BOLD}Mode intrusif:${NC} $(if $INTRUSIVE; then echo 'OUI'; else echo 'NON'; fi)"
  echo -e "  ${BOLD}Output:${NC}       ${OUTDIR}/"
  echo ""

  echo -e "  ${BOLD}Fichiers générés :${NC}"
  ls -lah "$OUTDIR/" 2>/dev/null | tail -n +2 | sed 's/^/    /'
  echo ""

  # Compter les findings
  local console_file="${OUTDIR}/console_output.txt"
  if [ -f "$console_file" ]; then
    local criticals
    criticals=$(grep -c '‼️\|CRITICAL\|CRITIQUE' "$console_file" 2>/dev/null || true)
    criticals=$(to_int "$criticals")
    local highs
    highs=$(grep -c '🔴\|HIGH\|HAUTE' "$console_file" 2>/dev/null || true)
    highs=$(to_int "$highs")
    local mediums
    mediums=$(grep -c '🟠\|MEDIUM\|MOYENNE' "$console_file" 2>/dev/null || true)
    mediums=$(to_int "$mediums")
    local lows
    lows=$(grep -c '🟡\|LOW\|FAIBLE' "$console_file" 2>/dev/null || true)
    lows=$(to_int "$lows")
    local oks
    oks=$(grep -c '\[✔\]' "$console_file" 2>/dev/null || true)
    oks=$(to_int "$oks")

    echo -e "  ${RED}${BOLD}Critiques:  ${criticals}${NC}"
    echo -e "  ${RED}Hautes:     ${highs}${NC}"
    echo -e "  ${ORANGE}Moyennes:   ${mediums}${NC}"
    echo -e "  ${YELLOW}Faibles:    ${lows}${NC}"
    echo -e "  ${GREEN}OK/Positifs: ${oks}${NC}"
  fi

  echo ""
  echo -e "  ${CYAN}${BOLD}Commandes utiles post-audit :${NC}"
  echo -e "    ${DIM}# Chercher les findings critiques${NC}"
  echo -e "    grep -iE '(CRITICAL|CRITIQUE|‼️)' ${OUTDIR}/console_output.txt"
  echo ""
  echo -e "    ${DIM}# Exporter les secrets trouvés${NC}"
  echo -e "    cat ${OUTDIR}/*secrets* 2>/dev/null"
  echo ""
  echo -e "    ${DIM}# Relancer sur un autre namespace${NC}"
  echo -e "    $0 -n <namespace>"
  echo ""
  echo -e "  ${YELLOW}${BOLD}⚠️  Rappel : toutes les actions doivent respecter le scope autorisé.${NC}"
  echo -e "  ${YELLOW}${BOLD}    Supprimez les fichiers sensibles après analyse.${NC}"
  echo ""
}

# ============================================================================
# ARGUMENT PARSING
# ============================================================================
usage() {
  printf '%b' "$(cat <<EOF

${MAGENTA}${BOLD}OC_ENUM v${VERSION}${NC} — OpenShift Security Enumeration & Audit

${BOLD}Usage:${NC}
  $0 [options]

${BOLD}Options:${NC}
  -n, --namespace <ns>     Namespace de départ (défaut: projet courant ; phases 2/4 multi-namespace)
  --namespace-only        Limite les phases 2/4 au namespace de départ
  --namespaces <a,b>       Ajoute des namespaces connus si leur découverte est refusée
  -p, --phases <1,2,3>     Familles de checks à exécuter (défaut: toutes sauf 20)
  -o, --output <dir>       Répertoire de sortie
  --intrusive              Active les tests intrusifs (création pod, etc.)
  --generate-pod           Génère le YAML du pod d'audit et quitte
  --no-color               Désactive les couleurs
  -q, --quiet              Mode silencieux (findings uniquement)
  -h, --help               Affiche cette aide

${BOLD}Familles de checks :${NC}
   0  Prérequis & Environnement          10  Images & Registries
   1  Contexte & Identité                11  CRDs & Opérateurs
   2  RBAC & Permissions                 12  Quotas, Limits & ResourceQuotas
   3  Pods & Workloads                   13  Audit & Compliance
   4  Secrets & ConfigMaps               14  Cloud Metadata & SSRF
   5  Variables d'environnement          15  ServiceAccounts & Tokens
   6  Réseau, Routes & Services          16  Certificats & TLS
   7  SCC (SecurityContextConstraints)   17  OAuth & Identity Providers
   8  Stockage (PV/PVC)                  18  Cluster Infrastructure
   9  Logs & Fuites de credentials       19  Points positifs de sécurité
                                         20  [INTRUSIF] Pod d'audit

${BOLD}Exemples:${NC}
  $0                                  # Audit complet passif
  $0 -n my-app -p 2,4,7              # RBAC/Secrets multi-namespace + SCC sur my-app
  $0 -n my-app -p 2,4 --namespace-only # Limiter RBAC/Secrets à my-app
  $0 --namespaces prod,infra -p 2,4    # Ajouter des namespaces connus
  $0 --intrusive -n staging           # Audit complet + tests intrusifs
  $0 --generate-pod -n my-app         # Génère le YAML du pod d'audit
  $0 -p 1,2,3,4,5,6,7 --no-color     # Sans couleurs (pour redirection)

EOF
)"
}

# --- Parse arguments ---
NS=""
NAMESPACE_ONLY=false
EXTRA_NAMESPACES=""
PHASES=""
OUTDIR_CUSTOM=""
INTRUSIVE=false
GENERATE_POD=false
NO_COLOR=false
QUIET=false
SHOW_HELP=false

while [ $# -gt 0 ]; do
  case "$1" in
    -n|--namespace)
      if [ -z "${2:-}" ]; then
        echo "Option $1 requiert une valeur"
        exit 1
      fi
      NS="$2"
      shift 2
      ;;
    --namespace-only)
      NAMESPACE_ONLY=true
      shift
      ;;
    --namespaces)
      if [ -z "${2:-}" ] || [[ "$2" == -* ]]; then
        echo "Option $1 requiert une liste de namespaces"
        exit 1
      fi
      if [[ "$2" == ,* || "$2" == *, || "$2" == *,,* ]]; then
        echo "Liste de namespaces invalide : $2"
        exit 1
      fi
      EXTRA_NAMESPACES="$2"
      shift 2
      ;;
    -p|--phases|--parts)
      if [ -z "${2:-}" ]; then
        echo "Option $1 requiert une valeur"
        exit 1
      fi
      PHASES="$2"
      shift 2
      ;;
    -o|--output)
      if [ -z "${2:-}" ]; then
        echo "Option $1 requiert une valeur"
        exit 1
      fi
      OUTDIR_CUSTOM="$2"
      shift 2
      ;;
    --intrusive)
      INTRUSIVE=true
      shift
      ;;
    --generate-pod)
      GENERATE_POD=true
      shift
      ;;
    --no-color)
      NO_COLOR=true
      shift
      ;;
    -q|--quiet)
      QUIET=true
      shift
      ;;
    -h|--help)
      SHOW_HELP=true
      shift
      ;;
    *)
      echo "Option inconnue: $1"
      usage
      exit 1
      ;;
  esac
done

if [ -n "$PHASES" ] && ! [[ "$PHASES" =~ ^([0-9]|1[0-9]|20)(,([0-9]|1[0-9]|20))*$ ]]; then
  echo "Liste de phases invalide : utiliser des nombres de 0 à 20 séparés par des virgules"
  exit 1
fi
if [ -n "$NS" ] && ! [[ "$NS" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && ${#NS} -le 63 ]]; then
  echo "Namespace invalide : $NS"
  exit 1
fi
if [ -n "$EXTRA_NAMESPACES" ]; then
  IFS=',' read -r -a requested_namespaces <<< "$EXTRA_NAMESPACES"
  for requested_ns in "${requested_namespaces[@]}"; do
    if ! [[ "$requested_ns" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && ${#requested_ns} -le 63 ]]; then
      echo "Namespace invalide dans --namespaces : $requested_ns"
      exit 1
    fi
  done
fi
if $NAMESPACE_ONLY && [ -n "$EXTRA_NAMESPACES" ]; then
  echo "--namespace-only et --namespaces sont incompatibles"
  exit 1
fi

# Désactiver les couleurs si demandé
if $NO_COLOR; then
  RED=''
  GREEN=''
  YELLOW=''
  BLUE=''
  CYAN=''
  MAGENTA=''
  WHITE=''
  ORANGE=''
  GRAY=''
  NC=''
  BOLD=''
  DIM=''
fi

if $SHOW_HELP; then
  usage
  exit 0
fi

# Setup directories
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
if [ -n "$OUTDIR_CUSTOM" ]; then
  OUTDIR="$OUTDIR_CUSTOM"
else
  OUTDIR="oc_enum_${TIMESTAMP}"
fi
mkdir -p "$OUTDIR"
LOGFILE="${OUTDIR}/full_report.txt"
touch "$LOGFILE"

# ============================================================================
# MAIN
# ============================================================================
main() {
  SECONDS=0

  # --- Banner ---
  echo -e "${MAGENTA}${BOLD}"
  cat <<'BANNER'
   ██████╗  ██████╗    ███████╗███╗   ██╗██╗   ██╗███╗   ███╗
  ██╔═══██╗██╔════╝    ██╔════╝████╗  ██║██║   ██║████╗ ████║
  ██║   ██║██║         █████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
  ██║   ██║██║         ██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║
  ╚██████╔╝╚██████╗    ███████╗██║ ╚████║╚██████╔╝██║  ╚═╝ ██║
   ╚═════╝  ╚═════╝    ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝
BANNER
  echo -e "${NC}"
  echo -e "  ${CYAN}${BOLD}OC_ENUM v${VERSION} — OpenShift Security Enumeration & Audit${NC}"
  echo -e "  ${CYAN}$(date)${NC}"
  echo -e "  ${DIM}Inspired by LinPEAS/WinPEAS${NC}"
  echo ""

  # --- Prérequis ---
  family_0_prereqs

  # --- Namespace ---
  if [ -z "$NS" ]; then
    NS=$(oc project -q 2>/dev/null || echo 'default')
  fi

  # --- Generate pod mode ---
  if $GENERATE_POD; then
    do_generate_pod
    exit 0
  fi

  NS="${NS:-default}"

  # --- Détection du rôle ---
  detect_role

  # --- Phases à exécuter ---
  local all_phases="0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19"
  if $INTRUSIVE; then
    all_phases="$all_phases 20"
  fi

  local phases_to_run
  if [ -n "$PHASES" ]; then
    phases_to_run=$(echo "$PHASES" | tr ',' ' ')
  else
    phases_to_run="$all_phases"
  fi

  info "Phases à exécuter: ${phases_to_run}"
  info "Namespace cible: ${NS}"
  info "Rôle détecté: ${ROLE}"
  info "Output: ${OUTDIR}/"
  echo ""

  # --- Exécution des familles ---
  local phase_status=0 audit_failed=0
  for phase in $phases_to_run; do
    case "$phase" in
      0)  family_0_prereqs ;;
      1)  family_1_context ;;
      2)  family_2_rbac ;;
      3)  family_3_pods ;;
      4)  family_4_secrets ;;
      5)  family_5_env ;;
      6)  family_6_network ;;
      7)  family_7_scc ;;
      8)  family_8_storage ;;
      9)  family_9_logs ;;
      10) family_10_images ;;
      11) family_11_crds ;;
      12) family_12_quotas ;;
      13) family_13_audit ;;
      14) family_14_metadata ;;
      15) family_15_serviceaccounts ;;
      16) family_16_certs ;;
      17) family_17_oauth ;;
      18) family_18_infrastructure ;;
      19) family_19_positives ;;
      20) family_20_intrusive ;;
      *)  warn "Phase inconnue: ${phase}" ;;
    esac
    phase_status=$?
    if [ "$phase_status" -ne 0 ] && [[ "$phase" == 2 || "$phase" == 4 ]]; then
      audit_failed=1
      info "Phase ${phase} terminée avec une erreur (code ${phase_status})"
    fi
  done

  # --- Résumé ---
  summary
  return "$audit_failed"
}

# --- Exécution ---
main 2>&1 | tee "${OUTDIR}/console_output.txt"
audit_status=${PIPESTATUS[0]}

echo ""
echo -e "${GREEN}Rapport complet sauvegardé dans: ${OUTDIR}/${NC}"

exit "$audit_status"
