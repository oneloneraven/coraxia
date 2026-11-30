#!/usr/bin/env bash
# Never enable `set -x` here: it would print the identity token and the credential.
set -euo pipefail

: "${CORAXIA_URL:?CORAXIA_URL is required}"
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
  echo "::error::This job can't request an identity token: give it permissions id-token: write."
  exit 1
fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

oidc_body="$scratch/oidc.json"
oidc_status=$(curl -sS --max-time 30 -o "$oidc_body" -w '%{http_code}' \
  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=coraxia") || {
  echo "::error::Couldn't reach GitHub for an identity token."
  exit 1
}
if [ "$oidc_status" != 200 ]; then
  echo "::error::GitHub refused the identity token request ($oidc_status)."
  exit 1
fi
oidc=$(jq -r '.value // empty' "$oidc_body")
if [ -z "$oidc" ]; then
  echo "::error::GitHub's reply held no identity token."
  exit 1
fi
echo "::add-mask::$oidc"

body="$scratch/response.json"
status=$(curl -sS --max-time 60 -X POST -o "$body" -w '%{http_code}' \
  -H "Authorization: Bearer $oidc" \
  "$CORAXIA_URL") || {
  echo "::error::Couldn't reach Coraxia."
  exit 1
}

if [ "$status" != 200 ]; then
  reason=$(jq -r 'if (.error | type) == "string" then .error else empty end' "$body" 2>/dev/null | tr -d '\r\n' | cut -c1-200 || true)
  if [ -n "$reason" ]; then
    echo "::error::Coraxia refused the credential ($status): $reason"
  else
    echo "::error::Coraxia refused the credential ($status)"
  fi
  exit 1
fi

token=$(jq -r 'if (.token | type) == "string" then .token else empty end' "$body")
if [[ ! "$token" =~ ^[A-Za-z0-9._~+/=-]{8,}$ ]]; then
  echo "::error::Coraxia's reply held no usable credential."
  exit 1
fi
echo "::add-mask::$token"
printf 'CLOUDFLARE_API_TOKEN=%s\n' "$token" >> "$GITHUB_ENV"
token_id=$(jq -r 'if (.tokenId | type) == "string" then .tokenId else empty end' "$body")
if [[ "$token_id" =~ ^[A-Za-z0-9-]{1,64}$ ]] && [ -n "${GITHUB_STATE:-}" ]; then
  printf 'token_id=%s\n' "$token_id" >> "$GITHUB_STATE"
fi
echo "Coraxia issued a Cloudflare credential for this job."
