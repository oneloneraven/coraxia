#!/usr/bin/env bash
# Never enable `set -x` here: it would print the identity token.
# A revocation that fails only warns: Coraxia's daily sweep deletes any expired token a job left behind.
set -uo pipefail

if [ -z "${TOKEN_ID:-}" ]; then
  exit 0
fi
if [[ ! "$TOKEN_ID" =~ ^[A-Za-z0-9-]{1,64}$ ]] || [ -z "${CORAXIA_URL:-}" ]; then
  echo "::warning::Couldn't revoke the Cloudflare credential; Coraxia's sweep will delete it."
  exit 0
fi
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
  echo "::warning::This job can't request an identity token, so its Cloudflare credential wasn't revoked; Coraxia's sweep will delete it."
  exit 0
fi

oidc=$(curl -sS --max-time 30 -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=coraxia" | jq -r '.value // empty' 2>/dev/null)
if [ -z "$oidc" ]; then
  echo "::warning::GitHub gave no identity token, so the Cloudflare credential wasn't revoked; Coraxia's sweep will delete it."
  exit 0
fi
echo "::add-mask::$oidc"

status=$(curl -sS --max-time 30 -X DELETE -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer $oidc" "$CORAXIA_URL/$TOKEN_ID") || status=000
case "$status" in
  204) echo "Revoked this job's Cloudflare credential." ;;
  404) echo "This job's Cloudflare credential was already revoked." ;;
  *) echo "::warning::Coraxia couldn't revoke the Cloudflare credential ($status); its sweep will delete it." ;;
esac
exit 0
