resource "cloudflare_zero_trust_access_application" "launcher" {
  account_id                = var.cloudflare_account_id
  type                      = "app_launcher"
  session_duration          = "8h"
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.login.id]
  auto_redirect_to_identity = true

  depends_on = [cloudflare_zero_trust_organization.this]

  policies = [{
    id         = cloudflare_zero_trust_access_policy.owner.id
    precedence = 1
  }]
}
