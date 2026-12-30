# Temporary: removed once the Android sign-in test is done.
resource "cloudflare_zero_trust_access_application" "signin_test" {
  account_id                 = var.cloudflare_account_id
  name                       = "TEMPORARY: app sign-in test"
  domain                     = "engage-signin-test.ravendarque.workers.dev"
  type                       = "self_hosted"
  session_duration           = "8h"
  allowed_idps               = [cloudflare_zero_trust_access_identity_provider.login.id]
  auto_redirect_to_identity  = true
  enable_binding_cookie      = false
  http_only_cookie_attribute = true
  same_site_cookie_attribute = "lax"

  oauth_configuration = {
    enabled = true
    dynamic_client_registration = {
      enabled                = true
      allow_any_on_localhost = false
      allow_any_on_loopback  = true
      allowed_uris           = ["com.oneloneraven.signintest:/callback"]
    }
    grant = {
      access_token_lifetime = "5m"
      session_duration      = "24h"
    }
  }

  depends_on = [cloudflare_zero_trust_organization.this]

  policies = [{
    id         = cloudflare_zero_trust_access_policy.owner.id
    precedence = 1
  }]
}
