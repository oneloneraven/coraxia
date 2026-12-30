# Engage's Android app signs in through the phone's browser and holds its own token. Access refuses that token while the
# binding cookie is on, so the app has an address of its own and Engage refuses a browser's session there.
resource "cloudflare_zero_trust_access_application" "engage_app" {
  account_id                 = var.cloudflare_account_id
  name                       = "Engage Android app"
  domain                     = "engage-app.oneloneraven.com"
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
      allow_any_on_loopback  = false
      allowed_uris           = ["com.oneloneraven.engage:/signed-in"]
    }
    grant = {
      access_token_lifetime = "15m"
      session_duration      = "336h"
    }
  }

  depends_on = [cloudflare_zero_trust_organization.this]

  policies = [{
    id         = cloudflare_zero_trust_access_policy.owner.id
    precedence = 1
  }]
}
