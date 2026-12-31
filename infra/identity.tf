import {
  to = cloudflare_zero_trust_organization.this
  id = var.cloudflare_account_id
}

resource "cloudflare_zero_trust_organization" "this" {
  account_id                 = var.cloudflare_account_id
  session_duration           = "8h"
  is_ui_read_only            = true
  ui_read_only_toggle_reason = "Managed in code: change it through a pull request to this repository."

  mfa_configuration_allowed = true
  mfa_required_for_all_apps = false
  mfa_config = {
    allowed_authenticators = ["security_key", "biometrics"]
    session_duration       = "0m"
  }

  service_token_inactivity = {
    enabled                   = false
    inactivity_threshold_days = 90
    action                    = "disable"
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes = [
      # The API accepts mfa_configuration_allowed but never returns it, so every plan would set it
      # again. It's sent when the organisation is created; mfa_config, which it unlocks, is read back.
      mfa_configuration_allowed,
      auth_domain,
      custom_pages,
      deny_unmatched_requests,
      deny_unmatched_requests_exempted_zone_names,
      login_design,
      mfa_piv_key_requirements,
      name,
      user_seat_expiration_inactive_time,
      warp_auth_session_duration,
    ]
  }
}

import {
  to = cloudflare_zero_trust_access_identity_provider.login
  id = "accounts/${var.cloudflare_account_id}/${var.login_method_id}"
}

resource "cloudflare_zero_trust_access_identity_provider" "login" {
  account_id = var.cloudflare_account_id
  name       = "Cloudflare"
  type       = "cloudflare"

  config = {
    restrict_to_account_members = true
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [name]
  }
}

resource "cloudflare_zero_trust_access_policy" "owner" {
  account_id = var.cloudflare_account_id
  name       = "Allow the owner"
  decision   = "allow"

  include = [{
    email = {
      email = var.owner_email
    }
  }]
}
