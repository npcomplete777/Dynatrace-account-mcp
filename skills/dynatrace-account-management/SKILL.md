---
name: dynatrace-account-management
description: Manage the Dynatrace account itself via the Account Management API — org-level IAM (users, groups, permissions, policies, policy bindings/boundaries), service users, platform tokens, environment inventory and IP allowlists, DPS subscription usage/cost/forecast, cost-allocation settings, account audit logs. Use this skill whenever the user asks about account-level access control ("who can…", "add user to group", IAM policies), license/consumption/cost questions (DPS usage, forecast, rate cards), listing environments in the account, or account audit history. This is NOT for in-tenant config — that's the platform/classic/configuration servers.
---

# Dynatrace Account Management (dt_ac_*)

Org-level API at `api.dynatrace.com` — a different API family with different
auth (OAuth2 client credentials via Dynatrace SSO, **not** tenant tokens).
85 tools; gate with an allowlist in production — IAM writes are powerful.
`dt_ac_whoami` reports the bound account, the active `TOOL_PREFIX`, and whether
`DT_READ_ONLY` is on — call it first when a session's capabilities are unclear.

## Conventions

- `account_uuid` defaults from `DT_ACCOUNT_UUID` — omit it in calls.
- Policy tools address a **level**: `level_type` = `account` | `environment`
  | `global` (read-only built-ins), with `level_id` = account UUID or
  environment ID.
- Write tools take a raw `body` object; required fields are listed in each
  tool's description. `dt_ac_groups_create` and the cost-allocation
  replace/create tools take **arrays**.

## Tool map

- **Users**: `dt_ac_users_list`, `user_get` (groups incl.), `user_create`,
  `user_remove`, `user_groups_add/replace/remove`
- **Groups**: `groups_list/create`, `group_update/delete`, `group_users_list`,
  `group_permissions_list/add/replace/remove` (**deprecated** — the group
  permissions endpoints are the legacy RBAC path; grant access with policies
  and bindings instead)
- **Policies**: `policies_list/overview`, `policy_get/create/update/delete`,
  `effective_permissions_get`, `level_limits_get`, `limits_get`.
  `policy_validate_new/update` still exist but are **deprecated** — validation
  moved into the create/update endpoints themselves
- **Bindings**: `policy_bindings_*` (list/get/append/delete/delete_all,
  descendants), `group_policy_bindings_get/replace`,
  `policy_group_binding_get/update/append/delete`
- **Boundaries**: `policy_boundaries_list`, `policy_boundary_get/create/update/delete`
- **Service users**: `service_users_list`, `service_user_get/create/update/delete`
- **Platform tokens**: `platform_tokens_list`, `platform_token_generate/delete`,
  `platform_token_expiration_update`, `platform_token_status_update`
- **Environments**: `environments_list` (v2; `environments_list_v1` legacy),
  `clusters_list`, `env_ip_allowlist_get/set`
- **Subscriptions (DPS)**: `subscriptions_list`, `subscription_get/usage/cost`,
  `subscription_env_usage_v3` / `subscription_env_cost_v3` (prefer these; the
  v2 `subscription_env_usage` / `subscription_env_cost` are **deprecated**),
  `subscription_forecast`, `rate_cards_list`, `cost_allocation_breakdown`
- **Cost allocation settings**: `costcenters_list/create/replace`,
  `costcenter_delete`; same for `products`/`product_delete`
- **Misc**: `audit_logs_list`, `notifications_list_v2` (`notifications_list`
  is the **deprecated** v1 call, sunset 2027-01-11), `timezones_list`,
  `regions_list`, `permissions_reference_list`, `whoami`

### Deprecated operations

Nine spec operations carry `deprecated: true`. Prefer the replacement:

| Deprecated | Prefer |
|---|---|
| `dt_ac_group_permissions_list/add/replace/remove` | policies + bindings (`dt_ac_policies_list`, `dt_ac_policy_create`, `dt_ac_policy_bindings_*`) |
| `dt_ac_policy_validate_new` | `dt_ac_policy_create` (validates the policy itself) |
| `dt_ac_policy_validate_update` | `dt_ac_policy_update` (validates the policy itself) |
| `dt_ac_subscription_env_usage` | `dt_ac_subscription_env_usage_v3` |
| `dt_ac_subscription_env_cost` | `dt_ac_subscription_env_cost_v3` |
| `dt_ac_notifications_list` | `dt_ac_notifications_list_v2` |

## Safe workflow for IAM writes

1. Read first: `users_list`/`groups_list`/`policies_list` to get UUIDs —
   never guess them.
2. Policies: `policy_create` validates the policy as it creates it — there is
   no separate dry-run step to take (`policy_validate_new` is deprecated).
   Verify the outcome with `effective_permissions_get`.
3. Prefer policies and bindings over the deprecated group-permission calls;
   when you must use them, run `group_permissions_list` before and after.
4. Account-level deletes (groups, policies, boundaries) have no trash —
   save the JSON (`policy_get` etc.) before deleting.

## Status

Spec-complete (84/84 operations, plus `dt_ac_whoami` = 85 registered tools) and
registration-verified. **Not yet live-validated** — exercise read paths first on
a real account, then write rings per the writetest pattern.
