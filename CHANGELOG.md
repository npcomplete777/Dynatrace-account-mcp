# Changelog

All notable changes to the Dynatrace Account Management MCP Server are documented in this file.

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
and follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [4.1.0] - 2026-12-27

### Added
- **Full OAuth Client & 11-Toolset MCP Session Integration Suites (`internal/client/client_test.go`, `internal/tools/tools_test.go`)**:
  - End-to-end `mcp.NewInMemoryTransports()` verification covering all 85 Account Management tools across all 11 domain toolsets (`environments`, `subscriptions`, `misc`, `users`, `groups`, `policies`, `bindings`, `boundaries`, `serviceusers`, `platformtokens`, `settings`), OAuth2 `client_credentials` token caching & automatic 401 refresh, per-caller Bearer passthrough, email path redaction (`{email}`), `resolveLevel` validation, and `DT_READ_ONLY=true` enforcement.
- **OTel URL Template Parity**:
  - Synced `internal/otel/template.go` with `/platform/dob/graphql` (`family: "dob"`) parity across all four Dynatrace MCP servers.

## [4.0.0] - 2026-12-26

### Added
- **Self-Contained Go 1.26 Architecture**: Internalized all shared packages (`internal/version`, `internal/toolname`, `internal/formatter`, `internal/config`, `internal/safety`), removing the external `../dynatrace-common` replace dependency so the repository builds cleanly standalone.
- **Full OpenTelemetry Instrumentation (`internal/otel`)**: MCP server spans and metrics (`mcp.server.operation.*`), outbound HTTP client spans (`otel.WrapTransport`) with zero-regex `unique.Make` URL template normalization (`internal/otel/template.go`), Go runtime metrics, `otelslog` log bridge, and 6-pass credential redaction (covering `dt0s16.*`, `dt0c01.*`, `dt0s02.*`, `dt01.server_*`, JWTs, `DT_OAUTH_CLIENT_SECRET`, and JSON secret fields/arrays).
- **MCP `2025-11-25` First-Class Primitives (`internal/mcpfeatures`, `assets.go`)**: Embedded `dynatrace://skills/*` resources (`dynatrace://skills/index`, `dynatrace://skills/{name}`, `dynatrace://skills/{name}/references/{+file}`), `dynatrace://account/info` (`dynatrace://environment/info`), 6 `/dt-*` slash prompts, argument completions, typed `WhoamiOutput` `StructuredContent`, and native `Session.Elicit` confirmation for destructive tools (`DT_ELICIT_DESTRUCTIVE=true`).
- **Progressive Dynamic Toolsets (`internal/toolsets`, `DT_DYNAMIC_TOOLSETS=true`)**: Organizes all 85 Account Management tools across 11 domain toolsets (`environments`, `subscriptions`, `misc`, `users`, `groups`, `policies`, `bindings`, `boundaries`, `serviceusers`, `platformtokens`, `settings`) with on-demand `dt_ac_toolsets_list` and `dt_ac_toolset_enable`.
- **Zero-Trust Streamable HTTP, Resilience & FlightRecorder (`internal/httpauth`, `internal/resilience`, `internal/flight`, `internal/flightrecorder`)**: OIDC/JWKS & HS256 JWT verification, per-caller Bearer passthrough (`MCP_PASSTHROUGH_BEARER`), RFC 8693 token exchange (`MCP_TOKEN_EXCHANGE_URL`), RFC 9728 `/.well-known/oauth-protected-resource`, stateless HPA mode (`MCP_HTTP_STATELESS`), `h2c` service-mesh support (`MCP_HTTP_H2C`), SSE replay `EventStore`, lock-free `atomic.Pointer` + context-counted `flight.Group` OAuth token refresh, 3-state circuit breaker, rate limiter, `Dt-External-Source` attribution header, Go runtime trace `FlightRecorder`, curated `profiles/*.yaml`, and AST architectural fitness suite (`arch_test.go`).

## [2.0.1] - 2026-07-31

### Added
- `DT_MAX_INFLIGHT` environment variable: bounds the number of concurrent in-flight HTTP requests one client makes to Dynatrace. Default `8`; a value `<= 0` disables the bound; an unparseable value falls back to the default. Read once at startup.
- Regression test asserting that read-annotated tools issue `GET` only. Under `DT_READ_ONLY` a read-annotated tool stays registered and the client backstop permits its POSTs, an exception the sibling servers rely on because some Dynatrace APIs express reads as POST. This server does not rely on it: its tools are generated from the Account Management spec and annotated strictly by HTTP verb, so all 44 read-annotated tools issue `GET` and nothing else. The test pins that stronger guarantee, and fails loudly if it ever matches no tools rather than passing vacuously.

### Changed
- `DT_ACCOUNT_UUID` (and `DT_ACCOUNT_URN`) are now validated at startup. A value that is not an 8-4-4-4-12 hexadecimal UUID — with or without the `urn:dtaccount:` prefix, which is still accepted and stripped — aborts startup, instead of surfacing later as an opaque `400 invalid_request` from the SSO token endpoint on the first API call. The error names whichever variable supplied the value, and a copied-but-unfilled example value is reported as a placeholder rather than as a malformed credential: `DT_ACCOUNT_UUID is still the example placeholder "YOUR_ACCOUNT_UUID": replace it with your account UUID from Dynatrace Account Management …`. Leaving both variables unset still starts the server; every tool then requires an explicit account UUID argument.
- The startup tool-name guard is now fatal. A final (`TOOL_PREFIX`-applied) tool name longer than 64 characters, or containing anything outside `[A-Za-z0-9_-]`, aborts startup and is named in the error, where it previously only logged a warning and served the tool list anyway. One invalid name makes an MCP client discard the entire tool list, so failing loudly is the safer default. Under `DT_READ_ONLY` the same finding is logged as a warning rather than aborting, because the offending name may belong to a write tool that read-only mode never registers; an over-long or malformed `TOOL_PREFIX` is fatal either way. Headroom here: `TOOL_PREFIX` may be up to 31 characters.

## [2.0.0] - 2026-07-27

### Added
- `TOOL_PREFIX` environment variable for multi-tenant tool-name isolation. When set, it replaces the built-in `dt_ac_` family prefix — `TOOL_PREFIX=dtac_umg` registers `dt_ac_users_list` as `dtac_umg_users_list` — so one MCP client can run several instances of this server (e.g. sandbox and prod tenants) with distinct tool names inside the MCP 64-character limit. Unset/empty leaves names unchanged; `config.yaml` gating keeps using the built-in names; the active prefix is logged at startup. `scripts/generate_tools.py` emits the wrapper so regenerated code stays consistent.
- `DT_READ_ONLY` environment variable: when truthy, only tools explicitly annotated read-only are registered (write tools are absent from the session), and the API client blocks mutating requests as a backstop — PUT/PATCH/DELETE always, POST unless it originates from a read-annotated tool (DQL, validators, lookups). Default off.
- `dt_ac_whoami` introspection tool: reports the bound account UUID, server family, active `TOOL_PREFIX`, and read-only state; `verify=true` performs one cheap authenticated call to confirm the credentials.
- Startup tool-name guard: any final (TOOL_PREFIX-applied) tool name longer than 64 characters, or containing characters outside `[A-Za-z0-9_-]`, is reported with a loud stderr warning at registration instead of failing opaquely in the MCP client. Nothing is renamed or dropped.

### Changed
- **BREAKING:** shortened the built-in tool-name family prefix from `dt_account_` to `dt_ac_` across all tools, docs, skills, and config examples (`dt_account_users_list` is now `dt_ac_users_list`). Update `config.yaml` allowlists/denylists and saved prompts to the new names.

## [1.0.1] - 2026-06-24

### Changed
- Replaced GoReleaser with inline CI cross-compile release job: linux/darwin amd64+arm64, windows amd64; `softprops/action-gh-release@v2`; SHA-256 checksums; `env.BINARY` hoisted to workflow level; `go-version: stable`; removed `fetch-depth: 0` from release checkout
- Dropped `github.com/npcomplete777/` prefix from `go.mod` module declaration and all Go import paths; `Makefile` `MODULE` variable updated to match
- Clone URLs in `README.md` changed to `github.com/AHEAD-IO-Observability/`
- Added Installation section to README: Pre-Built Binaries (Releases page link, tar extraction example, macOS Gatekeeper and Windows SmartScreen notes) and Build from Source
- Anchored build output in `.gitignore` (`/server`); added `build-all` cross-compilation target to Makefile
- Removed trailing whitespace from all files

### Fixed
- `DT_ACCOUNT_UUID` now accepts the full URN form (`urn:dtaccount:<uuid>`) shown in the Dynatrace UI as well as the bare UUID; the URN prefix is stripped on load. Previously the URN form produced a 400 `invalid_request` from the SSO token endpoint (the `resource` parameter was double-prefixed).
- Path parameters are now substituted in spec order, fixing 400 "Validation failed (enum string is expected)" on the policy-level tools (`dt_account_policies_list` and the other `{levelType}/{levelId}` endpoints).
- Query parameters marked required in the spec (e.g. `entity_id`/`entity_type` on `dt_account_effective_permissions_get`, `start_time`/`end_time` on subscription usage/cost, the scope/permission params on `dt_account_group_permissions_remove`) are now required in the tool schema and validated before the API call, instead of being sent incomplete and failing with an opaque API 400.

### Verified
- Live read-path against a real account: groups (23), users (45), policies at account/global/environment level, policy bindings, effective permissions for a bound group, environments, subscriptions, platform tokens, and account limits.

## [1.0.0] - 2026-06-11

### Added
- Initial release: 84 tools — one per operation of the Dynatrace Account Management API spec — covering IAM users/groups/permissions, policy management (policies, bindings, boundaries, effective permissions), service users, platform tokens, environments & IP allowlists, DPS subscriptions/usage/cost/forecast, cost-allocation settings, account limits, audit logs, notifications, and reference data.
- OAuth2 client-credentials auth against Dynatrace SSO: lazy token fetch, caching, renewal 30s before expiry, transparent renew-and-retry on 401. Server starts and lists tools without credentials.
- `DT_ACCOUNT_UUID` env default for every `account_uuid` parameter.
- Allowlist tool gating (same `config.yaml` semantics as the sibling servers), stdio + Streamable HTTP transports, retry with `Retry-After` support, 80k response truncation.
- `scripts/generate_tools.py`: tools are generated from the spec with curated names; regenerate after spec updates.

### Not yet verified
- Live API calls (needs an Account Management OAuth client). Registration, gating, and credential error paths are verified over stdio.
