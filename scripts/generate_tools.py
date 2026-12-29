#!/usr/bin/env python3
"""Generate internal/tools/*.go and TOOL_INVENTORY.md from the Account
Management OpenAPI spec.

Every operation in the spec gets exactly one MCP tool. Names are curated in
NAMES below (reviewed by hand, grouped by file) rather than derived from the
spec's inconsistent operationIds. Re-run after spec updates:

    python3 scripts/generate_tools.py            # uses spec/account-management-api.json
    python3 scripts/generate_tools.py <spec.json>
    python3 scripts/generate_tools.py --force    # overwrite hand-edited files too

Output is gofmt'd in place, so a clean run leaves no formatting diff.

Registration is NOT generated: cmd/server/main.go hand-maintains
registerAllTools(). The generator checks that every generated group has a
matching Register<Group>Tools call there and fails loudly if one is missing.

Some generated files carry hand-written additions, marked in the file with
HANDWRITTEN_MARKER below. Those files are skipped (with a warning) unless
--force is given, so a routine regeneration cannot silently delete them; when
you do regenerate them, port the hand-written behaviour back into this script
first.
"""
import json, re, subprocess, sys, os
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARGS = [a for a in sys.argv[1:] if not a.startswith('--')]
FORCE = '--force' in sys.argv[1:]

SPEC = ARGS[0] if ARGS else os.path.join(ROOT, 'spec', 'account-management-api.json')
OUT = os.path.join(ROOT, 'internal', 'tools')
MAIN_GO = os.path.join(ROOT, 'cmd', 'server', 'main.go')
INVENTORY = os.path.join(ROOT, 'TOOL_INVENTORY.md')

# Files containing this string were edited by hand after generation.
HANDWRITTEN_MARKER = 'Hand-written addition to a generated file'

# Tools that are not generated from the spec (hand-written in internal/tools).
EXTRA_TOOLS = [('dt_ac_whoami', '--', 'no HTTP call unless verify=true')]

# (METHOD, path) -> (tool_suffix, file_group)  — prefix dt_ac_ added later
NAMES = {
 ('GET', '/iam/v1/accounts/{accountUuid}/limits'): ('limits_get', 'misc'),
 ('GET', '/iam/v1/accounts/{accountUuid}/users'): ('users_list', 'users'),
 ('POST', '/iam/v1/accounts/{accountUuid}/users'): ('user_create', 'users'),
 ('GET', '/iam/v1/accounts/{accountUuid}/users/{email}'): ('user_get', 'users'),
 ('POST', '/iam/v1/accounts/{accountUuid}/users/{email}'): ('user_groups_add', 'users'),
 ('DELETE', '/iam/v1/accounts/{accountUuid}/users/{email}'): ('user_remove', 'users'),
 ('PUT', '/iam/v1/accounts/{accountUuid}/users/{email}/groups'): ('user_groups_replace', 'users'),
 ('DELETE', '/iam/v1/accounts/{accountUuid}/users/{email}/groups'): ('user_groups_remove', 'users'),
 ('GET', '/iam/v1/accounts/{accountUuid}/groups'): ('groups_list', 'groups'),
 ('POST', '/iam/v1/accounts/{accountUuid}/groups'): ('groups_create', 'groups'),
 ('GET', '/iam/v1/accounts/{accountUuid}/groups/{groupUuid}/users'): ('group_users_list', 'groups'),
 ('PUT', '/iam/v1/accounts/{accountUuid}/groups/{groupUuid}'): ('group_update', 'groups'),
 ('DELETE', '/iam/v1/accounts/{accountUuid}/groups/{groupUuid}'): ('group_delete', 'groups'),
 ('GET', '/iam/v1/accounts/{accountUuid}/groups/{groupUuid}/permissions'): ('group_permissions_list', 'groups'),
 ('PUT', '/iam/v1/accounts/{accountUuid}/groups/{groupUuid}/permissions'): ('group_permissions_replace', 'groups'),
 ('POST', '/iam/v1/accounts/{accountUuid}/groups/{groupUuid}/permissions'): ('group_permissions_add', 'groups'),
 ('DELETE', '/iam/v1/accounts/{accountUuid}/groups/{groupUuid}/permissions'): ('group_permissions_remove', 'groups'),
 ('POST', '/iam/v1/repo/{levelType}/{levelId}/policies/validation'): ('policy_validate_new', 'policies'),
 ('POST', '/iam/v1/repo/{levelType}/{levelId}/policies/validation/{policyUuid}'): ('policy_validate_update', 'policies'),
 ('GET', '/iam/v1/resolution/{levelType}/{levelId}/effectivepermissions'): ('effective_permissions_get', 'policies'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/policies/aggregate'): ('policies_overview', 'policies'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/policies'): ('policies_list', 'policies'),
 ('POST', '/iam/v1/repo/{levelType}/{levelId}/policies'): ('policy_create', 'policies'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/policies/{policyUuid}'): ('policy_get', 'policies'),
 ('PUT', '/iam/v1/repo/{levelType}/{levelId}/policies/{policyUuid}'): ('policy_update', 'policies'),
 ('DELETE', '/iam/v1/repo/{levelType}/{levelId}/policies/{policyUuid}'): ('policy_delete', 'policies'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/limits'): ('level_limits_get', 'policies'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/bindings/groups/{groupUuid}'): ('group_policy_bindings_get', 'bindings'),
 ('PUT', '/iam/v1/repo/{levelType}/{levelId}/bindings/groups/{groupUuid}'): ('group_policy_bindings_replace', 'bindings'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/bindings'): ('policy_bindings_list', 'bindings'),
 ('DELETE', '/iam/v1/repo/{levelType}/{levelId}/bindings'): ('policy_bindings_delete_all', 'bindings'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}'): ('policy_bindings_get', 'bindings'),
 ('POST', '/iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}'): ('policy_bindings_append', 'bindings'),
 ('DELETE', '/iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}'): ('policy_bindings_delete', 'bindings'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/bindings/descendants/{policyUuid}'): ('policy_bindings_descendants_get', 'bindings'),
 ('GET', '/iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}/{groupUuid}'): ('policy_group_binding_get', 'bindings'),
 ('PUT', '/iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}/{groupUuid}'): ('policy_group_binding_update', 'bindings'),
 ('POST', '/iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}/{groupUuid}'): ('policy_group_binding_append', 'bindings'),
 ('DELETE', '/iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}/{groupUuid}'): ('policy_group_binding_delete', 'bindings'),
 ('GET', '/iam/v1/repo/account/{accountId}/boundaries'): ('policy_boundaries_list', 'boundaries'),
 ('POST', '/iam/v1/repo/account/{accountId}/boundaries'): ('policy_boundary_create', 'boundaries'),
 ('GET', '/iam/v1/repo/account/{accountId}/boundaries/{policyBoundaryUuid}'): ('policy_boundary_get', 'boundaries'),
 ('PUT', '/iam/v1/repo/account/{accountId}/boundaries/{policyBoundaryUuid}'): ('policy_boundary_update', 'boundaries'),
 ('DELETE', '/iam/v1/repo/account/{accountId}/boundaries/{policyBoundaryUuid}'): ('policy_boundary_delete', 'boundaries'),
 ('GET', '/iam/v1/accounts/{accountUuid}/service-users'): ('service_users_list', 'serviceusers'),
 ('POST', '/iam/v1/accounts/{accountUuid}/service-users'): ('service_user_create', 'serviceusers'),
 ('GET', '/iam/v1/accounts/{accountUuid}/service-users/{userUuid}'): ('service_user_get', 'serviceusers'),
 ('PUT', '/iam/v1/accounts/{accountUuid}/service-users/{userUuid}'): ('service_user_update', 'serviceusers'),
 ('DELETE', '/iam/v1/accounts/{accountUuid}/service-users/{userUuid}'): ('service_user_delete', 'serviceusers'),
 ('GET', '/iam/v1/accounts/{accountUuid}/platform-tokens'): ('platform_tokens_list', 'platformtokens'),
 ('POST', '/iam/v1/accounts/{accountUuid}/platform-tokens'): ('platform_token_generate', 'platformtokens'),
 ('DELETE', '/iam/v1/accounts/{accountUuid}/platform-tokens/{platformTokenId}'): ('platform_token_delete', 'platformtokens'),
 ('PUT', '/iam/v1/accounts/{accountUuid}/platform-tokens/{platformTokenId}/expiration-date'): ('platform_token_expiration_update', 'platformtokens'),
 ('PUT', '/iam/v1/accounts/{accountUuid}/platform-tokens/{platformTokenId}/status'): ('platform_token_status_update', 'platformtokens'),
 ('GET', '/env/v1/accounts/{accountUuid}/environments'): ('environments_list_v1', 'environments'),
 ('GET', '/env/v2/accounts/{accountUuid}/environments'): ('environments_list', 'environments'),
 ('GET', '/env/v2/accounts/{accountUuid}/clusters'): ('clusters_list', 'environments'),
 ('GET', '/env/v1/accounts/{accountUuid}/environments/{environmentUuid}/ip-allowlist'): ('env_ip_allowlist_get', 'environments'),
 ('PUT', '/env/v1/accounts/{accountUuid}/environments/{environmentUuid}/ip-allowlist'): ('env_ip_allowlist_set', 'environments'),
 ('GET', '/sub/v2/accounts/{accountUuid}/subscriptions'): ('subscriptions_list', 'subscriptions'),
 ('GET', '/sub/v2/accounts/{accountUuid}/subscriptions/forecast'): ('subscription_forecast', 'subscriptions'),
 ('GET', '/sub/v2/accounts/{accountUuid}/subscriptions/{subscriptionUuid}'): ('subscription_get', 'subscriptions'),
 ('GET', '/sub/v2/accounts/{accountUuid}/subscriptions/{subscriptionUuid}/environments/usage'): ('subscription_env_usage', 'subscriptions'),
 ('GET', '/sub/v2/accounts/{accountUuid}/subscriptions/{subscriptionUuid}/usage'): ('subscription_usage', 'subscriptions'),
 ('GET', '/sub/v2/accounts/{accountUuid}/subscriptions/{subscriptionUuid}/cost'): ('subscription_cost', 'subscriptions'),
 ('GET', '/sub/v2/accounts/{accountUuid}/subscriptions/{subscriptionUuid}/environments/cost'): ('subscription_env_cost', 'subscriptions'),
 ('GET', '/sub/v3/accounts/{accountUuid}/subscriptions/{subscriptionUuid}/environments/cost'): ('subscription_env_cost_v3', 'subscriptions'),
 ('GET', '/sub/v3/accounts/{accountUuid}/subscriptions/{subscriptionUuid}/environments/usage'): ('subscription_env_usage_v3', 'subscriptions'),
 ('GET', '/sub/v1/accounts/{accountUuid}/rate-cards'): ('rate_cards_list', 'subscriptions'),
 ('GET', '/v1/subscriptions/subscription-uuid/cost-allocation'): ('cost_allocation_breakdown', 'subscriptions'),
 ('GET', '/v1/accounts/{accountUuid}/settings/costcenters'): ('costcenters_list', 'settings'),
 ('PUT', '/v1/accounts/{accountUuid}/settings/costcenters'): ('costcenters_replace', 'settings'),
 ('POST', '/v1/accounts/{accountUuid}/settings/costcenters'): ('costcenters_create', 'settings'),
 ('DELETE', '/v1/accounts/{accountUuid}/settings/costcenters/{key}'): ('costcenter_delete', 'settings'),
 ('GET', '/v1/accounts/{accountUuid}/settings/products'): ('products_list', 'settings'),
 ('PUT', '/v1/accounts/{accountUuid}/settings/products'): ('products_replace', 'settings'),
 ('POST', '/v1/accounts/{accountUuid}/settings/products'): ('products_create', 'settings'),
 ('DELETE', '/v1/accounts/{accountUuid}/settings/products/{key}'): ('product_delete', 'settings'),
 ('GET', '/audit/v1/accounts/{accountUuid}'): ('audit_logs_list', 'misc'),
 ('GET', '/ref/v1/time-zones'): ('timezones_list', 'misc'),
 ('GET', '/ref/v1/regions'): ('regions_list', 'misc'),
 ('GET', '/ref/v1/account/permissions'): ('permissions_reference_list', 'misc'),
 ('POST', '/v1/accounts/{accountUuid}/notifications'): ('notifications_list', 'misc'),
 ('GET', '/v2/accounts/{accountUuid}/notifications'): ('notifications_list_v2', 'misc'),
}

ACCOUNT_PARAMS = ('accountUuid', 'accountId')

# Replacement guidance for the operations the spec marks deprecated: true.
# Keyed by generated tool name; used in the tool description and in
# TOOL_INVENTORY.md so a model does not reach for the legacy call.
DEPRECATION_HINTS = {
    'dt_ac_group_permissions_list': 'the IAM policy tools (dt_ac_policies_list / dt_ac_policy_bindings_*)',
    'dt_ac_group_permissions_add': 'the IAM policy tools (dt_ac_policy_create + dt_ac_policy_bindings_append)',
    'dt_ac_group_permissions_replace': 'the IAM policy tools (dt_ac_group_policy_bindings_replace)',
    'dt_ac_group_permissions_remove': 'the IAM policy tools (dt_ac_policy_bindings_delete)',
    'dt_ac_policy_validate_new': 'dt_ac_policy_create, which validates the policy itself',
    'dt_ac_policy_validate_update': 'dt_ac_policy_update, which validates the policy itself',
    'dt_ac_subscription_env_usage': 'dt_ac_subscription_env_usage_v3',
    'dt_ac_subscription_env_cost': 'dt_ac_subscription_env_cost_v3',
    'dt_ac_notifications_list': 'dt_ac_notifications_list_v2',
}

# Hand-curated parameter descriptions, keyed by (tool, spec parameter name).
# The spec text for these parameters is an HTML table that first_sentences()
# truncates into an unusable blob; the curated text lists the real fields and
# operators instead. Used verbatim (escaped, never truncated).
PARAM_DESC_OVERRIDES = {
    ('dt_ac_audit_logs_list', 'filter'):
        "Filter expression (max 256 characters). Fields and their operators: "
        "timestamp (== = != > >= < <=); accountUuid, user, eventProvider, "
        "eventType, resource, resourceName, resourceId, authenticationClientId, "
        "authenticationGrantType, authenticationToken, authenticationType, "
        "eventOutcome, eventReason, eventVersion, originAddress, originSession, "
        "originType, originXForwardedFor, environmentUuid, userOrganization "
        "(== = != contains starts-with ends-with in). Combine expressions with "
        "and, or, not. Example: (resourceName contains 'user' and "
        "resource = 'Policy') or not (resourceName starts-with 'test').",
}


def deref(node, spec):
    if isinstance(node, dict) and '$ref' in node:
        target = spec
        for part in node['$ref'][2:].split('/'):
            target = target[part]
        return target
    return node


def snake(name):
    s = re.sub(r'[^A-Za-z0-9]+', '_', name)
    s = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', s).lower()
    return s.strip('_')


def gofield(name):
    return ''.join(w.capitalize() for w in snake(name).split('_'))


def esc(s):
    # struct tags are backtick-delimited and jsonschema values are
    # comma/double-quote sensitive — neutralize all of them
    s = (s or '').replace('`', "'").replace('\\', '/').replace('"', "'").replace('\n', ' ')
    return s.strip()


def first_sentences(s, n=320):
    s = re.sub(r'\s+', ' ', s or '').strip()
    return (s[:n] + '…') if len(s) > n else s


def body_doc(rb, spec):
    """Build a useful description for the body param from the schema."""
    rb = deref(rb, spec)
    content = rb.get('content', {})
    media = content.get('application/json') or (next(iter(content.values())) if content else {})
    schema = deref(media.get('schema', {}), spec)
    is_array = schema.get('type') == 'array'
    inner = deref(schema.get('items', {}), spec) if is_array else schema
    req = inner.get('required', [])
    props = list((inner.get('properties') or {}).keys())
    desc = first_sentences(rb.get('description') or inner.get('description') or '')
    bits = []
    if desc:
        bits.append(desc)
    if props:
        shown = ', '.join(props[:12]) + ('…' if len(props) > 12 else '')
        bits.append(('Array item fields: ' if is_array else 'Fields: ') + shown)
    if req:
        bits.append('Required: ' + ', '.join(req))
    return is_array, esc('. '.join(bits) or 'Request body JSON')


def main():
    spec = json.load(open(SPEC))
    groups = defaultdict(list)
    seen = set()
    spec_ops = set()
    for path, item in spec['paths'].items():
        base_params = item.get('parameters', [])
        for m in ('get', 'put', 'post', 'delete', 'patch'):
            if m not in item:
                continue
            key = (m.upper(), path)
            spec_ops.add(key)
            if key not in NAMES:
                raise SystemExit(f'UNNAMED OPERATION: {key}')
            suffix, group = NAMES[key]
            tool = 'dt_ac_' + suffix
            assert tool not in seen, f'duplicate tool {tool}'
            seen.add(tool)
            op = item[m]
            params = [deref(p, spec) for p in base_params + op.get('parameters', [])]
            path_params = [p for p in params if p.get('in') == 'path']
            # Sprintf args must follow placeholder order in the path, which is
            # NOT always the spec's declaration order (e.g. levelId is declared
            # before levelType but appears after it in the path)
            path_params.sort(key=lambda p: path.find('{' + p['name'] + '}')
                             if '{' + p['name'] + '}' in path else path.find('/' + p['name'] + '/'))
            query_params = [p for p in params if p.get('in') == 'query']
            rb = op.get('requestBody')
            body_is_array, body_desc = body_doc(rb, spec) if rb else (False, '')
            desc = esc(first_sentences(' '.join(filter(None, [op.get('summary'), op.get('description')])), 400))
            groups[group].append({
                'tool': tool, 'suffix': suffix, 'method': m.upper(), 'path': path,
                'desc': desc or tool, 'path_params': path_params,
                'query_params': query_params, 'has_body': bool(rb),
                'body_is_array': body_is_array, 'body_desc': body_desc,
                'deprecated': bool(op.get('deprecated')),
            })

    unnamed = [k for k in NAMES if k not in spec_ops]
    for k in sorted(unnamed):
        print(f'  WARNING: NAMES entry {k[0]} {k[1]} is not in the spec any more', file=sys.stderr)

    for group, ops in sorted(groups.items()):
        render_file(group, ops)
    check_registration(sorted(groups))
    render_inventory(groups)
    total = sum(len(v) for v in groups.values())
    print(f'generated {total} tools in {len(groups)} files')


def gofmt(src):
    r = subprocess.run(['gofmt'], input=src, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit('gofmt failed on generated source:\n' + r.stderr)
    return r.stdout


def go_type(p):
    t = (p.get('schema') or {}).get('type', 'string')
    return {'integer': 'int', 'number': 'float64', 'boolean': '*bool',
            'array': '[]string'}.get(t, 'string')


def is_csv_param(p):
    """True for an array query parameter the spec marks explode: false.

    OpenAPI's default for style=form is explode: true (repeated keys). A
    parameter that opts out travels as one comma-separated value instead, and
    sending repeated keys for it is not equivalent — the API takes only one of
    them. Currently only /audit/v1/accounts/{accountUuid}'s addFields.
    """
    return go_type(p) == '[]string' and p.get('explode') is False


def render_file(group, ops):
    dest = os.path.join(OUT, group + '.go')
    if not FORCE and os.path.exists(dest) and HANDWRITTEN_MARKER in open(dest).read():
        print(f'  {group}.go: SKIPPED — contains hand-written additions '
              f'(port them into this generator, then re-run with --force)', file=sys.stderr)
        return False
    # strings is only imported when the file actually joins a non-exploding
    # array parameter — an unused import is a Go compile error, and gofmt
    # (unlike goimports) will not drop it.
    needs_strings = any(is_csv_param(p) for o in ops for p in o['query_params'])
    stdlib = ['\t"context"', '\t"fmt"', '\t"net/url"', '\t"strconv"']
    if needs_strings:
        stdlib.append('\t"strings"')
    L = [f'// Code generated by scripts/generate_tools.py from the Account Management',
         '// API spec — edit the generator, not this file.',
         'package tools', '',
         'import ('] + stdlib + ['',
         '\t"github.com/modelcontextprotocol/go-sdk/mcp"', '',
         '\t"dynatrace-account-mcp/internal/client"',
         '\t"dynatrace-account-mcp/internal/formatter"',
         '\t"dynatrace-account-mcp/internal/safety"',
         '\t"dynatrace-account-mcp/internal/toolname"', ')', '',
         'var _ = strconv.Itoa // not every file uses every helper import', '']
    reg = []
    for o in ops:
        struct = gofield(o['suffix']) + 'Input'
        # input struct
        fields = []
        for p in o['path_params']:
            name, f = p['name'], gofield(p['name'])
            d = esc(first_sentences(p.get('description', ''), 160)) or name
            if name in ACCOUNT_PARAMS:
                fields.append(f'\t{f} string `json:"{snake(name)},omitempty" jsonschema:"Account UUID. Defaults to DT_ACCOUNT_UUID from the environment"`')
            else:
                fields.append(f'\t{f} string `json:"{snake(name)}" jsonschema:"{d}"`')
        for p in o['query_params']:
            f, gt = gofield(p['name']), go_type(p)
            override = PARAM_DESC_OVERRIDES.get((o['tool'], p['name']))
            if override:
                d = esc(override)
            else:
                d = esc(first_sentences(p.get('description', ''), 160)) or p['name']
            omit = '' if p.get('required') else ',omitempty'
            fields.append(f'\t{f} {gt} `json:"{snake(p["name"])}{omit}" jsonschema:"{d}"`')
        if o['has_body']:
            bt = '[]map[string]interface{}' if o['body_is_array'] else 'map[string]interface{}'
            fields.append(f'\tBody {bt} `json:"body" jsonschema:"{o["body_desc"]}"`')
        L.append(f'type {struct} struct {{')
        L.extend(fields or ['\t// no parameters'])
        L.append('}')
        L.append('')

        # handler
        fn = 'register' + gofield(o['suffix'])
        reg.append(fn)
        ro = 'true' if o['method'] == 'GET' else 'false'
        destructive = ', DestructiveHint: ptr(true)' if o['method'] == 'DELETE' else ''
        L.append(f'func {fn}(server *mcp.Server, dtClient *client.Client, isEnabled func(string) bool) {{')
        L.append(f'\tif !isEnabled("{o["tool"]}") {{')
        L.append('\t\treturn')
        L.append('\t}')
        L.append(f'\tsafety.AddTool(server, &mcp.Tool{{')
        L.append(f'\t\tName:        toolname.Name("{o["tool"]}"),')
        desc = o['desc']
        if o['deprecated']:
            repl = DEPRECATION_HINTS.get(o['tool'], '')
            # esc() ends in .strip(), so the separating space has to be added
            # after escaping or the prefix runs into the spec description.
            desc = esc('DEPRECATED by Dynatrace' + (f' — prefer {repl}' if repl else '') + '.') + ' ' + desc
        L.append(f'\t\tDescription: "{desc}",')
        L.append(f'\t\tAnnotations: &mcp.ToolAnnotations{{ReadOnlyHint: {ro}{destructive}, OpenWorldHint: ptr(true)}},')
        L.append(f'\t}}, func(ctx context.Context, req *mcp.CallToolRequest, input {struct}) (*mcp.CallToolResult, any, error) {{')
        # path construction
        gopath = '"' + o['path'] + '"'
        repl = []
        for p in o['path_params']:
            name, f = p['name'], gofield(p['name'])
            if name in ACCOUNT_PARAMS:
                L.append(f'\t\tif input.{f} == "" {{')
                L.append(f'\t\t\tinput.{f} = dtClient.AccountUUID()')
                L.append('\t\t}')
            L.append(f'\t\tif input.{f} == "" {{')
            L.append(f'\t\t\treturn formatter.ErrorResult("{snake(name)} is required"), nil, nil')
            L.append('\t\t}')
            if '{' + name + '}' in gopath:
                gopath = gopath.replace('{' + name + '}', '%s')
            elif '/' + name + '/' in gopath:
                # spec quirk: param appears as a literal unbraced segment
                # (e.g. /v1/subscriptions/subscription-uuid/cost-allocation)
                gopath = gopath.replace('/' + name + '/', '/%s/')
            else:
                raise SystemExit(f"path param {name} not found in {o['path']}")
            repl.append(f'url.PathEscape(input.{f})')
        if repl:
            L.append(f'\t\tpath := fmt.Sprintf({gopath}, {", ".join(repl)})')
        else:
            L.append(f'\t\tpath := {gopath}')
            L.append('\t\t_ = fmt.Sprintf // keep fmt used')
        # query params
        L.append('\t\tparams := url.Values{}')
        for p in o['query_params']:
            f, gt = gofield(p['name']), go_type(p)
            if p.get('required'):
                check = {'string': f'input.{f} == ""', '[]string': f'len(input.{f}) == 0',
                         '*bool': f'input.{f} == nil'}.get(gt)
                if check:
                    L.append(f'\t\tif {check} {{')
                    L.append(f'\t\t\treturn formatter.ErrorResult("{snake(p["name"])} is required"), nil, nil')
                    L.append('\t\t}')
            if gt == 'string':
                L.append(f'\t\tif input.{f} != "" {{')
                L.append(f'\t\t\tparams.Set("{p["name"]}", input.{f})')
            elif gt == 'int':
                L.append(f'\t\tif input.{f} != 0 {{')
                L.append(f'\t\t\tparams.Set("{p["name"]}", strconv.Itoa(input.{f}))')
            elif gt == 'float64':
                L.append(f'\t\tif input.{f} != 0 {{')
                L.append(f'\t\t\tparams.Set("{p["name"]}", strconv.FormatFloat(input.{f}, \'f\', -1, 64))')
            elif gt == '*bool':
                L.append(f'\t\tif input.{f} != nil {{')
                L.append(f'\t\t\tparams.Set("{p["name"]}", strconv.FormatBool(*input.{f}))')
            elif is_csv_param(p):  # []string, explode: false
                L.append(f'\t\tif len(input.{f}) > 0 {{')
                L.append(f'\t\t\t// {p["name"]} is declared explode: false in the spec, so it')
                L.append('\t\t\t// travels as a single comma-separated value rather than as')
                L.append('\t\t\t// repeated keys.')
                L.append(f'\t\t\tparams.Set("{p["name"]}", strings.Join(input.{f}, ","))')
            else:  # []string
                L.append(f'\t\tfor _, v := range input.{f} {{')
                L.append(f'\t\t\tparams.Add("{p["name"]}", v)')
            L.append('\t\t}')
        # request
        method = o['method']
        if o['has_body']:
            L.append('\t\tif input.Body == nil {')
            L.append('\t\t\treturn formatter.ErrorResult("body is required"), nil, nil')
            L.append('\t\t}')
        if method == 'GET':
            call = 'dtClient.GET(ctx, path, params)'
        elif method == 'DELETE' and o['has_body']:
            call = 'dtClient.DELETEWithBody(ctx, path, params, input.Body)'
        elif method == 'DELETE':
            call = 'dtClient.DELETE(ctx, path, params)'
        else:
            body = 'input.Body' if o['has_body'] else 'nil'
            call = f'dtClient.{method}(ctx, path, params, {body})'
        L.append(f'\t\trespBytes, err := {call}')
        L.append('\t\tif err != nil {')
        L.append(f'\t\t\treturn formatter.ErrorResult("{o["tool"]} failed: " + err.Error()), nil, nil')
        L.append('\t\t}')
        if method == 'GET':
            L.append('\t\treturn formatter.ReadResult(respBytes), nil, nil')
        else:
            L.append(f'\t\treturn formatter.WriteResult("{o["suffix"].replace("_", " ")} succeeded", respBytes), nil, nil')
        L.append('\t})')
        L.append('}')
        L.append('')
    L.append(f'// Register{gofield(group)}Tools registers all {group} tools.')
    L.append(f'func Register{gofield(group)}Tools(server *mcp.Server, dtClient *client.Client, isEnabled func(string) bool) {{')
    for fn in reg:
        L.append(f'\t{fn}(server, dtClient, isEnabled)')
    L.append('}')
    L.append('')
    # gofmt before writing so a clean run leaves no formatting diff and the
    # changed/unchanged verdict below is meaningful.
    body = gofmt('\n'.join(L))
    old = open(dest).read() if os.path.exists(dest) else None
    with open(dest, 'w') as f:
        f.write(body)
    state = 'new' if old is None else ('rewritten' if old != body else 'unchanged')
    print(f'  {group}.go: {len(ops)} tools ({state})')
    return True


def check_registration(group_names):
    """cmd/server/main.go hand-maintains registerAllTools(); verify it is complete.

    The generator used to write internal/server/server.go, a package that does
    not exist in this repo — the call crashed with FileNotFoundError after the
    tool files had already been written. Checking main.go instead keeps the
    generator honest without owning a file main.go would fight over.
    """
    try:
        main_src = open(MAIN_GO).read()
    except OSError as e:
        print(f'  WARNING: cannot read {MAIN_GO}: {e}', file=sys.stderr)
        return
    toolsets_go = os.path.join(ROOT, 'internal', 'toolsets', 'toolsets.go')
    if os.path.exists(toolsets_go):
        main_src += '\n' + open(toolsets_go).read()
    missing = [g for g in group_names
               if f'tools.Register{gofield(g)}' not in main_src]
    if missing:
        calls = '\n'.join(f'\ttools.Register{gofield(g)}Tools(s, c, isEnabled)' for g in missing)
        raise SystemExit(
            'cmd/server/main.go registerAllTools() is missing a call for: '
            + ', '.join(missing) + '\nAdd:\n' + calls)
    print(f'  main.go: registration complete ({len(group_names)} groups)')


def render_inventory(groups):
    """Write TOOL_INVENTORY.md — the consumer contract for this server."""
    try:
        version = open(os.path.join(ROOT, 'VERSION')).read().strip()
    except OSError:
        version = 'dev'
    rows = []
    for ops in groups.values():
        for o in ops:
            note = 'DEPRECATED' + (f' — prefer {DEPRECATION_HINTS[o["tool"]]}'
                                   if DEPRECATION_HINTS.get(o['tool']) else '') if o['deprecated'] else ''
            rows.append((o['tool'], o['method'], o['path'], note))
    rows.sort()
    total = len(rows) + len(EXTRA_TOOLS)
    L = [f'# dynatrace-account-mcp — Tool Inventory ({version})',
         '',
         f'{total} tools: {len(rows)} generated from the Dynatrace Account Management API',
         'spec (`spec/account-management-api.json`), one per spec operation, plus',
         f'{len(EXTRA_TOOLS)} hand-written. Regenerated by `scripts/generate_tools.py`;',
         'do not edit by hand.',
         '',
         '| Tool | Method | Path | Notes |',
         '|---|---|---|---|']
    L += [f'| `{t}` | {m} | `{p}` | {n} |' for t, m, p, n in rows]
    L += ['', '## Hand-written tools', '',
          '| Tool | Method | Notes |', '|---|---|---|']
    L += [f'| `{t}` | {m} | {n} |' for t, m, n in EXTRA_TOOLS]
    dep = [r for r in rows if r[3]]
    if dep:
        L += ['', f'## Deprecated operations ({len(dep)})', '',
              'These operations are marked `deprecated: true` in the spec. They still',
              'work, but prefer the replacement where one exists.', '',
              '| Tool | Prefer instead |', '|---|---|']
        L += [f'| `{t}` | {DEPRECATION_HINTS.get(t, "see the Dynatrace API docs")} |'
              for t, _, _, _ in dep]
    L.append('')
    with open(INVENTORY, 'w') as f:
        f.write('\n'.join(L))
    print(f'  TOOL_INVENTORY.md: {total} tools')


if __name__ == '__main__':
    main()
