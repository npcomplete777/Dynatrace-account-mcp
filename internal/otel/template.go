package otel

import (
	"strings"
	"unicode/utf8"
	"unique"
)

const maxTemplateLen = 200

var verbs = map[string]bool{
	"acquire-lock": true, "autocomplete": true, "cancel": true, "delete": true,
	"delete-tracking-links": true, "execute": true, "explain": true, "feedback": true,
	"generate": true, "inspect-lock": true, "lean": true, "makePrivate": true,
	"makePublic": true, "message": true, "muting": true, "parse": true, "poll": true,
	"preview": true, "release-lock": true, "resolve": true, "restore": true,
	"segment": true, "set": true, "set-tracking-links": true, "start": true,
	"status": true, "stop": true, "test": true, "test-pattern": true,
	"transfer-owner": true, "translate": true, "truncate": true, "upload": true,
	"validate": true, "verify": true,
}

var collectionNouns = map[string]bool{
	"account": true, "accounts": true, "action-executions": true, "actions": true,
	"activeGateTokens": true, "activeGates": true, "agent": true, "allowlistedAccounts": true,
	"analyzers": true, "apiTokens": true, "app-states": true, "appRevision": true,
	"applicationDetectionRules": true, "apps": true, "asyncCS": true, "attacks": true,
	"auditlogs": true, "bindings": true, "boundaries": true, "bucket-definitions": true,
	"business-calendars": true, "catalog": true, "cities": true, "classic-pipelines": true,
	"comments": true, "conditionalNaming": true, "configurations": true,
	"context-attributes": true, "costcenters": true, "credentials": true, "customServices": true,
	"dashboards": true, "descendants": true, "detectionRules": true, "direct-shares": true,
	"diskEvents": true, "documents": true, "edge-connects": true, "endpoints": true,
	"entities": true, "entityTypes": true, "entries": true, "environment": true, "environment-shares": true, "environments": true,
	"event-notifications": true, "eventProperties": true, "eventTypes": true, "events": true,
	"executions": true, "extensions": true, "features": true, "fieldsets": true, "filter-segments": true,
	"global": true, "groups": true, "history": true, "holiday-calendars": true, "hostgroups": true,
	"hosts": true, "inlineCode": true, "instances": true, "items": true,
	"javaScriptTag": true, "keyUserActions": true, "locations": true, "managementZones": true,
	"memoryallocation": true, "memoryallocationdetails": true, "methodhotspots": true,
	"metrics": true, "mobile": true, "monitoring-configurations": true,
	"monitoringConfigurations": true, "monitors": true, "networkZones": true, "nodes": true,
	"objects": true, "oneAgentJavaScriptTag": true, "oneAgentJavaScriptTagWithSri": true,
	"organizational-levels": true, "parameterSets": true, "platform-tokens": true,
	"plugins": true, "policies": true, "problems": true, "processGroups": true,
	"products": true, "projects": true, "release-stage-targeting": true, "release-stages": true,
	"releases": true, "regions": true, "remediationItems": true,
	"repo": true, "reports": true, "requestAttributes": true, "requestNaming": true,
	"resolution": true, "resource-notifications": true, "rules": true,
	"scheduling-rules": true, "schemas": true, "sdk-keys": true, "securityProblems": true,
	"self-notifications": true, "service-users": true, "slo": true, "slos": true,
	"snapshots": true, "subscriptions": true, "symfiles": true, "syncCS": true,
	"tasks": true, "technologies": true, "threadanalysis": true, "units": true, "updateJobs": true,
	"user-states": true, "userActionAndSessionProperties": true, "users": true,
	"validation": true, "versions": true, "vulnerabilities": true, "web": true, "workflows": true,
}

var subCollections = map[string]bool{
	"account": true, "aggregate": true, "alert": true, "api": true, "app-states": true, "apps": true, "autoUpdate": true, "autoupdate": true,
	"batch": true, "binary": true, "bindings": true, "boundaries": true, "cancel": true,
	"categories": true, "close": true, "clusters": true, "comments": true, "content": true,
	"context-attributes": true, "convert": true, "cost": true, "cost-allocation": true, "count": true,
	"current": true, "custom": true, "dataPrivacy": true, "default": true, "descendants": true,
	"dtxdss-download": true, "effective-values": true, "effectivepermissions": true,
	"endpoints": true, "environment": true, "environmentConfiguration": true, "environments": true,
	"errorRules": true, "evaluation": true, "events": true, "expiration-date": true,
	"extensions": true, "features": true, "files": true, "forecast": true, "global": true, "graphql": true, "groups": true,
	"history": true, "hostDetection": true, "info": true, "ingest": true, "input": true,
	"instances": true, "ios": true, "ip-allowlist": true, "items": true,
	"keyUserActions": true, "license": true, "limits": true, "log": true,
	"lookup": true, "metadata": true, "monitoring": true, "monitoring-configurations": true,
	"monitoringConfigurations": true, "mute": true, "muteState": true, "my-overrides": true,
	"notifications": true, "order": true, "overrides-profile": true, "permissions": true, "pinning": true,
	"platform-tokens": true, "policies": true, "preview": true, "query": true,
	"rate-cards": true, "release-stage-targeting": true, "release-stages": true, "releases": true,
	"remediationItems": true, "remediationProgressEntities": true, "reorder": true, "reorderRules": true,
	"restore": true, "result": true, "runtime-type-definitions": true, "schema": true, "schemas": true,
	"sdk-keys": true, "sdk-versions": true, "securityContext": true,
	"service-users": true, "services": true, "settings": true, "shareSettings": true,
	"snapshots": true, "states": true, "status": true, "subscribe": true,
	"subscriptions": true, "supportedversion": true, "tabular": true, "tasks": true, "technologies": true, "timezones": true,
	"translate": true, "types": true, "unmute": true, "unsubscribe": true,
	"updateJobs": true, "usage": true, "user": true, "user-app-states": true, "user-states": true, "userActionAndSessionProperties": true,
	"user-permissions": true, "users": true, "v0.1": true, "v1": true, "v2": true, "v3": true,
	"validation": true, "validator": true, "versions": true, "vulnerableFunctions": true,
}

// Template reduces a request path to a bounded, unique.Make-interned URL
// template and API family using zero-regex ASCII byte scanners.
func Template(method, path string) (template, family string) {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "/", "other"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	trimmed := strings.TrimSuffix(path, "/")
	if trimmed == "" {
		return "/", "other"
	}

	var (
		b         strings.Builder
		firstSegs [10]string
		segCount  int
		prev      string
	)
	b.Grow(min(len(trimmed), maxTemplateLen+16))

	for seg := range strings.SplitSeq(trimmed, "/") {
		if segCount < len(firstSegs) {
			firstSegs[segCount] = seg
		}
		if segCount > 0 {
			mapped, skip := templateContextualSegment(seg, prev, segCount, &firstSegs)
			if !skip {
				b.WriteByte('/')
				b.WriteString(mapped)
			}
		}
		prev = seg
		segCount++
	}

	template = b.String()
	if template == "" {
		template = "/"
	}
	if len(template) > maxTemplateLen {
		cut := maxTemplateLen
		for cut > 0 && !utf8.RuneStart(template[cut]) {
			cut--
		}
		template = template[:cut]
	}
	family = familyOf(firstSegs[:min(segCount, 8)])
	return unique.Make(template).Value(), unique.Make(family).Value()
}

func templateConfigV1Segment(seg, prev string, idx, base int, first *[10]string) (string, bool) {
	switch first[base] {
	case "conditionalNaming":
		if idx == base+1 {
			if seg == "HOST" || seg == "PROCESS_GROUP" || seg == "SERVICE" {
				return seg, true
			}
			return "{type}", true
		}
		if idx == base+2 && !subCollections[seg] {
			return templateSegment(seg, "conditionalNaming"), true
		}
	case "service":
		if first[base+1] == "customServices" {
			if idx == base+2 {
				switch seg {
				case "dotNet", "go", "java", "nodeJS", "php":
					return seg, true
				default:
					return "{tech}", true
				}
			}
			if idx == base+3 && !subCollections[seg] {
				return templateSegment(seg, "customServices"), true
			}
		} else if first[base+1] == "detectionRules" {
			if idx == base+2 {
				switch seg {
				case "FULL_WEB_REQUEST", "FULL_WEB_SERVICE", "OPAQUE_AND_EXTERNAL_WEB_REQUEST", "OPAQUE_AND_EXTERNAL_WEB_SERVICE":
					return seg, true
				default:
					return "{type}", true
				}
			}
			if idx == base+3 && !subCollections[seg] {
				return templateSegment(seg, "detectionRules"), true
			}
		}
	case "symfiles":
		if idx >= base+1 && !subCollections[seg] {
			return templateSegment(seg, "symfiles"), true
		}
	}
	return "", false
}

func templateContextualSegment(seg, prev string, idx int, first *[10]string) (mapped string, skip bool) {
	switch first[1] {
	case "platform":
		switch first[2] {
		case "app-engine":
			// /platform/app-engine/app-functions/v1/apps/{appId}/api/{function...}
			if first[3] == "app-functions" && first[7] == "api" {
				if idx == 8 {
					return "{function}", false
				}
				if idx > 8 {
					return "", true
				}
			}
			// /platform/app-engine/registry/v1/actions/{appId}/{actionName}
			if first[3] == "registry" && first[5] == "actions" && idx == 7 && !subCollections[seg] {
				return "{id}", false
			}
		case "state-management":
			// /platform/state-management/v1/{appId}/user-app-states
			if idx == 4 && !subCollections[seg] {
				return "{id}", false
			}
		case "notification":
			// /platform/notification/v2/resource-notifications/{notificationType}/{resourceId}
			if first[4] == "resource-notifications" && idx == 6 && !subCollections[seg] {
				return "{id}", false
			}
		case "classic":
			// /platform/classic/environment-api/config/v1/...
			if first[3] == "environment-api" && first[4] == "config" && first[5] == "v1" {
				if out, ok := templateConfigV1Segment(seg, prev, idx, 6, first); ok {
					return out, false
				}
			}
		}
	case "iam":
		// /iam/v1/repo/{levelType}/{levelId}/bindings/{policyUuid}/{groupUuid}
		if first[3] == "repo" && first[6] == "bindings" && idx == 8 && !subCollections[seg] {
			return "{id}", false
		}
	case "api":
		if first[2] == "config" && first[3] == "v1" {
			if out, ok := templateConfigV1Segment(seg, prev, idx, 4, first); ok {
				return out, false
			}
		}
	}
	return templateSegment(seg, prev), false
}

func templateSegment(seg, prev string) string {
	if seg == "" {
		return ""
	}
	if i := strings.LastIndexByte(seg, ':'); i > 0 {
		if verb := seg[i+1:]; verbs[verb] {
			return templateSegment(seg[:i], prev) + ":" + verb
		}
	}
	switch {
	case strings.HasPrefix(seg, "builtin:"), strings.HasPrefix(seg, "builtin%3A"), strings.HasPrefix(seg, "builtin%3a"),
		strings.HasPrefix(seg, "app:"), strings.HasPrefix(seg, "app%3A"), strings.HasPrefix(seg, "app%3a"),
		strings.HasPrefix(seg, "ruxit."):
		return "{schemaId}"
	case strings.HasPrefix(seg, "urn:"), strings.HasPrefix(seg, "urn%3A"), strings.HasPrefix(seg, "urn%3a"):
		return "{urn}"
	case strings.Contains(seg, "@"), strings.Contains(seg, "%40"):
		return "{email}"
	case isUUID(seg):
		return "{id}"
	case isEntityID(seg):
		return "{entityId}"
	case isDigits(seg):
		return "{id}"
	case isSemver(seg):
		return "{version}"
	case len(seg) >= 20 && hasLetter(seg) && hasDigit(seg):
		return "{id}"
	case collectionNouns[prev] && !subCollections[seg]:
		return "{id}"
	default:
		return seg
	}
}

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// isUUID matches `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`.
func isUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := range 36 {
		switch i {
		case 8, 13, 18, 23:
			continue
		default:
			if !isHex(s[i]) {
				return false
			}
		}
	}
	return true
}

// isEntityID matches `^[A-Z][A-Z0-9_]*-[0-9A-Fa-f]{8,16}$`.
func isEntityID(s string) bool {
	if len(s) < 10 || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	dash := strings.IndexByte(s, '-')
	if dash < 1 {
		return false
	}
	for i := 1; i < dash; i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	hexPart := s[dash+1:]
	if len(hexPart) < 8 || len(hexPart) > 16 {
		return false
	}
	for i := range len(hexPart) {
		if !isHex(hexPart[i]) {
			return false
		}
	}
	return true
}

// isDigits matches `^[0-9]+$`.
func isDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isSemver matches `^[0-9]+\.[0-9]+(\.[0-9]+)?(-[a-zA-Z0-9._-]+)?$`.
func isSemver(s string) bool {
	core := s
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		pre := s[dash+1:]
		if len(pre) == 0 {
			return false
		}
		for i := range len(pre) {
			c := pre[i]
			if !(isAlphaNum(c) || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
		core = s[:dash]
	}
	dot1 := strings.IndexByte(core, '.')
	if dot1 <= 0 {
		return false
	}
	if !isDigits(core[:dot1]) {
		return false
	}
	rest := core[dot1+1:]
	dot2 := strings.IndexByte(rest, '.')
	if dot2 < 0 {
		return isDigits(rest)
	}
	return isDigits(rest[:dot2]) && isDigits(rest[dot2+1:])
}

// isValidFamily matches `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,39}$`.
func isValidFamily(s string) bool {
	if len(s) == 0 || len(s) > 40 || !isAlphaNum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(isAlphaNum(c) || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func hasLetter(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func hasDigit(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			return true
		}
	}
	return false
}

func familyOf(raw []string) string {
	seg := func(i int) string {
		if i < len(raw) {
			return raw[i]
		}
		return ""
	}
	var f string
	switch seg(1) {
	case "platform":
		switch {
		case seg(2) == "classic" && seg(3) == "environment-api" && seg(4) == "config" && seg(5) == "v1":
			f = "classic.config." + seg(6)
		case seg(2) == "classic" && seg(3) == "environment-api":
			f = "classic." + seg(5)
		case seg(2) == "classic":
			f = "classic"
		case seg(2) == "app-engine" && seg(3) != "":
			f = "app-engine." + seg(3)
		case seg(2) == "dob":
			f = "dob"
		default:
			f = seg(2)
		}
	case "platform-reserved":
		f = seg(2)
	case "api":
		switch {
		case seg(2) == "v2":
			f = seg(3)
		case seg(2) == "v1":
			f = "v1." + seg(3)
		case seg(2) == "config" && seg(3) == "v1":
			f = "config." + seg(4)
		default:
			f = "api"
		}
	case "sso":
		f = "sso"
	case "iam", "env", "sub", "ref", "audit":
		f = seg(1)
	default:
		f = seg(1)
	}
	f = strings.TrimSuffix(f, ".")
	if f == "" || !isValidFamily(f) {
		return "other"
	}
	if templateSegment(f, "") != f {
		return "other"
	}
	return f
}
