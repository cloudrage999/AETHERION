// Package authz implements deny-by-default RBAC and the change policy engine (ADR-0008).
package authz

import (
	"slices"
	"sort"
	"strings"
)

// Permission strings.
const (
	OrgRead           = "org:read"
	OrgAdmin          = "org:admin"
	MembersManage     = "members:manage"
	ProjectRead       = "project:read"
	ProjectWrite      = "project:write"
	TokenManage       = "token:manage"
	ConnectionRead    = "connection:read"
	ConnectionWrite   = "connection:write"
	DiscoveryRun      = "discovery:run"
	InventoryRead     = "inventory:read"
	InventoryWrite    = "inventory:write"
	ChangeRead        = "change:read"
	ChangeCreate      = "change:create"
	ChangeApprove     = "change:approve"
	ChangeCancel      = "change:cancel"
	WorkflowRead      = "workflow:read"
	WorkflowOperate   = "workflow:operate"
	AuditRead         = "audit:read"
	EvidenceRead      = "evidence:read"
	PolicySimulate    = "policy:simulate"
	PolicyManage      = "policy:manage"
	BlueprintRead     = "blueprint:read"
	BlueprintWrite    = "blueprint:write"
	BlueprintPublish  = "blueprint:publish"
	EnvironmentRead   = "environment:read"
	EnvironmentWrite  = "environment:write"
	ResourceRead      = "resource:read"
	ResourceWrite     = "resource:write"
	ResourceRequest   = "resource:request"
	ResourceApprove   = "resource:approve"
	CostRead          = "cost:read"
	CostWrite         = "cost:write"
	BackupRead        = "backup:read"
	BackupWrite       = "backup:write"
	BackupRestore     = "backup:restore"
	MigrationRead     = "migration:read"
	MigrationWrite    = "migration:write"
	MigrationApprove  = "migration:approve"
	OpsRead           = "ops:read"
	OpsRespond        = "ops:respond"
	OpsConfigure      = "ops:configure"
	ComplianceRead    = "compliance:read"
	ComplianceManage  = "compliance:manage"
	SupplyChainRead   = "supplychain:read"
	SupplyChainWrite  = "supplychain:write"
	SupplyChainManage = "supplychain:manage"
	DeliveryRead      = "delivery:read"
	DeliveryWrite     = "delivery:write"
	DeliveryApprove   = "delivery:approve"
	DeliveryDeploy    = "delivery:deploy"
	QualityRead       = "quality:read"
	QualityWrite      = "quality:write"
	QualityManage     = "quality:manage"
	RemoteRead        = "remote:read"
	RemoteRequest     = "remote:request"
	RemoteApprove     = "remote:approve"
	RemoteManage      = "remote:manage"
	MemoryRead        = "memory:read"
	MemoryWrite       = "memory:write"
	MemoryManage      = "memory:manage"
	DevPortalRead     = "devportal:read"
	DevPortalWrite    = "devportal:write"
	DataRead          = "data:read"
	DataQuery         = "data:query"
	DataWrite         = "data:write"
	DataApprove       = "data:approve"
	DataUnmask        = "data:unmask"
	DataManage        = "data:manage"
	WorkRead          = "work:read"
	WorkWrite         = "work:write"
	WorkManage        = "work:manage"
	ExtRead           = "ext:read"
	ExtInstall        = "ext:install"
	ExtInvoke         = "ext:invoke"
	ExtPublish        = "ext:publish"
	AIRead            = "ai:read"
	AIUse             = "ai:use"
	AITool            = "ai:tool"
	AIManage          = "ai:manage"
	AIAgents          = "ai:agents"
	AIApprove         = "ai:approve"
	BrokerRead        = "brokerage:read"
	BrokerWrite       = "brokerage:write"
	BrokerRequest     = "brokerage:request"
	BrokerApprove     = "brokerage:approve"
	TransferRead      = "transfer:read"
	TransferWrite     = "transfer:write"
	TransferManage    = "transfer:manage"
)

// AllPermissions lists every permission.
var AllPermissions = []string{OrgRead, OrgAdmin, MembersManage, ProjectRead, ProjectWrite, TokenManage,
	ConnectionRead, ConnectionWrite, DiscoveryRun, InventoryRead, InventoryWrite, ChangeRead, ChangeCreate,
	ChangeApprove, ChangeCancel, WorkflowRead, WorkflowOperate, AuditRead, EvidenceRead, PolicySimulate,
	BlueprintRead, BlueprintWrite, BlueprintPublish, EnvironmentRead, EnvironmentWrite,
	ResourceRead, ResourceWrite, ResourceRequest, ResourceApprove, CostRead, CostWrite, BackupRead, BackupWrite, BackupRestore, MigrationRead, MigrationWrite, MigrationApprove, OpsRead, OpsRespond, OpsConfigure, ComplianceRead, ComplianceManage, SupplyChainRead, SupplyChainWrite, SupplyChainManage, DeliveryRead, DeliveryWrite, DeliveryApprove, DeliveryDeploy, QualityRead, QualityWrite, QualityManage, RemoteRead, RemoteRequest, RemoteApprove, RemoteManage, MemoryRead, MemoryWrite, MemoryManage, DevPortalRead, DevPortalWrite, DataRead, DataQuery, DataWrite, DataApprove, DataUnmask, DataManage, WorkRead, WorkWrite, WorkManage, ExtRead, ExtInstall, ExtInvoke, ExtPublish, AIRead, AIUse, AITool, AIManage, AIAgents, AIApprove, BrokerRead, BrokerWrite, BrokerRequest, BrokerApprove, TransferRead, TransferWrite, TransferManage, PolicyManage}

var readOnly = []string{OrgRead, ProjectRead, ConnectionRead, InventoryRead, ChangeRead, WorkflowRead, PolicySimulate, BlueprintRead, EnvironmentRead, ResourceRead, CostRead, BackupRead, MigrationRead, OpsRead, SupplyChainRead, DeliveryRead, QualityRead, RemoteRead, MemoryRead, DevPortalRead, DataRead, WorkRead, ExtRead, AIRead, AIUse, AITool, BrokerRead, TransferRead}

// Roles maps organization roles to permissions.
var Roles = map[string][]string{
	"owner":     AllPermissions,
	"admin":     AllPermissions,
	"operator":  append(slices.Clone(readOnly), WorkflowOperate, TokenManage, ConnectionWrite, DiscoveryRun, InventoryWrite, ChangeCreate, ChangeCancel, EvidenceRead, ProjectWrite, BlueprintWrite, EnvironmentWrite, ResourceWrite, ResourceRequest, CostWrite, BackupWrite, MigrationWrite, OpsRespond, OpsConfigure, ComplianceRead, SupplyChainWrite, DeliveryWrite, DeliveryDeploy, QualityWrite, RemoteRequest, RemoteManage, MemoryWrite, MemoryManage, DevPortalWrite, DataQuery, DataWrite, DataManage, WorkWrite, WorkManage, ExtInstall, ExtInvoke, ExtPublish, AIManage, AIAgents, AIApprove, BrokerWrite, BrokerRequest, TransferWrite),
	"developer": append(slices.Clone(readOnly), TokenManage, DiscoveryRun, ChangeCreate, ChangeCancel, EvidenceRead, BlueprintWrite, EnvironmentWrite, ResourceRequest, OpsRespond, SupplyChainWrite, DeliveryWrite, QualityWrite, RemoteRequest, MemoryWrite, DevPortalWrite, DataQuery, DataWrite, WorkWrite, ExtInvoke, ExtPublish, AIAgents, BrokerRequest, TransferWrite),
	"approver":  append(slices.Clone(readOnly), TokenManage, ChangeApprove, EvidenceRead, ResourceApprove, MigrationApprove, OpsRespond, ComplianceRead, DeliveryApprove, QualityManage, RemoteApprove, MemoryWrite, DataQuery, DataApprove, WorkWrite, AIApprove, BrokerApprove),
	"viewer":    append(slices.Clone(readOnly), TokenManage),
	"auditor":   append(slices.Clone(readOnly), TokenManage, AuditRead, EvidenceRead),
}

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool { _, ok := Roles[r]; return ok }

// RoleNames returns role names sorted.
func RoleNames() []string {
	var n []string
	for r := range Roles {
		n = append(n, r)
	}
	sort.Strings(n)
	return n
}

// Subject is who is asking.
type Subject struct {
	Role   string
	Scopes []string // nil for sessions; API tokens restrict permissions to their scopes
	// Service marks a service account or an AI agent. Approvals are decisions by people: whoever
	// can create a service account could otherwise approve their own requests through it.
	Service bool
	Also    []Extra
}

// Extra is authority a person has for a while on top of their role: they stand in for someone who is
// away, or use emergency access. It is never stored in the membership and ends by itself.
type Extra struct {
	Role  string   // the role it comes from, as it is now
	Only  []string // when set, nothing but these permissions
	Never []string // not these, whatever the role grants
	Why   string
}

// Grants reports whether the extra authority includes perm.
func (x Extra) Grants(perm string) bool {
	return slices.Contains(Roles[x.Role], perm) && (x.Only == nil || slices.Contains(x.Only, perm)) && !slices.Contains(x.Never, perm)
}

// Permissions lists what a role and extra authority grant together.
func Permissions(role string, also []Extra) []string {
	if len(also) == 0 {
		return Roles[role]
	}
	out := slices.Clone(Roles[role])
	for _, x := range also {
		for _, p := range Roles[x.Role] {
			if x.Grants(p) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// Decision is an authorization outcome with a reason.
type Decision struct {
	Allowed    bool   `json:"allowed"`
	Permission string `json:"permission"`
	Reason     string `json:"reason"`
}

// Check evaluates a permission for a subject. Deny by default.
func Check(s Subject, perm string) Decision {
	perms, ok := Roles[s.Role]
	if !ok {
		return Decision{false, perm, "no membership in organization"}
	}
	why := "role " + s.Role + " grants " + perm
	if !slices.Contains(perms, perm) {
		i := -1
		if !s.Service {
			i = slices.IndexFunc(s.Also, func(x Extra) bool { return x.Grants(perm) })
		}
		if i < 0 {
			return Decision{false, perm, "role " + s.Role + " lacks " + perm}
		}
		why = s.Also[i].Why + " grants " + perm
	}
	if s.Service && strings.HasSuffix(perm, ":approve") {
		return Decision{false, perm, "service accounts and agents cannot approve; an approval is a decision by a person"}
	}
	if s.Scopes != nil && !ScopeAllows(s.Scopes, perm) {
		return Decision{false, perm, "token scopes do not include " + perm}
	}
	return Decision{true, perm, why}
}

// ScopeAllows reports whether token scopes include perm. "*" = all, "read" = all :read perms,
// "<resource>:*" = all actions on a resource.
func ScopeAllows(scopes []string, perm string) bool {
	res, _, _ := strings.Cut(perm, ":")
	for _, s := range scopes {
		switch {
		case s == "*", s == perm, s == res+":*":
			return true
		case s == "read" && strings.HasSuffix(perm, ":read"):
			return true
		}
	}
	return false
}

// ValidScopes checks requested token scopes.
func ValidScopes(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, s := range scopes {
		if s == "*" || s == "read" || slices.Contains(AllPermissions, s) {
			continue
		}
		res, act, ok := strings.Cut(s, ":")
		if !ok || act != "*" {
			return false
		}
		found := false
		for _, p := range AllPermissions {
			if strings.HasPrefix(p, res+":") {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ScopesCover reports whether every requested scope is within the parent scopes, so a
// delegated token can never be broader than the token it was minted from.
func ScopesCover(parent, requested []string) bool {
	has := func(s string) bool { return slices.Contains(parent, s) || slices.Contains(parent, "*") }
	for _, r := range requested {
		switch {
		case r == "*" || r == "read":
			if !has(r) {
				return false
			}
		case strings.HasSuffix(r, ":*"):
			if !has(r) {
				return false
			}
		default:
			if !ScopeAllows(parent, r) {
				return false
			}
		}
	}
	return true
}
