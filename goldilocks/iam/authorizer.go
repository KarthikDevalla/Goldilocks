// Package iam decides who may do what on a mesh: users and their access
// tokens, roles, and per-vault permissions, checked by the workers.
package iam

// Server-side RBAC. Runs inside the worker (thread-genesis), which is the only
// process that holds the master key and therefore the only one that can read
// or write the identity store.

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/casbin/casbin/v2/util"
)

//go:embed model.conf
var modelConf string

// Actions. The vault operations use the same names as the worker ops.
const (
	ActGet          = "get"
	ActSet          = "set"
	ActUpdate       = "update"
	ActPurge        = "purge"
	ActCreateVault  = "create-vault"
	ActDestroyVault = "destroy-vault"
	ActListVaults   = "list-vaults"
	ActManageIAM    = "manage-iam"
	ActAll          = "*"

	// AnyVault is the scope used for mesh-wide operations and global grants.
	AnyVault = "*"

	RoleAdmin  = "admin"
	RoleWriter = "writer"
	RoleReader = "reader"

	RootUser = "root"
)

var validActions = map[string]bool{
	ActGet: true, ActSet: true, ActUpdate: true, ActPurge: true,
	ActCreateVault: true, ActDestroyVault: true, ActListVaults: true,
	ActManageIAM: true, ActAll: true,
}

var (
	ErrNotInitialized  = errors.New("Identity store is not initialized for this mesh")
	ErrConflict        = errors.New("Identity store was changed concurrently, please retry")
	ErrUnauthenticated = errors.New("Authentication failed: invalid or unknown token")
	ErrForbidden       = errors.New("Permission denied")

	namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	// A vault name, a prefix pattern such as "team-*", or "*".
	scopePattern = regexp.MustCompile(`^(\*|[A-Za-z0-9_-]+\*?)$`)
)

// Store persists the identity state. The worker implements it on top of the
// IDENTITY_PALACE bucket, encrypted with that bucket's DEK.
type Store interface {
	// Load returns the plaintext state and its revision.
	Load(ctx context.Context) ([]byte, uint64, error)
	// Save writes the state only if it is still at expectedRevision
	// (0 = must not exist yet). It returns ErrConflict otherwise.
	Save(ctx context.Context, data []byte, expectedRevision uint64) (uint64, error)
}

type User struct {
	TokenHash string    `json:"token_hash"`
	CreatedAt time.Time `json:"created_at"`
}

// State is everything the identity store holds.
type State struct {
	Version   int             `json:"version"`
	Users     map[string]User `json:"users"`
	Roles     []string        `json:"roles"`     // role names; never shared with a user
	Policies  [][]string      `json:"policies"`  // p = sub, vault, act
	Groupings [][]string      `json:"groupings"` // g = user, role, vault-scope
}

func newEnforcer(st *State) (*casbin.Enforcer, error) {
	m, err := model.NewModelFromString(modelConf)
	if err != nil {
		return nil, fmt.Errorf("Invalid RBAC model: %w", err)
	}
	e, err := casbin.NewEnforcer(m)
	if err != nil {
		return nil, err
	}
	// Lets a role bound with scope "*" or "team-*" apply to matching vaults.
	e.AddNamedDomainMatchingFunc("g", "keyMatch", util.KeyMatch)
	if len(st.Policies) > 0 {
		if _, err := e.AddPolicies(st.Policies); err != nil {
			return nil, fmt.Errorf("Cannot load policies: %w", err)
		}
	}
	if len(st.Groupings) > 0 {
		if _, err := e.AddGroupingPolicies(st.Groupings); err != nil {
			return nil, fmt.Errorf("Cannot load role bindings: %w", err)
		}
	}
	return e, nil
}
func (st *State) clone() *State {
	c := &State{
		Version: st.Version,
		Users:   make(map[string]User, len(st.Users)),
		Roles:   append([]string(nil), st.Roles...),
	}
	for k, v := range st.Users {
		c.Users[k] = v
	}
	for _, p := range st.Policies {
		c.Policies = append(c.Policies, append([]string(nil), p...))
	}
	for _, g := range st.Groupings {
		c.Groupings = append(c.Groupings, append([]string(nil), g...))
	}
	return c
}

func (st *State) userForToken(token string) string {
	if ValidateTokenFormat(token) != nil {
		return ""
	}
	h := []byte(hashToken(token))
	for name, u := range st.Users {
		if subtle.ConstantTimeCompare(h, []byte(u.TokenHash)) == 1 {
			return name
		}
	}
	return ""
}

func isRole(st *State, name string) bool {
	for _, r := range st.Roles {
		if r == name {
			return true
		}
	}
	return false
}

// requireAdminLeft refuses changes that would leave nobody able to manage IAM.
func requireAdminLeft(e *casbin.Enforcer, st *State) error {
	for name := range st.Users {
		if ok, _ := e.Enforce(name, AnyVault, ActManageIAM); ok {
			return nil
		}
	}
	return errors.New("Refusing change: it would leave the mesh without any user who can manage IAM")
}

// BootstrapWithToken writes the initial identity state: the built-in roles
// plus a root user, bound to admin on every vault, with the given token.
func BootstrapWithToken(ctx context.Context, store Store, rootUser, token string) error {
	if err := ValidateTokenFormat(token); err != nil {
		return err
	}
	st := &State{
		Version: 1,
		Users:   map[string]User{rootUser: {TokenHash: hashToken(token), CreatedAt: time.Now().UTC()}},
		Roles:   []string{RoleAdmin, RoleWriter, RoleReader},
		// The built-in roles. Only used here: after bootstrap the stored
		// state is the source of truth, change roles with add-permissions.
		Policies: [][]string{
			{RoleAdmin, AnyVault, ActAll},

			{RoleWriter, AnyVault, ActGet},
			{RoleWriter, AnyVault, ActSet},
			{RoleWriter, AnyVault, ActUpdate},
			{RoleWriter, AnyVault, ActPurge},
			{RoleWriter, AnyVault, ActListVaults},

			{RoleReader, AnyVault, ActGet},
			{RoleReader, AnyVault, ActListVaults},
		},
		Groupings: [][]string{{rootUser, RoleAdmin, AnyVault}},
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if _, err := store.Save(ctx, data, 0); err != nil {
		if errors.Is(err, ErrConflict) {
			return errors.New("Identity store already initialized for this mesh")
		}
		return err
	}
	return nil
}

// Authorizer caches the decoded state and its casbin enforcer, and reloads
// them whenever the stored revision changes, so a change made through one
// worker is enforced by every worker on its next request.
type Authorizer struct {
	store Store

	mu    sync.Mutex
	rev   uint64
	state *State
	enf   *casbin.Enforcer
}

func NewAuthorizer(store Store) *Authorizer {
	return &Authorizer{store: store}
}

func (a *Authorizer) refreshLocked(ctx context.Context) error {
	data, rev, err := a.store.Load(ctx)
	if err != nil {
		return err
	}
	if a.enf != nil && rev == a.rev {
		return nil
	}
	st := &State{}
	if err := json.Unmarshal(data, st); err != nil {
		return fmt.Errorf("Corrupt identity state: %w", err)
	}
	if st.Version != 1 {
		return fmt.Errorf("Unsupported identity state version %d (update goldilocks on this node)", st.Version)
	}
	if st.Users == nil {
		st.Users = map[string]User{}
	}
	if st.Roles == nil { // saved before roles were stored explicitly
		st.Roles = []string{RoleAdmin, RoleWriter, RoleReader}
	}
	enf, err := newEnforcer(st)
	if err != nil {
		return err
	}
	a.state, a.enf, a.rev = st, enf, rev
	return nil
}

// Decision is the result of a successful Check. Rule is the policy line
// that granted access (e.g. [writer * get]), logged by the worker so you can
// always see why a request was allowed.
type Decision struct {
	User string
	Rule []string
}

// Check authenticates the token and, if action is not empty, checks that the
// user may perform it on the vault. It fails closed on any error.
func (a *Authorizer) Check(ctx context.Context, token, vault, action string) (Decision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := a.refreshLocked(ctx); err != nil {
		return Decision{}, fmt.Errorf("Cannot load access policies: %w", err)
	}
	user := a.state.userForToken(token)
	if user == "" {
		return Decision{}, ErrUnauthenticated
	}
	if action == "" {
		return Decision{User: user}, nil
	}
	ok, rule, err := a.enf.EnforceEx(user, vault, action)
	if err != nil {
		return Decision{User: user}, fmt.Errorf("Policy evaluation failed: %w", err)
	}
	if !ok {
		target := fmt.Sprintf("vault '%s'", vault)
		if vault == AnyVault {
			target = "this mesh"
		}
		return Decision{User: user}, fmt.Errorf("%w: user '%s' may not '%s' on %s", ErrForbidden, user, action, target)
	}
	return Decision{User: user, Rule: rule}, nil
}

// mutate applies fn to a fresh copy of the state and saves it with an
// optimistic revision check, retrying a few times on concurrent changes.
func (a *Authorizer) mutate(ctx context.Context, fn func(st *State, e *casbin.Enforcer) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	for attempt := 0; attempt < 3; attempt++ {
		if err := a.refreshLocked(ctx); err != nil {
			return err
		}
		st := a.state.clone()
		e, err := newEnforcer(st)
		if err != nil {
			return err
		}
		if err := fn(st, e); err != nil {
			return err
		}
		if st.Policies, err = e.GetPolicy(); err != nil {
			return err
		}
		if st.Groupings, err = e.GetGroupingPolicy(); err != nil {
			return err
		}
		if err := requireAdminLeft(e, st); err != nil {
			return err
		}
		data, err := json.Marshal(st)
		if err != nil {
			return err
		}
		newRev, err := a.store.Save(ctx, data, a.rev)
		if errors.Is(err, ErrConflict) {
			continue // someone else changed it; reload and re-apply
		}
		if err != nil {
			return err
		}
		a.state, a.enf, a.rev = st, e, newRev
		return nil
	}
	return ErrConflict
}

// AddUser creates a new user with a first role for a vault scope
// ("*" = every vault) and returns their token. It fails if the user exists;
// use AddRole to give an existing user another role.
func (a *Authorizer) AddUser(ctx context.Context, name, role, scope string) (string, error) {
	if !namePattern.MatchString(name) {
		return "", fmt.Errorf("Invalid user name '%s'", name)
	}
	scope, err := normalizeScope(scope)
	if err != nil {
		return "", err
	}
	var token string
	err = a.mutate(ctx, func(st *State, e *casbin.Enforcer) error {
		token = ""
		if _, exists := st.Users[name]; exists {
			return fmt.Errorf("User '%s' already exists; use add-role to give them another role", name)
		}
		if isRole(st, name) {
			return fmt.Errorf("'%s' is a role name and cannot be used as a user name", name)
		}
		if !isRole(st, role) {
			return unknownRole(role)
		}
		t, err := NewToken()
		if err != nil {
			return err
		}
		st.Users[name] = User{TokenHash: hashToken(t), CreatedAt: time.Now().UTC()}
		if _, err := e.AddGroupingPolicy(name, role, scope); err != nil {
			return err
		}
		token = t
		return nil
	})
	return token, err
}

// AddRole gives an existing user another role for a vault scope.
// The user's token and other roles are untouched.
func (a *Authorizer) AddRole(ctx context.Context, name, role, scope string) error {
	scope, err := normalizeScope(scope)
	if err != nil {
		return err
	}
	return a.mutate(ctx, func(st *State, e *casbin.Enforcer) error {
		if _, exists := st.Users[name]; !exists {
			return fmt.Errorf("User '%s' does not exist; create them with add-user", name)
		}
		if !isRole(st, role) {
			return unknownRole(role)
		}
		// Ask first: Casbin's Add* also returns true when the rule already exists.
		if has, err := e.HasGroupingPolicy(name, role, scope); err != nil {
			return err
		} else if has {
			return fmt.Errorf("User '%s' already has role '%s' on '%s'", name, role, scope)
		}
		_, err := e.AddGroupingPolicy(name, role, scope)
		return err
	})
}

func normalizeScope(scope string) (string, error) {
	if scope == "" {
		return AnyVault, nil
	}
	if !scopePattern.MatchString(scope) {
		return "", fmt.Errorf("Invalid vault scope '%s'", scope)
	}
	return scope, nil
}

func unknownRole(role string) error {
	return fmt.Errorf("Unknown role '%s' (built-in roles: %s, %s, %s)", role, RoleAdmin, RoleWriter, RoleReader)
}

// RevokeUser deletes the user, their token, role bindings and direct grants.
func (a *Authorizer) RevokeUser(ctx context.Context, name string) error {
	return a.mutate(ctx, func(st *State, e *casbin.Enforcer) error {
		if _, ok := st.Users[name]; !ok {
			return fmt.Errorf("User '%s' does not exist", name)
		}
		delete(st.Users, name)
		if _, err := e.RemoveFilteredGroupingPolicy(0, name); err != nil {
			return err
		}
		if _, err := e.RemoveFilteredPolicy(0, name); err != nil {
			return err
		}
		return nil
	})
}

// RemoveRole removes one role binding from a user, e.g. "bob is reader on *".
// The scope must match the binding exactly: removing "reader on prod" does
// not touch "reader on *". The user, their token and their direct
// permissions are kept.
func (a *Authorizer) RemoveRole(ctx context.Context, name, role, scope string) error {
	scope, err := normalizeScope(scope)
	if err != nil {
		return err
	}
	return a.mutate(ctx, func(st *State, e *casbin.Enforcer) error {
		if _, ok := st.Users[name]; !ok {
			return fmt.Errorf("User '%s' does not exist", name)
		}
		removed, err := e.RemoveGroupingPolicy(name, role, scope)
		if err != nil {
			return err
		}
		if !removed {
			return fmt.Errorf("User '%s' does not have role '%s' on '%s' (current roles: %s)",
				name, role, scope, describeBindings(e, name))
		}
		return nil
	})
}

func describeBindings(e *casbin.Enforcer, name string) string {
	rows, _ := e.GetFilteredGroupingPolicy(0, name)
	if len(rows) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(rows))
	for _, g := range rows {
		parts = append(parts, fmt.Sprintf("%s on '%s'", g[1], g[2]))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// ChangePermissions adds (grant=true) or removes (grant=false) "vault:action"
// rules on a user or an existing role. It returns how many rules changed.
func (a *Authorizer) ChangePermissions(ctx context.Context, subject string, perms []string, grant bool) (int, error) {
	rules, err := parsePermissions(perms)
	if err != nil {
		return 0, err
	}
	var changed int
	err = a.mutate(ctx, func(st *State, e *casbin.Enforcer) error {
		changed = 0
		if _, user := st.Users[subject]; grant && !user && !isRole(st, subject) {
			return fmt.Errorf("'%s' is neither a user nor a role", subject)
		}
		for _, r := range rules {
			// Ask first: Casbin's AddPolicy also returns true when the rule already exists.
			has, err := e.HasPolicy(subject, r[0], r[1])
			if err != nil {
				return err
			}
			switch {
			case grant && !has:
				_, err = e.AddPolicy(subject, r[0], r[1])
			case !grant && has:
				_, err = e.RemovePolicy(subject, r[0], r[1])
			default:
				continue // already in the wanted state
			}
			if err != nil {
				return err
			}
			changed++
		}
		if !grant && changed == 0 {
			return fmt.Errorf("None of the given permissions were granted to '%s'", subject)
		}
		return nil
	})
	return changed, err
}

// Describe lists a user's role bindings and direct permissions (whoami).
func (a *Authorizer) Describe(ctx context.Context, user string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.refreshLocked(ctx); err != nil {
		return "", err
	}
	perms, _ := a.enf.GetFilteredPolicy(0, user)
	direct := make([]string, 0, len(perms))
	for _, p := range perms {
		direct = append(direct, p[1]+":"+p[2])
	}
	if len(direct) == 0 {
		direct = append(direct, "none")
	}
	return fmt.Sprintf("User: %s\nRoles: %s\nDirect permissions: %s\n",
		user, describeBindings(a.enf, user), strings.Join(direct, ", ")), nil
}

// ListRoles describes every role and the permissions it grants.
func (a *Authorizer) ListRoles(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.refreshLocked(ctx); err != nil {
		return "", err
	}
	roles := append([]string(nil), a.state.Roles...)
	sort.Strings(roles)

	var b strings.Builder
	b.WriteString("Each permission is vault:action; '*' means every vault or every action.\n\n")
	for _, role := range roles {
		b.WriteString(role + "\n")
		rules, _ := a.enf.GetFilteredPolicy(0, role)
		if len(rules) == 0 {
			b.WriteString("  (no permissions)\n")
			continue
		}
		perms := make([]string, 0, len(rules))
		for _, p := range rules {
			perms = append(perms, p[1]+":"+p[2])
		}
		sort.Strings(perms)
		for _, p := range perms {
			fmt.Fprintf(&b, "  %s\n", p)
		}
	}
	return b.String(), nil
}

// parsePermissions turns "vault:action" strings, e.g. "payments:get" or
// "team-*:set", into [vault, action] pairs, rejecting anything malformed.
func parsePermissions(perms []string) ([][]string, error) {
	rules := make([][]string, 0, len(perms))
	for _, p := range perms {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		i := strings.LastIndex(p, ":")
		if i <= 0 || i == len(p)-1 {
			return nil, fmt.Errorf("Invalid permission '%s', expected <vault>:<action> (e.g. payments:get, *:list-vaults)", p)
		}
		vault, act := p[:i], p[i+1:]
		if !scopePattern.MatchString(vault) {
			return nil, fmt.Errorf("Invalid vault pattern '%s' in permission '%s'", vault, p)
		}
		if !validActions[act] {
			return nil, fmt.Errorf("Unknown action '%s' in permission '%s'", act, p)
		}
		rules = append(rules, []string{vault, act})
	}
	if len(rules) == 0 {
		return nil, errors.New("No permissions given")
	}
	return rules, nil
}
