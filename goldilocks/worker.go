package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"goldilocks/iam"
	"goldilocks/tpm"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const (
	protocolVersion = "1"
	workerLocalNATS = "tls://127.0.0.1:4222" // the worker talks to its own node's NATS
	workerQueue     = "goldilocks-workers"   // each request goes to exactly one worker
	workerTimeout   = 10 * time.Second
	clientTimeout   = 15 * time.Second

	opSet               = iam.ActSet
	opGet               = iam.ActGet
	opUpdate            = iam.ActUpdate
	opPurge             = iam.ActPurge
	opCreateVault       = iam.ActCreateVault
	opDestroyVault      = iam.ActDestroyVault
	opListVaults        = iam.ActListVaults
	opAddUser           = "add-user"
	opRevokeUser        = "revoke-user"
	opAddRole           = "add-role"
	opRemoveRole        = "remove-role"
	opAddPermissions    = "add-permissions"
	opRevokePermissions = "revoke-permissions"
	opWhoAmI            = "whoami"
	opBootstrap         = "bootstrap"
	opListRoles         = "list-roles"
)

type masterKeys struct {
	byVersion map[uint32][]byte
	current   uint32
}

func workerSubject(mesh, op string) string {
	return "goldilocks." + mesh + ".worker." + op
}

type workerRequest struct {
	Token       string     `json:"token"`
	Vault       string     `json:"vault"`
	Key         string     `json:"key"`
	Value       []byte     `json:"value,omitempty"`
	Force       bool       `json:"force,omitempty"`
	Config      *vaultSpec `json:"config,omitempty"`
	Subject     string     `json:"subject,omitempty"`
	Role        string     `json:"role,omitempty"`
	Scope       string     `json:"scope,omitempty"`
	Permissions []string   `json:"permissions,omitempty"`
	ReplyKey    []byte     `json:"reply_key"`
	NodeCount   int        `json:"node_count,omitempty"`
	RootToken   string     `json:"root_token,omitempty"`
	Proof       []byte     `json:"proof,omitempty"`
}

type workerResponse struct {
	Message string   `json:"message,omitempty"`
	Value   []byte   `json:"value,omitempty"`
	Vaults  []string `json:"vaults,omitempty"`
	Token   string   `json:"token,omitempty"`
	Error   string   `json:"error,omitempty"`
}

type vaultSpec struct {
	Replicas     int   `json:"replicas"`
	MaxBytes     int64 `json:"max_bytes"`
	MaxValueSize int32 `json:"max_value_size"`
	History      uint8 `json:"history"`
	Compression  bool  `json:"compression"`
}

type operation struct {
	action   string // "" = any authenticated user
	meshWide bool   // checked against every vault ("*") instead of req.Vault
	noToken  bool
	run      func(ctx context.Context, caller string, r workerRequest) (workerResponse, error)
}

func (s vaultSpec) keyValueConfig(bucket string) jetstream.KeyValueConfig {
	return jetstream.KeyValueConfig{
		Bucket:       bucket,
		Replicas:     s.Replicas,
		Storage:      jetstream.FileStorage,
		History:      s.History,
		MaxBytes:     s.MaxBytes,
		MaxValueSize: s.MaxValueSize,
		Compression:  s.Compression,
	}
}

func (m *masterKeys) fetch(version uint32) ([]byte, error) {
	key, ok := m.byVersion[version]
	if !ok {
		return nil, fmt.Errorf("This node does not have master key version %d", version)
	}
	return key, nil
}

func (m *masterKeys) wipe() {
	for v, key := range m.byVersion {
		clear(key)
		delete(m.byVersion, v)
	}
}

func openTPM() (*tpm.Store, error) {
	cfg := tpm.Config{Backend: tpm.BackendLinux}
	return tpm.Open(cfg)
}

func loadMasterKeys() (*masterKeys, error) {
	store, err := openTPM()
	if err != nil {
		return nil, fmt.Errorf("Cannot open TPM: %w", err)
	}
	defer store.Close()

	currentKey, current, err := store.GetCurrentMasterKey()
	if err != nil {
		return nil, fmt.Errorf("Cannot load the master key (was it imported on this node?): %w", err)
	}
	keys := &masterKeys{byVersion: map[uint32][]byte{current: currentKey}, current: current}

	for v := uint32(1); v < current; v++ {
		key, err := store.GetMasterKey(v)
		if errors.Is(err, fs.ErrNotExist) {
			continue // this node never had that old version
		}
		if err != nil {
			keys.wipe()
			return nil, err
		}
		keys.byVersion[v] = key
	}
	return keys, nil
}

func runAgent(mesh string) error {
	if err := hardenProcess(); err != nil {
		return fmt.Errorf("Refusing to start without memory protection: %w", err)
	}

	keys, err := loadMasterKeys()
	if err != nil {
		return err
	}
	defer keys.wipe()

	caPEM, err := os.ReadFile(natsCAFile)
	if err != nil {
		return fmt.Errorf("Cannot read the mesh CA certificate: %w", err)
	}
	tlsConfig, err := tlsConfigForCA(caPEM)
	if err != nil {
		return err
	}
	workerPass, err := readWorkerPassword(natsConfDir)
	if err != nil {
		return err
	}

	nc, err := nats.Connect(workerLocalNATS,
		nats.Name("goldilocks-worker"),
		nats.Secure(tlsConfig),
		nats.UserInfo(natsWorkerUser, workerPass),
		nats.RetryOnFailedConnect(true), // nats-server may still be starting
		nats.MaxReconnects(-1),
		nats.ReconnectWait(2*time.Second),
	)
	if err != nil {
		return fmt.Errorf("Cannot connect to local NATS: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return err
	}
	if err := serveAgent(nc, js, mesh, keys); err != nil {
		nc.Close()
		return err
	}
	log.Printf("goldilocks worker serving mesh '%s' (master key v%d, %d version(s) loaded)", mesh, keys.current, len(keys.byVersion))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Printf("goldilocks worker stopping")
	return nc.Drain()
}

func handleWorkerRequest(authz *iam.Authorizer, op string, spec operation, raw []byte) workerResponse {
	var req workerRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return workerResponse{Error: "Bad request: " + err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), workerTimeout)
	defer cancel()

	scope := iam.AnyVault
	if !spec.meshWide {
		// Validate before authorizing, so a name like "*" can never be
		// used to match a wildcard rule.
		if err := validateVault(req.Vault); err != nil {
			return workerResponse{Error: err.Error()}
		}
		scope = req.Vault
	}

	var decision iam.Decision
	if !spec.noToken {
		var err error
		decision, err = authz.Check(ctx, req.Token, scope, spec.action)
		if err != nil {
			log.Printf("audit: DENY op=%s vault=%s user=%q: %v", op, scope, decision.User, err)
			return workerResponse{Error: err.Error()}
		}
	}

	resp, err := spec.run(ctx, decision.User, req)
	if err != nil {
		log.Printf("audit: FAIL op=%s vault=%s key=%s user=%q rule=%v: %v", op, scope, req.Key, decision.User, decision.Rule, err)
		return workerResponse{Error: err.Error()}
	}
	log.Printf("audit: ALLOW op=%s vault=%s key=%s subject=%s user=%q rule=%v", op, scope, req.Key, req.Subject, decision.User, decision.Rule)
	return resp
}

func scopeOrAll(scope string) string {
	if scope == "" {
		return iam.AnyVault
	}
	return scope
}

func serveAgent(nc *nats.Conn, js jetstream.JetStream, mesh string, keys *masterKeys) error {
	authz := iam.NewAuthorizer(newIdentityStore(js, mesh, keys))

	ops := map[string]operation{
		opSet: {action: iam.ActSet, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			msg, err := handleAddSecret(js, ctx, mesh, r.Vault, r.Key, r.Value, keys)
			return workerResponse{Message: msg}, err
		}},
		opUpdate: {action: iam.ActUpdate, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			msg, err := handleUpdateSecret(js, ctx, mesh, r.Vault, r.Key, r.Value, keys)
			return workerResponse{Message: msg}, err
		}},
		opGet: {action: iam.ActGet, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			val, err := handleGetSecret(js, ctx, mesh, r.Vault, r.Key, keys)
			return workerResponse{Value: []byte(val)}, err
		}},
		opPurge: {action: iam.ActPurge, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			msg, err := handlePurgeSecret(js, ctx, mesh, r.Vault, r.Key, r.Force)
			return workerResponse{Message: msg}, err
		}},
		opCreateVault: {action: iam.ActCreateVault, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			if r.Config == nil {
				return workerResponse{}, errors.New("Missing vault configuration")
			}
			if err := r.Config.validate(); err != nil {
				return workerResponse{}, err
			}
			msg, err := handleCreateVault(js, ctx, r.Config.keyValueConfig(vaultBucketName(mesh, r.Vault)))
			return workerResponse{Message: msg}, err
		}},
		opDestroyVault: {action: iam.ActDestroyVault, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			msg, err := handleDestroyVault(js, ctx, mesh, r.Vault)
			return workerResponse{Message: msg}, err
		}},
		opListVaults: {action: iam.ActListVaults, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			vaults, err := listAllVaults(js, ctx, mesh)
			return workerResponse{Vaults: vaults}, err
		}},

		opAddUser: {action: iam.ActManageIAM, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			token, err := authz.AddUser(ctx, r.Subject, r.Role, r.Scope)
			if err != nil {
				return workerResponse{}, err
			}
			msg := fmt.Sprintf("User '%s' created with role '%s' on '%s'", r.Subject, r.Role, scopeOrAll(r.Scope))
			return workerResponse{Message: msg, Token: token}, nil
		}},
		opRevokeUser: {action: iam.ActManageIAM, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			if err := authz.RevokeUser(ctx, r.Subject); err != nil {
				return workerResponse{}, err
			}
			return workerResponse{Message: fmt.Sprintf("User '%s' revoked; their token no longer works", r.Subject)}, nil
		}},
		opAddRole: {action: iam.ActManageIAM, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			if err := authz.AddRole(ctx, r.Subject, r.Role, r.Scope); err != nil {
				return workerResponse{}, err
			}
			return workerResponse{Message: fmt.Sprintf("Role '%s' on '%s' added to user '%s'", r.Role, scopeOrAll(r.Scope), r.Subject)}, nil
		}},
		opRemoveRole: {action: iam.ActManageIAM, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			if err := authz.RemoveRole(ctx, r.Subject, r.Role, r.Scope); err != nil {
				return workerResponse{}, err
			}
			return workerResponse{Message: fmt.Sprintf("Role '%s' on '%s' removed from user '%s'", r.Role, scopeOrAll(r.Scope), r.Subject)}, nil
		}},
		opAddPermissions: {action: iam.ActManageIAM, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			n, err := authz.ChangePermissions(ctx, r.Subject, r.Permissions, true)
			if err != nil {
				return workerResponse{}, err
			}
			return workerResponse{Message: fmt.Sprintf("%d permission(s) granted to '%s'", n, r.Subject)}, nil
		}},
		opRevokePermissions: {action: iam.ActManageIAM, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			n, err := authz.ChangePermissions(ctx, r.Subject, r.Permissions, false)
			if err != nil {
				return workerResponse{}, err
			}
			return workerResponse{Message: fmt.Sprintf("%d permission(s) revoked from '%s'", n, r.Subject)}, nil
		}},
		opWhoAmI: {action: "", meshWide: true, run: func(ctx context.Context, caller string, r workerRequest) (workerResponse, error) {
			desc, err := authz.Describe(ctx, caller)
			return workerResponse{Message: desc}, err
		}},
		opBootstrap: {noToken: true, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			key, err := keys.fetch(keys.current)
			if err != nil {
				return workerResponse{}, err
			}
			if !validBootstrapProof(key, mesh, r.NodeCount, r.RootToken, r.Proof) {
				return workerResponse{}, errors.New(errBadBootstrapProof)
			}
			if err := bootstrapIdentity(js, ctx, mesh, r.NodeCount, keys, r.RootToken); err != nil {
				return workerResponse{}, err
			}
			return workerResponse{Message: "Access control initialized"}, nil
		}},

		opListRoles: {action: iam.ActListVaults, meshWide: true, run: func(ctx context.Context, _ string, r workerRequest) (workerResponse, error) {
			desc, err := authz.ListRoles(ctx)
			return workerResponse{Message: desc}, err
		}},
	}

	for op, spec := range ops {
		op, spec := op, spec // each subscription needs its own copy (pre-Go 1.22 loop semantics)
		_, err := nc.QueueSubscribe(workerSubject(mesh, op), workerQueue, func(m *nats.Msg) {
			var rk struct {
				ReplyKey []byte `json:"reply_key"`
			}
			if json.Unmarshal(m.Data, &rk) != nil || len(rk.ReplyKey) != replyKeySize {
				_ = m.Respond(unsealedError("Request has no valid reply key; update goldilocks on this machine"))
				return
			}
			resp := handleWorkerRequest(authz, op, spec, m.Data)
			_ = m.Respond(sealWorkerReply(m.Data, resp))

		})
		if err != nil {
			return fmt.Errorf("Cannot subscribe to '%s': %w", op, err)
		}
	}
	return nil
}

func callAgent(nc *nats.Conn, ctx context.Context, mesh, op string, req workerRequest) (workerResponse, error) {
	token, err := iam.LoadToken(mesh)
	if err != nil {
		return workerResponse{}, err
	}
	req.Token = token
	return requestWorker(nc, ctx, mesh, workerSubject(mesh, op), req)
}

func requestWorker(nc *nats.Conn, ctx context.Context, mesh, subject string, req workerRequest) (workerResponse, error) {
	pub, priv, err := newReplyKeys()
	if err != nil {
		return workerResponse{}, err
	}
	defer clear(priv[:])
	req.ReplyKey = pub[:]
	data, err := json.Marshal(req)
	if err != nil {
		return workerResponse{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, clientTimeout)
	defer cancel()

	msg, err := nc.RequestWithContext(ctx, subject, data)
	if errors.Is(err, nats.ErrNoResponders) {
		return workerResponse{}, fmt.Errorf("No goldilocks worker is running on mesh '%s'", mesh)
	}
	if err != nil {
		return workerResponse{}, fmt.Errorf("worker request failed: %w", err)
	}

	resp, err := openWorkerReply(msg.Data, pub, priv)
	if err != nil {
		return workerResponse{}, err
	}
	if resp.Error != "" {
		return workerResponse{}, errors.New(resp.Error)
	}
	return resp, nil
}

func workerSet(nc *nats.Conn, ctx context.Context, mesh, vault, key string, value []byte) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opSet, workerRequest{Vault: vault, Key: key, Value: value})
	return resp.Message, err
}

func workerUpdate(nc *nats.Conn, ctx context.Context, mesh, vault, key string, value []byte) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opUpdate, workerRequest{Vault: vault, Key: key, Value: value})
	return resp.Message, err
}

func workerGet(nc *nats.Conn, ctx context.Context, mesh, vault, key string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opGet, workerRequest{Vault: vault, Key: key})
	return string(resp.Value), err
}

func workerPurge(nc *nats.Conn, ctx context.Context, mesh, vault, key string, force bool) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opPurge, workerRequest{Vault: vault, Key: key, Force: force})
	return resp.Message, err
}

func workerCreateVault(nc *nats.Conn, ctx context.Context, mesh, vault string, spec vaultSpec) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opCreateVault, workerRequest{Vault: vault, Config: &spec})
	return resp.Message, err
}

func workerDestroyVault(nc *nats.Conn, ctx context.Context, mesh, vault string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opDestroyVault, workerRequest{Vault: vault})
	return resp.Message, err
}

func workerListVaults(nc *nats.Conn, ctx context.Context, mesh string) ([]string, error) {
	resp, err := callAgent(nc, ctx, mesh, opListVaults, workerRequest{})
	return resp.Vaults, err
}

// workerAddUser returns the new user's token.
func workerAddUser(nc *nats.Conn, ctx context.Context, mesh, user, role, scope string) (string, string, error) {
	resp, err := callAgent(nc, ctx, mesh, opAddUser, workerRequest{Subject: user, Role: role, Scope: scope})
	return resp.Message, resp.Token, err
}

func workerRevokeUser(nc *nats.Conn, ctx context.Context, mesh, user string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opRevokeUser, workerRequest{Subject: user})
	return resp.Message, err
}

func workerAddPermissions(nc *nats.Conn, ctx context.Context, mesh, subject string, perms []string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opAddPermissions, workerRequest{Subject: subject, Permissions: perms})
	return resp.Message, err
}

func workerRevokePermissions(nc *nats.Conn, ctx context.Context, mesh, subject string, perms []string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opRevokePermissions, workerRequest{Subject: subject, Permissions: perms})
	return resp.Message, err
}

func workerWhoAmI(nc *nats.Conn, ctx context.Context, mesh string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opWhoAmI, workerRequest{})
	return resp.Message, err
}

func workerRemoveRole(nc *nats.Conn, ctx context.Context, mesh, user, role, scope string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opRemoveRole, workerRequest{Subject: user, Role: role, Scope: scope})
	return resp.Message, err
}

func workerAddRole(nc *nats.Conn, ctx context.Context, mesh, user, role, scope string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opAddRole, workerRequest{Subject: user, Role: role, Scope: scope})
	return resp.Message, err
}

func workerListRoles(nc *nats.Conn, ctx context.Context, mesh string) (string, error) {
	resp, err := callAgent(nc, ctx, mesh, opListRoles, workerRequest{})
	return resp.Message, err
}
