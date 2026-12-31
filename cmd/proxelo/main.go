// Command proxelo runs the Proxelo control plane.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/null-variable/proxelo/internal/acme"
	"github.com/null-variable/proxelo/internal/admin"
	"github.com/null-variable/proxelo/internal/api"
	"github.com/null-variable/proxelo/internal/auth"
	"github.com/null-variable/proxelo/internal/backup"
	"github.com/null-variable/proxelo/internal/breakglass"
	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/deploy"
	"github.com/null-variable/proxelo/internal/discovery"
	"github.com/null-variable/proxelo/internal/distrib"
	"github.com/null-variable/proxelo/internal/kube"
	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/simulate"
	"github.com/null-variable/proxelo/internal/store"
	"github.com/null-variable/proxelo/internal/ui"
)

var version = "dev"

const usage = `usage: proxelo <command>

commands:
  control [-data dir] [-listen addr] [-socket path] [-proxy path]
                                       run the control plane API and snapshot distribution
  up [-data dir] [-listen addr] [-socket path] [-proxy path] [-- proxy options]
                                       run the control plane and proxelo-proxy together
  admin [-socket path] reset-password --user <name>
  admin [-socket path] rollback --to <revision|last-confirmed>
  admin [-socket path] bind <addr>     break-glass recovery over the local socket
  backup [-data dir] <file|->         write the database and node certificate to a tar.gz
  restore [-data dir] <file|->        replace them from a backup; the control plane must be stopped
  compile <config.json> <out.bin>      compile resources into a snapshot
  version                              print the version`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	var err error
	switch {
	case args[0] == "version" && len(args) == 1:
		fmt.Println("proxelo", version)
		return 0
	case args[0] == "compile" && len(args) == 3:
		err = compileFile(args[1], args[2])
	case args[0] == "control":
		err = control(args[1:])
	case args[0] == "up":
		err = up(args[1:])
	case args[0] == "admin":
		err = adminCmd(args[1:])
	case args[0] == "backup":
		err = backupCmd(args[1:])
	case args[0] == "restore":
		err = restoreCmd(args[1:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func control(args []string) error {
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("PROXELO_DATA", "/var/lib/proxelo"), "data directory (env PROXELO_DATA)")
	listen := fs.String("listen", envOr("PROXELO_ADMIN_LISTEN", "127.0.0.1:9443"), "admin API address (env PROXELO_ADMIN_LISTEN)")
	socket := fs.String("socket", envOr("PROXELO_CONTROL_SOCKET", "/run/proxelo/control.sock"), "Unix socket proxies connect to (env PROXELO_CONTROL_SOCKET)")
	nodeListen := fs.String("node-listen", envOr("PROXELO_NODE_LISTEN", ""), "TLS address proxies on other hosts connect to with a node token, such as 0.0.0.0:9444; empty: off (env PROXELO_NODE_LISTEN)")
	proxyBin := fs.String("proxy", envOr("PROXELO_PROXY", ""), "proxelo-proxy binary for dry-loads and simulation (env PROXELO_PROXY; default: next to this binary, then $PATH)")
	acmeDir := fs.String("acme-directory", envOr("PROXELO_ACME_DIRECTORY", acme.LetsEncrypt), "ACME directory URL (env PROXELO_ACME_DIRECTORY)")
	acmeEmail := fs.String("acme-email", envOr("PROXELO_ACME_EMAIL", ""), "ACME account contact email (env PROXELO_ACME_EMAIL)")
	breakGlass := fs.String("break-glass", envOr("PROXELO_BREAK_GLASS_SOCKET", ""), "break-glass Unix socket (env PROXELO_BREAK_GLASS_SOCKET; default <data>/run/admin.sock)")
	allow := fs.String("admin-allow", envOr("PROXELO_ADMIN_ALLOW", ""), "comma-separated client networks the admin API accepts besides loopback; required for a non-loopback -listen (env PROXELO_ADMIN_ALLOW)")
	secureCookies := fs.Bool("secure-cookies", envOr("PROXELO_SECURE_COOKIES", "") == "1", "mark session cookies Secure on plain HTTP, behind a TLS front (env PROXELO_SECURE_COOKIES=1)")
	kubeOn := fs.Bool("kubernetes", envOr("PROXELO_KUBERNETES", "") == "1", "serve Ingresses and Gateway API routes of Proxelo's classes from the cluster this runs in (env PROXELO_KUBERNETES=1)")
	kubeNodeSecret := fs.String("kubernetes-node-secret", envOr("PROXELO_KUBERNETES_NODE_SECRET", ""), "namespace/name of a Secret the controller keeps with a node token and the node port fingerprint, for proxy pods that join over the node port; needs -node-listen (env PROXELO_KUBERNETES_NODE_SECRET)")
	kubeNodePool := fs.String("kubernetes-node-pool", envOr("PROXELO_KUBERNETES_NODE_POOL", "proxies"), "node name of that token: proxy pods join as <name>/<pod> (env PROXELO_KUBERNETES_NODE_POOL)")
	kubeGatewayImage := fs.String("kubernetes-gateway-proxy-image", envOr("PROXELO_KUBERNETES_GATEWAY_PROXY_IMAGE", ""), "run each Gateway on proxies of its own: a Deployment and Service per Gateway with this proxy image, joining over the node port; empty: Gateways share the proxies; needs -node-listen and -kubernetes-node-service (env PROXELO_KUBERNETES_GATEWAY_PROXY_IMAGE)")
	kubeGatewayPull := fs.String("kubernetes-gateway-proxy-pull-policy", envOr("PROXELO_KUBERNETES_GATEWAY_PROXY_PULL_POLICY", "IfNotPresent"), "imagePullPolicy of the Gateways' proxies (env PROXELO_KUBERNETES_GATEWAY_PROXY_PULL_POLICY)")
	kubeGatewayService := fs.String("kubernetes-gateway-service-type", envOr("PROXELO_KUBERNETES_GATEWAY_SERVICE_TYPE", "LoadBalancer"), "type of each Gateway's Service: LoadBalancer, NodePort or ClusterIP (env PROXELO_KUBERNETES_GATEWAY_SERVICE_TYPE)")
	kubeGatewayReplicas := fs.Int("kubernetes-gateway-replicas", envInt("PROXELO_KUBERNETES_GATEWAY_REPLICAS", 1), "proxies per Gateway (env PROXELO_KUBERNETES_GATEWAY_REPLICAS)")
	kubeGatewayArgs := fs.String("kubernetes-gateway-proxy-args", envOr("PROXELO_KUBERNETES_GATEWAY_PROXY_ARGS", "--drain 20"), "extra arguments of the Gateways' proxies, space-separated (env PROXELO_KUBERNETES_GATEWAY_PROXY_ARGS)")
	kubeNodeService := fs.String("kubernetes-node-service", envOr("PROXELO_KUBERNETES_NODE_SERVICE", ""), "host:port the Gateways' proxies dial for the node port, such as proxelo-node.proxelo.svc:9444 (env PROXELO_KUBERNETES_NODE_SERVICE)")
	kubeSharedNodes := fs.String("kubernetes-shared-nodes", envOr("PROXELO_KUBERNETES_SHARED_NODES", ""), "comma-separated node IDs or pools of the proxies that serve Ingresses (and Gateways without their own); empty: every proxy (env PROXELO_KUBERNETES_SHARED_NODES)")
	kubePublish := fs.String("kubernetes-publish-service", envOr("PROXELO_KUBERNETES_PUBLISH_SERVICE", ""), "namespace/name of the proxies' Service, whose load balancer addresses go into Ingress and Gateway status (env PROXELO_KUBERNETES_PUBLISH_SERVICE)")
	guardRollback := fs.Bool("guard-rollback", envOr("PROXELO_GUARD_ROLLBACK", "") == "1", "roll back pending revisions whose error rates rise instead of only flagging them (env PROXELO_GUARD_ROLLBACK=1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("control: unexpected argument %q", fs.Arg(0))
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	// Without the proxy binary, applies skip the engine dry-load and the
	// simulator is off; proxies still reject what they cannot load.
	bin, err := findProxy(*proxyBin)
	if err != nil {
		log.Warn("simulator disabled", "err", err)
		bin = ""
	}
	sim := simulate.New(bin, log)
	defer sim.Close()
	dir := filepath.Join(*dataDir, "control")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// A new version may migrate the database or change what it holds:
	// keep a backup of the state the previous version left.
	if b, err := backup.BeforeUpgrade(context.Background(), dir, filepath.Join(*dataDir, "backups"), version, time.Now()); err != nil {
		return fmt.Errorf("backup before upgrading: %w", err)
	} else if b != "" {
		log.Info("backed up before running a new version", "file", b, "version", version)
	}
	st, err := store.Open(filepath.Join(dir, "proxelo.db"), func(m string) { log.Info(m) })
	if err != nil {
		return err
	}
	defer st.Close()

	dist := distrib.New(log)
	dist.SetWasmSource(st.WasmBytes)
	dist.OnConnect(func(id string) {
		if err := st.NodeSeen(context.Background(), id); err != nil {
			log.Error("record node", "node", id, "err", err)
		}
	})
	backups := backup.NewManager(dir, filepath.Join(*dataDir, "backups"),
		func(ctx context.Context) ([]byte, error) {
			b, err := st.Value(ctx, backupScheduleKey)
			if errors.Is(err, store.ErrNotFound) {
				return nil, nil
			}
			return b, err
		},
		func(ctx context.Context, b []byte) error { return st.Put(ctx, backupScheduleKey, b) },
		log)
	switch rev, err := st.Latest(context.Background()); {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return err
	default:
		if err := dist.Publish(rev.Snapshot); err != nil {
			return err
		}
	}
	guard := deploy.DefaultGuard
	guard.Rollback = *guardRollback
	dep := deploy.New(st, dist, sim.DryLoad, guard, log)

	certs := acme.New(acme.Config{
		Directory: *acmeDir,
		Email:     *acmeEmail,
		// Issued certificates go into the head and out as the next revision;
		// open change sets stay unapplied.
		Apply: func(ctx context.Context, _ *model.Certificate) error { return dep.ApplyHead(ctx) },
	}, st, dist, log)

	disc := discovery.New(func(ctx context.Context) ([]*model.Upstream, error) {
		cfg, err := st.Head(ctx)
		return cfg.Upstreams, err
	}, dist, log)
	// A new revision may add certificates to issue and upstreams to watch.
	dep.OnRevision(certs.Kick)
	dep.OnRevision(disc.Kick)

	var kc *kube.Controller
	var gwProxies *kube.GatewayProxies
	if *kubeOn {
		if err := kube.ParseService(*kubePublish); err != nil {
			return fmt.Errorf("-kubernetes-publish-service: %w", err)
		}
		if err := kube.ParseService(*kubeNodeSecret); err != nil {
			return fmt.Errorf("-kubernetes-node-secret: %w", err)
		}
		if *kubeNodeSecret != "" && *nodeListen == "" {
			return errors.New("-kubernetes-node-secret needs -node-listen")
		}
		client, err := kube.InCluster()
		if err != nil {
			return fmt.Errorf("-kubernetes: %w", err)
		}
		kcfg := kube.Config{ListenHost: "0.0.0.0", HTTPPort: 80, HTTPSPort: 443, PublishService: *kubePublish, Interval: 5 * time.Second, SharedNodes: splitList(*kubeSharedNodes), Workloads: dist.SetWorkloads}
		if *kubeGatewayImage != "" {
			if *nodeListen == "" || *kubeNodeService == "" {
				return errors.New("-kubernetes-gateway-proxy-image needs -node-listen and -kubernetes-node-service")
			}
			if len(kcfg.SharedNodes) == 0 {
				return errors.New("-kubernetes-gateway-proxy-image needs -kubernetes-shared-nodes, so the Gateways' proxies do not bind the Ingress ports")
			}
			gwProxies = &kube.GatewayProxies{
				Image: *kubeGatewayImage, PullPolicy: *kubeGatewayPull, Control: *kubeNodeService,
				ServiceType: *kubeGatewayService, Replicas: int32(*kubeGatewayReplicas), Args: strings.Fields(*kubeGatewayArgs),
				Token: func(ctx context.Context, pool string) (string, error) {
					return api.ReplaceNodeToken(ctx, st, pool, dist.Disconnect)
				},
				Valid: func(ctx context.Context, tok, pool string) bool { return api.NodeTokenValid(ctx, st, tok, pool) },
				Pools: func(ctx context.Context) ([]string, error) { return api.NodeTokenNames(ctx, st) },
				Drop: func(ctx context.Context, pool string) error {
					return api.DropNodeTokens(ctx, st, pool, dist.Disconnect)
				},
			}
			kcfg.GatewayProxies = gwProxies
		}
		kc = kube.New(client, kcfg, st, dep, log)
	}
	if err := printSetupToken(st, *listen); err != nil {
		return err
	}
	allowList, err := admin.ParseAllow(splitList(*allow))
	if err != nil {
		return err
	}
	if v, err := st.Value(context.Background(), breakglass.ListenKey); err == nil {
		log.Info("admin address set by break-glass", "addr", string(v))
		*listen = string(v)
	}
	var nodeSrv *grpc.Server
	var nodeLn net.Listener
	var nodePort *api.NodePort
	if *nodeListen != "" {
		cert, err := distrib.LoadOrCreateCert(dir)
		if err != nil {
			return fmt.Errorf("node port certificate: %w", err)
		}
		if nodeLn, err = distrib.ListenTCP(*nodeListen); err != nil {
			return err
		}
		nodeSrv = distrib.NewRemoteServer(dist, cert, api.NodeAuth(st))
		nodePort = &api.NodePort{Listen: *nodeListen, Fingerprint: distrib.Fingerprint(cert)}
		if gwProxies != nil {
			gwProxies.Fingerprint = nodePort.Fingerprint
		}
	}
	root := http.NewServeMux()
	root.Handle("/api/", api.Handler(st, dist, dep, sim, api.Options{Discovery: disc.Statuses, AdminAddr: *listen, SecureCookies: *secureCookies, NodePort: nodePort, Disconnect: dist.Disconnect, Backups: backups}, log))
	root.Handle("/", ui.Handler())
	adm := admin.New(root, allowList, log)
	if err := adm.Bind(*listen); err != nil {
		return fmt.Errorf("admin API: %w", err)
	}

	ln, err := distrib.Listen(*socket)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	grpcSrv := distrib.NewServer(dist)
	if *breakGlass == "" {
		*breakGlass = filepath.Join(*dataDir, "run", "admin.sock")
	}
	bgLn, err := breakglass.Listen(*breakGlass)
	if err != nil {
		return fmt.Errorf("break-glass socket: %w", err)
	}
	bgSrv := &http.Server{Handler: breakglass.Handler(st, dep, adm), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go certs.Run(ctx)
	go backups.Run(ctx)
	if kc != nil && *kubeNodeSecret != "" {
		ns, name, _ := strings.Cut(*kubeNodeSecret, "/")
		go kc.KeepNodeSecret(ctx, kube.NodeSecret{
			Namespace: ns, Name: name, Fingerprint: nodePort.Fingerprint,
			Token: func(ctx context.Context) (string, error) {
				return api.ReplaceNodeToken(ctx, st, *kubeNodePool, dist.Disconnect)
			},
			Valid: func(ctx context.Context, tok string) bool { return api.NodeTokenValid(ctx, st, tok, *kubeNodePool) },
		})
	}
	if kc != nil {
		go kc.Run(ctx)
		log.Info("kubernetes controller running", "ingressClass", kube.IngressController, "gatewayClass", kube.GatewayController)
	}
	go dep.Run(ctx)
	go disc.Run(ctx)
	errc := make(chan error, 3)
	go func() { errc <- fmt.Errorf("control socket: %w", grpcSrv.Serve(ln)) }()
	if nodeSrv != nil {
		go func() { errc <- fmt.Errorf("node port: %w", nodeSrv.Serve(nodeLn)) }()
		log.Info("node port", "listen", *nodeListen, "fingerprint", nodePort.Fingerprint)
	}
	go func() { errc <- fmt.Errorf("break-glass socket: %w", bgSrv.Serve(bgLn)) }()
	log.Info("control plane running", "socket", *socket, "breakGlass", *breakGlass, "data", *dataDir)

	var runErr error
	select {
	case runErr = <-errc:
	case err := <-adm.Err():
		runErr = fmt.Errorf("admin API: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Proxy streams never end on their own; Stop closes them.
	grpcSrv.Stop()
	if nodeSrv != nil {
		nodeSrv.Stop()
	}
	bgSrv.Shutdown(shutdownCtx)
	if err := adm.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = err
	}
	return runErr
}

// printSetupToken makes and prints the one-time token that creates the
// first owner, while no account exists.
func printSetupToken(st *store.Store, listen string) error {
	ctx := context.Background()
	n, err := st.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	tok, err := st.Value(ctx, api.SetupTokenKey)
	if errors.Is(err, store.ErrNotFound) {
		tok = []byte(auth.Secret(24))
		err = st.Put(ctx, api.SetupTokenKey, tok)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\nNo admin account yet. Create the owner with this one-time setup token:\n\n  %s\n\n  curl -X POST http://%s/api/v1/auth/setup -d '{\"token\":\"%s\",\"name\":\"owner\",\"password\":\"...\"}'\n\n", tok, dialAddr(listen), tok)
	return nil
}

// dialAddr turns a listen address into one a client can connect to: a
// wildcard host (all addresses, as in a container) becomes loopback.
func dialAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func envInt(key string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return n
	}
	return def
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func compileFile(in, out string) error {
	raw, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var cfg model.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("%s: %w", in, err)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		return fmt.Errorf("%s: %w", in, err)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(snap)
	if err != nil {
		return err
	}
	return os.WriteFile(out, b, 0o644)
}

// backupScheduleKey stores the backup schedule in the database.
const backupScheduleKey = "backup.schedule"
