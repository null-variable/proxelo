import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import type { Items, NodePort, NodeStatus, NodeToken } from "../api/types";
import { useApp } from "../app/context";
import { Card, Dialog, Empty, ErrorBanner, Field, Loading, PageHeader, Status, timeAgo, toast, toastError } from "../components/ui";

export function Nodes() {
  const app = useApp();
  const nodes = useQuery({ queryKey: ["nodes"], queryFn: () => api.get<Items<NodeStatus>>("/nodes"), refetchInterval: 10000 });
  const items = nodes.data?.items ?? [];
  return (
    <div className="stack">
      <PageHeader title="Nodes" sub="Proxies connected to this control plane." />
      <ErrorBanner error={nodes.error} />
      {nodes.isPending ? <Loading /> : items.length === 0 ? <Empty title="No proxy connected" /> : (
        <div className="data-table-wrap">
          <table className="data-table">
            <thead><tr><th>Node</th><th>Connection</th><th>Version</th><th>Active</th><th>Sent</th><th>Status</th><th>Targets down</th><th>Connected</th></tr></thead>
            <tbody>
              {items.map((n) => (
                <tr key={n.nodeId}>
                  <td className="mono">{n.nodeId}</td>
                  <td>{n.remote ? "Node port" : "Local socket"}</td>
                  <td>{n.proxyVersion}</td>
                  <td className="mono">r{n.activeRevision}</td>
                  <td className="mono">r{n.sentRevision}</td>
                  <td>
                    {n.error ? <><Status tone="danger">Failed r{n.failedRevision}</Status> <span className="small">{n.error}</span></>
                      : n.activeRevision === n.sentRevision ? <Status tone="success">In sync</Status> : <Status tone="warning">Loading</Status>}
                  </td>
                  <td>
                    {(n.unhealthy ?? []).length === 0 ? <span className="muted">None</span> : (
                      <ul className="stack">
                        {n.unhealthy!.map((u) => (
                          <li key={u.upstreamId + u.address}>
                            <span className="mono">{u.address}</span> <span className="muted small">{u.upstreamId}</span>
                            {u.error && <span className="small"> · {u.error}</span>}
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td className="muted nowrap">{timeAgo(n.connectedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {app.can("admin") && <NodeTokens />}
      {app.can("admin") && <KnownNodes connected={items.map((n) => n.nodeId)} />}
    </div>
  );
}

// NodeTokens lets proxies on other hosts join over the node port.
function NodeTokens() {
  const list = useQuery({ queryKey: ["node-tokens"], queryFn: () => api.get<Items<NodeToken> & { nodePort: NodePort | null }>("/nodes/tokens") });
  const [name, setName] = useState<string | null>(null);
  const [joined, setJoined] = useState<{ name: string; secret: string; port: NodePort | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const port = list.data?.nodePort ?? null;
  const items = list.data?.items ?? [];

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  const create = (e: FormEvent) => {
    e.preventDefault();
    if (name === null) return;
    void run(async () => {
      const out = await api.post<{ token: NodeToken; secret: string; nodePort: NodePort | null }>("/nodes/tokens", { name });
      setJoined({ name: out.token.name, secret: out.secret, port: out.nodePort });
      setName(null);
      await list.refetch();
    });
  };
  const revoke = (t: NodeToken) =>
    run(async () => {
      await api.del(`/nodes/tokens/${t.id}`);
      toast(`Node token ${t.name} revoked`, "The node is disconnected and keeps serving its last configuration.");
      await list.refetch();
    });

  return (
    <Card title="Remote nodes" flush actions={<button className="btn btn--sm" onClick={() => setName("")}>Add node</button>}>
      {!port && (
        <div className="card__body">
          <p className="small muted">
            The node port is off. Start the control plane with <span className="mono">-node-listen 0.0.0.0:9444</span> (or <span className="mono">PROXELO_NODE_LISTEN</span>) to let proxies on other hosts connect.
          </p>
        </div>
      )}
      {joined && (
        <div className="card__body">
          <div className="banner banner--warning" role="status">
            <div className="stack">
              <div className="strong">Copy the token now; it is not shown again.</div>
              <span className="mono break">{joined.secret}</span>
              <div className="small">On the new host, save it to a file readable only by the proxy and run:</div>
              <pre className="code code--sm break">{joinCommand(joined.name, joined.port)}</pre>
            </div>
          </div>
        </div>
      )}
      {list.isPending ? <div className="card__body"><Loading /></div> : items.length === 0 ? (
        <div className="card__body"><Empty title="No remote nodes" text="A node token lets one proxy on another host receive this configuration." /></div>
      ) : (
        <div className="data-table-wrap">
          <table className="data-table">
            <thead><tr><th>Node</th><th>Created</th><th>Last connected</th><th /></tr></thead>
            <tbody>
              {items.map((t) => (
                <tr key={t.id}>
                  <td className="mono">{t.name}</td>
                  <td className="muted">{timeAgo(t.createdAt)}</td>
                  <td className="muted">{t.lastUsed ? timeAgo(t.lastUsed) : "never"}</td>
                  <td className="row-actions"><button className="btn btn--danger-text btn--sm" disabled={busy} onClick={() => revoke(t)}>Revoke</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {name !== null && (
        <Dialog title="Add a remote node" onClose={() => setName(null)}>
          <form className="stack" onSubmit={create}>
            <Field id="nt-n" label="Node name" hint="The proxy connects with this as its --node-id.">
              <input id="nt-n" className="input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="edge-1" />
            </Field>
            <div className="dialog__actions">
              <button type="button" className="btn" onClick={() => setName(null)}>Cancel</button>
              <button className="btn btn--primary" disabled={busy}>Create token</button>
            </div>
          </form>
        </Dialog>
      )}
    </Card>
  );
}

// joinCommand is the proxelo-proxy invocation for a new node. The control
// plane's own listen address may be a wildcard, so the host is left for the
// operator to fill in.
function joinCommand(name: string, port: NodePort | null): string {
  const p = port?.listen.split(":").pop() ?? "9444";
  return [
    "proxelo-proxy run \\",
    "  --data /var/lib/proxelo \\",
    `  --node-id ${name} \\`,
    `  --control <control-host>:${p} \\`,
    `  --control-fingerprint ${port?.fingerprint ?? "<fingerprint>"} \\`,
    "  --node-token-file /etc/proxelo/node.token",
  ].join("\n");
}

// KnownNodes are the node IDs listeners, streams and mail servers are
// checked against. One that stopped connecting for good can be forgotten,
// so naming it warns again; a token's name stays known while the token does.
function KnownNodes({ connected }: { connected: string[] }) {
  const known = useQuery({ queryKey: ["nodes-known"], queryFn: () => api.get<Items<string>>("/nodes/known") });
  const tokens = useQuery({ queryKey: ["node-tokens"], queryFn: () => api.get<Items<NodeToken>>("/nodes/tokens") });
  const [busy, setBusy] = useState(false);
  const offline = (known.data?.items ?? []).filter((n) => !connected.includes(n) && !(tokens.data?.items ?? []).some((t) => t.name === n));
  const forget = async (n: string) => {
    setBusy(true);
    try {
      await api.del(`/nodes/known/${encodeURIComponent(n)}`);
      toast(`${n} forgotten`);
      await known.refetch();
    } catch (e) {
      toastError(e);
    } finally {
      setBusy(false);
    }
  };
  if (offline.length === 0) return null;
  return (
    <Card title="Offline nodes" flush>
      <div className="card__body"><p className="muted small">Proxies that connected before and are not connected now. Listeners naming a node outside the known ones get a warning when validated.</p></div>
      <div className="data-table-wrap">
        <table className="data-table">
          <tbody>
            {offline.map((n) => (
              <tr key={n}>
                <td className="mono">{n}</td>
                <td className="row-actions"><button className="btn btn--danger-text btn--sm" disabled={busy} onClick={() => forget(n)}>Forget</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
