// SchemaForm renders a resource spec from the JSON Schema.
// Values stay plain JSON; unset optional fields are omitted rather than sent
// as zero values. Server field errors ("spec.match.path.value") appear at
// their field.
import { useId } from "react";
import type { FieldError } from "../api/client";
import type { Kind, Resource } from "../api/types";
import { Toggle } from "../components/ui";
import { isEmpty, label, resolve, variants, type RootSchema, type Schema } from "./schema";

type JSONValue = unknown;
type Obj = Record<string, JSONValue>;
export type Refs = Partial<Record<Kind, Resource[]>>;

interface Ctx {
  root: RootSchema;
  refs: Refs;
  errors: FieldError[];
  // Node IDs the control plane knows, suggested for "nodes" fields;
  // undefined when unknown.
  nodes?: string[];
}


// Fields the API never returns; empty keeps the stored value.
const SECRETS = new Set(["clientSecret", "apiToken", "apiKey", "apiSecret", "secretAccessKey", "tsigSecret"]);
function errorAt(errors: FieldError[], path: string): string | undefined {
  return errors.find((e) => e.path === path)?.message;
}

export function SchemaForm({ root, def, value, onChange, refs, errors, nodes }: { root: RootSchema; def: string; value: Obj; onChange: (v: Obj) => void; refs: Refs; errors: FieldError[]; nodes?: string[] }) {
  const s = root.$defs[def];
  if (!s) return <p className="danger-text">Unknown schema {def}</p>;
  return <ObjectFields ctx={{ root, refs, errors, nodes }} s={s} value={value ?? {}} onChange={onChange} path="spec" />;
}

function ObjectFields({ ctx, s, value, onChange, path }: { ctx: Ctx; s: Schema; value: Obj; onChange: (v: Obj) => void; path: string }) {
  if (!s.properties) return <MapField ctx={ctx} s={s} value={value} onChange={onChange} path={path} />;
  const props = s.properties;
  const vs = variants(s);
  const keys = (s["x-order"] ?? Object.keys(props)).filter((k) => !vs || k === "type" || k === value.type);
  const req = new Set(s.required ?? []);
  const set = (k: string, v: JSONValue) => {
    if (vs && k === "type") {
      // Switching variant drops the old variant's settings.
      const t = v as string;
      onChange(t ? { type: t, [t]: value[t] ?? {} } : {});
      return;
    }
    const out = { ...value };
    // An optional object switched on is {} until its fields are filled.
    const switchedOn = !!props[k]!["x-nullable"] && typeof v === "object" && v !== null && !Array.isArray(v);
    if (isEmpty(v) && !req.has(k) && !switchedOn) delete out[k];
    else out[k] = v;
    onChange(out);
  };
  return (
    <div className="stack">
      {keys.map((k) => (
        <Prop key={k} ctx={ctx} name={k} s={props[k]!} value={value[k]} onChange={(v) => set(k, v)} path={`${path}.${k}`} required={req.has(k)} />
      ))}
    </div>
  );
}

function Prop({ ctx, name, s, value, onChange, path, required }: { ctx: Ctx; name: string; s: Schema; value: JSONValue; onChange: (v: JSONValue) => void; path: string; required: boolean }) {
  const id = useId();
  const r = resolve(ctx.root, s);
  const err = errorAt(ctx.errors, path);
  const desc = s.description ?? r.description;
  const title = label(name);

  if (r.readOnly) {
    if (isEmpty(value)) return null;
    return (
      <div className="field">
        <span className="field__label">{title}</span>
        <pre className="code code--sm">{JSON.stringify(value, null, 2)}</pre>
      </div>
    );
  }

  if (r.type === "object" && r.properties) {
    const nullable = !!s["x-nullable"];
    const on = value !== undefined && value !== null;
    return (
      <fieldset className="card">
        <div className="card__head">
          <h2 className="small">{title}</h2>
          {nullable && <Toggle checked={on} label={`Set ${title}`} onChange={(v) => onChange(v ? {} : undefined)} />}
        </div>
        {(on || !nullable) && (
          <div className="card__body">
            {desc && <p className="field__hint" style={{ marginBottom: 12 }}>{desc}</p>}
            <ObjectFields ctx={ctx} s={r} value={(value as Obj) ?? {}} onChange={onChange} path={path} />
          </div>
        )}
        {err && <div className="card__body"><span className="field__error" role="alert">{err}</span></div>}
      </fieldset>
    );
  }

  if (r.type === "object") {
    return (
      <div className="field">
        <span className="field__label">{title}</span>
        <MapField ctx={ctx} s={r} value={(value as Obj) ?? {}} onChange={onChange} path={path} />
        {desc && <span className="field__hint">{desc}</span>}
      </div>
    );
  }

  if (r.type === "array" && name === "nodes") {
    return <NodesField ctx={ctx} title={title} desc={desc} value={(value as string[]) ?? []} onChange={onChange} path={path} err={err} />;
  }

  if (r.type === "array") {
    return <ArrayField ctx={ctx} title={title} desc={desc} s={r} value={(value as JSONValue[]) ?? []} onChange={onChange} path={path} err={err} />;
  }

  return (
    <div className="field">
      <label className="field__label" htmlFor={id}>
        {title}
        {!required && <span className="muted"> (optional)</span>}
      </label>
      <Scalar id={id} ctx={ctx} s={r} value={value} onChange={onChange} err={err} nullable={!!s["x-nullable"]} label={title} secret={SECRETS.has(name)} />
      {err ? <span className="field__error" role="alert">{err}</span> : desc && <span className="field__hint">{desc}</span>}
    </div>
  );
}

function Scalar({ id, ctx, s, value, onChange, err, nullable, label: name, secret }: { id: string; ctx: Ctx; s: Schema; value: JSONValue; onChange: (v: JSONValue) => void; err?: string; nullable?: boolean; label: string; secret?: boolean }) {
  const cls = "input" + (err ? " input--error" : "");
  const kind = s["x-ref"];
  if (kind) {
    const v = (value as string) ?? "";
    const opts = (ctx.refs[kind] ?? []).map((r) => ({ v: r.id, l: `${r.name} (${r.id})` }));
    if (v && !opts.some((o) => o.v === v)) opts.push({ v, l: `${v} (missing)` });
    return (
      <select id={id} className={cls} value={v} onChange={(e) => onChange(e.target.value)} aria-invalid={!!err}>
        <option value="">None</option>
        {opts.map((o) => <option key={o.v} value={o.v}>{o.l}</option>)}
      </select>
    );
  }
  if (s.enum) {
    return (
      <select id={id} className={cls} value={(value as string) ?? ""} onChange={(e) => onChange(e.target.value)} aria-invalid={!!err}>
        {!s.enum.includes("") && <option value="">Default</option>}
        {s.enum.map((v) => <option key={v} value={v}>{v || "(none)"}</option>)}
      </select>
    );
  }
  if (s.type === "boolean") {
    if (nullable) {
      // Three states: unset, on, off.
      const v = value === true ? "true" : value === false ? "false" : "";
      return (
        <select id={id} className={cls} value={v} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value === "true")}>
          <option value="">Default</option>
          <option value="true">On</option>
          <option value="false">Off</option>
        </select>
      );
    }
    return <div><Toggle checked={!!value} label={name} onChange={onChange} /></div>;
  }
  if (s.type === "integer" || s.type === "number") {
    return (
      <input id={id} className={cls} type="number" min={s.minimum} step={s.type === "integer" ? 1 : "any"} value={(value as number) ?? ""}
        onChange={(e) => onChange(e.target.value === "" ? undefined : Number(e.target.value))} aria-invalid={!!err} />
    );
  }
  return (
    <input id={id} className={cls} type={secret ? "password" : undefined} value={(value as string) ?? ""} onChange={(e) => onChange(e.target.value)}
      autoComplete="off" spellCheck={false} aria-invalid={!!err} placeholder={secret ? "Unchanged when empty" : undefined} />
  );
}

function ArrayField({ ctx, title, desc, s, value, onChange, path, err }: { ctx: Ctx; title: string; desc?: string; s: Schema; value: JSONValue[]; onChange: (v: JSONValue[]) => void; path: string; err?: string }) {
  const id = useId();
  const item = resolve(ctx.root, s.items ?? { type: "string" });
  const simple = item.type !== "object";
  const set = (i: number, v: JSONValue) => onChange(value.map((x, j) => (j === i ? v : x)));
  const move = (i: number, d: number) => {
    const n = value.slice();
    [n[i], n[i + d]] = [n[i + d], n[i]];
    onChange(n);
  };
  const blank = item.type === "object" ? {} : item.type === "integer" || item.type === "number" ? 0 : "";
  const cols = tableColumns(ctx, item);
  if (cols) {
    return (
      <div className="field">
        <span className="field__label" id={id}>{title}</span>
        <div className="data-table-wrap">
          <table className="data-table data-table--edit" aria-labelledby={id}>
            <thead>
              <tr>
                {cols.map(([k]) => <th key={k}>{label(k)}</th>)}
                <th><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {value.map((v, i) => {
                const row = (v as Obj) ?? {};
                const sub = `${path}[${i}]`;
                return (
                  <tr key={i}>
                    {cols.map(([k, cs]) => {
                      const cellErr = errorAt(ctx.errors, `${sub}.${k}`);
                      return (
                        <td key={k}>
                          <Scalar id={`${id}-${i}-${k}`} ctx={ctx} s={cs} value={row[k]} err={cellErr} label={`${label(k)} ${i + 1}`}
                            onChange={(x) => {
                              const n = { ...row };
                              if (isEmpty(x)) delete n[k];
                              else n[k] = x;
                              set(i, n);
                            }} />
                          {cellErr && <span className="field__error" role="alert">{cellErr}</span>}
                        </td>
                      );
                    })}
                    <td className="data-table__actions">
                      <button type="button" className="btn btn--ghost btn--sm" disabled={i === 0} onClick={() => move(i, -1)} aria-label="Move up">↑</button>
                      <button type="button" className="btn btn--ghost btn--sm" disabled={i === value.length - 1} onClick={() => move(i, 1)} aria-label="Move down">↓</button>
                      <button type="button" className="btn btn--danger-text btn--sm" onClick={() => onChange(value.filter((_, j) => j !== i))}>Remove</button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="mt-sm">
          <button type="button" className="btn btn--sm" onClick={() => onChange([...value, blank])}>Add</button>
        </div>
        {err ? <span className="field__error" role="alert">{err}</span> : desc && <span className="field__hint">{desc}</span>}
      </div>
    );
  }
  return (
    <div className="field">
      <span className="field__label" id={id}>{title}</span>
      <div className="stack" role="group" aria-labelledby={id}>
        {value.map((v, i) => {
          const sub = `${path}[${i}]`;
          const controls = (
            <div className="row">
              <button type="button" className="btn btn--ghost btn--sm" disabled={i === 0} onClick={() => move(i, -1)} aria-label="Move up">↑</button>
              <button type="button" className="btn btn--ghost btn--sm" disabled={i === value.length - 1} onClick={() => move(i, 1)} aria-label="Move down">↓</button>
              <button type="button" className="btn btn--danger-text btn--sm" onClick={() => onChange(value.filter((_, j) => j !== i))}>Remove</button>
            </div>
          );
          return simple ? (
            <div className="row" key={i}>
              <div className="grow">
                <Scalar id={`${id}-${i}`} ctx={ctx} s={item} value={v} onChange={(x) => set(i, x)} err={errorAt(ctx.errors, sub)} label={`${title} ${i + 1}`} />
              </div>
              {controls}
            </div>
          ) : (
            <div className="card" key={i}>
              <div className="card__body stack">
                <ObjectFields ctx={ctx} s={item} value={(v as Obj) ?? {}} onChange={(x) => set(i, x)} path={sub} />
                {controls}
              </div>
            </div>
          );
        })}
        <div>
          <button type="button" className="btn btn--sm" onClick={() => onChange([...value, blank])}>Add</button>
        </div>
      </div>
      {err ? <span className="field__error" role="alert">{err}</span> : desc && <span className="field__hint">{desc}</span>}
    </div>
  );
}

// Rows of a few scalar fields edit as a table.
function tableColumns(ctx: Ctx, item: Schema): [string, Schema][] | undefined {
  if (item.type !== "object" || !item.properties) return undefined;
  const keys = item["x-order"] ?? Object.keys(item.properties);
  if (keys.length < 2 || keys.length > 4) return undefined;
  const cols = keys.map((k) => [k, resolve(ctx.root, item.properties![k]!)] as [string, Schema]);
  return cols.every(([, c]) => c.type === "string" || c.type === "integer" || c.type === "number" || c.type === "boolean") ? cols : undefined;
}

function MapField({ ctx, s, value, onChange, path }: { ctx: Ctx; s: Schema; value: Obj; onChange: (v: Obj) => void; path: string }) {
  const id = useId();
  const entries = Object.entries(value ?? {});
  const val = resolve(ctx.root, s.additionalProperties ?? { type: "string" });
  const update = (list: [string, JSONValue][]) => onChange(Object.fromEntries(list));
  return (
    <div className="stack">
      {entries.map(([k, v], i) => (
        <div className="row" key={i}>
          <input className="input grow" aria-label="Key" value={k} onChange={(e) => update(entries.map((x, j) => (j === i ? [e.target.value, x[1]] : x)))} />
          <div className="grow">
            <Scalar id={`${id}-${i}`} ctx={ctx} s={val} value={v} onChange={(x) => update(entries.map((y, j) => (j === i ? [y[0], x] : y)))} err={errorAt(ctx.errors, `${path}.${k}`)} label={`Value of ${k}`} />
          </div>
          <button type="button" className="btn btn--danger-text btn--sm" onClick={() => update(entries.filter((_, j) => j !== i))}>Remove</button>
        </div>
      ))}
      <div>
        <button type="button" className="btn btn--sm" onClick={() => update([...entries, ["", ""]])}>Add</button>
      </div>
    </div>
  );
}

// NodesField picks node IDs: known ones as checkboxes, others typed in and
// flagged when no proxy has connected with them.
function NodesField({ ctx, title, desc, value, onChange, path, err }: { ctx: Ctx; title: string; desc?: string; value: string[]; onChange: (v: string[] | undefined) => void; path: string; err?: string }) {
  const id = useId();
  const known = ctx.nodes ?? [];
  const options = [...new Set([...known, ...value])];
  const set = (v: string[]) => onChange(v.length ? v : undefined);
  const add = (raw: string) => {
    const v = raw.trim();
    if (v && !value.includes(v)) set([...value, v]);
  };
  return (
    <div className="field">
      <span className="field__label" id={id}>{title} <span className="muted">(optional)</span></span>
      <div className="row" role="group" aria-labelledby={id}>
        {options.length === 0 && <span className="muted small">No proxy has connected yet.</span>}
        {options.map((n) => {
          const unknown = ctx.nodes !== undefined && !known.includes(n);
          return (
            <label key={n} className="row small" title={unknown ? "No proxy has connected as this node" : undefined}>
              <input type="checkbox" checked={value.includes(n)} onChange={(e) => set(e.target.checked ? [...value, n] : value.filter((x) => x !== n))} />
              <span className={"mono" + (unknown ? " danger-text" : "")}>{n}</span>
              {unknown && <span className="badge badge--outline">unknown</span>}
            </label>
          );
        })}
      </div>
      <input className="input input--sm mono mt-sm" aria-label={`Add another ${title.toLowerCase()} ID`} placeholder="Other node ID, then Enter" list={`${id}-known`}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            add(e.currentTarget.value);
            e.currentTarget.value = "";
          }
        }} />
      <datalist id={`${id}-known`}>{known.map((n) => <option key={n} value={n} />)}</datalist>
      {err ? <span className="field__error" role="alert">{err}</span> : (
        value.flatMap((_, i) => errorAt(ctx.errors, `${path}[${i}]`) ?? []).map((m) => <span key={m} className="field__error" role="alert">{m}</span>)
      )}
      {!value.length && <span className="field__hint">{desc ?? "Empty: every proxy."} None checked: every proxy.</span>}
    </div>
  );
}
