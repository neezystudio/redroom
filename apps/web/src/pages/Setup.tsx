import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import type { ConnectionTest, CredentialKindInfo, CredentialSummary, ProviderInfo, ServerSummary } from '@redroom/shared';
import { api } from '../api';
import { Pill } from '../components/Pill';

interface SetupMeta { providers: ProviderInfo[]; credentialKinds: CredentialKindInfo[]; repos: string[] }

/**
 * Quick setup in the app: store credentials (SSH key / password, AWS IAM key) and add servers.
 * Heavy setups (deployments, rollback, repos) stay in redroom.config.json; those servers show here read-only.
 */
export function Setup() {
  const [meta, setMeta] = useState<SetupMeta | null>(null);
  const [creds, setCreds] = useState<CredentialSummary[]>([]);
  const [servers, setServers] = useState<ServerSummary[]>([]);
  const [password, setPassword] = useState('');
  const [editing, setEditing] = useState<string | 'new' | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [m, c, s] = await Promise.all([
        api.get<SetupMeta>('/api/setup/meta'),
        api.get<CredentialSummary[]>('/api/credentials'),
        api.get<ServerSummary[]>('/api/servers'),
      ]);
      setMeta(m);
      setCreds(c);
      setServers(s);
    } catch (e) {
      setMsg((e as Error).message);
    }
  }, []);
  useEffect(() => void load(), [load]);

  const removeServer = async (id: string) => {
    if (!confirm(`Stop watching ${id}? Its incidents and history stay.`)) return;
    try {
      await api.post(`/api/servers/${id}/delete`, { password });
      setMsg(`Removed ${id}.`);
      await load();
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  if (!meta) return <p className="muted">{msg ?? 'Loading…'}</p>;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Setup</h2>
          <p className="meta muted small">Servers and the credentials Redroom uses to reach them.</p>
        </div>
      </div>
      <div className="card unlock">
        <span className="small">{password ? 'Unlocked for changes' : 'Enter your password to make changes'}</span>
        <input type="password" aria-label="Your Redroom password" placeholder="Password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </div>
      {msg && <p className="notice small">{msg}</p>}

      <section>
        <div className="section-head">
          <h3>Servers</h3>
          {editing === null && <button className="primary sm" onClick={() => setEditing('new')}>Add a server</button>}
        </div>
        {editing !== null && (
          <ServerForm
            meta={meta}
            creds={creds}
            password={password}
            editId={editing === 'new' ? null : editing}
            onDone={async (text) => {
              setEditing(null);
              if (text) setMsg(text);
              await load();
            }}
          />
        )}
        <ul className="list">
          {servers.map((s) => (
            <li key={s.id} className="item">
              <div className="grow">
                <Link to={`/servers/${s.id}`} className="title">{s.name}</Link>
                <div className="sub">
                  <span className="mono">{s.id}</span> · {s.connector.toUpperCase()}
                  {s.provider ? ` · ${meta.providers.find((p) => p.id === s.provider)?.label ?? s.provider}` : ''}
                </div>
              </div>
              <Pill status={s.status} isolated={s.isolated} />
              {s.source === 'code' ? (
                <span className="badge" title="Defined in redroom.config.json">config file</span>
              ) : (
                <div className="row">
                  <button className="sm" onClick={() => setEditing(s.id)}>Edit</button>
                  <button className="sm ghost-danger" onClick={() => removeServer(s.id)} disabled={!password}>Remove</button>
                </div>
              )}
            </li>
          ))}
        </ul>
        {servers.length === 0 && editing === null && <p className="empty small">No servers yet. Add a credential below first, then add a server.</p>}
      </section>

      <Credentials meta={meta} creds={creds} password={password} onChange={load} setMsg={setMsg} />

      <section className="card">
        <h3>Bigger setups</h3>
        <p className="small muted" style={{ marginBottom: 0 }}>
          Deployments, rollback targets, git repos and thresholds live in <code>redroom.config.json</code> on the Redroom host (see the README).
          Servers there can also use credentials stored here: set <code>"credential": "name"</code> in their connector or <code>aws</code> block.
        </p>
      </section>
    </>
  );
}

// ------------------------------------------------------------------------------------------------ credentials

function Credentials(props: { meta: SetupMeta; creds: CredentialSummary[]; password: string; onChange: () => Promise<void>; setMsg: (m: string) => void }) {
  const { meta, creds, password, onChange, setMsg } = props;
  const [kind, setKind] = useState<string>('');
  const [name, setName] = useState('');
  const [data, setData] = useState<Record<string, string>>({});
  const info = meta.credentialKinds.find((k) => k.kind === kind);

  const save = async () => {
    try {
      const c = await api.post<CredentialSummary>('/api/credentials', { name, kind, data, password });
      setMsg(`Saved "${c.name}" (${c.detail}).`);
      setKind('');
      setName('');
      setData({});
      await onChange();
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  const remove = async (c: CredentialSummary) => {
    if (!confirm(`Delete credential "${c.name}"? This cannot be undone.`)) return;
    try {
      await api.post(`/api/credentials/${c.id}/delete`, { password });
      await onChange();
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  return (
    <section>
      <div className="section-head">
        <h3>Credentials</h3>
      </div>
      <p className="small muted" style={{ marginTop: -4 }}>Stored encrypted on the Redroom host. Secret values are never shown again or sent to this app.</p>
      <ul className="list">
        {creds.map((c) => (
          <li key={c.id} className="item">
            <div className="grow">
              <div className="title">{c.name}</div>
              <div className="sub">{meta.credentialKinds.find((k) => k.kind === c.kind)?.label ?? c.kind} · {c.usedBy.length ? `used by ${c.usedBy.join(', ')}` : 'not used yet'}</div>
              <div className="tiny mono muted" style={{ wordBreak: 'break-all', marginTop: 2 }}>{c.detail}</div>
              {c.publicKey && (
                <details className="small">
                  <summary>Public key for ~/.ssh/authorized_keys</summary>
                  <pre className="detail">{c.publicKey}</pre>
                </details>
              )}
            </div>
            <button className="sm ghost-danger" onClick={() => remove(c)} disabled={!password}>Delete</button>
          </li>
        ))}
      </ul>

      <div className="card" style={{ marginTop: 12 }}>
        <label style={{ marginTop: 0 }}>
          Add a credential
          <select value={kind} onChange={(e) => { setKind(e.target.value); setData({}); }}>
            <option value="">Choose a type…</option>
            {meta.credentialKinds.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
          </select>
        </label>
        {info && (
          <>
            {info.note && <p className="notice warn small">{info.note}</p>}
            <label>
              Name (how servers refer to it)
              <input value={name} placeholder={info.usedFor === 'aws' ? 'aws-redroom' : 'hetzner-root-key'} onChange={(e) => setName(e.target.value)} />
            </label>
            {info.fields.map((f) => (
              <label key={f.name}>
                {f.label}
                {f.type === 'textarea' ? (
                  <textarea rows={6} className="mono" spellCheck={false} autoComplete="off" value={data[f.name] ?? ''} onChange={(e) => setData({ ...data, [f.name]: e.target.value })} />
                ) : (
                  <input type={f.type === 'secret' ? 'password' : 'text'} autoComplete="off" spellCheck={false} value={data[f.name] ?? ''} onChange={(e) => setData({ ...data, [f.name]: e.target.value })} />
                )}
                {f.help && <span className="muted small">{f.help}</span>}
              </label>
            ))}
            <button className="primary" style={{ marginTop: 4 }} onClick={save} disabled={!password || !name || info.fields.some((f) => f.required && !data[f.name])}>Save credential</button>
          </>
        )}
      </div>
    </section>
  );
}

// ------------------------------------------------------------------------------------------------ server form

interface Form {
  id: string; name: string; provider: string; connector: 'ssh' | 'ssm'; tags: string;
  host: string; port: string; user: string; sshCredential: string; hostKeySha256: string;
  instanceId: string; region: string; awsCredential: string; quarantineSg: string;
  healthUrl: string; uploadDirs: string; adminCidrs: string; advanced: string;
}

const EMPTY: Form = {
  id: '', name: '', provider: 'other', connector: 'ssh', tags: '', host: '', port: '22', user: '', sshCredential: '', hostKeySha256: '',
  instanceId: '', region: '', awsCredential: '', quarantineSg: '', healthUrl: '', uploadDirs: '', adminCidrs: '', advanced: '',
};

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40);
const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);

function ServerForm(props: { meta: SetupMeta; creds: CredentialSummary[]; password: string; editId: string | null; onDone: (msg?: string) => Promise<void> }) {
  const { meta, creds, password, editId, onDone } = props;
  const [f, setF] = useState<Form>(EMPTY);
  const [idTouched, setIdTouched] = useState(false);
  const [test, setTest] = useState<ConnectionTest | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const set = (patch: Partial<Form>) => setF((old) => ({ ...old, ...patch }));

  const provider = meta.providers.find((p) => p.id === f.provider) ?? meta.providers[meta.providers.length - 1]!;
  const sshCreds = creds.filter((c) => c.kind === 'ssh-key' || c.kind === 'ssh-password');
  const awsCreds = creds.filter((c) => c.kind === 'aws-access-key');

  useEffect(() => {
    if (!editId) return;
    api.get<{ server: Record<string, any> }>(`/api/servers/${editId}/config`).then(({ server: s }) => {
      const c = s.connector, a = s.aws ?? {};
      const { deployments, thresholds, healthChecks, watchFiles } = s;
      const advanced: Record<string, unknown> = {};
      if (deployments?.length) advanced.deployments = deployments;
      if (thresholds) advanced.thresholds = thresholds;
      if (watchFiles?.length) advanced.watchFiles = watchFiles;
      if (healthChecks?.length > 1) advanced.healthChecks = healthChecks;
      setIdTouched(true);
      setF({
        ...EMPTY, id: s.id, name: s.name, provider: s.provider ?? 'other', connector: c.type, tags: (s.tags ?? []).join(', '),
        host: c.host ?? '', port: String(c.port ?? 22), user: c.user ?? '', sshCredential: c.type === 'ssh' ? c.credential ?? '' : '',
        hostKeySha256: c.hostKeySha256 ?? '', instanceId: c.instanceId ?? a.instanceId ?? '', region: c.region ?? a.region ?? '',
        awsCredential: (c.type === 'ssm' ? c.credential : a.credential) ?? '', quarantineSg: a.quarantineSecurityGroupId ?? '',
        healthUrl: healthChecks?.[0]?.url ?? '', uploadDirs: (s.uploadDirs ?? []).join(', '), adminCidrs: (s.adminCidrs ?? []).join(', '),
        advanced: Object.keys(advanced).length ? JSON.stringify(advanced, null, 2) : '',
      });
    }).catch((e) => setErr((e as Error).message));
  }, [editId]);

  const chooseProvider = (id: string) => {
    const p = meta.providers.find((x) => x.id === id)!;
    set({ provider: id, connector: p.connectors[0]!, user: f.user || p.defaultSshUser });
  };

  const definition = useMemo((): Record<string, unknown> | string => {
    let advanced: Record<string, unknown> = {};
    if (f.advanced.trim()) {
      try {
        advanced = JSON.parse(f.advanced);
      } catch {
        return 'Advanced: not valid JSON';
      }
    }
    const aws = provider.cloudApi && f.instanceId
      ? { instanceId: f.instanceId.trim(), region: f.region.trim(), ...(f.awsCredential ? { credential: f.awsCredential } : {}), ...(f.quarantineSg ? { quarantineSecurityGroupId: f.quarantineSg.trim() } : {}) }
      : undefined;
    const connector = f.connector === 'ssh'
      ? { type: 'ssh', host: f.host.trim(), port: Number(f.port) || 22, user: f.user.trim(), credential: f.sshCredential, ...(f.hostKeySha256 ? { hostKeySha256: f.hostKeySha256.trim() } : {}) }
      : { type: 'ssm', instanceId: f.instanceId.trim(), region: f.region.trim(), ...(f.awsCredential ? { credential: f.awsCredential } : {}) };
    return {
      id: f.id, name: f.name.trim(), provider: f.provider, tags: list(f.tags), connector,
      ...(aws ? { aws } : {}),
      healthChecks: f.healthUrl ? [{ url: f.healthUrl.trim() }] : [],
      uploadDirs: list(f.uploadDirs), adminCidrs: list(f.adminCidrs),
      ...advanced,
    };
  }, [f, provider]);

  const run = async (what: 'test' | 'save') => {
    if (typeof definition === 'string') return setErr(definition);
    setBusy(true);
    setErr(null);
    try {
      if (what === 'test') {
        setTest(await api.post<ConnectionTest>('/api/servers/test', { server: definition, password }));
      } else {
        await api.post('/api/servers', { server: definition, password });
        await onDone(`Saved ${f.name}. The first scan is running; if it is clean it becomes the baseline.`);
      }
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card" style={{ marginBottom: 12 }}>
      <h3>{editId ? `Edit ${editId}` : 'Add a server'}</h3>
      <div className="field-row" style={{ marginTop: 12 }}>
        <label>
          Name
          <input value={f.name} placeholder="Blog VPS" onChange={(e) => set({ name: e.target.value, ...(idTouched ? {} : { id: slug(e.target.value) }) })} />
        </label>
        <label>
          <span>Id <span className="muted">· used in URLs and alerts</span></span>
          <input className="mono" value={f.id} disabled={!!editId} onChange={(e) => { setIdTouched(true); set({ id: slug(e.target.value) }); }} />
        </label>
      </div>
      <label>
        Provider
        <select value={f.provider} onChange={(e) => chooseProvider(e.target.value)}>
          {meta.providers.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
        </select>
        {provider.hint && <span className="muted small">{provider.hint}</span>}
      </label>
      {provider.connectors.length > 1 && (
        <label>
          Connect with
          <select value={f.connector} onChange={(e) => set({ connector: e.target.value as Form['connector'] })}>
            {provider.connectors.map((c) => <option key={c} value={c}>{c === 'ssm' ? 'AWS Systems Manager (no open SSH port)' : 'SSH'}</option>)}
          </select>
        </label>
      )}

      {f.connector === 'ssh' && (
        <>
          <div className="field-row" style={{ gridTemplateColumns: '1fr 110px' }}>
            <label>Host or IP<input value={f.host} placeholder="203.0.113.10" onChange={(e) => set({ host: e.target.value })} /></label>
            <label>Port<input value={f.port} inputMode="numeric" onChange={(e) => set({ port: e.target.value })} /></label>
          </div>
          <label>
            User
            <input value={f.user} placeholder={provider.defaultSshUser || 'redroom'} onChange={(e) => set({ user: e.target.value })} />
            <span className="muted small">Root or a user with passwordless sudo: the scan reads root-only logs, and actions run as root.</span>
          </label>
          <label>
            SSH credential
            <select value={f.sshCredential} onChange={(e) => set({ sshCredential: e.target.value })}>
              <option value="">Choose…</option>
              {sshCreds.map((c) => <option key={c.id} value={c.name}>{c.name} ({c.detail})</option>)}
            </select>
            {sshCreds.length === 0 && <span className="small warn">Add an SSH key below first.</span>}
          </label>
          <label>
            Host key fingerprint (pin)
            <input className="mono" value={f.hostKeySha256} placeholder="SHA256:… (Test connection fills this in)" onChange={(e) => set({ hostKeySha256: e.target.value })} />
            <span className="muted small">With a pin, Redroom refuses to talk to an impostor. Check it against <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> on the server.</span>
          </label>
        </>
      )}

      {(f.connector === 'ssm' || provider.cloudApi) && (
        <>
          <h4>{f.connector === 'ssm' ? 'AWS instance' : 'AWS API (optional: disk snapshots and isolation)'}</h4>
          <div className="field-row">
            <label>Instance id<input className="mono" value={f.instanceId} placeholder="i-0123456789abcdef0" onChange={(e) => set({ instanceId: e.target.value })} /></label>
            <label>Region<input value={f.region} placeholder="eu-west-1" onChange={(e) => set({ region: e.target.value })} /></label>
          </div>
          <label>
            AWS credential
            <select value={f.awsCredential} onChange={(e) => set({ awsCredential: e.target.value })}>
              <option value="">Redroom host's own (instance role / environment)</option>
              {awsCreds.map((c) => <option key={c.id} value={c.name}>{c.name} ({c.detail})</option>)}
            </select>
          </label>
          <label>
            Quarantine security group (for "isolate")
            <input className="mono" value={f.quarantineSg} placeholder="sg-… with no inbound rules" onChange={(e) => set({ quarantineSg: e.target.value })} />
          </label>
        </>
      )}

      <details>
        <summary className="small">More options</summary>
        <label>Tags (comma separated)<input value={f.tags} onChange={(e) => set({ tags: e.target.value })} /></label>
        <label>Health check URL<input value={f.healthUrl} placeholder="https://example.com/health" onChange={(e) => set({ healthUrl: e.target.value })} /></label>
        <label>Upload folders (comma separated; any script in them is flagged)<input value={f.uploadDirs} onChange={(e) => set({ uploadDirs: e.target.value })} /></label>
        <label>Admin addresses kept open when isolating with iptables (CIDRs, comma separated)<input value={f.adminCidrs} onChange={(e) => set({ adminCidrs: e.target.value })} /></label>
        <label>
          Advanced (JSON merged into the definition: deployments, thresholds, watchFiles, …)
          <textarea rows={5} className="mono" spellCheck={false} value={f.advanced} onChange={(e) => set({ advanced: e.target.value })} placeholder={meta.repos.length ? `{ "deployments": [{ "path": "/var/www/app", "repo": "${meta.repos[0]}" }] }` : '{ "thresholds": { "diskPercent": 85 } }'} />
        </label>
      </details>

      {test && (
        <div className={`notice small ${test.ok ? 'ok' : 'error'}`}>
          {test.ok ? (
            <p className="ok">Connected to <b>{test.hostname}</b> as <b>{test.user}</b>. {test.root ? 'Root access: yes.' : 'No root or passwordless sudo: scans will miss root-only data and actions will fail.'}</p>
          ) : (
            <p className="error">Failed: {test.error}</p>
          )}
          {test.hostKeySha256 && test.hostKeySha256 !== f.hostKeySha256 && (
            <p>
              Host key: <code>{test.hostKeySha256}</code>{' '}
              <button className="sm" onClick={() => set({ hostKeySha256: test.hostKeySha256! })}>Pin this key</button>
            </p>
          )}
        </div>
      )}
      {err && <p className="error small">{err}</p>}
      <div className="form-actions">
        <button onClick={() => run('test')} disabled={busy || !password}>{busy ? 'Working…' : 'Test connection'}</button>
        <button className="primary" onClick={() => run('save')} disabled={busy || !password || !f.name || !f.id}>Save</button>
        <button className="subtle" onClick={() => void onDone()}>Cancel</button>
      </div>
      {!password && <p className="muted small">Enter your password at the top to test or save.</p>}
    </div>
  );
}
