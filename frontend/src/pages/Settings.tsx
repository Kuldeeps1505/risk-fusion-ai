import { useState, useEffect, useCallback } from 'react';
import { Slider } from '@/components/ui/slider';
import { Switch } from '@/components/ui/switch';
import { toast } from 'sonner';
import {
  getSystemInfo, getHealth, runDetection,
  getAppSettings, saveAppSettings, testNotification,
  type AppSettings,
} from '@/api/client';
import { RefreshCw, Save, RotateCcw, Zap, Send, CheckCircle, AlertCircle } from 'lucide-react';

const DEFAULTS: AppSettings = {
  detection:        { contamination: 0.05, use_iforest: true, use_copod: true, auto_retrain: 'weekly' },
  fidelity_weights: { anomaly: 30, mitre: 25, ueba: 25, source: 20 },
  thresholds:       { critical: 75, high: 60, medium: 40, low: 25 },
  llm:              { model: 'mistral', temperature: 0.3, max_tokens: 900, ollama_url: 'http://localhost:11434' },
  notifications:    {
    email_enabled: false, email_address: '', email_severities: ['CRITICAL', 'HIGH'],
    slack_enabled: false, slack_channel: '',
    sms_enabled: false, sms_number: '',
  },
};

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="cyber-card p-5 space-y-4">
      <h2 className="section-label">{title}</h2>
      {children}
    </div>
  );
}

export default function SettingsPage() {
  const [settings, setSettings] = useState<AppSettings>(DEFAULTS);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [detecting, setDetecting] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [sysInfo, setSysInfo] = useState<Awaited<ReturnType<typeof getSystemInfo>> | null>(null);
  const [health, setHealth] = useState<Awaited<ReturnType<typeof getHealth>> | null>(null);
  const [testingChannel, setTestingChannel] = useState<string | null>(null);

  // Load settings + system info on mount
  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [s, sys, h] = await Promise.all([
        getAppSettings().catch(() => DEFAULTS),
        getSystemInfo().catch(() => null),
        getHealth().catch(() => null),
      ]);
      setSettings(s);
      setSysInfo(sys);
      setHealth(h);
      setDirty(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadAll(); }, [loadAll]);

  // Patch a nested settings field
  const patch = <S extends keyof AppSettings>(section: S, key: keyof AppSettings[S], value: AppSettings[S][keyof AppSettings[S]]) => {
    setSettings(prev => ({ ...prev, [section]: { ...prev[section], [key]: value } }));
    setDirty(true);
  };

  const weightsTotal = Object.values(settings.fidelity_weights).reduce((a, b) => a + b, 0);

  const handleSave = async () => {
    if (weightsTotal !== 100) { toast.error(`Fidelity weights must sum to 100 (currently ${weightsTotal})`); return; }
    setSaving(true);
    try {
      await saveAppSettings(settings);
      setDirty(false);
      toast.success('Settings saved and applied to backend');
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    setSettings(DEFAULTS);
    setDirty(true);
    toast.message('Reset to defaults — click Save to apply');
  };

  const handleRunDetection = async () => {
    setDetecting(true);
    try {
      const r = await runDetection(1000) as { events_processed?: number };
      toast.success(`Detection complete — ${r.events_processed ?? 0} events scored`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Detection failed');
    } finally {
      setDetecting(false);
    }
  };

  const handleTestNotification = async (channel: 'email' | 'slack' | 'sms') => {
    setTestingChannel(channel);
    try {
      const r = await testNotification(channel);
      toast.success(`Test sent to ${channel}`, { description: r.note });
    } catch (e) {
      toast.error(e instanceof Error ? e.message : `${channel} test failed`);
    } finally {
      setTestingChannel(null);
    }
  };

  const inputCls = "w-full bg-muted border border-border rounded-lg px-3 py-2 text-sm font-mono text-foreground focus:outline-none focus:ring-1 focus:ring-primary transition-colors";
  const labelCls = "text-xs text-muted-foreground uppercase tracking-widest mb-1 block";
  const statusDot = (ok: boolean) => (
    <span className={`h-2 w-2 rounded-full flex-shrink-0 ${ok ? 'bg-severity-low' : 'bg-severity-high animate-pulse'}`} />
  );

  if (loading) return (
    <div className="p-6 flex items-center gap-3">
      <div className="h-4 w-4 rounded-full border-2 border-primary border-t-transparent animate-spin" />
      <p className="text-sm text-muted-foreground">Loading settings…</p>
    </div>
  );

  return (
    <div className="p-6 space-y-5 max-w-4xl">

      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">Settings</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">
            {dirty ? '● Unsaved changes' : '✓ All changes saved'}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={loadAll} disabled={loading}
            className="p-2 rounded hover:bg-muted transition-colors" title="Reload from backend">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
          <button onClick={handleReset}
            className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
            <RotateCcw className="h-3.5 w-3.5" /> Reset defaults
          </button>
          <button onClick={handleSave} disabled={saving || !dirty}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition-colors ${
              dirty
                ? 'bg-primary/15 text-primary border-primary/20 hover:bg-primary/25'
                : 'bg-muted text-muted-foreground border-border opacity-50 cursor-not-allowed'
            }`}>
            <Save className="h-3.5 w-3.5" />
            {saving ? 'Saving…' : 'Save All'}
          </button>
        </div>
      </div>

      {/* Detection Config */}
      <Section title="Detection Config">
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className={labelCls}>Contamination Rate</label>
            <input type="number" step="0.01" min="0.01" max="0.5"
              value={settings.detection.contamination}
              onChange={e => patch('detection', 'contamination', parseFloat(e.target.value) || 0.05)}
              className={inputCls} />
            <p className="text-xs text-muted-foreground mt-1">Expected % of anomalies in data (0.01–0.50)</p>
          </div>
          <div>
            <label className={labelCls}>Auto-Retrain</label>
            <select value={settings.detection.auto_retrain}
              onChange={e => patch('detection', 'auto_retrain', e.target.value)}
              className={inputCls}>
              <option value="never">Never</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
            </select>
          </div>
        </div>

        <div className="flex gap-6">
          {[
            { key: 'use_iforest' as const, label: 'Isolation Forest', desc: 'Tree-based anomaly detection' },
            { key: 'use_copod'   as const, label: 'COPOD',            desc: 'Copula-based outlier detection' },
          ].map(({ key, label, desc }) => (
            <div key={key} className="flex items-center gap-3">
              <Switch checked={settings.detection[key] as boolean}
                onCheckedChange={v => patch('detection', key, v)} />
              <div>
                <p className="text-sm text-foreground font-medium">{label}</p>
                <p className="text-xs text-muted-foreground">{desc}</p>
              </div>
            </div>
          ))}
        </div>

        {/* Fidelity Weights */}
        <div>
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-foreground">Fidelity Weights</h3>
            <span className={`text-xs font-mono font-bold ${weightsTotal === 100 ? 'text-severity-low' : 'text-severity-high'}`}>
              {weightsTotal}/100 {weightsTotal !== 100 && '⚠ must equal 100'}
            </span>
          </div>
          {(Object.entries(settings.fidelity_weights) as [keyof AppSettings['fidelity_weights'], number][]).map(([key, value]) => (
            <div key={key} className="flex items-center gap-4 mb-3">
              <span className="text-sm text-foreground w-20 font-medium">
                {key === 'anomaly' ? 'Anomaly' : key === 'mitre' ? 'MITRE' : key === 'ueba' ? 'UEBA' : 'Source'}
              </span>
              <div className="flex-1">
                <Slider value={[value]} min={5} max={50} step={5}
                  onValueChange={([v]) => patch('fidelity_weights', key, v)} />
              </div>
              <span className="text-sm font-mono text-primary w-10 text-right font-bold">{value}%</span>
            </div>
          ))}
        </div>

        {/* Severity Thresholds */}
        <div>
          <h3 className="text-sm font-semibold text-foreground mb-3">Severity Thresholds (fidelity score)</h3>
          <div className="grid grid-cols-4 gap-3">
            {(Object.entries(settings.thresholds) as [keyof AppSettings['thresholds'], number][]).map(([key, value]) => (
              <div key={key}>
                <label className={`text-xs uppercase font-bold mb-1 block text-severity-${key === 'low' ? 'low' : key}`}>{key} ≥</label>
                <input type="number" min={0} max={100} value={value}
                  onChange={e => patch('thresholds', key, parseInt(e.target.value) || 0)}
                  className={inputCls} />
              </div>
            ))}
          </div>
          <p className="text-xs text-muted-foreground mt-2">Events scoring below LOW threshold are suppressed</p>
        </div>

        <div className="flex items-center gap-3 pt-2 border-t border-border">
          <button onClick={handleRunDetection} disabled={detecting}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors disabled:opacity-50">
            <Zap className="h-3.5 w-3.5" />
            {detecting ? 'Running…' : 'Run Detection Now'}
          </button>
          <span className="text-xs text-muted-foreground">Scores all events in Elasticsearch with current settings</span>
        </div>
      </Section>

      {/* LLM Config */}
      <Section title="LLM / Playbook Config">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div>
            <label className={labelCls}>Model</label>
            <select value={settings.llm.model}
              onChange={e => patch('llm', 'model', e.target.value)}
              className={inputCls}>
              <option value="mistral">mistral (4.4GB)</option>
              <option value="llama3.2:1b">llama3.2:1b (1GB, fast)</option>
              <option value="llama3.1">llama3.1 (4.7GB)</option>
              <option value="gemma2:2b">gemma2:2b (1.6GB)</option>
            </select>
          </div>
          <div>
            <label className={labelCls}>Ollama URL</label>
            <input value={settings.llm.ollama_url}
              onChange={e => patch('llm', 'ollama_url', e.target.value)}
              className={inputCls} placeholder="http://localhost:11434" />
          </div>
          <div>
            <label className={labelCls}>Temperature</label>
            <input type="number" step="0.1" min="0" max="1"
              value={settings.llm.temperature}
              onChange={e => patch('llm', 'temperature', parseFloat(e.target.value) || 0.3)}
              className={inputCls} />
            <p className="text-xs text-muted-foreground mt-1">0 = deterministic, 1 = creative</p>
          </div>
          <div>
            <label className={labelCls}>Max Tokens</label>
            <input type="number" step="100" min="200" max="4000"
              value={settings.llm.max_tokens}
              onChange={e => patch('llm', 'max_tokens', parseInt(e.target.value) || 900)}
              className={inputCls} />
          </div>
        </div>
        <div className="flex items-center gap-3 text-sm">
          {statusDot(health?.playbook_generator === 'enabled')}
          <span className="text-muted-foreground">Playbook generator:</span>
          <span className="font-mono text-foreground">{health?.playbook_generator ?? '…'}</span>
          <span className="text-muted-foreground ml-4">Current model:</span>
          <span className="font-mono text-primary">{settings.llm.model}</span>
        </div>
      </Section>

      {/* Notifications */}
      <Section title="Notifications">
        <p className="text-xs text-muted-foreground -mt-2">
          Config is saved to backend. Actual sending requires SMTP/Slack webhook/Twilio setup.
        </p>

        {/* Email */}
        <div className="space-y-3 pb-4 border-b border-border">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-semibold text-foreground">Email Alerts</p>
              <p className="text-xs text-muted-foreground">Requires SMTP configuration in backend</p>
            </div>
            <Switch checked={settings.notifications.email_enabled}
              onCheckedChange={v => patch('notifications', 'email_enabled', v)} />
          </div>
          {settings.notifications.email_enabled && (
            <div className="space-y-3 pl-4 border-l border-border">
              <div>
                <label className={labelCls}>Email Address</label>
                <input value={settings.notifications.email_address}
                  onChange={e => patch('notifications', 'email_address', e.target.value)}
                  placeholder="security-team@company.com"
                  className={inputCls} />
              </div>
              <div>
                <label className={labelCls}>Alert on severities</label>
                <div className="flex gap-3 mt-1">
                  {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => (
                    <label key={s} className="flex items-center gap-2 text-sm cursor-pointer">
                      <input type="checkbox"
                        checked={settings.notifications.email_severities.includes(s)}
                        onChange={e => {
                          const cur = settings.notifications.email_severities;
                          patch('notifications', 'email_severities',
                            e.target.checked ? [...cur, s] : cur.filter(x => x !== s));
                        }}
                        className="h-4 w-4 rounded accent-primary" />
                      <span className={`font-mono text-xs font-bold text-severity-${s.toLowerCase()}`}>{s}</span>
                    </label>
                  ))}
                </div>
              </div>
              <button onClick={() => handleTestNotification('email')} disabled={testingChannel === 'email'}
                className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors disabled:opacity-50">
                <Send className="h-3.5 w-3.5" />
                {testingChannel === 'email' ? 'Sending…' : 'Send Test'}
              </button>
            </div>
          )}
        </div>

        {/* Slack */}
        <div className="space-y-3 pb-4 border-b border-border">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-semibold text-foreground">Slack Alerts</p>
              <p className="text-xs text-muted-foreground">Requires Slack webhook URL in backend</p>
            </div>
            <Switch checked={settings.notifications.slack_enabled}
              onCheckedChange={v => patch('notifications', 'slack_enabled', v)} />
          </div>
          {settings.notifications.slack_enabled && (
            <div className="space-y-3 pl-4 border-l border-border">
              <div>
                <label className={labelCls}>Channel</label>
                <input value={settings.notifications.slack_channel}
                  onChange={e => patch('notifications', 'slack_channel', e.target.value)}
                  placeholder="#security-alerts"
                  className={inputCls} />
              </div>
              <button onClick={() => handleTestNotification('slack')} disabled={testingChannel === 'slack'}
                className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors disabled:opacity-50">
                <Send className="h-3.5 w-3.5" />
                {testingChannel === 'slack' ? 'Sending…' : 'Send Test'}
              </button>
            </div>
          )}
        </div>

        {/* SMS */}
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-semibold text-foreground">SMS (Critical only)</p>
              <p className="text-xs text-muted-foreground">Requires Twilio/SNS configuration</p>
            </div>
            <Switch checked={settings.notifications.sms_enabled}
              onCheckedChange={v => patch('notifications', 'sms_enabled', v)} />
          </div>
          {settings.notifications.sms_enabled && (
            <div className="space-y-3 pl-4 border-l border-border">
              <div>
                <label className={labelCls}>Phone Number</label>
                <input value={settings.notifications.sms_number}
                  onChange={e => patch('notifications', 'sms_number', e.target.value)}
                  placeholder="+91 98765 43210"
                  className={inputCls} />
              </div>
              <button onClick={() => handleTestNotification('sms')} disabled={testingChannel === 'sms'}
                className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors disabled:opacity-50">
                <Send className="h-3.5 w-3.5" />
                {testingChannel === 'sms' ? 'Sending…' : 'Send Test'}
              </button>
            </div>
          )}
        </div>
      </Section>

      {/* System Status — live */}
      <Section title="System Status">
        <div className="grid grid-cols-2 gap-5">
          <div className="space-y-2.5">
            {[
              { label: 'API',           status: health?.api,                ok: health?.api === 'healthy' },
              { label: 'Elasticsearch', status: sysInfo?.elasticsearch?.status ?? health?.elasticsearch, ok: sysInfo?.elasticsearch?.status === 'healthy' || health?.elasticsearch === 'connected' },
              { label: 'Detection',     status: health?.detection,          ok: health?.detection === 'enabled' },
              { label: 'Playbook AI',   status: health?.playbook_generator, ok: health?.playbook_generator === 'enabled' },
            ].map(h => (
              <div key={h.label} className="flex items-center gap-3 text-sm">
                {statusDot(!!h.ok)}
                <span className="text-muted-foreground w-28">{h.label}</span>
                <span className={`font-mono text-xs ${h.ok ? 'text-severity-low' : 'text-severity-high'}`}>
                  {h.status ?? '…'}
                </span>
              </div>
            ))}
          </div>
          <div className="space-y-2.5 text-sm">
            <div className="flex justify-between">
              <span className="text-muted-foreground">ES Index</span>
              <span className="font-mono text-foreground">{sysInfo?.elasticsearch?.index ?? '…'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Documents</span>
              <span className="font-mono text-foreground">{sysInfo?.elasticsearch?.doc_count?.toLocaleString() ?? '…'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Index size</span>
              <span className="font-mono text-foreground">{sysInfo?.elasticsearch?.store_size ?? '…'}</span>
            </div>
          </div>
        </div>
      </Section>

      {/* Save bar */}
      <div className="flex items-center gap-3 py-4 border-t border-border">
        <button onClick={handleSave} disabled={saving || !dirty}
          className={`flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold border transition-all ${
            dirty
              ? 'bg-primary/15 text-primary border-primary/20 hover:bg-primary/25'
              : 'bg-muted text-muted-foreground border-border opacity-40 cursor-not-allowed'
          }`}>
          {saving ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
          {saving ? 'Saving…' : 'Save All Settings'}
        </button>
        <button onClick={handleReset}
          className="flex items-center gap-2 px-4 py-2.5 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
          <RotateCcw className="h-4 w-4" /> Reset to Defaults
        </button>
        {!dirty && !saving && (
          <span className="flex items-center gap-2 text-xs text-severity-low">
            <CheckCircle className="h-3.5 w-3.5" /> All settings saved
          </span>
        )}
        {dirty && (
          <span className="flex items-center gap-2 text-xs text-severity-medium">
            <AlertCircle className="h-3.5 w-3.5" /> Unsaved changes
          </span>
        )}
      </div>
    </div>
  );
}
