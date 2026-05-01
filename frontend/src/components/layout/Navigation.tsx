import { Link, useLocation } from 'react-router-dom';
import { Shield, BarChart3, BookOpen, Settings, Home, Users, AlertTriangle, Activity, Zap, Radio, GitBranch, MessageSquare, Network, ListChecks, Grid3x3, Crosshair, Brain, Search, Share2 } from 'lucide-react';

const navItems = [
  { label: 'Dashboard',   path: '/',           icon: Home,           desc: 'Overview' },
  { label: 'Incidents',   path: '/incidents',  icon: AlertTriangle,  desc: 'Threat feed' },
  { label: 'Triage',      path: '/triage',     icon: ListChecks,     desc: 'Smart queue' },
  { label: 'Correlated',  path: '/correlated', icon: GitBranch,      desc: 'Kill-chain' },
  { label: 'Attack Graph',path: '/graph',      icon: Network,        desc: 'Visual graph' },
  { label: 'Lateral Move',path: '/lateral',    icon: Share2,         desc: 'Entity graph' },
  { label: 'MITRE Matrix',path: '/mitre',      icon: Grid3x3,        desc: 'ATT&CK heatmap' },
  { label: 'Threat Hunt', path: '/hunting',    icon: Search,         desc: 'Hunt workbench' },
  { label: 'Explain AI',  path: '/explain',    icon: Brain,          desc: 'SHAP insights' },
  { label: 'Deception',   path: '/deception',  icon: Crosshair,      desc: 'Honeypots' },
  { label: 'SOC Chat',    path: '/chat',       icon: MessageSquare,  desc: 'AI analyst' },
  { label: 'Analytics',   path: '/analytics',  icon: BarChart3,      desc: 'Detection stats' },
  { label: 'Baselines',   path: '/baselines',  icon: Users,          desc: 'UEBA profiles' },
  { label: 'Playbooks',   path: '/playbooks',  icon: BookOpen,       desc: 'IR automation' },
  { label: 'Settings',    path: '/settings',   icon: Settings,       desc: 'Configuration' },
];

export function Navigation() {
  const location = useLocation();

  return (
    <aside className="fixed left-0 top-0 bottom-0 w-56 flex flex-col z-50"
      style={{ background: 'hsl(var(--sidebar-background))', borderRight: '1px solid hsl(var(--sidebar-border))' }}>

      {/* Logo */}
      <div className="px-5 py-5 border-b border-sidebar-border">
        <Link to="/" className="flex items-center gap-3 group">
          <div className="relative">
            <Shield className="h-7 w-7 text-primary" style={{ filter: 'drop-shadow(0 0 8px hsl(195,100%,50%))' }} />
            <span className="absolute -top-0.5 -right-0.5 h-2 w-2 rounded-full bg-severity-low status-live" />
          </div>
          <div>
            <div className="text-base font-bold text-foreground tracking-tight">
              Risk<span className="text-primary">Fusion</span>
            </div>
            <div className="text-[11px] text-muted-foreground font-mono tracking-wider">AI · SOC PLATFORM</div>
          </div>
        </Link>
      </div>

      {/* Nav */}
      <nav className="flex-1 py-4 px-3 space-y-1 overflow-y-auto">
        <div className="text-[10px] font-semibold uppercase tracking-widest text-muted-foreground px-3 mb-3">Navigation</div>
        {navItems.map(item => {
          const active = location.pathname === item.path || (item.path !== '/' && location.pathname.startsWith(item.path));
          return (
            <Link key={item.path} to={item.path}
              className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-150 group ${
                active
                  ? 'bg-primary/12 text-primary border border-primary/20'
                  : 'text-sidebar-foreground hover:text-foreground hover:bg-sidebar-accent border border-transparent'
              }`}
              style={active ? { boxShadow: '0 0 12px hsla(195,100%,50%,0.1)' } : {}}>
              <item.icon className={`h-4 w-4 flex-shrink-0 ${active ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground'}`} />
              <div className="flex-1 min-w-0">
                <div>{item.label}</div>
                <div className={`text-[10px] font-normal ${active ? 'text-primary/60' : 'text-muted-foreground'}`}>{item.desc}</div>
              </div>
              {active && <div className="h-1.5 w-1.5 rounded-full bg-primary" style={{ boxShadow: '0 0 6px hsl(195,100%,50%)' }} />}
            </Link>
          );
        })}
      </nav>

      {/* Footer status */}
      <div className="px-4 py-4 border-t border-sidebar-border space-y-2">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Radio className="h-3.5 w-3.5 text-severity-low" />
          <span>Pipeline</span>
          <span className="ml-auto font-mono text-severity-low">ACTIVE</span>
        </div>
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Zap className="h-3.5 w-3.5 text-primary" />
          <span>Ollama</span>
          <span className="ml-auto font-mono text-primary">READY</span>
        </div>
        <div className="flex items-center gap-2 text-[10px] text-muted-foreground pt-1 border-t border-sidebar-border">
          <Activity className="h-3 w-3" />
          <span className="font-mono">v2.4.1 · RiskFusion AI</span>
        </div>
      </div>
    </aside>
  );
}
