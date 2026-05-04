import { useState } from "react";
import { useLocation } from "wouter";
import { Search, ShieldAlert, Activity, Crosshair, Shield, GitCompare, Bell, Mail } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import {
  useGetAnalysisHistory,
  useListAlerts,
  getGetAnalysisHistoryQueryKey,
  getListAlertsQueryKey,
} from "@workspace/api-client-react";

export default function Home() {
  const [, setLocation] = useLocation();
  const [domain, setDomain] = useState("");
  const [email, setEmail] = useState(() => {
    try { return localStorage.getItem("osint_notification_email") ?? ""; } catch { return ""; }
  });
  const { data: historyData, isLoading } = useGetAnalysisHistory({ 
    query: { queryKey: getGetAnalysisHistoryQueryKey() } 
  });
  const { data: alertsData } = useListAlerts(
    { unseenOnly: true },
    { query: { queryKey: getListAlertsQueryKey({ unseenOnly: true }) } }
  );
  const unseenCount = alertsData?.unseenCount ?? 0;

  const handleAnalyze = (e: React.FormEvent) => {
    e.preventDefault();
    if (domain.trim()) {
      const path = `/report/${encodeURIComponent(domain.trim())}`;
      setLocation(email.trim() ? `${path}?email=${encodeURIComponent(email.trim())}` : path);
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground flex flex-col items-center pt-16 px-4 sm:px-6">
      {/* Top nav */}
      <div className="fixed top-0 left-0 right-0 z-50 flex items-center justify-end px-6 h-12 border-b border-border/30 bg-background/80 backdrop-blur">
        <Button
          variant="ghost"
          size="sm"
          onClick={() => setLocation("/alerts")}
          className="relative font-mono text-xs text-muted-foreground hover:text-primary"
        >
          <Bell className="w-4 h-4 mr-1.5" />
          ALERTS
          {unseenCount > 0 && (
            <span className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full bg-destructive text-[10px] text-white flex items-center justify-center font-bold">
              {unseenCount > 9 ? "9+" : unseenCount}
            </span>
          )}
        </Button>
      </div>

      <div className="w-full max-w-4xl space-y-12 pt-8">
        {/* Header */}
        <div className="text-center space-y-4">
          <div className="inline-flex items-center justify-center p-3 bg-primary/10 rounded-full mb-4 animate-float">
            <Shield className="w-12 h-12 text-primary" />
          </div>
          <h1 className="text-4xl md:text-5xl font-bold tracking-tighter glitch" data-text="OSINT_DOMAIN_ANALYZER">
            OSINT_DOMAIN_ANALYZER
          </h1>
          <p className="text-muted-foreground max-w-2xl mx-auto font-mono text-sm md:text-base">
            Professional-grade reconnaissance platform. Execute comprehensive threat intelligence 
            analysis on target domains including DNS, IPs, subdomains, open ports, and risk exposure.
          </p>
        </div>

        {/* Search Form */}
        <form onSubmit={handleAnalyze} className="relative w-full max-w-2xl mx-auto group space-y-3">
          <div className="absolute inset-0 bg-primary/20 rounded-md blur-xl transition-all duration-500 opacity-0 group-hover:opacity-100 pointer-events-none"></div>
          <div className="relative flex items-center bg-card border border-primary/30 rounded-md shadow-2xl focus-within:border-primary transition-colors">
            <div className="pl-4">
              <Crosshair className="w-5 h-5 text-primary/70" />
            </div>
            <Input
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="TARGET DOMAIN (e.g. example.com)"
              className="border-0 bg-transparent focus-visible:ring-0 text-lg py-6 font-mono placeholder:text-muted-foreground/50 text-primary"
              data-testid="input-domain"
            />
            <div className="pr-2">
              <Button 
                type="submit" 
                disabled={!domain.trim()}
                className="bg-primary text-primary-foreground hover:bg-primary/90 hover:scan-pulse font-bold rounded"
                data-testid="button-analyze"
              >
                <Search className="w-4 h-4 mr-2" />
                EXECUTE SCAN
              </Button>
            </div>
          </div>
          <div className="relative flex items-center bg-card/60 border border-border/50 rounded-md focus-within:border-primary/60 transition-colors">
            <div className="pl-4">
              <Mail className="w-4 h-4 text-muted-foreground" />
            </div>
            <Input
              type="email"
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                try { localStorage.setItem("osint_notification_email", e.target.value); } catch {}
              }}
              placeholder="Bildirim emaili (kaydedilir)"
              className="border-0 bg-transparent focus-visible:ring-0 py-4 font-mono text-sm placeholder:text-muted-foreground/40"
            />
          </div>
        </form>

        {/* Stats & History */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-8">
          <div className="col-span-1 md:col-span-2">
            <Card className="border-primary/20 bg-card/50 backdrop-blur">
              <CardHeader className="flex flex-row items-center justify-between pb-3">
                <CardTitle className="flex items-center text-sm font-bold uppercase tracking-wider text-muted-foreground">
                  <Activity className="w-4 h-4 mr-2" />
                  Recent Operations
                </CardTitle>
                {historyData && historyData.items.length >= 2 && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setLocation("/compare")}
                    className="font-mono text-xs border-primary/30 hover:bg-primary/10 hover:text-primary"
                  >
                    <GitCompare className="w-3 h-3 mr-1" />
                    COMPARE
                  </Button>
                )}
              </CardHeader>
              <CardContent>
                {isLoading ? (
                  <div className="space-y-4">
                    {[...Array(3)].map((_, i) => (
                      <div key={i} className="h-12 bg-muted/50 rounded animate-pulse" />
                    ))}
                  </div>
                ) : historyData?.items && historyData.items.length > 0 ? (
                  <div className="space-y-2">
                    {historyData.items.slice(0, 8).map((item) => (
                      <button
                        key={item.id}
                        onClick={() => setLocation(`/report/${item.domain}`)}
                        className="w-full flex items-center justify-between p-3 rounded bg-background border border-border hover:border-primary/50 transition-colors text-left group"
                        data-testid={`button-history-${item.id}`}
                      >
                        <div className="flex items-center space-x-3">
                          <span className="font-mono font-medium group-hover:text-primary transition-colors">{item.domain}</span>
                          <span className="text-xs text-muted-foreground font-mono hidden sm:block">#{item.id}</span>
                        </div>
                        <div className="flex items-center space-x-4">
                          <span className="text-xs text-muted-foreground font-mono">
                            {new Date(item.analyzedAt).toLocaleDateString()}
                          </span>
                          <span className={`text-xs px-2 py-1 rounded font-bold uppercase ${
                            item.riskLevel === 'critical' ? 'bg-destructive/20 text-destructive' :
                            item.riskLevel === 'high'     ? 'bg-destructive/20 text-destructive' :
                            item.riskLevel === 'medium'   ? 'bg-amber-700/20 text-amber-700' :
                            'bg-green-500/20 text-green-500'
                          }`}>
                            {item.riskLevel}
                          </span>
                        </div>
                      </button>
                    ))}
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground font-mono text-sm border border-dashed border-border rounded">
                    No recent operations found in database.
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          <div className="space-y-6">
            <Card className="border-primary/20 bg-card/50 backdrop-blur">
              <CardHeader>
                <CardTitle className="flex items-center text-sm font-bold uppercase tracking-wider text-muted-foreground">
                  <ShieldAlert className="w-4 h-4 mr-2" />
                  System Status
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4 font-mono text-sm">
                <div className="flex justify-between items-center pb-2 border-b border-border">
                  <span className="text-muted-foreground">API Connection</span>
                  <span className="text-green-500 font-bold flex items-center">
                    <span className="w-2 h-2 rounded-full bg-green-500 mr-2 animate-pulse"></span>
                    ONLINE
                  </span>
                </div>
                <div className="flex justify-between items-center pb-2 border-b border-border">
                  <span className="text-muted-foreground">Database</span>
                  <span className="text-green-500 font-bold">SECURE</span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-muted-foreground">Scans Executed</span>
                  <span className="text-primary font-bold">{historyData?.total || 0}</span>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}
