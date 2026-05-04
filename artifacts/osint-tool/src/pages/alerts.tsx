import { useState } from "react";
import { useLocation } from "wouter";
import {
  ArrowLeft, Bell, BellOff, Plus, Minus, Bug, Network,
  Globe, TrendingUp, TrendingDown, Clock, Trash2, Calendar,
  Shield, ChevronDown, ChevronRight, CheckCheck, Mail
} from "lucide-react";
import {
  useListAlerts,
  useMarkAlertSeen,
  useListSchedules,
  useCreateSchedule,
  useDeleteSchedule,
  getListAlertsQueryKey,
  getListSchedulesQueryKey,
  ScanAlert,
  Schedule,
} from "@workspace/api-client-react";
import { useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";

function getRiskColor(level: string) {
  switch (level) {
    case "critical": return "text-destructive";
    case "high":     return "text-orange-500";
    case "medium":   return "text-amber-700";
    case "low":      return "text-green-500";
    default:         return "text-muted-foreground";
  }
}

function AlertCard({ alert, onSeen }: { alert: ScanAlert; onSeen: (id: number) => void }) {
  const [expanded, setExpanded] = useState(false);
  const hasChanges = alert.newCves.length || alert.newPorts.length || alert.removedPorts.length || alert.newSubdomains.length;
  const scoreColor = alert.scoreDelta > 0 ? "text-green-500" : alert.scoreDelta < 0 ? "text-destructive" : "text-muted-foreground";

  return (
    <Card className={`border transition-all ${alert.seen ? "border-border/40 bg-card/30 opacity-60" : "border-primary/30 bg-card/80"}`}>
      <div className="p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            {!alert.seen && <span className="w-2 h-2 rounded-full bg-primary shrink-0 mt-1" />}
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-mono font-bold text-sm">{alert.domain}</span>
                {alert.scoreDelta !== 0 && (
                  <span className={`font-mono text-xs font-bold flex items-center gap-1 ${scoreColor}`}>
                    {alert.scoreDelta > 0 ? <TrendingUp className="w-3 h-3" /> : <TrendingDown className="w-3 h-3" />}
                    {alert.scoreDelta > 0 ? "+" : ""}{alert.scoreDelta} score
                  </span>
                )}
                {alert.newCves.length > 0 && (
                  <Badge className="bg-destructive/20 text-destructive border-destructive/30 text-[10px]">
                    <Bug className="w-2.5 h-2.5 mr-1" />{alert.newCves.length} new CVE{alert.newCves.length > 1 ? "s" : ""}
                  </Badge>
                )}
                {alert.newPorts.length > 0 && (
                  <Badge className="bg-orange-500/20 text-orange-400 border-orange-500/30 text-[10px]">
                    <Plus className="w-2.5 h-2.5 mr-1" />{alert.newPorts.length} port{alert.newPorts.length > 1 ? "s" : ""} opened
                  </Badge>
                )}
                {alert.removedPorts.length > 0 && (
                  <Badge className="bg-green-500/20 text-green-400 border-green-500/30 text-[10px]">
                    <Minus className="w-2.5 h-2.5 mr-1" />{alert.removedPorts.length} port{alert.removedPorts.length > 1 ? "s" : ""} closed
                  </Badge>
                )}
              </div>
              <div className="text-xs text-muted-foreground font-mono mt-1 flex items-center gap-2">
                <Clock className="w-3 h-3" />
                {new Date(alert.createdAt).toLocaleString()}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {hasChanges ? (
              <button
                onClick={() => setExpanded(e => !e)}
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
              </button>
            ) : null}
            {!alert.seen && (
              <Button variant="ghost" size="icon" className="w-7 h-7 text-muted-foreground hover:text-primary" onClick={() => onSeen(alert.id)}>
                <CheckCheck className="w-4 h-4" />
              </Button>
            )}
          </div>
        </div>

        {expanded && hasChanges && (
          <div className="mt-4 pt-4 border-t border-border/30 space-y-3">
            {alert.newCves.length > 0 && (
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-destructive mb-1 flex items-center gap-1">
                  <Bug className="w-3 h-3" /> New CVEs Detected
                </div>
                <div className="flex flex-wrap gap-1">
                  {alert.newCves.map(cve => (
                    <Badge key={cve} variant="outline" className="font-mono text-[10px] border-destructive/30 text-destructive">
                      {cve}
                    </Badge>
                  ))}
                </div>
              </div>
            )}
            {alert.newPorts.length > 0 && (
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-orange-400 mb-1 flex items-center gap-1">
                  <Plus className="w-3 h-3" /> Newly Opened Ports
                </div>
                <div className="flex flex-wrap gap-1">
                  {alert.newPorts.map(p => (
                    <Badge key={p} variant="outline" className="font-mono text-[10px] border-orange-500/30 text-orange-400">{p}</Badge>
                  ))}
                </div>
              </div>
            )}
            {alert.removedPorts.length > 0 && (
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-green-400 mb-1 flex items-center gap-1">
                  <Minus className="w-3 h-3" /> Ports Now Closed
                </div>
                <div className="flex flex-wrap gap-1">
                  {alert.removedPorts.map(p => (
                    <Badge key={p} variant="outline" className="font-mono text-[10px] border-green-500/30 text-green-400">{p}</Badge>
                  ))}
                </div>
              </div>
            )}
            {alert.newSubdomains.length > 0 && (
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-primary/70 mb-1 flex items-center gap-1">
                  <Globe className="w-3 h-3" /> New Subdomains
                </div>
                <div className="flex flex-wrap gap-1">
                  {alert.newSubdomains.slice(0, 10).map(s => (
                    <Badge key={s} variant="outline" className="font-mono text-[10px]">{s}</Badge>
                  ))}
                  {alert.newSubdomains.length > 10 && (
                    <Badge variant="outline" className="font-mono text-[10px] text-muted-foreground">+{alert.newSubdomains.length - 10} more</Badge>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </Card>
  );
}

function ScheduleRow({ schedule, onDelete }: { schedule: Schedule; onDelete: (id: number) => void }) {
  const nextRun = new Date(schedule.nextRunAt);
  const now = new Date();
  const hoursUntil = Math.max(0, Math.round((nextRun.getTime() - now.getTime()) / 3600_000));

  return (
    <div className="flex items-center justify-between p-3 rounded bg-background border border-border/50 hover:border-border transition-colors">
      <div className="flex items-center gap-3 font-mono">
        <div>
          <div className="text-sm font-medium">{schedule.domain}</div>
          <div className="text-xs text-muted-foreground">
            {schedule.frequency} · next run in {hoursUntil}h
            {schedule.lastRunAt && <> · last: {new Date(schedule.lastRunAt).toLocaleDateString()}</>}
          </div>
        </div>
      </div>
      <div className="flex items-center gap-2">
        <Badge variant="outline" className="text-[10px] font-mono uppercase">
          <Calendar className="w-2.5 h-2.5 mr-1" />{schedule.frequency}
        </Badge>
        <Button variant="ghost" size="icon" className="w-7 h-7 text-muted-foreground hover:text-destructive" onClick={() => onDelete(schedule.id)}>
          <Trash2 className="w-3.5 h-3.5" />
        </Button>
      </div>
    </div>
  );
}

export default function Alerts() {
  const [, setLocation] = useLocation();
  const [newDomain, setNewDomain] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [frequency, setFrequency] = useState<"daily" | "weekly">("daily");
  const [showForm, setShowForm] = useState(false);
  const qc = useQueryClient();

  const { data: alertsData, isLoading: alertsLoading } = useListAlerts(
    { unseenOnly: false },
    { query: { queryKey: getListAlertsQueryKey({ unseenOnly: false }) } }
  );
  const { data: schedulesData, isLoading: schedulesLoading } = useListSchedules({
    query: { queryKey: getListSchedulesQueryKey() }
  });

  const markSeen = useMarkAlertSeen({
    mutation: {
      onSuccess: () => qc.invalidateQueries({ queryKey: getListAlertsQueryKey({ unseenOnly: false }) })
    }
  });

  const createSchedule = useCreateSchedule({
    mutation: {
      onSuccess: () => {
        qc.invalidateQueries({ queryKey: getListSchedulesQueryKey() });
        setNewDomain("");
        setNewEmail("");
        setShowForm(false);
      }
    }
  });

  const deleteSchedule = useDeleteSchedule({
    mutation: {
      onSuccess: () => qc.invalidateQueries({ queryKey: getListSchedulesQueryKey() })
    }
  });

  const alerts = alertsData?.items ?? [];
  const schedules = schedulesData?.items ?? [];
  const unseenCount = alertsData?.unseenCount ?? 0;

  function handleMarkAllSeen() {
    alerts.filter(a => !a.seen).forEach(a => markSeen.mutate({ id: a.id }));
  }

  function handleAddSchedule() {
    if (!newDomain.trim()) return;
    createSchedule.mutate({ data: { domain: newDomain.trim(), frequency, email: newEmail.trim() || null } });
  }

  return (
    <div className="min-h-screen bg-background text-foreground pb-20">
      <div className="border-b border-border bg-card/50 backdrop-blur sticky top-0 z-50">
        <div className="max-w-5xl mx-auto px-4 h-14 flex items-center justify-between">
          <Button variant="ghost" size="sm" onClick={() => setLocation("/")} className="font-mono text-muted-foreground hover:text-primary">
            <ArrowLeft className="w-4 h-4 mr-2" />
            HOME
          </Button>
          <div className="font-mono font-bold text-sm tracking-widest text-primary/80">
            OSINT // ALERTS
          </div>
          <div className="w-24" />
        </div>
      </div>

      <div className="max-w-5xl mx-auto px-4 pt-8 space-y-10">

        {/* Page header */}
        <div className="flex items-start justify-between">
          <div className="space-y-1">
            <h1 className="text-3xl font-bold font-mono flex items-center gap-3">
              <Bell className="w-8 h-8 text-primary" />
              Scan Alerts
              {unseenCount > 0 && (
                <Badge className="bg-primary text-primary-foreground font-mono text-xs px-2">{unseenCount}</Badge>
              )}
            </h1>
            <p className="text-muted-foreground font-mono text-sm">
              Automated re-scans detect changes in ports, CVEs, subdomains and risk scores.
            </p>
          </div>
          {unseenCount > 0 && (
            <Button variant="outline" size="sm" onClick={handleMarkAllSeen} className="font-mono text-xs border-border/50">
              <CheckCheck className="w-3.5 h-3.5 mr-1.5" />
              Mark all seen
            </Button>
          )}
        </div>

        {/* Schedules */}
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-mono uppercase tracking-widest text-muted-foreground flex items-center gap-2">
              <Shield className="w-4 h-4" /> Scheduled Re-Scans
            </h2>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setShowForm(v => !v)}
              className="font-mono text-xs border-primary/30 hover:bg-primary/10 hover:text-primary"
            >
              <Plus className="w-3 h-3 mr-1" />
              ADD SCHEDULE
            </Button>
          </div>

          {showForm && (
            <Card className="border-primary/30 bg-primary/5">
              <CardContent className="p-4 space-y-3">
                <div className="flex gap-3 flex-wrap">
                  <Input
                    placeholder="domain.com"
                    value={newDomain}
                    onChange={e => setNewDomain(e.target.value)}
                    onKeyDown={e => e.key === "Enter" && handleAddSchedule()}
                    className="flex-1 min-w-48 font-mono text-sm bg-background border-border/60"
                  />
                  <div className="flex rounded border border-border/60 overflow-hidden">
                    {(["daily", "weekly"] as const).map(f => (
                      <button
                        key={f}
                        onClick={() => setFrequency(f)}
                        className={`px-4 py-2 text-xs font-mono uppercase tracking-wider transition-colors ${
                          frequency === f ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted/50"
                        }`}
                      >
                        {f}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="flex gap-3 flex-wrap items-center">
                  <div className="relative flex-1 min-w-48">
                    <Mail className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-muted-foreground" />
                    <Input
                      type="email"
                      placeholder="alert@email.com (optional)"
                      value={newEmail}
                      onChange={e => setNewEmail(e.target.value)}
                      onKeyDown={e => e.key === "Enter" && handleAddSchedule()}
                      className="pl-8 font-mono text-sm bg-background border-border/60"
                    />
                  </div>
                  <Button
                    onClick={handleAddSchedule}
                    disabled={!newDomain.trim() || createSchedule.isPending}
                    className="font-mono text-xs"
                  >
                    {createSchedule.isPending ? "Saving…" : "Schedule"}
                  </Button>
                </div>
                <p className="text-[11px] text-muted-foreground font-mono">
                  Email is optional — if set, you'll receive a notification whenever changes are detected.
                </p>
              </CardContent>
            </Card>
          )}

          {schedulesLoading ? (
            <div className="space-y-2">{[...Array(2)].map((_, i) => <Skeleton key={i} className="h-14 w-full" />)}</div>
          ) : schedules.length === 0 ? (
            <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
              No schedules yet. Add a domain to start monitoring it automatically.
            </div>
          ) : (
            <div className="space-y-2">
              {schedules.map(s => (
                <ScheduleRow
                  key={s.id}
                  schedule={s}
                  onDelete={id => deleteSchedule.mutate({ id })}
                />
              ))}
            </div>
          )}
        </div>

        {/* Alerts */}
        <div className="space-y-4">
          <h2 className="text-sm font-mono uppercase tracking-widest text-muted-foreground flex items-center gap-2">
            <Bell className="w-4 h-4" /> Change History
          </h2>

          {alertsLoading ? (
            <div className="space-y-3">{[...Array(3)].map((_, i) => <Skeleton key={i} className="h-20 w-full" />)}</div>
          ) : alerts.length === 0 ? (
            <div className="p-12 text-center border border-dashed border-border rounded space-y-3">
              <BellOff className="w-8 h-8 text-muted-foreground mx-auto" />
              <div className="font-mono text-sm text-muted-foreground">
                No alerts yet. Scheduled scans will appear here when changes are detected.
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {alerts.map(a => (
                <AlertCard key={a.id} alert={a} onSeen={id => markSeen.mutate({ id })} />
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
