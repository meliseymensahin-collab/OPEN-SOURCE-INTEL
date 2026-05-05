import {
  Radar,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  ResponsiveContainer,
} from "recharts";

interface Breakdown {
  networkSecurity: number;
  dnsSecurity: number;
  emailSecurity: number;
  sslSecurity: number;
}

interface Props {
  overall: number;
  level: string;
  breakdown: Breakdown;
}

function scoreColor(score: number) {
  if (score >= 80) return "#16a34a";
  if (score >= 60) return "#d97706";
  return "#dc2626";
}

function levelColor(level: string) {
  const l = level.toLowerCase();
  if (l === "low") return "text-green-600";
  if (l === "medium") return "text-amber-600";
  return "text-red-600";
}

export function SecurityRadar({ overall, level, breakdown }: Props) {
  const data = [
    { subject: "Network", value: breakdown.networkSecurity },
    { subject: "DNS", value: breakdown.dnsSecurity },
    { subject: "Email", value: breakdown.emailSecurity },
    { subject: "SSL", value: breakdown.sslSecurity },
  ];

  const color = scoreColor(overall);
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const dashoffset = circumference * (1 - overall / 100);

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6 py-2">
      {/* Circular gauge */}
      <div className="relative flex-shrink-0 w-40 h-40">
        <svg viewBox="0 0 140 140" className="w-40 h-40 -rotate-90">
          <circle cx="70" cy="70" r={radius} fill="none" stroke="currentColor"
            strokeWidth="10" className="text-border/30" />
          <circle cx="70" cy="70" r={radius} fill="none"
            stroke={color} strokeWidth="10"
            strokeDasharray={circumference}
            strokeDashoffset={dashoffset}
            strokeLinecap="round"
            style={{ transition: "stroke-dashoffset 0.8s ease" }} />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-3xl font-bold font-mono" style={{ color }}>{overall}</span>
          <span className={`text-xs font-mono uppercase tracking-widest mt-0.5 ${levelColor(level)}`}>
            {level}
          </span>
        </div>
      </div>

      {/* Radar chart */}
      <div className="flex-1 w-full" style={{ minHeight: 180 }}>
        <ResponsiveContainer width="100%" height={180}>
          <RadarChart data={data} margin={{ top: 10, right: 20, bottom: 10, left: 20 }}>
            <PolarGrid stroke="hsl(var(--border))" strokeOpacity={0.5} />
            <PolarAngleAxis
              dataKey="subject"
              tick={{ fontSize: 11, fontFamily: "monospace", fill: "hsl(var(--muted-foreground))" }}
            />
            <Radar
              name="Security"
              dataKey="value"
              stroke={color}
              fill={color}
              fillOpacity={0.18}
              strokeWidth={2}
            />
          </RadarChart>
        </ResponsiveContainer>
      </div>

      {/* Legend */}
      <div className="flex flex-col gap-2 text-xs font-mono flex-shrink-0">
        {data.map((d) => (
          <div key={d.subject} className="flex items-center gap-2">
            <div className="w-2 h-2 rounded-full" style={{ backgroundColor: scoreColor(d.value) }} />
            <span className="text-muted-foreground w-16">{d.subject}</span>
            <span className="font-bold" style={{ color: scoreColor(d.value) }}>{d.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
