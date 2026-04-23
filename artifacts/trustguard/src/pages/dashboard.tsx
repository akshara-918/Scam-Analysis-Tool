import { useEffect, useState } from "react";
import { Link } from "wouter";
import {
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { Shield, ArrowLeft, TrendingUp, AlertTriangle, ShieldCheck, BarChart2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

interface Stats {
  totalAnalyzed: number;
  byType: { scamType: string; count: number }[];
  byClassification: { classification: string; count: number }[];
}

const CLASSIFICATION_COLORS: Record<string, string> = {
  scam: "#ef4444",
  suspicious: "#f59e0b",
  safe: "#22c55e",
};

const TYPE_COLORS = [
  "#6366f1", "#f59e0b", "#ef4444", "#22c55e", "#3b82f6",
  "#ec4899", "#14b8a6", "#f97316", "#8b5cf6", "#06b6d4",
];

export default function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const base = import.meta.env.BASE_URL.replace(/\/$/, "");
    fetch(`${base}/api/scam/stats`)
      .then((r) => r.json())
      .then((data) => {
        setStats(data);
        setLoading(false);
      })
      .catch(() => {
        setError("Failed to load stats");
        setLoading(false);
      });
  }, []);

  const pieData = stats?.byClassification.map((item) => ({
    name: item.classification.charAt(0).toUpperCase() + item.classification.slice(1),
    value: item.count,
    color: CLASSIFICATION_COLORS[item.classification] ?? "#6366f1",
  })) ?? [];

  const scamCount = stats?.byClassification.find((c) => c.classification === "scam")?.count ?? 0;
  const suspiciousCount = stats?.byClassification.find((c) => c.classification === "suspicious")?.count ?? 0;
  const safeCount = stats?.byClassification.find((c) => c.classification === "safe")?.count ?? 0;

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-background pb-20">
      <header className="bg-primary text-primary-foreground py-12 px-4 relative overflow-hidden">
        <div className="absolute inset-0 opacity-10 bg-[radial-gradient(circle_at_top_right,_var(--tw-gradient-stops))] from-blue-400 to-transparent pointer-events-none" />
        <div className="max-w-4xl mx-auto relative z-10">
          <Link href="/" className="inline-flex items-center gap-2 text-blue-200 hover:text-white mb-6 transition-colors text-sm font-medium">
            <ArrowLeft className="w-4 h-4" />
            Back to Analyzer
          </Link>
          <div className="flex items-center gap-4">
            <div className="inline-flex items-center justify-center p-3 bg-white/10 rounded-full ring-1 ring-white/20">
              <BarChart2 className="w-8 h-8 text-blue-200" />
            </div>
            <div>
              <h1 className="text-3xl md:text-4xl font-extrabold tracking-tight">Scam Trends Dashboard</h1>
              <p className="text-blue-200 mt-1">Community-wide scam detection insights</p>
            </div>
          </div>
        </div>
      </header>

      <main className="max-w-4xl mx-auto px-4 -mt-6 relative z-20 space-y-6">

        {loading ? (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4">
            {[1, 2, 3].map((i) => <Skeleton key={i} className="h-28 rounded-xl" />)}
          </div>
        ) : error ? (
          <Card className="border-destructive/50 mt-4">
            <CardContent className="p-8 text-center text-muted-foreground">
              <AlertTriangle className="w-8 h-8 mx-auto mb-2 text-destructive" />
              <p>{error}</p>
            </CardContent>
          </Card>
        ) : stats ? (
          <>
            {/* Summary Cards */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4">
              <Card className="shadow-lg border-0 ring-1 ring-black/5">
                <CardContent className="p-5 text-center">
                  <div className="text-3xl font-extrabold text-primary">{stats.totalAnalyzed}</div>
                  <div className="text-sm text-muted-foreground mt-1 font-medium">Total Analyzed</div>
                </CardContent>
              </Card>
              <Card className="shadow-lg border-0 ring-1 ring-destructive/20 bg-destructive/5">
                <CardContent className="p-5 text-center">
                  <div className="text-3xl font-extrabold text-destructive">{scamCount}</div>
                  <div className="text-sm text-muted-foreground mt-1 font-medium">🚨 Scams</div>
                </CardContent>
              </Card>
              <Card className="shadow-lg border-0 ring-1 ring-yellow-400/20 bg-yellow-50 dark:bg-yellow-950/20">
                <CardContent className="p-5 text-center">
                  <div className="text-3xl font-extrabold text-yellow-600">{suspiciousCount}</div>
                  <div className="text-sm text-muted-foreground mt-1 font-medium">⚠️ Suspicious</div>
                </CardContent>
              </Card>
              <Card className="shadow-lg border-0 ring-1 ring-green-400/20 bg-green-50 dark:bg-green-950/20">
                <CardContent className="p-5 text-center">
                  <div className="text-3xl font-extrabold text-green-600">{safeCount}</div>
                  <div className="text-sm text-muted-foreground mt-1 font-medium">✅ Safe</div>
                </CardContent>
              </Card>
            </div>

            {/* Charts Row */}
            <div className="grid md:grid-cols-2 gap-6">
              {/* Pie Chart */}
              <Card className="shadow-xl border-0 ring-1 ring-black/5">
                <CardHeader className="pb-2">
                  <CardTitle className="text-base font-bold flex items-center gap-2">
                    <Shield className="w-4 h-4 text-primary" />
                    Classification Breakdown
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {pieData.length > 0 ? (
                    <ResponsiveContainer width="100%" height={220}>
                      <PieChart>
                        <Pie
                          data={pieData}
                          cx="50%"
                          cy="50%"
                          innerRadius={55}
                          outerRadius={85}
                          paddingAngle={4}
                          dataKey="value"
                        >
                          {pieData.map((entry, index) => (
                            <Cell key={`cell-${index}`} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip formatter={(value: number) => [`${value} messages`, ""]} />
                        <Legend />
                      </PieChart>
                    </ResponsiveContainer>
                  ) : (
                    <div className="h-[220px] flex items-center justify-center text-muted-foreground text-sm">
                      No data yet — start analyzing messages!
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Top Scam Types */}
              <Card className="shadow-xl border-0 ring-1 ring-black/5">
                <CardHeader className="pb-2">
                  <CardTitle className="text-base font-bold flex items-center gap-2">
                    <TrendingUp className="w-4 h-4 text-destructive" />
                    Top Scam Types
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {stats.byType.length > 0 ? (
                    <ResponsiveContainer width="100%" height={220}>
                      <BarChart
                        data={stats.byType.slice(0, 6)}
                        layout="vertical"
                        margin={{ top: 0, right: 20, left: 0, bottom: 0 }}
                      >
                        <XAxis type="number" tick={{ fontSize: 11 }} />
                        <YAxis
                          dataKey="scamType"
                          type="category"
                          tick={{ fontSize: 10 }}
                          width={90}
                        />
                        <Tooltip />
                        <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                          {stats.byType.slice(0, 6).map((_, index) => (
                            <Cell key={`bar-${index}`} fill={TYPE_COLORS[index % TYPE_COLORS.length]} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  ) : (
                    <div className="h-[220px] flex items-center justify-center text-muted-foreground text-sm">
                      No scam data yet.
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Scam Type List */}
            {stats.byType.length > 0 && (
              <Card className="shadow-xl border-0 ring-1 ring-black/5">
                <CardHeader className="pb-2">
                  <CardTitle className="text-base font-bold flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-yellow-500" />
                    All Detected Scam Types
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex flex-wrap gap-2">
                    {stats.byType.map((item, i) => (
                      <div
                        key={item.scamType}
                        className="flex items-center gap-2 bg-muted px-3 py-2 rounded-full text-sm"
                      >
                        <span
                          className="w-2.5 h-2.5 rounded-full shrink-0"
                          style={{ backgroundColor: TYPE_COLORS[i % TYPE_COLORS.length] }}
                        />
                        <span className="font-medium">{item.scamType}</span>
                        <Badge variant="secondary" className="text-xs px-1.5 py-0">
                          {item.count}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Alert */}
            {scamCount > 0 && (
              <div className="bg-destructive/10 border border-destructive/30 rounded-xl p-4 flex items-start gap-3">
                <AlertTriangle className="w-5 h-5 text-destructive shrink-0 mt-0.5" />
                <div>
                  <p className="font-bold text-destructive text-sm">Community Alert</p>
                  <p className="text-sm text-muted-foreground mt-0.5">
                    Our community has detected <strong>{scamCount} confirmed scams</strong> and <strong>{suspiciousCount} suspicious messages</strong> so far.
                    If you receive a suspicious message, analyze it and report to <strong>1930</strong> (Cybercrime Helpline).
                  </p>
                </div>
              </div>
            )}

            {stats.totalAnalyzed === 0 && (
              <Card className="border-dashed">
                <CardContent className="p-12 text-center">
                  <ShieldCheck className="w-12 h-12 mx-auto text-muted-foreground mb-4" />
                  <p className="text-muted-foreground font-medium">No analyses yet.</p>
                  <p className="text-sm text-muted-foreground mt-1">
                    Go back and analyze a suspicious message to see stats here.
                  </p>
                  <Link href="/" className="mt-4 inline-block text-primary font-semibold hover:underline text-sm">
                    ← Start Analyzing
                  </Link>
                </CardContent>
              </Card>
            )}
          </>
        ) : null}
      </main>
    </div>
  );
}
