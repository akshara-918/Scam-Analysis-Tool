import { useState, useEffect, useRef, useMemo } from "react";
import { Link } from "wouter";
import {
  Shield, ShieldAlert, ShieldCheck, AlertTriangle, Mic, History,
  CheckCircle2, ChevronRight, Info, ImagePlus, X, ExternalLink, BarChart2, Share2, Link2,
} from "lucide-react";

const SUSPICIOUS_TLDS = [".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".ru", ".top", ".click", ".loan", ".bid", ".win", ".download", ".stream"];
const INDIAN_SERVICES = ["sbi", "hdfc", "icici", "pnb", "ubi", "boi", "paytm", "phonepay", "gpay", "npci", "irctc", "aadhaar", "aadhar", "jio", "airtel", "uidai", "incometax"];

function analyzeUrlInstant(url: string): { flags: { text: string; severity: "high" | "medium" }[]; score: number } {
  if (!url.trim()) return { flags: [], score: 0 };
  const flags: { text: string; severity: "high" | "medium" }[] = [];
  let score = 0;
  try {
    const fullUrl = url.startsWith("http") ? url : "https://" + url;
    const u = new URL(fullUrl);
    const host = u.hostname.toLowerCase();
    const full = url.toLowerCase();
    if (u.protocol === "http:") {
      flags.push({ text: "HTTP (not secure)", severity: "high" });
      score += 30;
    }
    const suspTLD = SUSPICIOUS_TLDS.find((tld) => host.endsWith(tld));
    if (suspTLD) {
      flags.push({ text: `Suspicious TLD: ${suspTLD}`, severity: "high" });
      score += 35;
    }
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) {
      flags.push({ text: "IP address used (no domain name)", severity: "high" });
      score += 40;
    }
    const lookalike = INDIAN_SERVICES.find(
      (svc) => host.includes(svc) && !host.endsWith(`.co.in`) && host !== `${svc}.com` && host !== `www.${svc}.com` && host !== `${svc}.co.in`
    );
    if (lookalike) {
      flags.push({ text: `Possible "${lookalike}" lookalike domain`, severity: "high" });
      score += 40;
    }
    const suspKeywords = ["verify", "update", "login", "kyc", "confirm", "otp", "prize", "claim", "win", "reward", "free"];
    const foundKw = suspKeywords.find((kw) => full.includes(kw));
    if (foundKw) {
      flags.push({ text: `Suspicious keyword in URL: "${foundKw}"`, severity: "medium" });
      score += 20;
    }
    if (url.length > 100) {
      flags.push({ text: "Unusually long URL", severity: "medium" });
      score += 15;
    }
    if (host.split(".").length > 3) {
      flags.push({ text: "Multiple subdomains detected", severity: "medium" });
      score += 15;
    }
  } catch {
    if (url.trim().length > 5) {
      flags.push({ text: "Could not parse URL structure", severity: "medium" });
      score += 10;
    }
  }
  return { flags, score: Math.min(score, 100) };
}

const HIGH_RISK_KEYWORDS = [
  "otp","upi","pin","password","aadhar","aadhaar","pan card","kyc","account blocked",
  "suspended","click here","click now","claim now","verify now","limited time",
  "prize","lottery","winner","won","reward","free gift","lucky draw","jackpot",
  "urgent","immediately","asap","don't delay","last chance","expire","block",
  "arrested","police","court","cbdt","income tax notice","refund","cashback offer",
  "send money","transfer","recharge","₹","rs.","lakh","crore","bitcoin","crypto",
];

const MEDIUM_RISK_KEYWORDS = [
  "link","tap","update","confirm","call","payment","bank","loan","job offer",
  "work from home","part time","earn","investment","profit","double","insurance",
  "registration","fee","deposit","withdraw","account","number","share","forward",
];

function detectKeywords(text: string): { high: string[]; medium: string[] } {
  const lower = text.toLowerCase();
  const high = HIGH_RISK_KEYWORDS.filter((k) => lower.includes(k));
  const medium = MEDIUM_RISK_KEYWORDS.filter((k) => lower.includes(k) && !high.includes(k));
  return { high, medium };
}
import {
  useAnalyzeMessage, useGetAnalysisHistory, useGetAnalysisById, getGetAnalysisHistoryQueryKey,
  AnalyzeMessageBodyMode, AnalysisResult,
} from "@workspace/api-client-react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import {
  Card, CardContent, CardHeader, CardTitle, CardDescription, CardFooter,
} from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ScrollArea } from "@/components/ui/scroll-area";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import { Language, translations } from "@/lib/translations";

const MODE_ICONS: Record<AnalyzeMessageBodyMode, string> = {
  parent: "👨‍👩‍👧",
  student: "🎓",
  professional: "💼",
};

interface ScamStats {
  totalAnalyzed: number;
  byType: { scamType: string; count: number }[];
  byClassification: { classification: string; count: number }[];
}

export default function Home() {
  const [message, setMessage] = useState("");
  const [mode, setMode] = useState<AnalyzeMessageBodyMode>("parent");
  const [language, setLanguage] = useState<Language>(() => {
    const VALID_LANGUAGES: Language[] = ["english", "hindi", "tamil", "telugu", "bengali"];
    const stored = localStorage.getItem("trustguard-language") as Language;
    return VALID_LANGUAGES.includes(stored) ? stored : "english";
  });
  const [isRecording, setIsRecording] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [imagePreview, setImagePreview] = useState<string | null>(null);
  const [isImageAnalyzing, setIsImageAnalyzing] = useState(false);
  const [stats, setStats] = useState<ScamStats | null>(null);
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);
  const [inputTab, setInputTab] = useState<"message" | "url" | "screenshot">("message");
  const [urlInput, setUrlInput] = useState("");
  const [isUrlAnalyzing, setIsUrlAnalyzing] = useState(false);

  const t = translations[language];

  const MODES: { id: AnalyzeMessageBodyMode }[] = [
    { id: "parent" },
    { id: "student" },
    { id: "professional" },
  ];

  const analyzeMutation = useAnalyzeMessage();
  const queryClient = useQueryClient();
  const { data: history, isLoading: historyLoading } = useGetAnalysisHistory();
  const { data: historyDetail, isLoading: detailLoading, isError: detailError } = useGetAnalysisById(
    selectedHistoryId ?? "",
    { query: { enabled: !!selectedHistoryId } }
  );
  const recognitionRef = useRef<any>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    localStorage.setItem("trustguard-language", language);
  }, [language]);

  useEffect(() => {
    const base = import.meta.env.BASE_URL.replace(/\/$/, "");
    fetch(`${base}/api/scam/stats`)
      .then((r) => r.json())
      .then(setStats)
      .catch(() => {});
  }, [result]);

  useEffect(() => {
    if (typeof window !== "undefined" && ("SpeechRecognition" in window || "webkitSpeechRecognition" in window)) {
      const SpeechRecognition = window.SpeechRecognition || (window as any).webkitSpeechRecognition;
      recognitionRef.current = new SpeechRecognition();
      recognitionRef.current.continuous = true;
      recognitionRef.current.interimResults = true;

      recognitionRef.current.onresult = (event: any) => {
        let transcript = "";
        for (let i = 0; i < event.results.length; i++) {
          transcript += event.results[i][0].transcript;
        }
        setMessage(transcript);
      };

      recognitionRef.current.onerror = () => setIsRecording(false);
      recognitionRef.current.onend = () => setIsRecording(false);
    }
  }, []);

  const toggleRecording = () => {
    if (!recognitionRef.current) {
      toast.error(t.toastVoiceUnsupported);
      return;
    }
    if (isRecording) {
      recognitionRef.current.stop();
      setIsRecording(false);
    } else {
      setMessage("");
      recognitionRef.current.start();
      setIsRecording(true);
      toast.info(t.toastListening);
    }
  };

  const handleImageSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) {
      toast.error("Image too large. Please use an image under 10MB.");
      return;
    }
    setImageFile(file);
    const reader = new FileReader();
    reader.onload = () => setImagePreview(reader.result as string);
    reader.readAsDataURL(file);
  };

  const clearImage = () => {
    setImageFile(null);
    setImagePreview(null);
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const handleImageAnalyze = async () => {
    if (!imageFile) return;
    setIsImageAnalyzing(true);
    setResult(null);

    try {
      const reader = new FileReader();
      const base64 = await new Promise<string>((resolve, reject) => {
        reader.onload = () => {
          const dataUrl = reader.result as string;
          resolve(dataUrl.split(",")[1]);
        };
        reader.onerror = reject;
        reader.readAsDataURL(imageFile);
      });

      const base = import.meta.env.BASE_URL.replace(/\/$/, "");
      const resp = await fetch(`${base}/api/scam/analyze-image`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          imageBase64: base64,
          mimeType: imageFile.type,
          mode,
          language,
        }),
      });

      if (!resp.ok) throw new Error("Image analysis failed");
      const data = await resp.json();
      setResult(data);
      queryClient.invalidateQueries({ queryKey: getGetAnalysisHistoryQueryKey() });
      toast.success(t.toastAnalysisComplete);
    } catch {
      toast.error(t.toastAnalysisFailed);
    } finally {
      setIsImageAnalyzing(false);
    }
  };

  const handleAnalyze = () => {
    if (!message.trim()) {
      toast.error(t.toastEnterMessage);
      return;
    }
    setResult(null);
    analyzeMutation.mutate({ data: { message, mode, language } }, {
      onSuccess: (data) => {
        setResult(data);
        queryClient.invalidateQueries({ queryKey: getGetAnalysisHistoryQueryKey() });
        toast.success(t.toastAnalysisComplete);
      },
      onError: () => toast.error(t.toastAnalysisFailed),
    });
  };

  const classificationLabel = (c: string) => {
    if (c === "safe") return t.classification.safe;
    if (c === "suspicious") return t.classification.suspicious;
    if (c === "scam") return t.classification.scam;
    return c;
  };

  const getSimilarScamCount = (scamType: string): number => {
    if (!stats) return 0;
    const match = stats.byType.find((s) => s.scamType === scamType);
    return match?.count ?? 0;
  };

  const isAnalyzing = analyzeMutation.isPending || isImageAnalyzing || isUrlAnalyzing;

  const liveKeywords = useMemo(() => {
    if (message.trim().length < 6) return { high: [], medium: [] };
    return detectKeywords(message);
  }, [message]);

  const liveScore = Math.min(100, liveKeywords.high.length * 18 + liveKeywords.medium.length * 7);

  const handleWhatsAppShare = () => {
    if (!result) return;
    const text = (t as any).shareWhatsAppMessage(
      result.classification,
      result.dangerScore,
      result.scamType,
      result.scamIndicators,
    );
    const url = `https://wa.me/?text=${encodeURIComponent(text)}`;
    window.open(url, "_blank");
  };

  const urlInstantFlags = useMemo(() => analyzeUrlInstant(urlInput), [urlInput]);

  const handleUrlAnalyze = async () => {
    const trimmed = urlInput.trim();
    if (!trimmed) {
      toast.error((t as any).toastEnterUrl ?? "Please paste a URL to analyze.");
      return;
    }
    setIsUrlAnalyzing(true);
    setResult(null);
    try {
      const base = import.meta.env.BASE_URL.replace(/\/$/, "");
      const resp = await fetch(`${base}/api/scam/analyze-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: trimmed, mode, language }),
      });
      if (!resp.ok) throw new Error("URL analysis failed");
      const data = await resp.json();
      setResult(data);
      queryClient.invalidateQueries({ queryKey: getGetAnalysisHistoryQueryKey() });
      toast.success(t.toastAnalysisComplete);
    } catch {
      toast.error(t.toastAnalysisFailed);
    } finally {
      setIsUrlAnalyzing(false);
    }
  };

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-background pb-20">

      {/* Permanent Cybercrime Helpline Top Banner */}
      <div className="bg-red-700 text-white text-sm py-2 px-4">
        <div className="max-w-4xl mx-auto flex flex-wrap items-center justify-center gap-x-6 gap-y-1 text-center">
          <span className="flex items-center gap-2 font-semibold">
            {t.helplineBanner}
            <a
              href="tel:1930"
              className="text-yellow-300 font-extrabold text-base hover:text-yellow-100 transition-colors underline underline-offset-2"
            >
              {t.helplineNumber}
            </a>
            <span className="text-red-200 font-normal text-xs">({t.helplineTollfree})</span>
          </span>
          <span className="hidden sm:inline text-red-400">|</span>
          <span className="flex items-center gap-2">
            {t.helplinePortal}
            <a
              href="https://cybercrime.gov.in"
              target="_blank"
              rel="noopener noreferrer"
              className="text-yellow-300 font-semibold hover:text-yellow-100 transition-colors underline underline-offset-2"
            >
              {t.helplinePortalUrl}
            </a>
          </span>
        </div>
      </div>

      <header className="bg-primary text-primary-foreground py-16 px-4 relative overflow-hidden">
        <div className="absolute inset-0 opacity-10 bg-[radial-gradient(circle_at_top_right,_var(--tw-gradient-stops))] from-blue-400 to-transparent pointer-events-none" />
        <div className="max-w-4xl mx-auto relative z-10 text-center">
          <div className="inline-flex items-center justify-center p-3 bg-white/10 rounded-full mb-6 ring-1 ring-white/20">
            <Shield className="w-8 h-8 text-blue-200" />
          </div>
          <h1 className="text-4xl md:text-5xl font-extrabold mb-4 tracking-tight">TrustGuard AI+</h1>
          <p className="text-xl md:text-2xl font-medium text-blue-100 mb-2">{t.tagline}</p>
          <p className="text-lg text-blue-200/80 uppercase tracking-widest font-semibold text-sm">{t.subTagline}</p>

          <div className="mt-6 flex items-center justify-center gap-3 flex-wrap">
            <div className="inline-flex items-center bg-white/10 rounded-full p-1 ring-1 ring-white/20 gap-1">
              <button
                onClick={() => setLanguage("english")}
                className={cn(
                  "px-4 py-1.5 rounded-full text-sm font-semibold transition-all",
                  language === "english" ? "bg-white text-primary" : "text-blue-100 hover:text-white"
                )}
              >
                EN
              </button>
              <button
                onClick={() => setLanguage("hindi")}
                className={cn(
                  "px-4 py-1.5 rounded-full text-sm font-semibold transition-all",
                  language === "hindi" ? "bg-white text-primary" : "text-blue-100 hover:text-white"
                )}
              >
                हिं
              </button>
              <button
                onClick={() => setLanguage("tamil")}
                className={cn(
                  "px-4 py-1.5 rounded-full text-sm font-semibold transition-all",
                  language === "tamil" ? "bg-white text-primary" : "text-blue-100 hover:text-white"
                )}
              >
                தமி
              </button>
              <button
                onClick={() => setLanguage("telugu")}
                className={cn(
                  "px-4 py-1.5 rounded-full text-sm font-semibold transition-all",
                  language === "telugu" ? "bg-white text-primary" : "text-blue-100 hover:text-white"
                )}
              >
                తెలు
              </button>
              <button
                onClick={() => setLanguage("bengali")}
                className={cn(
                  "px-4 py-1.5 rounded-full text-sm font-semibold transition-all",
                  language === "bengali" ? "bg-white text-primary" : "text-blue-100 hover:text-white"
                )}
              >
                বাং
              </button>
            </div>

            <Link
              href="/dashboard"
              className="inline-flex items-center gap-2 bg-white/10 hover:bg-white/20 transition-colors rounded-full px-4 py-2 text-sm font-semibold text-blue-100 hover:text-white ring-1 ring-white/20"
            >
              <BarChart2 className="w-4 h-4" />
              {t.viewDashboard}
            </Link>
          </div>

          {stats && stats.totalAnalyzed > 0 && (
            <div className="mt-4 inline-flex items-center gap-2 bg-white/10 rounded-full px-4 py-2 text-sm text-blue-200">
              <Shield className="w-4 h-4" />
              <span><strong className="text-white">{stats.totalAnalyzed}</strong> messages analyzed by our community</span>
            </div>
          )}
        </div>
      </header>

      <main className="max-w-4xl mx-auto px-4 -mt-8 relative z-20 space-y-8">

        {/* Input Section */}
        <Card className="shadow-xl border-0 ring-1 ring-black/5">
          <CardHeader className="pb-4">
            <CardTitle className="text-xl font-bold">{t.whoChecking}</CardTitle>
            <CardDescription>{t.selectProfile}</CardDescription>
            <div className="grid grid-cols-3 gap-3 pt-4">
              {MODES.map((m) => (
                <button
                  key={m.id}
                  onClick={() => setMode(m.id)}
                  data-testid={`mode-selector-${m.id}`}
                  className={cn(
                    "flex flex-col items-center justify-center p-4 rounded-xl border-2 transition-all text-center",
                    mode === m.id
                      ? "border-primary bg-primary/5 text-primary shadow-sm"
                      : "border-border bg-card text-muted-foreground hover:border-primary/30 hover:bg-muted"
                  )}
                >
                  <span className="text-2xl mb-2">{MODE_ICONS[m.id]}</span>
                  <span className="font-semibold text-sm">{t.modes[m.id].label}</span>
                </button>
              ))}
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* Input Tabs */}
            <div className="flex gap-1 bg-muted rounded-xl p-1">
              {([
                { id: "message", icon: "💬", label: (t as any).inputTabMessage ?? "💬 Message" },
                { id: "url", icon: "🔗", label: (t as any).inputTabUrl ?? "🔗 URL / Link" },
                { id: "screenshot", icon: "📷", label: (t as any).inputTabScreenshot ?? "📷 Screenshot" },
              ] as const).map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => { setInputTab(tab.id); setResult(null); }}
                  className={cn(
                    "flex-1 flex items-center justify-center gap-1.5 py-2 px-2 rounded-lg text-xs sm:text-sm font-semibold transition-all",
                    inputTab === tab.id
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {/* Tab: Message */}
            {inputTab === "message" && (
              <>
                <div className="space-y-2">
                  <label className="text-sm font-semibold flex items-center justify-between">
                    <span>{t.pasteMessage}</span>
                    <button
                      onClick={() => setMessage("")}
                      className="text-xs text-muted-foreground hover:text-foreground"
                      data-testid="button-clear"
                    >
                      {t.clear}
                    </button>
                  </label>
                  <div className="relative">
                    <Textarea
                      value={message}
                      onChange={(e) => setMessage(e.target.value)}
                      placeholder={t.placeholder}
                      className="min-h-[140px] text-lg resize-none pr-12 p-4 shadow-inner"
                      data-testid="input-message"
                    />
                    <Button
                      size="icon"
                      variant={isRecording ? "destructive" : "secondary"}
                      className="absolute bottom-4 right-4 rounded-full shadow-md"
                      onClick={toggleRecording}
                      data-testid="button-voice"
                    >
                      <Mic className={cn("w-5 h-5", isRecording && "animate-pulse")} />
                    </Button>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  {t.suggestions.map((sug, idx) => (
                    <Badge
                      key={idx}
                      variant="secondary"
                      className="cursor-pointer hover:bg-primary/10 hover:text-primary transition-colors px-3 py-1.5 text-xs font-medium"
                      onClick={() => setMessage(sug)}
                      data-testid={`badge-suggestion-${idx}`}
                    >
                      {sug.substring(0, 30)}...
                    </Badge>
                  ))}
                </div>

                {/* Live Risk Detector */}
                {message.trim().length >= 6 && (
                  <div
                    className={cn(
                      "rounded-xl border p-3 space-y-2 transition-all duration-300",
                      liveKeywords.high.length > 0
                        ? "bg-red-50 dark:bg-red-950/20 border-red-200 dark:border-red-800"
                        : liveKeywords.medium.length > 0
                        ? "bg-yellow-50 dark:bg-yellow-950/20 border-yellow-200 dark:border-yellow-800"
                        : "bg-green-50 dark:bg-green-950/20 border-green-200 dark:border-green-800"
                    )}
                    data-testid="live-risk-detector"
                  >
                    <div className="flex items-center justify-between">
                      <span className={cn(
                        "text-xs font-bold flex items-center gap-1.5",
                        liveKeywords.high.length > 0 ? "text-red-600" :
                        liveKeywords.medium.length > 0 ? "text-yellow-600" : "text-green-600"
                      )}>
                        {liveKeywords.high.length > 0 ? "🔴" :
                         liveKeywords.medium.length > 0 ? "🟡" : "🟢"}
                        {t.liveDetector}
                      </span>
                      <span className={cn(
                        "text-xs font-bold",
                        liveKeywords.high.length > 0 ? "text-red-600" :
                        liveKeywords.medium.length > 0 ? "text-yellow-600" : "text-green-600"
                      )}>
                        {liveScore}/100
                      </span>
                    </div>

                    {/* Mini live score bar */}
                    <div className="w-full h-1.5 bg-black/10 rounded-full overflow-hidden">
                      <div
                        className={cn(
                          "h-full rounded-full transition-all duration-500",
                          liveKeywords.high.length > 0 ? "bg-red-500" :
                          liveKeywords.medium.length > 0 ? "bg-yellow-500" : "bg-green-500"
                        )}
                        style={{ width: `${liveScore}%` }}
                      />
                    </div>

                    {(liveKeywords.high.length > 0 || liveKeywords.medium.length > 0) ? (
                      <div className="flex flex-wrap gap-1.5">
                        {liveKeywords.high.map((kw) => (
                          <span key={kw} className="text-[11px] bg-red-100 dark:bg-red-900/40 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-700 px-2 py-0.5 rounded-full font-semibold">
                            🚨 {kw}
                          </span>
                        ))}
                        {liveKeywords.medium.map((kw) => (
                          <span key={kw} className="text-[11px] bg-yellow-100 dark:bg-yellow-900/40 text-yellow-700 dark:text-yellow-300 border border-yellow-200 dark:border-yellow-700 px-2 py-0.5 rounded-full font-semibold">
                            ⚠️ {kw}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-green-600 dark:text-green-400">{t.liveDetectorClean}</p>
                    )}
                  </div>
                )}
              </>
            )}

            {/* Tab: URL */}
            {inputTab === "url" && (
              <div className="space-y-4">
                <div className="space-y-2">
                  <label className="text-sm font-semibold flex items-center gap-2">
                    <Link2 className="w-4 h-4 text-blue-500" />
                    Paste suspicious URL or link
                  </label>
                  <input
                    type="url"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder={(t as any).urlPlaceholder ?? "e.g. http://sbi-update.xyz/verify-kyc"}
                    className="w-full rounded-lg border border-border bg-background px-4 py-3 text-base shadow-inner focus:outline-none focus:ring-2 focus:ring-primary/40"
                    data-testid="input-url"
                    onKeyDown={(e) => e.key === "Enter" && handleUrlAnalyze()}
                  />
                </div>

                {/* Instant URL Scan */}
                {urlInput.trim().length > 5 && (
                  <div className={cn(
                    "rounded-xl border p-3 space-y-2 transition-all duration-300",
                    urlInstantFlags.flags.some(f => f.severity === "high")
                      ? "bg-red-50 dark:bg-red-950/20 border-red-200 dark:border-red-800"
                      : urlInstantFlags.flags.length > 0
                      ? "bg-yellow-50 dark:bg-yellow-950/20 border-yellow-200 dark:border-yellow-800"
                      : "bg-green-50 dark:bg-green-950/20 border-green-200 dark:border-green-800"
                  )}>
                    <div className="flex items-center justify-between">
                      <span className={cn(
                        "text-xs font-bold flex items-center gap-1.5",
                        urlInstantFlags.flags.some(f => f.severity === "high") ? "text-red-600"
                          : urlInstantFlags.flags.length > 0 ? "text-yellow-600" : "text-green-600"
                      )}>
                        {urlInstantFlags.flags.some(f => f.severity === "high") ? "🔴"
                          : urlInstantFlags.flags.length > 0 ? "🟡" : "🟢"}
                        {(t as any).urlInstantCheck ?? "Instant URL Scan"}
                      </span>
                      <span className={cn(
                        "text-xs font-bold",
                        urlInstantFlags.flags.some(f => f.severity === "high") ? "text-red-600"
                          : urlInstantFlags.flags.length > 0 ? "text-yellow-600" : "text-green-600"
                      )}>
                        {urlInstantFlags.score}/100
                      </span>
                    </div>
                    <div className="w-full h-1.5 bg-black/10 rounded-full overflow-hidden">
                      <div
                        className={cn(
                          "h-full rounded-full transition-all duration-500",
                          urlInstantFlags.flags.some(f => f.severity === "high") ? "bg-red-500"
                            : urlInstantFlags.flags.length > 0 ? "bg-yellow-500" : "bg-green-500"
                        )}
                        style={{ width: `${urlInstantFlags.score}%` }}
                      />
                    </div>
                    {urlInstantFlags.flags.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {urlInstantFlags.flags.map((f, i) => (
                          <span
                            key={i}
                            className={cn(
                              "text-[11px] px-2 py-0.5 rounded-full font-semibold border",
                              f.severity === "high"
                                ? "bg-red-100 dark:bg-red-900/40 text-red-700 dark:text-red-300 border-red-200 dark:border-red-700"
                                : "bg-yellow-100 dark:bg-yellow-900/40 text-yellow-700 dark:text-yellow-300 border-yellow-200 dark:border-yellow-700"
                            )}
                          >
                            {f.severity === "high" ? "🚨" : "⚠️"} {f.text}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-green-600 dark:text-green-400">
                        {(t as any).urlCheckSafe ?? "URL appears clean"}
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Tab: Screenshot */}
            {inputTab === "screenshot" && (
              <div className="border-2 border-dashed border-border rounded-xl p-4 space-y-3 bg-muted/30">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-muted-foreground flex items-center gap-2">
                    <ImagePlus className="w-4 h-4" />
                    {t.orUploadImage}
                  </span>
                  {imageFile && (
                    <button onClick={clearImage} className="text-xs text-muted-foreground hover:text-destructive flex items-center gap-1">
                      <X className="w-3 h-3" /> Remove
                    </button>
                  )}
                </div>
                {imagePreview ? (
                  <div className="relative">
                    <img
                      src={imagePreview}
                      alt="Screenshot to analyze"
                      className="max-h-48 rounded-lg object-contain w-full border border-border bg-white"
                    />
                    <div className="mt-2 flex items-center gap-2 text-sm text-green-600 font-medium">
                      <CheckCircle2 className="w-4 h-4" />
                      {t.imageSelected}
                    </div>
                  </div>
                ) : (
                  <button
                    onClick={() => fileInputRef.current?.click()}
                    className="w-full py-6 flex flex-col items-center gap-2 rounded-lg border-2 border-dashed border-primary/30 hover:border-primary/60 hover:bg-primary/5 transition-all text-primary/70 hover:text-primary"
                    data-testid="button-upload-image"
                  >
                    <ImagePlus className="w-8 h-8" />
                    <span className="text-sm font-semibold">{t.uploadScreenshot}</span>
                    <span className="text-xs text-muted-foreground">PNG, JPG, JPEG up to 10MB</span>
                  </button>
                )}
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/jpg,image/webp"
                  onChange={handleImageSelect}
                  className="hidden"
                  data-testid="input-image-file"
                />
              </div>
            )}
          </CardContent>

          <CardFooter className="bg-muted/30 pt-6">
            {inputTab === "message" && (
              <Button
                size="lg"
                className="w-full text-lg h-14 font-bold shadow-lg"
                onClick={handleAnalyze}
                disabled={isAnalyzing || !message.trim()}
                data-testid="button-analyze"
              >
                {analyzeMutation.isPending ? (
                  <span className="flex items-center gap-2">
                    <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    {t.analyzingThreat}
                  </span>
                ) : (
                  <span className="flex items-center gap-2">
                    <ShieldAlert className="w-6 h-6" /> {t.analyzeMessage}
                  </span>
                )}
              </Button>
            )}
            {inputTab === "url" && (
              <Button
                size="lg"
                className="w-full text-lg h-14 font-bold shadow-lg bg-blue-600 hover:bg-blue-700"
                onClick={handleUrlAnalyze}
                disabled={isAnalyzing || !urlInput.trim()}
                data-testid="button-analyze-url"
              >
                {isUrlAnalyzing ? (
                  <span className="flex items-center gap-2">
                    <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    {t.analyzingThreat}
                  </span>
                ) : (
                  <span className="flex items-center gap-2">
                    <Link2 className="w-6 h-6" /> {(t as any).analyzeUrl ?? "Check URL"}
                  </span>
                )}
              </Button>
            )}
            {inputTab === "screenshot" && (
              <Button
                size="lg"
                className="w-full text-lg h-14 font-bold shadow-lg bg-violet-600 hover:bg-violet-700"
                onClick={handleImageAnalyze}
                disabled={isAnalyzing || !imageFile}
                data-testid="button-analyze-image"
              >
                {isImageAnalyzing ? (
                  <span className="flex items-center gap-2">
                    <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    {t.analyzingThreat}
                  </span>
                ) : (
                  <span className="flex items-center gap-2">
                    <ImagePlus className="w-6 h-6" /> {t.analyzeScreenshot}
                  </span>
                )}
              </Button>
            )}
          </CardFooter>
        </Card>

        {/* Loading State */}
        {isAnalyzing && (
          <Card className="border-0 shadow-lg p-8 space-y-6 animate-pulse">
            <div className="flex items-center gap-4">
              <Skeleton className="h-16 w-16 rounded-full" />
              <div className="space-y-2 flex-1">
                <Skeleton className="h-6 w-1/3" />
                <Skeleton className="h-4 w-1/4" />
              </div>
            </div>
            <Skeleton className="h-24 w-full" />
            <Skeleton className="h-24 w-full" />
          </Card>
        )}

        {/* Results Section */}
        {result && !isAnalyzing && (
          <div className="animate-in fade-in slide-in-from-bottom-8 duration-500">
            <Card className={cn(
              "border-2 shadow-xl overflow-hidden transition-colors",
              result.classification === "scam" ? "border-destructive/50" :
              result.classification === "suspicious" ? "border-warning/50" :
              "border-success/50"
            )}>
              <div className={cn(
                "p-6 text-white flex items-start gap-4",
                result.classification === "scam" ? "bg-destructive" :
                result.classification === "suspicious" ? "bg-warning text-warning-foreground" :
                "bg-success"
              )}>
                {result.classification === "scam" && <AlertTriangle className="w-12 h-12 shrink-0" />}
                {result.classification === "suspicious" && <Info className="w-12 h-12 shrink-0" />}
                {result.classification === "safe" && <ShieldCheck className="w-12 h-12 shrink-0" />}

                <div className="flex-1">
                  <div className="flex items-center justify-between mb-2">
                    <h2 className="text-3xl font-extrabold uppercase tracking-tight">
                      {classificationLabel(result.classification)}
                    </h2>
                    <Badge variant="outline" className="bg-white/20 text-white border-white/30 text-sm py-1">
                      {result.scamType}
                    </Badge>
                  </div>

                  <div className="space-y-1">
                    <div className="flex justify-between text-sm font-semibold">
                      <span>{t.dangerScore}</span>
                      <span>{result.dangerScore}/100</span>
                    </div>
                    <Progress
                      value={result.dangerScore}
                      className="h-3 bg-black/20 [&>div]:bg-white"
                    />
                  </div>
                </div>
              </div>

              <CardContent className="p-6 space-y-6 bg-card">
                {/* Community Scam Counter */}
                {stats && result.classification !== "safe" && (() => {
                  const count = getSimilarScamCount(result.scamType);
                  return count > 0 ? (
                    <div className="flex items-center gap-3 bg-destructive/10 border border-destructive/20 rounded-xl p-3 text-sm">
                      <AlertTriangle className="w-5 h-5 text-destructive shrink-0" />
                      <span className="text-destructive font-semibold">
                        🚨 {count} {t.communityAlert}: <strong>{result.scamType}</strong>
                      </span>
                    </div>
                  ) : null;
                })()}

                <div className="space-y-3">
                  <h3 className="font-bold text-lg flex items-center gap-2">
                    <span className="text-2xl">{MODE_ICONS[mode]}</span>
                    {t.whatItMeans}
                  </h3>
                  <p className="text-muted-foreground leading-relaxed text-lg bg-muted/50 p-4 rounded-xl">
                    {result.explanation}
                  </p>
                </div>

                <div className="grid md:grid-cols-2 gap-6">
                  <div className="space-y-3">
                    <h3 className="font-bold text-lg text-destructive flex items-center gap-2">
                      <AlertTriangle className="w-5 h-5" /> {t.redFlags}
                    </h3>
                    <ul className="space-y-2">
                      {result.scamIndicators.map((ind, i) => (
                        <li key={i} className="flex items-start gap-2 text-sm bg-destructive/5 text-destructive-foreground p-3 rounded-lg border border-destructive/10">
                          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-destructive" />
                          <span>{ind}</span>
                        </li>
                      ))}
                      {result.scamIndicators.length === 0 && (
                        <li className="text-sm text-muted-foreground p-3 bg-muted rounded-lg">No red flags detected.</li>
                      )}
                    </ul>
                  </div>

                  <div className="space-y-3">
                    <h3 className="font-bold text-lg text-primary flex items-center gap-2">
                      <Info className="w-5 h-5" /> {t.ifYouTrust}
                    </h3>
                    <div className="bg-primary/5 p-4 rounded-xl border border-primary/10 text-sm text-foreground">
                      {result.consequenceSimulation}
                    </div>
                  </div>
                </div>

                <div className="space-y-4 pt-2 border-t">
                  <h3 className="font-bold text-xl flex items-center gap-2">
                    <CheckCircle2 className="w-6 h-6 text-primary" /> {t.actionPlan}
                  </h3>
                  <div className="space-y-3">
                    {result.actionSteps.map((step, i) => (
                      <div key={i} className="flex items-start gap-4 p-4 bg-muted rounded-xl">
                        <div className="w-8 h-8 rounded-full bg-primary text-primary-foreground flex items-center justify-center shrink-0 font-bold">
                          {i + 1}
                        </div>
                        <p className="font-medium pt-1 text-foreground">{step}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* WhatsApp Share Warning */}
                {result.classification !== "safe" && (
                  <div className="pt-2 border-t">
                    <button
                      onClick={handleWhatsAppShare}
                      data-testid="button-whatsapp-share"
                      className="w-full flex items-center justify-center gap-3 bg-[#25D366] hover:bg-[#20BA5A] text-white font-bold py-4 px-6 rounded-xl transition-colors shadow-lg text-base"
                    >
                      <Share2 className="w-5 h-5" />
                      {t.shareWhatsApp}
                    </button>
                    <p className="text-xs text-center text-muted-foreground mt-2">{t.shareWhatsAppHint}</p>
                  </div>
                )}

                {/* Cybercrime Report Section */}
                {result.classification !== "safe" && (
                  <div className="pt-2 border-t space-y-3">
                    <h3 className="font-bold text-lg text-destructive flex items-center gap-2">
                      <AlertTriangle className="w-5 h-5" /> {t.reportScam}
                    </h3>

                    <div className="bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-800 rounded-xl p-4 space-y-4">
                      <p className="text-sm text-muted-foreground">{t.reportInstructions}</p>

                      <div className="grid grid-cols-2 gap-3">
                        {/* Call 1930 */}
                        <a
                          href="tel:1930"
                          data-testid="button-call-1930"
                          className="flex flex-col items-center justify-center gap-1 bg-destructive hover:bg-destructive/90 text-white font-bold py-4 px-4 rounded-xl transition-colors shadow-md text-center"
                        >
                          <span className="text-2xl font-extrabold tracking-wider">1930</span>
                          <span className="text-xs font-normal opacity-90">📞 {t.helplineTollfree}</span>
                        </a>

                        {/* Online Portal */}
                        <a
                          href="https://cybercrime.gov.in"
                          target="_blank"
                          rel="noopener noreferrer"
                          data-testid="button-report-cybercrime"
                          className="flex flex-col items-center justify-center gap-1 bg-orange-600 hover:bg-orange-700 text-white font-bold py-4 px-4 rounded-xl transition-colors shadow-md text-center"
                        >
                          <ExternalLink className="w-5 h-5" />
                          <span className="text-xs font-semibold">cybercrime.gov.in</span>
                          <span className="text-xs font-normal opacity-90">🌐 {t.helplineNCPCR}</span>
                        </a>
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        )}

        {/* History Section */}
        <div className="pt-8">
          <h2 className="text-xl font-bold mb-4 flex items-center gap-2">
            <History className="w-5 h-5" /> {t.recentChecks}
          </h2>

          {historyLoading ? (
            <div className="grid gap-3">
              {[1, 2, 3].map((i) => <Skeleton key={i} className="h-20 w-full rounded-xl" />)}
            </div>
          ) : history && history.length > 0 ? (
            <div className="grid gap-3">
              {history.map((item) => (
                <Card
                  key={item.id}
                  className="overflow-hidden cursor-pointer hover:shadow-md transition-all group"
                  onClick={() => {
                    setSelectedHistoryId(item.id);
                  }}
                  data-testid={`history-item-${item.id}`}
                >
                  <div className="flex items-stretch">
                    <div className={cn(
                      "w-2 shrink-0 transition-colors",
                      item.classification === "scam" ? "bg-destructive" :
                      item.classification === "suspicious" ? "bg-warning" :
                      "bg-success"
                    )} />
                    <div className="p-4 flex-1 flex items-center justify-between">
                      <div className="space-y-1 overflow-hidden pr-4">
                        <div className="flex items-center gap-2">
                          <Badge
                            variant="outline"
                            className={cn(
                              "uppercase text-[10px] font-bold",
                              item.classification === "scam" ? "text-destructive border-destructive" :
                              item.classification === "suspicious" ? "text-warning border-warning" :
                              "text-success border-success"
                            )}
                          >
                            {classificationLabel(item.classification)}
                          </Badge>
                          <span className="text-xs text-muted-foreground truncate">{item.scamType}</span>
                        </div>
                        <p className="text-sm font-medium truncate text-foreground">"{item.messagePreview}"</p>
                      </div>
                      <ChevronRight className="w-5 h-5 text-muted-foreground group-hover:text-primary transition-colors" />
                    </div>
                  </div>
                </Card>
              ))}
            </div>
          ) : (
            <div className="text-center p-8 bg-muted/50 rounded-xl border border-dashed">
              <p className="text-muted-foreground text-sm">{t.noRecentChecks}</p>
            </div>
          )}
        </div>
      </main>

      {/* History Detail Dialog */}
      <Dialog open={!!selectedHistoryId} onOpenChange={(open) => { if (!open) setSelectedHistoryId(null); }}>
        <DialogContent className="max-w-2xl w-full p-0 overflow-hidden" data-testid="history-detail-dialog">
          <DialogHeader className="sr-only">
            <DialogTitle>Analysis Detail</DialogTitle>
          </DialogHeader>
          <ScrollArea className="max-h-[90vh]">
            {detailLoading && (
              <div className="p-8 space-y-4">
                <Skeleton className="h-28 w-full rounded-xl" />
                <Skeleton className="h-24 w-full rounded-xl" />
                <Skeleton className="h-24 w-full rounded-xl" />
              </div>
            )}
            {detailError && !detailLoading && (
              <div className="p-8 flex flex-col items-center gap-4 text-center">
                <AlertTriangle className="w-10 h-10 text-destructive" />
                <p className="font-semibold text-foreground">Could not load analysis details</p>
                <p className="text-sm text-muted-foreground">The record may have been removed or is unavailable.</p>
                <Button variant="outline" size="sm" onClick={() => setSelectedHistoryId(null)}>Close</Button>
              </div>
            )}
            {historyDetail && !detailLoading && !detailError && (
              <div>
                <div className={cn(
                  "p-6 text-white flex items-start gap-4",
                  historyDetail.classification === 'scam' ? "bg-destructive" :
                  historyDetail.classification === 'suspicious' ? "bg-warning text-warning-foreground" :
                  "bg-success"
                )}>
                  {historyDetail.classification === 'scam' && <AlertTriangle className="w-12 h-12 shrink-0" />}
                  {historyDetail.classification === 'suspicious' && <Info className="w-12 h-12 shrink-0" />}
                  {historyDetail.classification === 'safe' && <ShieldCheck className="w-12 h-12 shrink-0" />}

                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between mb-2 gap-2">
                      <h2 className="text-2xl font-extrabold uppercase tracking-tight">
                        {classificationLabel(historyDetail.classification)}
                      </h2>
                      <Badge variant="outline" className="bg-white/20 text-white border-white/30 text-sm py-1 shrink-0">
                        {historyDetail.scamType}
                      </Badge>
                    </div>

                    <div className="space-y-1">
                      <div className="flex justify-between text-sm font-semibold">
                        <span>{t.dangerScore}</span>
                        <span>{historyDetail.dangerScore}/100</span>
                      </div>
                      <Progress
                        value={historyDetail.dangerScore}
                        className="h-3 bg-black/20 [&>div]:bg-white"
                      />
                    </div>

                    <p className="mt-3 text-xs text-white/70">
                      {new Date(historyDetail.analyzedAt).toLocaleString()}
                    </p>
                  </div>
                </div>

                <div className="p-6 space-y-6 bg-card">
                  <div className="space-y-2">
                    <h3 className="font-bold text-sm text-muted-foreground uppercase tracking-wider">{t.pasteMessage}</h3>
                    <p className="text-sm bg-muted/50 p-3 rounded-xl text-foreground break-words">
                      "{historyDetail.message}"
                    </p>
                  </div>

                  <div className="space-y-3">
                    <h3 className="font-bold text-lg flex items-center gap-2">
                      {t.whatItMeans}
                    </h3>
                    <p className="text-muted-foreground leading-relaxed bg-muted/50 p-4 rounded-xl">
                      {historyDetail.explanation}
                    </p>
                  </div>

                  <div className="grid md:grid-cols-2 gap-6">
                    <div className="space-y-3">
                      <h3 className="font-bold text-base text-destructive flex items-center gap-2">
                        <AlertTriangle className="w-4 h-4" /> {t.redFlags}
                      </h3>
                      <ul className="space-y-2">
                        {historyDetail.scamIndicators.map((ind, i) => (
                          <li key={i} className="flex items-start gap-2 text-sm bg-destructive/5 text-destructive-foreground p-3 rounded-lg border border-destructive/10">
                            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-destructive" />
                            <span>{ind}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="space-y-3">
                      <h3 className="font-bold text-base text-primary flex items-center gap-2">
                        <Info className="w-4 h-4" /> {t.ifYouTrust}
                      </h3>
                      <div className="bg-primary/5 p-4 rounded-xl border border-primary/10 text-sm text-foreground">
                        {historyDetail.consequenceSimulation}
                      </div>
                    </div>
                  </div>

                  <div className="space-y-4 pt-4 border-t">
                    <h3 className="font-bold text-lg flex items-center gap-2">
                      <CheckCircle2 className="w-5 h-5 text-primary" /> {t.actionPlan}
                    </h3>
                    <div className="space-y-3">
                      {historyDetail.actionSteps.map((step, i) => (
                        <div key={i} className="flex items-start gap-4 p-4 bg-muted rounded-xl">
                          <div className="w-8 h-8 rounded-full bg-primary text-primary-foreground flex items-center justify-center shrink-0 font-bold">
                            {i + 1}
                          </div>
                          <p className="font-medium pt-1 text-foreground">{step}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </ScrollArea>
        </DialogContent>
      </Dialog>
    </div>
  );
}
