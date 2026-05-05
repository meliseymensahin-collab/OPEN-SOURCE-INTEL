import { useState } from "react";
import { ImageOff, Loader2 } from "lucide-react";

interface ScreenshotPreviewProps {
  url: string;
  domain: string;
  height?: number;
  children?: React.ReactNode;
}

export function ScreenshotPreview({ url, domain, height = 220, children }: ScreenshotPreviewProps) {
  const [status, setStatus] = useState<"loading" | "loaded" | "error">("loading");

  return (
    <div
      className="relative w-full border-t border-border bg-muted/30 overflow-hidden"
      style={{ height }}
    >
      {/* Loading spinner */}
      {status === "loading" && (
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 z-10">
          <Loader2 className="w-6 h-6 text-primary animate-spin" />
          <span className="font-mono text-xs text-muted-foreground">Yükleniyor…</span>
        </div>
      )}

      {/* Error / unavailable state */}
      {status === "error" && (
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 text-muted-foreground/60">
          <ImageOff className="w-8 h-8" />
          <span className="font-mono text-xs">Önizleme yüklenemedi</span>
          <span className="font-mono text-[10px] opacity-60">{domain}</span>
        </div>
      )}

      {/* Actual screenshot */}
      <img
        src={url}
        alt={`Screenshot of ${domain}`}
        className={`w-full h-full object-cover object-top transition-opacity duration-300 ${status === "loaded" ? "opacity-100" : "opacity-0"}`}
        onLoad={() => setStatus("loaded")}
        onError={() => setStatus("error")}
      />

      {/* Children (e.g. Visit Site button) — only show when loaded */}
      {status === "loaded" && children}
    </div>
  );
}
