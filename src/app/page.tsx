"use client";

import { useState } from "react";
import Image from "next/image";
import type { ScanResults } from "@/utils/scanner";

type GradeKey = "A" | "B" | "C" | "D" | "F";

const GRADE_META: Record<GradeKey, { color: string; bg: string; label: string }> = {
  A: { color: "#16a34a", bg: "#f0fdf4", label: "Excellent" },
  B: { color: "#2563eb", bg: "#eff6ff", label: "Good" },
  C: { color: "#ca8a04", bg: "#fefce8", label: "Fair" },
  D: { color: "#ea580c", bg: "#fff7ed", label: "Poor" },
  F: { color: "#dc2626", bg: "#fef2f2", label: "Critical" },
};

const QUICK_SITES = ["google.com", "github.com", "stripe.com", "cloudflare.com"];

function buildSuggestions(r: ScanResults) {
  const list: { title: string; body: string; severity: "high" | "medium" | "low" | "ok" }[] = [];

  if (!r.headers.csp)
    list.push({ severity: "high", title: "Add Content-Security-Policy (CSP)", body: "CSP blocks unauthorized scripts from running on your pages. Without it, XSS attacks can steal user sessions or inject malware." });
  if (!r.headers.hsts)
    list.push({ severity: "high", title: "Enable Strict-Transport-Security (HSTS)", body: "HSTS tells browsers to always use HTTPS. Without it, users can be silently downgraded to unencrypted HTTP connections." });
  if (!r.headers.xFrameOptions)
    list.push({ severity: "medium", title: "Set X-Frame-Options header", body: "This stops your site from being loaded inside an iframe on another domain — a common clickjacking attack vector." });
  if (!r.headers.xContentTypeOptions)
    list.push({ severity: "medium", title: "Set X-Content-Type-Options: nosniff", body: "Prevents browsers from guessing the content type of responses, which can be abused to run injected scripts." });
  if (!r.dns.spf)
    list.push({ severity: "medium", title: "Publish an SPF DNS record", body: "SPF tells receiving servers which mail servers are allowed to send email for your domain. Helps prevent spoofing." });
  if (!r.dns.dmarc)
    list.push({ severity: "medium", title: "Publish a DMARC policy", body: "DMARC builds on SPF and DKIM to tell receivers what to do with failing emails. Start with p=none, then tighten it." });
  if (!r.tls.valid)
    list.push({ severity: "high", title: "Fix your SSL/TLS certificate", body: "An invalid or expired certificate breaks HTTPS trust for all visitors. Renew via your host or use Let's Encrypt (free)." });
  if (r.exposedFiles.envExposed)
    list.push({ severity: "high", title: "Block public access to .env file immediately", body: "Your .env file is exposed — it may contain database credentials, API keys, and secrets. Block it in your server config now." });
  if (r.exposedFiles.gitExposed)
    list.push({ severity: "high", title: "Block public access to .git directory", body: "Your .git folder is readable. Attackers can download your full source code, including config files and history." });

  if (list.length === 0)
    list.push({ severity: "ok", title: "No issues found — well done!", body: "Your site passes all our checks. Keep monitoring regularly and consider a professional pentest for production apps." });

  return list;
}

const SEVERITY_COLORS = {
  high:   { dot: "#ef4444", bg: "#fef2f2", text: "#991b1b", label: "High" },
  medium: { dot: "#f59e0b", bg: "#fffbeb", text: "#92400e", label: "Medium" },
  low:    { dot: "#3b82f6", bg: "#eff6ff", text: "#1e40af", label: "Low" },
  ok:     { dot: "#16a34a", bg: "#f0fdf4", text: "#14532d", label: "Passed" },
};

export default function Home() {
  const [url, setUrl]         = useState("");
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<ScanResults | null>(null);
  const [error, setError]     = useState("");

  const doScan = async (targetUrl: string) => {
    if (!targetUrl.trim()) return;
    setLoading(true);
    setError("");
    setResults(null);
    try {
      const res  = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: targetUrl }),
      });
      const data = await res.json();
      if (!res.ok) setError(data.error || "Scan failed.");
      else setResults(data);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Unexpected error.");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => { e.preventDefault(); doScan(url); };

  const handleQuick = (site: string) => {
    const full = `https://${site}`;
    setUrl(full);
    doScan(full);
  };

  const gradeStyle = results ? GRADE_META[results.score as GradeKey] ?? GRADE_META["F"] : null;
  const suggestions = results ? buildSuggestions(results) : [];

  return (
    <div className="page-root">

      {/* ── Navbar ─────────────────────────────────────────────────────── */}
      <header className="navbar">
        <div className="navbar-inner">
          <a href="/" className="brand">
            <Image src="/websecurex.png" alt="WebSecureX" width={44} height={44} style={{ objectFit: "contain" }} />
            <span className="brand-text">WebSecureX</span>
          </a>
          <span className="navbar-tagline">Free website security auditing tool</span>
        </div>
      </header>

      <main className="main-content">

        {/* ── Hero ───────────────────────────────────────────────────────── */}
        <section className="hero">
          <div className="hero-left">
            <p className="hero-eyebrow">Security Scanner</p>
            <h1 className="hero-h1">Check how secure<br />your website is</h1>
            <p className="hero-desc">
              Paste any URL and WebSecureX will passively scan for common security misconfigurations — missing headers, weak TLS, DNS spoofing risks, and exposed sensitive files.
            </p>

            {/* Search */}
            <form id="scan-form" onSubmit={handleSubmit} className="search-form">
              <div className="search-box">
                <input
                  id="url-input"
                  type="text"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://example.com"
                  required
                  autoComplete="off"
                  spellCheck={false}
                  className="search-input"
                />
                <button id="scan-btn" type="submit" disabled={loading} className="scan-btn">
                  {loading ? "Scanning…" : "Scan"}
                </button>
              </div>
              <div className="quick-row">
                <span className="quick-label">Try:</span>
                {QUICK_SITES.map((s) => (
                  <button key={s} type="button" className="quick-btn" onClick={() => handleQuick(s)}>
                    {s}
                  </button>
                ))}
              </div>
            </form>
          </div>

          <div className="hero-right">
            <div className="hero-badge-group">
              <div className="hero-badge">
                <span className="hb-icon">🛡️</span>
                <div>
                  <p className="hb-title">Headers</p>
                  <p className="hb-sub">CSP, HSTS, X-Frame</p>
                </div>
              </div>
              <div className="hero-badge">
                <span className="hb-icon">🔒</span>
                <div>
                  <p className="hb-title">TLS / SSL</p>
                  <p className="hb-sub">Cert validity &amp; protocol</p>
                </div>
              </div>
              <div className="hero-badge">
                <span className="hb-icon">📧</span>
                <div>
                  <p className="hb-title">DNS &amp; Email</p>
                  <p className="hb-sub">SPF, DMARC spoofing</p>
                </div>
              </div>
              <div className="hero-badge">
                <span className="hb-icon">📁</span>
                <div>
                  <p className="hb-title">Exposed Files</p>
                  <p className="hb-sub">.env, .git exposure</p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ── Error ────────────────────────────────────────────────────── */}
        {error && (
          <div className="error-bar">
            <strong>Error:</strong> {error}
          </div>
        )}

        {/* ── Loading ─────────────────────────────────────────────────── */}
        {loading && (
          <div className="loading-state">
            <div className="loading-spinner" />
            <div>
              <p className="loading-title">Scanning {url}</p>
              <p className="loading-sub">Checking headers, TLS, DNS records, and file exposure…</p>
            </div>
          </div>
        )}

        {/* ── Results ─────────────────────────────────────────────────── */}
        {results && gradeStyle && (
          <div className="results-root">

            {/* Grade banner */}
            <div className="grade-banner" style={{ background: gradeStyle.bg, borderColor: `${gradeStyle.color}33` }}>
              <div className="grade-letter" style={{ color: gradeStyle.color }}>{results.score}</div>
              <div className="grade-info">
                <p className="grade-label" style={{ color: gradeStyle.color }}>{gradeStyle.label}</p>
                <p className="grade-url">Scanned: <strong>{url}</strong></p>
                <div className="grade-checks">
                  <CheckPill ok={results.headers.csp && results.headers.hsts} label="Headers" />
                  <CheckPill ok={results.tls.valid} label="TLS" />
                  <CheckPill ok={results.dns.spf && results.dns.dmarc} label="DNS" />
                  <CheckPill ok={!results.exposedFiles.envExposed && !results.exposedFiles.gitExposed} label="Files" />
                </div>
              </div>
              <button
                id="rescan-btn"
                className="rescan-btn"
                onClick={() => { setResults(null); setUrl(""); window.scrollTo({ top: 0, behavior: "smooth" }); }}
              >
                ← New scan
              </button>
            </div>

            {/* Detail cards */}
            <div className="detail-grid">
              <ScanCard
                title="HTTP Security Headers"
                status={results.headers.csp && results.headers.hsts ? "pass" : "fail"}
                details={results.headers.details}
              />
              <ScanCard
                title="TLS &amp; Certificate"
                status={results.tls.valid ? "pass" : "fail"}
                details={results.tls.details}
              />
              <ScanCard
                title="DNS &amp; Email Spoofing"
                status={results.dns.spf && results.dns.dmarc ? "pass" : "fail"}
                details={results.dns.details}
              />
              <ScanCard
                title="Exposed Sensitive Files"
                status={!results.exposedFiles.envExposed && !results.exposedFiles.gitExposed ? "pass" : "fail"}
                details={results.exposedFiles.details}
              />
            </div>

            {/* Recommendations */}
            <div className="suggestions-section">
              <h2 className="section-heading">Recommendations</h2>
              <p className="section-sub">
                {suggestions.filter(s => s.severity !== "ok").length === 0
                  ? "Nothing to fix right now."
                  : `${suggestions.filter(s => s.severity !== "ok").length} item${suggestions.filter(s => s.severity !== "ok").length > 1 ? "s" : ""} need${suggestions.filter(s => s.severity !== "ok").length === 1 ? "s" : ""} your attention`}
              </p>
              <div className="suggestions-list">
                {suggestions.map((s, i) => {
                  const sev = SEVERITY_COLORS[s.severity];
                  return (
                    <div key={i} className="suggestion-row">
                      <div className="sev-indicator" style={{ background: sev.bg }}>
                        <div className="sev-dot" style={{ background: sev.dot }} />
                        <span className="sev-label" style={{ color: sev.text }}>{sev.label}</span>
                      </div>
                      <div className="sug-body">
                        <p className="sug-title">{s.title}</p>
                        <p className="sug-desc">{s.body}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* ── What we check (shown before scan) ───────────────────────── */}
        {!results && !loading && (
          <section className="checks-section">
            <h2 className="section-heading">What gets checked</h2>
            <div className="checks-table">
              {[
                { name: "Content-Security-Policy", cat: "HTTP Header", risk: "XSS attacks" },
                { name: "Strict-Transport-Security", cat: "HTTP Header", risk: "HTTPS downgrade" },
                { name: "X-Frame-Options", cat: "HTTP Header", risk: "Clickjacking" },
                { name: "X-Content-Type-Options", cat: "HTTP Header", risk: "MIME sniffing" },
                { name: "SSL/TLS Certificate", cat: "TLS", risk: "Unencrypted traffic" },
                { name: "TLS Protocol Version", cat: "TLS", risk: "Old cipher suites" },
                { name: "SPF Record", cat: "DNS", risk: "Email spoofing" },
                { name: "DMARC Policy", cat: "DNS", risk: "Phishing emails" },
                { name: ".env File Exposure", cat: "File Security", risk: "Credential leak" },
                { name: ".git Directory Exposure", cat: "File Security", risk: "Source code leak" },
              ].map((row) => (
                <div key={row.name} className="checks-row">
                  <span className="checks-name">{row.name}</span>
                  <span className="checks-cat">{row.cat}</span>
                  <span className="checks-risk">Prevents: {row.risk}</span>
                </div>
              ))}
            </div>
          </section>
        )}

      </main>

      {/* ── Footer ─────────────────────────────────────────────────────── */}
      <footer className="footer">
        <p>
          Made by <strong>Alisha</strong> during Summer Training at <strong>Cadpoint Computers</strong>
        </p>
        <p className="footer-copy">© {new Date().getFullYear()} WebSecureX — Passive, non-intrusive security scanning</p>
      </footer>
    </div>
  );
}

/* ── Sub-components ────────────────────────────────────────────────── */

function CheckPill({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span className="check-pill" style={{ color: ok ? "#16a34a" : "#dc2626", background: ok ? "#f0fdf4" : "#fef2f2", border: `1px solid ${ok ? "#bbf7d0" : "#fecaca"}` }}>
      {ok ? "✓" : "✗"} {label}
    </span>
  );
}

function ScanCard({ title, status, details }: { title: string; status: "pass" | "fail"; details: string[] }) {
  return (
    <div className="scan-card">
      <div className="scan-card-header">
        <h3 className="scan-card-title">{title}</h3>
        <span className={status === "pass" ? "status-pass" : "status-fail"}>
          {status === "pass" ? "Pass" : "Fail"}
        </span>
      </div>
      <ul className="scan-card-list">
        {details.map((d, i) => {
          const ok = /present|enabled|found|valid|hidden|secure|protected|not exposed|securely/i.test(d);
          const bad = /critical|failed|missing|vulnerable|exposed|invalid/i.test(d);
          return (
            <li key={i} className="scan-card-item">
              <span className="scan-dot" style={{ color: bad ? "#ef4444" : ok ? "#16a34a" : "#f59e0b" }}>●</span>
              {d}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
