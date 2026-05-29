import threading
import tkinter as tk
import customtkinter as ctk
from tkinter import filedialog

import extractor
import detector

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG      = "#060b14"
BG_CARD = "#0d1117"
BORDER  = "#1e293b"
CYAN    = "#00f2ff"
RED     = "#ef4444"
YELLOW  = "#fbbf24"
GREEN   = "#10b981"
MUTED   = "#64748b"
TEXT    = "#e2e8f0"

VERDICT_COLOR = {
    "Phishing": RED, "Suspicious": YELLOW, "Safe": GREEN, "Unknown": MUTED,
}

BREAKDOWN_LABELS = {
    "keywords": "🔑 Keywords",
    "urls":     "🔗 URLs",
    "spoofing": "🎭 Spoofing",
    "urgency":  "⚡ Urgency",
    "tfidf":    "🧠 AI Similarity",
}


class PhishScanApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PhishScan — Email Threat Detector")
        self.geometry("1100x780")
        self.minsize(900, 640)
        self.configure(fg_color=BG)
        self._build_sidebar()
        self._build_content()

    def _build_sidebar(self):
        sb = ctk.CTkFrame(self, width=200, fg_color="#0a0f1a", corner_radius=0)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        ctk.CTkLabel(sb, text="🛡️ PhishScan",
                     font=ctk.CTkFont(size=18, weight="bold"),
                     text_color=CYAN).pack(pady=(28, 6), padx=20, anchor="w")
        ctk.CTkLabel(sb, text="AI Email Detector",
                     font=ctk.CTkFont(size=11),
                     text_color=MUTED).pack(padx=20, anchor="w", pady=(0, 30))

        ctk.CTkButton(sb, text="  📧  Analyze", anchor="w",
                      fg_color="#1e293b", text_color=TEXT,
                      hover_color="#1e293b", font=ctk.CTkFont(size=13),
                      height=42).pack(fill="x", padx=10, pady=3)

        ctk.CTkLabel(sb, text="Rule-Based + TF-IDF\nNo API required",
                     text_color=MUTED, font=ctk.CTkFont(size=10),
                     justify="left").pack(side="bottom", padx=20, pady=20, anchor="w")

    def _build_content(self):
        content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        content.pack(side="left", fill="both", expand=True)

        header = ctk.CTkFrame(content, fg_color="transparent")
        header.pack(fill="x", padx=30, pady=(24, 0))
        ctk.CTkLabel(header, text="Analyze Email",
                     font=ctk.CTkFont(size=28, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(header, text="Upload a TXT or EML email file to detect phishing threats.",
                     text_color=MUTED).pack(anchor="w", pady=(2, 0))

        scroll_host = tk.Frame(content, bg=BG)
        scroll_host.pack(fill="both", expand=True, padx=30, pady=16)
        scroll_host.grid_rowconfigure(0, weight=1)
        scroll_host.grid_columnconfigure(0, weight=1)

        self._canvas = tk.Canvas(scroll_host, bg=BG, highlightthickness=0, bd=0)
        vsb = tk.Scrollbar(scroll_host, orient="vertical", command=self._canvas.yview)
        self._canvas.configure(yscrollcommand=vsb.set)
        self._canvas.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

        self._inner  = ctk.CTkFrame(self._canvas, fg_color="transparent")
        self._win_id = self._canvas.create_window((0, 0), window=self._inner, anchor="nw")

        self._canvas.bind("<Configure>", lambda e: self._canvas.itemconfig(  # type: ignore[union-attr]
            self._win_id, width=e.width))
        self._inner.bind("<Configure>", lambda e: self._canvas.configure(   # type: ignore[union-attr]
            scrollregion=self._canvas.bbox("all")))                          # type: ignore[union-attr]
        self._canvas.bind("<Enter>", lambda _: self._canvas.bind_all(       # type: ignore[union-attr]
            "<MouseWheel>", self._mwheel))
        self._canvas.bind("<Leave>", lambda _: self._canvas.unbind_all("<MouseWheel>"))  # type: ignore[union-attr]

        self._show_upload()

    def _mwheel(self, event):
        self._canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")  # type: ignore[union-attr]

    def _clear(self):
        try:
            for w in list(self._inner.winfo_children()):  # type: ignore[union-attr]
                w.destroy()
        except Exception:
            pass
        try:
            self._canvas.yview_moveto(0)  # type: ignore[union-attr]
        except Exception:
            pass

    def _show_upload(self):
        self._clear()

        drop = ctk.CTkFrame(self._inner, fg_color=BG_CARD, height=280,
                            corner_radius=15, border_width=1, border_color=BORDER)
        drop.pack(fill="x", pady=(0, 20), padx=2)
        drop.pack_propagate(False)

        ctk.CTkLabel(drop, text="📧", font=ctk.CTkFont(size=54)).place(
            relx=0.5, rely=0.30, anchor="center")
        ctk.CTkLabel(drop, text="Click to upload an email file",
                     font=ctk.CTkFont(size=14), text_color=MUTED).place(
            relx=0.5, rely=0.52, anchor="center")
        ctk.CTkButton(drop, text="Browse File  —  TXT  ·  EML",
                      fg_color="transparent", border_width=1, border_color=CYAN,
                      text_color=CYAN, hover_color="#051e2b",
                      height=48, font=ctk.CTkFont(size=13),
                      command=self._pick_file).place(relx=0.5, rely=0.73, anchor="center")

        tips = ctk.CTkFrame(self._inner, fg_color=BG_CARD,
                            corner_radius=12, border_width=1, border_color=BORDER)
        tips.pack(fill="x", pady=(0, 16), padx=2)
        ctk.CTkLabel(tips, text="💡  What PhishScan Detects",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     text_color=CYAN).pack(anchor="w", padx=20, pady=(14, 8))

        for icon, text in [
            ("🔑", "Suspicious keywords — 3-tier weighted scoring"),
            ("🔗", "Malicious URLs, IP addresses, URL shorteners"),
            ("🎭", "Sender spoofing and brand impersonation"),
            ("⚡", "Urgency tactics and threat language"),
            ("🧠", "TF-IDF similarity vs phishing corpus"),
        ]:
            row = ctk.CTkFrame(tips, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=2)
            ctk.CTkLabel(row, text=icon, width=24,
                         font=ctk.CTkFont(size=12)).pack(side="left")
            ctk.CTkLabel(row, text=text, text_color=MUTED,
                         font=ctk.CTkFont(size=12), anchor="w").pack(side="left", padx=6)
        ctk.CTkLabel(tips, text="").pack(pady=6)

    def _pick_file(self):
        path = filedialog.askopenfilename(
            title="Select Email File",
            filetypes=[("All files","*.*"),("EML files","*.eml"),
                       ("Text files","*.txt"),("MSG files","*.msg")]
        )
        if not path:
            return

        self._clear()
        fname = path.replace("\\", "/").split("/")[-1]

        info = ctk.CTkFrame(self._inner, fg_color=BG_CARD,
                            corner_radius=12, border_width=1, border_color=BORDER)
        info.pack(fill="x", pady=(0, 14), padx=2)
        row = ctk.CTkFrame(info, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=14)
        ctk.CTkLabel(row, text="📄", font=ctk.CTkFont(size=24)).pack(side="left", padx=(0, 12))
        ctk.CTkLabel(row, text=fname,
                     font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", anchor="w")

        ctk.CTkLabel(self._inner, text="⏳  Extracting and analyzing…",
                     text_color=MUTED, font=ctk.CTkFont(size=14)).pack(pady=40)

        def _worker():
            try:
                body, sender_info = extractor.extract_text(path)
                result = detector.analyze_email(body, sender_info)
                result["_sender_info"] = sender_info
            except Exception as e:
                result = {
                    "verdict": "Unknown", "confidence": 0.0, "risk_level": "Low",
                    "score": 0, "reasons": [f"Error: {e}"],
                    "breakdown": {"keywords":0,"urls":0,"spoofing":0,"urgency":0,"tfidf":0},
                    "_sender_info": {},
                }
            try:
                self._canvas.after(0, lambda: self._show_results(fname, result))  # type: ignore[union-attr]
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _show_results(self, filename: str, result: dict):
        try:
            if not self._canvas.winfo_exists():  # type: ignore[union-attr]
                return
        except Exception:
            return

        self._clear()

        verdict    = result.get("verdict",    "Unknown")
        confidence = result.get("confidence", 0.0)
        risk       = result.get("risk_level", "Low")
        score      = result.get("score",      0)
        reasons    = result.get("reasons",    [])
        breakdown  = result.get("breakdown",  {})
        si         = result.get("_sender_info", {})
        v_color    = VERDICT_COLOR.get(verdict, MUTED)

        # File name
        ctk.CTkLabel(self._inner, text=f"📄 {filename}",
                     text_color=MUTED, font=ctk.CTkFont(size=12)).pack(
            fill="x", padx=2, pady=(0, 10))

        # Sender panel
        if si and si.get("email"):
            s_risk  = si.get("risk_score", 0)
            s_color = RED if s_risk >= 4 else YELLOW if s_risk >= 2 else GREEN
            s_label = "High Risk" if s_risk >= 4 else "Suspicious" if s_risk >= 2 else "Looks OK"

            s_card = ctk.CTkFrame(self._inner, fg_color=BG_CARD, corner_radius=12,
                                  border_width=1,
                                  border_color=RED if s_risk >= 4 else BORDER)
            s_card.pack(fill="x", pady=(0, 14), padx=2)

            ctk.CTkLabel(s_card, text="📨  Sender Analysis",
                         font=ctk.CTkFont(size=13, weight="bold"),
                         text_color=CYAN).pack(anchor="w", padx=20, pady=(14, 2))

            r_reasons = si.get("risk_reasons", [])
            overview  = (r_reasons[0] if r_reasons else
                         "Sender domain is a trusted institution" if s_risk == 0 and si.get("is_trusted") else
                         "No suspicious signals detected in sender" if s_risk == 0 else
                         "Sender shows unusual characteristics")

            ctk.CTkLabel(s_card,
                         text=f"⚠  {overview}" if s_risk > 0 else f"✓  {overview}",
                         text_color=s_color, font=ctk.CTkFont(size=11),
                         wraplength=860, justify="left").pack(anchor="w", padx=20, pady=(0, 8))

            fields = ctk.CTkFrame(s_card, fg_color="transparent")
            fields.pack(fill="x", padx=20, pady=(0, 4))

            def _sfield(label, value, color=TEXT):
                r = ctk.CTkFrame(fields, fg_color="transparent")
                r.pack(fill="x", pady=2)
                ctk.CTkLabel(r, text=f"{label}:", text_color=MUTED,
                             font=ctk.CTkFont(size=11), width=120, anchor="w").pack(side="left")
                ctk.CTkLabel(r, text=value or "—", text_color=color,
                             font=ctk.CTkFont(size=11), anchor="w").pack(side="left", padx=6)

            _sfield("From Name", si.get("display_name") or "Not provided")
            _sfield("Email",     si.get("email"))
            _sfield("Domain",    si.get("domain"))
            _sfield("Provider",
                    "Free (Gmail/Yahoo/etc.)" if si.get("is_free") else
                    "Trusted Institution"     if si.get("is_trusted") else "Unknown/Private",
                    GREEN if si.get("is_trusted") else YELLOW if si.get("is_free") else TEXT)

            if si.get("typosquatted"):
                _sfield("Typosquatting", f"Faking '{si['typosquatted'].title()}'", RED)
            if si.get("spoofed_brand"):
                _sfield("Brand Spoof", f"Claiming to be '{si['spoofed_brand'].title()}'", RED)
            if si.get("reply_mismatch"):
                _sfield("Reply-To", "Mismatched domain — redirect risk", RED)

            badge = ctk.CTkFrame(s_card, fg_color="transparent")
            badge.pack(anchor="w", padx=20, pady=(4, 14))
            ctk.CTkLabel(badge, text=f"Sender Risk Score: {s_risk}/10 — {s_label}",
                         text_color=s_color,
                         font=ctk.CTkFont(size=12, weight="bold")).pack(side="left")

        # Verdict banner
        bg_map  = {"Phishing":"#1a0808","Suspicious":"#1a1508","Safe":"#061a14","Unknown":BG_CARD}
        bdr_map = {"Phishing":RED,"Suspicious":YELLOW,"Safe":GREEN,"Unknown":BORDER}
        banner  = ctk.CTkFrame(self._inner, fg_color=bg_map.get(verdict, BG_CARD),
                               border_width=1, border_color=bdr_map.get(verdict, BORDER),
                               corner_radius=14)
        banner.pack(fill="x", pady=(0, 16), padx=2)

        top = ctk.CTkFrame(banner, fg_color="transparent")
        top.pack(fill="x", padx=24, pady=(18, 6))
        icons = {"Phishing":"🚨","Suspicious":"⚠️","Safe":"✅","Unknown":"❓"}
        ctk.CTkLabel(top, text=f"{icons.get(verdict,'❓')}  {verdict}",
                     font=ctk.CTkFont(size=26, weight="bold"),
                     text_color=v_color).pack(side="left")
        risk_bg = {"High":"#2d0d0d","Medium":"#2d2208","Low":"#0d2d24"}
        ctk.CTkLabel(top, text=f"● {risk} Risk", text_color=v_color,
                     fg_color=risk_bg.get(risk, BG_CARD), corner_radius=10,
                     font=ctk.CTkFont(size=12, weight="bold"),
                     width=110, height=28).pack(side="left", padx=14)

        conf_row = ctk.CTkFrame(banner, fg_color="transparent")
        conf_row.pack(fill="x", padx=24, pady=(4, 0))
        ctk.CTkLabel(conf_row, text="Confidence:", text_color=MUTED,
                     font=ctk.CTkFont(size=12)).pack(side="left")
        pb = ctk.CTkProgressBar(conf_row, fg_color=BORDER,
                                progress_color=v_color, height=8, width=280)
        pb.set(min(confidence / 100.0, 1.0))
        pb.pack(side="left", padx=12)
        ctk.CTkLabel(conf_row, text=f"{confidence:.1f}%",
                     font=ctk.CTkFont(weight="bold"),
                     text_color=v_color).pack(side="left")

        ctk.CTkLabel(banner, text=f"Raw threat score: {score}  |  Higher = more suspicious",
                     text_color=MUTED, font=ctk.CTkFont(size=11)).pack(
            anchor="w", padx=24, pady=(8, 16))

        # Score breakdown
        bd = ctk.CTkFrame(self._inner, fg_color="#0a0f18",
                          border_width=1, border_color=BORDER, corner_radius=12)
        bd.pack(fill="x", pady=(0, 14), padx=2)
        ctk.CTkLabel(bd, text="📊  Score Breakdown",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     text_color=MUTED).pack(anchor="w", padx=20, pady=(14, 8))
        bd_row = ctk.CTkFrame(bd, fg_color="transparent")
        bd_row.pack(fill="x", padx=20, pady=(0, 14))
        for key, label in BREAKDOWN_LABELS.items():
            val  = breakdown.get(key, 0)
            col  = RED if val >= 4 else YELLOW if val >= 2 else GREEN
            cell = ctk.CTkFrame(bd_row, fg_color=BG_CARD,
                                corner_radius=8, border_width=1, border_color=BORDER)
            cell.pack(side="left", expand=True, fill="both", padx=4)
            ctk.CTkLabel(cell, text=label, text_color=MUTED,
                         font=ctk.CTkFont(size=10)).pack(pady=(10, 2))
            ctk.CTkLabel(cell, text=str(val), text_color=col,
                         font=ctk.CTkFont(size=22, weight="bold")).pack()
            ctk.CTkLabel(cell, text="pts", text_color=MUTED,
                         font=ctk.CTkFont(size=10)).pack(pady=(0, 10))

        # Reasons
        if reasons:
            ctk.CTkLabel(self._inner,
                         text="🔍  Why This Was Flagged" if verdict != "Safe" else "✅  Analysis Details",
                         font=ctk.CTkFont(size=15, weight="bold"),
                         text_color=RED if verdict=="Phishing" else YELLOW if verdict=="Suspicious" else GREEN
                         ).pack(anchor="w", pady=(4, 8), padx=2)

            for i, reason in enumerate(reasons[:10]):
                r_card = ctk.CTkFrame(self._inner, fg_color=BG_CARD,
                                      corner_radius=10, border_width=1, border_color=BORDER)
                r_card.pack(fill="x", pady=3, padx=2)
                row = ctk.CTkFrame(r_card, fg_color="transparent")
                row.pack(fill="x", padx=16, pady=10)
                ctk.CTkLabel(row, text=f"{i+1}.", text_color=v_color,
                             font=ctk.CTkFont(weight="bold"), width=24).pack(side="left", anchor="n")
                ctk.CTkLabel(row, text=reason, text_color=TEXT,
                             font=ctk.CTkFont(size=12), anchor="w",
                             justify="left", wraplength=820).pack(side="left", padx=8,
                                                                   fill="x", expand=True)

        ctk.CTkButton(self._inner, text="📧  Analyze Another Email",
                      fg_color="transparent", border_width=1, border_color=BORDER,
                      text_color=MUTED, height=45, font=ctk.CTkFont(size=13),
                      command=self._show_upload).pack(fill="x", pady=20, padx=2)


if __name__ == "__main__":
    app = PhishScanApp()
    app.mainloop()