"use client";

import React, { useState } from "react";
import { ShieldCheck, FileCheck2, AlertTriangle, Building2, UserCheck, Terminal, Sun, Moon } from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

const DEPARTMENTS = [
  { code: "MH-REV", name: "Land Revenue (7/12 Extract)" },
  { code: "MH-MUN", name: "Municipal Corporation" },
  { code: "MH-RTI", name: "RTI Commission" },
  { code: "MH-EDU", name: "Higher & Technical Education" },
  { code: "MH-TRP", name: "Transport Authority" },
  { code: "MH-LIC", name: "Trade & Licensing" },
];

const VERDICT_LABELS: Record<string, Record<string, string>> = {
  en: {
    VALID: "Verified — Record matches RFC 6962 Transparency Log",
    SUPERSEDED: "Superseded — A newer version (v2+) exists",
    REVOKED: "Revoked — This record has been officially revoked",
    TAMPERED: "Tamper Detected — Cryptographic verification failed",
    KEY_REVOKED: "Key Revoked — Issuer key was compromised/revoked",
  },
  hi: {
    VALID: "सत्यापित — रिकॉर्ड पारदर्शिता लॉग से मेल खाता है",
    SUPERSEDED: "संशोधित — इस रिकॉर्ड का नया संस्करण उपलब्ध है",
    REVOKED: "रद्द — यह रिकॉर्ड आधिकारिक रूप से रद्द कर दिया गया है",
    TAMPERED: "छेड़छाड़ पाई गई — क्रिप्टोग्राफिक सत्यापन विफल",
    KEY_REVOKED: "कुंजी रद्द — जारीकर्ता कुंजी रद्द कर दी गई है",
  },
  mr: {
    VALID: "पडताळले — नोंद पारदर्शकता लॉगशी जुळते",
    SUPERSEDED: "सुधारित — या नोंदीची नवीन आवृत्ती उपलब्ध आहे",
    REVOKED: "रद्द — ही नोंद अधिकृतपणे रद्द करण्यात आली आहे",
    TAMPERED: "छेडछाड आढळली — क्रिप्टोग्राफिक पडताळणी अयशस्वी",
    KEY_REVOKED: "की रद्द — जारीकर्ता की रद्द करण्यात आली आहे",
  },
};

export default function HomePage() {
  const [tab, setTab] = useState<"dept" | "citizen" | "monitor">("dept");
  const [lang, setLang] = useState<"en" | "hi" | "mr">("en");
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const isLight = theme === "light";

  // Dept state
  const [deptCode, setDeptCode] = useState("MH-REV");
  const [citizenRef, setCitizenRef] = useState("CIT-2026-001");
  const [recordType, setRecordType] = useState("LAND_7_12");
  const [surveyNo, setSurveyNo] = useState("42/1");
  const [areaAcres, setAreaAcres] = useState("2.0");
  const [ownerName, setOwnerName] = useState("Ramesh Patil");
  const [draftInfo, setDraftInfo] = useState<{ record_uid: string; approval_id: string } | null>(null);
  const [bundleJson, setBundleJson] = useState("");
  const [deptStatus, setDeptStatus] = useState("");

  // Citizen state
  const [verifyInput, setVerifyInput] = useState("");
  const [verifyResult, setVerifyResult] = useState<{ verdict: string; message: string; checks: Record<string, boolean> } | null>(null);

  // Monitor state
  const [monitorResult, setMonitorResult] = useState<string>("");

  async function handleCreateAndApprove() {
    setDeptStatus("Creating draft & approving via Checker...");
    const res1 = await fetch(`${API_BASE}/api/v1/vault/records`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        department_code: deptCode,
        citizen_ref: citizenRef,
        record_type: recordType,
        payload: { survey_no: surveyNo, area_acres: parseFloat(areaAcres), owner: ownerName },
        maker_id: `maker@${deptCode.toLowerCase()}.gov.in`,
      }),
    });
    const d1 = await res1.json();
    setDraftInfo({ record_uid: d1.record_uid, approval_id: d1.approval_id });

    await fetch(`${API_BASE}/api/v1/vault/approvals/${d1.approval_id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ checker_id: `checker@${deptCode.toLowerCase()}.gov.in`, approve: true }),
    });

    const bRes = await fetch(`${API_BASE}/api/v1/vault/records/${d1.record_uid}/bundle`);
    const bData = await bRes.json();
    const formatted = JSON.stringify(bData, null, 2);
    setBundleJson(formatted);
    setVerifyInput(formatted);
    setDeptStatus(`Issued ${d1.record_uid} (v1) & appended to RFC 6962 Merkle Log.`);
  }

  async function handleVerify() {
    try {
      const parsed = JSON.parse(verifyInput);
      const res = await fetch(`${API_BASE}/api/v1/verify/bundle`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      setVerifyResult(await res.json());
    } catch {
      setVerifyResult({ verdict: "TAMPERED", message: "Invalid JSON bundle", checks: {} });
    }
  }

  async function handleAttack(attackType: string) {
    const params = new URLSearchParams({ attack_type: attackType });
    if (attackType === "MODIFY_RECORD" && draftInfo) {
      params.set("record_uid", draftInfo.record_uid);
      params.set("field", "area_acres");
      params.set("new_value", "5.0");
    }
    await fetch(`${API_BASE}/api/v1/simulate/attack?${params.toString()}`, { method: "POST" });
    await handleRunMonitor();
  }

  async function handleRunMonitor() {
    const res = await fetch(`${API_BASE}/api/v1/monitor/run`, { method: "POST" });
    setMonitorResult(JSON.stringify(await res.json(), null, 2));
  }

  const cardCls = isLight
    ? "rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
    : "rounded-xl border border-slate-800 bg-slate-900/60 p-5";
  const inputCls = isLight
    ? "rounded-lg border border-slate-300 bg-slate-50 p-2.5 text-sm text-slate-900 focus:border-emerald-500 focus:outline-none"
    : "rounded-lg border border-slate-700 bg-slate-800 p-2.5 text-sm text-white focus:border-emerald-500 focus:outline-none";
  const headingCls = isLight ? "text-lg font-semibold text-slate-900" : "text-lg font-semibold text-white";

  return (
    <div className={isLight ? "min-h-screen bg-slate-50 text-slate-900" : "min-h-screen bg-[#0b1120] text-slate-200"}>
      <main className="mx-auto w-full max-w-6xl px-4 py-4 sm:p-6 space-y-6">
        <header className={`flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b pb-4 ${isLight ? "border-slate-200" : "border-slate-800"}`}>
          <div className="flex items-center gap-3">
            <ShieldCheck className="h-8 w-8 shrink-0 text-emerald-600" />
            <div>
              <h1 className={`text-xl sm:text-2xl font-bold ${isLight ? "text-slate-900" : "text-white"}`}>Bharat Trust Log</h1>
              <p className={`text-xs sm:text-sm ${isLight ? "text-slate-500" : "text-slate-400"}`}>RFC 6962 / 9162 National Transparency Log · GW-4</p>
            </div>
          </div>
          <div className="grid grid-cols-1 sm:flex sm:flex-wrap gap-2 w-full sm:w-auto">
            <button
              onClick={() => setTheme(isLight ? "dark" : "light")}
              className={`flex items-center justify-center gap-2 rounded-lg px-3 py-2.5 text-sm font-medium w-full sm:w-auto border ${
                isLight ? "bg-white border-slate-300 text-slate-700 hover:bg-slate-100" : "bg-slate-800 border-slate-700 text-slate-200"
              }`}
            >
              {isLight ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
              {isLight ? "Dark" : "Light"}
            </button>
            <button
              onClick={() => setTab("dept")}
              className={`flex items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium w-full sm:w-auto ${
                tab === "dept" ? "bg-emerald-600 text-white" : isLight ? "bg-white border border-slate-300 text-slate-700" : "bg-slate-800 text-slate-300"
              }`}
            >
              <Building2 className="h-4 w-4 shrink-0" /> Department Portal
            </button>
            <button
              onClick={() => setTab("citizen")}
              className={`flex items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium w-full sm:w-auto ${
                tab === "citizen" ? "bg-emerald-600 text-white" : isLight ? "bg-white border border-slate-300 text-slate-700" : "bg-slate-800 text-slate-300"
              }`}
            >
              <UserCheck className="h-4 w-4 shrink-0" /> Citizen Verifier
            </button>
            <button
              onClick={() => setTab("monitor")}
              className={`flex items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium w-full sm:w-auto ${
                tab === "monitor" ? "bg-rose-600 text-white" : isLight ? "bg-white border border-slate-300 text-slate-700" : "bg-slate-800 text-slate-300"
              }`}
            >
              <Terminal className="h-4 w-4 shrink-0" /> Monitor & Attack Lab
            </button>
          </div>
        </header>

      {tab === "dept" && (
        <section className="grid gap-6 md:grid-cols-2">
          <div className={`${cardCls} space-y-4`}>
            <h2 className={headingCls}>Issue Government Record (Maker-Checker)</h2>
            <select
              value={deptCode}
              onChange={(e) => setDeptCode(e.target.value)}
              className={`w-full ${inputCls}`}
            >
              {DEPARTMENTS.map((d) => (
                <option key={d.code} value={d.code}>
                  {d.code} — {d.name}
                </option>
              ))}
            </select>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <input
                value={citizenRef}
                onChange={(e) => setCitizenRef(e.target.value)}
                placeholder="Citizen Ref"
                className={inputCls}
              />
              <input
                value={recordType}
                onChange={(e) => setRecordType(e.target.value)}
                placeholder="Record Type"
                className={inputCls}
              />
              <input
                value={surveyNo}
                onChange={(e) => setSurveyNo(e.target.value)}
                placeholder="Survey No"
                className={inputCls}
              />
              <input
                value={areaAcres}
                onChange={(e) => setAreaAcres(e.target.value)}
                placeholder="Area (Acres)"
                className={inputCls}
              />
            </div>
            <input
              value={ownerName}
              onChange={(e) => setOwnerName(e.target.value)}
              placeholder="Owner Name"
              className={`w-full ${inputCls}`}
            />
            <button
              onClick={handleCreateAndApprove}
              className="w-full rounded-lg bg-emerald-600 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500"
            >
              Create & Approve (Log to Merkle Tree)
            </button>
            {deptStatus && <p className="text-xs text-emerald-600 font-medium">{deptStatus}</p>}
          </div>

          <div className={`${cardCls} space-y-3`}>
            <h2 className={headingCls}>Exported .btlproof.json Bundle</h2>
            <textarea
              readOnly
              value={bundleJson}
              rows={13}
              placeholder="Issued proof bundle will appear here..."
              className={`w-full rounded-lg border p-3 font-mono text-xs ${
                isLight ? "border-slate-300 bg-slate-50 text-slate-800" : "border-slate-700 bg-slate-950 text-emerald-300"
              }`}
            />
          </div>
        </section>
      )}

      {tab === "citizen" && (
        <section className={`space-y-4 ${cardCls}`}>
          <div className="flex items-center justify-between">
            <h2 className={`${headingCls} flex items-center gap-2`}>
              <FileCheck2 className="h-5 w-5 text-emerald-600" /> Citizen Proof Verifier
            </h2>
            <select
              value={lang}
              onChange={(e) => setLang(e.target.value as "en" | "hi" | "mr")}
              className={inputCls}
            >
              <option value="en">English</option>
              <option value="hi">हिंदी (Hindi)</option>
              <option value="mr">मराठी (Marathi)</option>
            </select>
          </div>
          <textarea
            value={verifyInput}
            onChange={(e) => setVerifyInput(e.target.value)}
            rows={10}
            placeholder="Paste .btlproof.json bundle here..."
            className={`w-full rounded-lg border p-3 font-mono text-xs ${
              isLight ? "border-slate-300 bg-slate-50 text-slate-800" : "border-slate-700 bg-slate-950 text-slate-200"
            }`}
          />
          <button
            onClick={handleVerify}
            className="rounded-lg bg-emerald-600 px-6 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500"
          >
            Verify Cryptographic Proof
          </button>
          {verifyResult && (
            <div
              className={`rounded-lg border p-4 ${
                verifyResult.verdict === "VALID"
                  ? "border-emerald-600 bg-emerald-950/40 text-emerald-200"
                  : "border-rose-600 bg-rose-950/40 text-rose-200"
              }`}
            >
              <p className="text-base font-bold">
                {VERDICT_LABELS[lang][verifyResult.verdict] || verifyResult.verdict}
              </p>
              <p className="text-xs mt-1 opacity-80">{verifyResult.message}</p>
            </div>
          )}
        </section>
      )}

      {tab === "monitor" && (
        <section className={`space-y-4 ${cardCls}`}>
          <h2 className={`${headingCls} flex items-center gap-2`}>
            <AlertTriangle className="h-5 w-5 text-amber-500" /> Independent Monitor & Insider Attack Lab
          </h2>
          <div className="flex flex-wrap gap-3 text-white">
            <button onClick={handleRunMonitor} className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold">
              Run Independent Audit
            </button>
            <button
              onClick={() => handleAttack("MODIFY_RECORD")}
              className="rounded-lg bg-rose-700 px-4 py-2 text-sm font-semibold"
            >
              Simulate SQL Tamper (2 → 5 acres)
            </button>
            <button
              onClick={() => handleAttack("SPLIT_VIEW_FORK")}
              className="rounded-lg bg-amber-700 px-4 py-2 text-sm font-semibold"
            >
              Simulate Split-View Fork
            </button>
            <button
              onClick={() => handleAttack("DELETE_LEAF")}
              className="rounded-lg bg-rose-900 px-4 py-2 text-sm font-semibold"
            >
              Simulate Leaf Deletion
            </button>
          </div>
          <pre
            className={`rounded-lg border p-4 font-mono text-xs overflow-x-auto ${
              isLight ? "border-slate-300 bg-slate-50 text-slate-800" : "border-slate-700 bg-slate-950 text-amber-300"
            }`}
          >
            {monitorResult || "Click 'Run Independent Audit' to inspect the log."}
          </pre>
        </section>
      )}
    </main>
    </div>
  );
}
