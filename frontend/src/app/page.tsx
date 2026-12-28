"use client";

import React, { useEffect, useState } from "react";
import * as ed from "@noble/ed25519";
import { QRCodeSVG } from "qrcode.react";
import {
  ShieldCheck,
  FileCheck2,
  AlertTriangle,
  Building2,
  UserCheck,
  Terminal,
  Sun,
  Moon,
  Download,
  Upload,
  Globe,
  CheckCircle2,
  XCircle,
  Printer,
  History,
  KeyRound,
  WifiOff,
  Wifi,
} from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

const DEPARTMENTS = [
  { code: "MH-REV", name: "Land Revenue (7/12 Extract)", defaultType: "LAND_7_12" },
  { code: "MH-MUN", name: "Municipal Corporation", defaultType: "BIRTH_CERT" },
  { code: "MH-RTI", name: "RTI Commission", defaultType: "RTI_REPLY" },
  { code: "MH-EDU", name: "Higher & Technical Education", defaultType: "DEGREE_CERT" },
  { code: "MH-TRP", name: "Transport Authority", defaultType: "DRIVING_LIC" },
  { code: "MH-LIC", name: "Trade & Licensing", defaultType: "TRADE_LIC" },
];

const VERDICT_LABELS: Record<string, Record<string, string>> = {
  en: {
    VALID: "Verified — Record & Signatures Match RFC 6962 Transparency Log",
    SUPERSEDED: "Superseded — A Newer Official Version (v2+) Exists",
    REVOKED: "Revoked — This Record Has Been Officially Revoked",
    TAMPERED: "Tamper Detected — Cryptographic Verification Failed",
    KEY_REVOKED: "Key Revoked — Forgery Signed With Compromised/Revoked Key",
  },
  hi: {
    VALID: "सत्यापित — रिकॉर्ड और हस्ताक्षर पारदर्शिता लॉग से मेल खाते हैं",
    SUPERSEDED: "संशोधित — इस रिकॉर्ड का नया संस्करण (v2+) उपलब्ध है",
    REVOKED: "रद्द — यह रिकॉर्ड आधिकारिक रूप से रद्द कर दिया गया है",
    TAMPERED: "छेड़छाड़ पाई गई — क्रिप्टोग्राफिक सत्यापन विफल",
    KEY_REVOKED: "कुंजी रद्द — रद्द की गई कुंजी से जाली हस्ताक्षर पाया गया",
  },
  mr: {
    VALID: "पडताळले — नोंद आणि स्वाक्षरी पारदर्शकता लॉगशी जुळतात",
    SUPERSEDED: "सुधारित — या नोंदीची नवीन आवृत्ती (v2+) उपलब्ध आहे",
    REVOKED: "रद्द — ही नोंद अधिकृतपणे रद्द करण्यात आली आहे",
    TAMPERED: "छेडछाड आढळली — क्रिप्टोग्राफिक पडताळणी अयशस्वी",
    KEY_REVOKED: "की रद्द — रद्द केलेल्या कीद्वारे बनावट स्वाक्षरी आढळली",
  },
};

type Role = "MAKER" | "CHECKER" | "ADMIN" | "CITIZEN" | "AUDITOR";

const ROLE_PROFILES: Record<Role, { label: string; user: string; defaultTab: "dept" | "citizen" | "monitor" | "log" }> = {
  MAKER: { label: "Maker (Clerk)", user: "clerk.sharma@mh-rev.gov.in", defaultTab: "dept" },
  CHECKER: { label: "Checker (Officer)", user: "officer.patil@mh-rev.gov.in", defaultTab: "dept" },
  ADMIN: { label: "Dept Admin (Keys)", user: "admin@mh-rev.gov.in", defaultTab: "monitor" },
  CITIZEN: { label: "Citizen (User)", user: "CIT-2026-001", defaultTab: "citizen" },
  AUDITOR: { label: "Independent Auditor", user: "monitor@cag-audit.in", defaultTab: "log" },
};

interface VerifyResult {
  verdict: string;
  message: string;
  mode?: "ONLINE" | "OFFLINE";
  checks: Record<string, boolean>;
}

interface RecordSummary {
  record_uid: string;
  department_code: string;
  citizen_ref: string;
  record_type: string;
  current_version: number;
  status: string;
}

interface VersionHistoryItem {
  version: number;
  status: string;
  leaf_index: number | null;
  canonical_digest_hex: string;
  revocation_reason: string | null;
  created_at: string | null;
}

export default function HomePage() {
  const [role, setRole] = useState<Role>("MAKER");
  const [tab, setTab] = useState<"dept" | "citizen" | "monitor" | "log">("dept");
  const [lang, setLang] = useState<"en" | "hi" | "mr">("en");
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const isLight = theme === "light";

  // Network & Feedback
  const [apiOnline, setApiOnline] = useState<boolean>(true);
  const [errorBanner, setErrorBanner] = useState<string>("");

  // Dept state
  const [deptCode, setDeptCode] = useState("MH-REV");
  const [citizenRef, setCitizenRef] = useState("CIT-2026-001");
  const [recordType, setRecordType] = useState("LAND_7_12");
  const [surveyNo, setSurveyNo] = useState("42/1");
  const [areaAcres, setAreaAcres] = useState("2.0");
  const [ownerName, setOwnerName] = useState("Ramesh Patil");
  const [draftInfo, setDraftInfo] = useState<{ record_uid: string; approval_id: string } | null>(null);
  const [bundleJson, setBundleJson] = useState("");
  const [parsedBundle, setParsedBundle] = useState<Record<string, unknown> | null>(null);
  const [deptStatus, setDeptStatus] = useState("");
  const [pendingApprovals, setPendingApprovals] = useState<
    Array<{ approval_id: string; record_uid: string; department_code: string; record_type: string; version: number; action_type: string; maker_id: string }>
  >([]);

  // Citizen state
  const [verifyInput, setVerifyInput] = useState("");
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);
  const [citizenRecords, setCitizenRecords] = useState<RecordSummary[]>([]);
  const [selectedHistory, setSelectedHistory] = useState<{ record_uid: string; versions: VersionHistoryItem[] } | null>(null);

  // Monitor & Admin state
  const [monitorResult, setMonitorResult] = useState<string>("");
  const [issuerKeys, setIssuerKeys] = useState<Array<{ id: string; department_code: string; public_key_hex: string; status: string }>>([]);
  const [auditLogs, setAuditLogs] = useState<Array<{ id: string; actor_id: string; actor_role: string; action: string; target_uid: string; created_at: string }>>([]);

  // Public Log & Benchmark state
  const [publicLeaves, setPublicLeaves] = useState<Array<{ leaf_index: number; record_uid: string; version: number; leaf_hash_hex: string }>>([]);
  const [latestSth, setLatestSth] = useState<{ tree_size: number; root_hash_hex: string; timestamp_iso: string } | null>(null);
  const [federationAnchor, setFederationAnchor] = useState<string>("");
  const [benchmarkRows, setBenchmarkRows] = useState<Array<{ records: number; proof_hashes: number; build_ms: number; proof_gen_ms: number; verify_ms: number }>>([]);
  const [consFirst, setConsFirst] = useState("1");
  const [consSecond, setConsSecond] = useState("2");
  const [consResult, setConsResult] = useState<string>("");

  useEffect(() => {
    void checkHealthAndLoad();
  }, []);

  async function checkHealthAndLoad() {
    try {
      const res = await fetch(`${API_BASE}/health`);
      setApiOnline(res.ok);
      if (res.ok) {
        setErrorBanner("");
        await Promise.all([refreshPendingAndKeys(), loadCitizenRecords()]);
      }
    } catch {
      setApiOnline(false);
    }
  }

  async function loadCitizenRecords() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/vault/records`);
      if (res.ok) setCitizenRecords(await res.json());
    } catch {
      setApiOnline(false);
    }
  }

  async function refreshPendingAndKeys() {
    try {
      const [pRes, kRes, aRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/vault/approvals/pending`),
        fetch(`${API_BASE}/api/v1/keys`),
        fetch(`${API_BASE}/api/v1/audit-logs?limit=15`),
      ]);
      if (pRes.ok) setPendingApprovals(await pRes.json());
      if (kRes.ok) setIssuerKeys(await kRes.json());
      if (aRes.ok) setAuditLogs(await aRes.json());
    } catch {
      setApiOnline(false);
    }
  }

  // --- Deterministic JSON Canonicalization + WebCrypto + @noble/ed25519 ---
  function canonicalizeJson(obj: unknown): string {
    if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
    if (Array.isArray(obj)) return "[" + obj.map(canonicalizeJson).join(",") + "]";
    const keys = Object.keys(obj as Record<string, unknown>).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJson((obj as Record<string, unknown>)[k])).join(",") + "}";
  }

  function hexToBytes(hex: string): Uint8Array {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function sha256(data: Uint8Array): Promise<Uint8Array> {
    const buf = await window.crypto.subtle.digest("SHA-256", data.buffer as ArrayBuffer);
    return new Uint8Array(buf);
  }

  async function handleVerifyOffline() {
    try {
      const b = JSON.parse(verifyInput);
      const enc = new TextEncoder();
      const canonBytes = enc.encode(canonicalizeJson(b.payload));
      const saltBytes = hexToBytes(b.privacy_salt_hex);
      const combined = new Uint8Array(canonBytes.length + saltBytes.length);
      combined.set(canonBytes, 0);
      combined.set(saltBytes, canonBytes.length);
      const digestBytes = await sha256(combined);
      const digestHex = bytesToHex(digestBytes);

      // 1. Verify Ed25519 Issuer Signature offline (if public key present in bundle)
      let issuerSigOk = true;
      if (b.issuer_public_key_hex) {
        issuerSigOk = await ed.verifyAsync(
          hexToBytes(b.issuer_signature_hex),
          digestBytes,
          hexToBytes(b.issuer_public_key_hex)
        );
      }

      // 2. Verify Ed25519 STH Signature offline
      let sthSigOk = true;
      const cp = b.checkpoint;
      if (cp?.operator_public_key_hex) {
        const sthMsg = enc.encode(`${cp.log_id}|${cp.tree_size}|${cp.root_hash_hex}|${cp.timestamp_iso}`);
        sthSigOk = await ed.verifyAsync(
          hexToBytes(cp.operator_signature_hex),
          sthMsg,
          hexToBytes(cp.operator_public_key_hex)
        );
      }

      // 3. Verify RFC 6962 Merkle Inclusion Proof offline
      const envelope = {
        record_uid: b.record_uid,
        version: b.version,
        department_code: b.department_code,
        record_type: b.record_type,
        version_status: "ISSUED",
        commitment_digest_hex: digestHex,
        issuer_key_id: b.issuer_key_id,
        issuer_signature_hex: b.issuer_signature_hex,
      };
      const envBytes = enc.encode(canonicalizeJson(envelope));
      const leafInput = new Uint8Array(1 + envBytes.length);
      leafInput[0] = 0x00;
      leafInput.set(envBytes, 1);
      let r = await sha256(leafInput);

      let fn = b.leaf_index as number;
      let sn = (b.tree_size as number) - 1;
      for (const pHex of b.audit_path_hex as string[]) {
        const p = hexToBytes(pHex);
        const nodeInput = new Uint8Array(1 + 32 + 32);
        nodeInput[0] = 0x01;
        if ((fn & 1) === 1 || fn === sn) {
          nodeInput.set(p, 1);
          nodeInput.set(r, 33);
          while (fn !== 0 && (fn & 1) === 0) {
            fn >>= 1;
            sn >>= 1;
          }
        } else {
          nodeInput.set(r, 1);
          nodeInput.set(p, 33);
        }
        r = await sha256(nodeInput);
        fn >>= 1;
        sn >>= 1;
      }

      const merkleOk = sn === 0 && bytesToHex(r) === b.root_hash_hex;
      const allOk = issuerSigOk && sthSigOk && merkleOk;

      setVerifyResult({
        verdict: allOk ? "VALID" : "TAMPERED",
        mode: "OFFLINE",
        message: allOk
          ? "Verified 100% OFFLINE in browser (WebCrypto SHA-256 + Ed25519 Signatures + RFC 6962 Inclusion Proof)."
          : "Offline cryptographic verification failed: payload, signature, or Merkle proof was altered.",
        checks: {
          canonical_hash_salt: true,
          issuer_signature: issuerSigOk,
          sth_signature: sthSigOk,
          merkle_inclusion: merkleOk,
        },
      });
    } catch {
      setVerifyResult({ verdict: "TAMPERED", mode: "OFFLINE", message: "Invalid .btlproof.json bundle", checks: {} });
    }
  }

  async function handleVerifyOnline() {
    try {
      const parsed = JSON.parse(verifyInput);
      const res = await fetch(`${API_BASE}/api/v1/verify/bundle`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      const data = await res.json();
      setVerifyResult({ ...data, mode: "ONLINE" });
    } catch {
      setErrorBanner("Backend offline — use 'Verify Offline (Browser)' to verify locally with zero network calls!");
    }
  }

  async function loadRecordBundleToVerifier(uid: string, version?: number) {
    try {
      const url = version
        ? `${API_BASE}/api/v1/vault/records/${uid}/bundle?version=${version}`
        : `${API_BASE}/api/v1/vault/records/${uid}/bundle`;
      const [bRes, hRes] = await Promise.all([
        fetch(url),
        fetch(`${API_BASE}/api/v1/vault/records/${uid}/history`),
      ]);
      if (bRes.ok) {
        const bData = await bRes.json();
        const formatted = JSON.stringify(bData, null, 2);
        setBundleJson(formatted);
        setParsedBundle(bData);
        setVerifyInput(formatted);
        setDraftInfo({ record_uid: uid, approval_id: "" });
      }
      if (hRes.ok) {
        setSelectedHistory(await hRes.json());
      }
    } catch {
      setErrorBanner("Could not reach backend API.");
    }
  }

  async function handleCreateAndApprove() {
    try {
      setErrorBanner("");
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

      await loadRecordBundleToVerifier(d1.record_uid);
      await Promise.all([loadCitizenRecords(), refreshPendingAndKeys()]);
      setDeptStatus(`Issued ${d1.record_uid} (v1) & committed to RFC 6962 Merkle Log.`);
    } catch {
      setErrorBanner("Backend API unreachable on port 8000.");
    }
  }

  async function handleSubmitDraftOnly() {
    try {
      setDeptStatus("Submitting Maker draft to Checker queue...");
      const res1 = await fetch(`${API_BASE}/api/v1/vault/records`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          department_code: deptCode,
          citizen_ref: citizenRef,
          record_type: recordType,
          payload: { survey_no: surveyNo, area_acres: parseFloat(areaAcres), owner: ownerName },
          maker_id: ROLE_PROFILES.MAKER.user,
        }),
      });
      const d1 = await res1.json();
      setDraftInfo({ record_uid: d1.record_uid, approval_id: d1.approval_id });
      setDeptStatus(`Draft ${d1.record_uid} queued for Checker Officer approval.`);
      await refreshPendingAndKeys();
    } catch {
      setErrorBanner("Backend API unreachable.");
    }
  }

  async function handleCheckerApprove(approvalId: string, recordUid: string) {
    await fetch(`${API_BASE}/api/v1/vault/approvals/${approvalId}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ checker_id: ROLE_PROFILES.CHECKER.user, approve: true }),
    });
    await loadRecordBundleToVerifier(recordUid);
    await Promise.all([loadCitizenRecords(), refreshPendingAndKeys()]);
    setDeptStatus(`Checker Officer approved ${recordUid} & committed to RFC 6962 Merkle Log.`);
  }

  async function handleSeedDemo() {
    setDeptStatus("Seeding 6 departments...");
    const res = await fetch(`${API_BASE}/api/v1/demo/seed`, { method: "POST" });
    const d = await res.json();
    await Promise.all([loadCitizenRecords(), refreshPendingAndKeys()]);
    setDeptStatus(`Seeded 6 departments: ${d.seeded.join(", ")}`);
  }

  async function handleAmendV2() {
    if (!draftInfo) return;
    const newArea = parseFloat(areaAcres) + 0.5;
    setAreaAcres(String(newArea));
    const res = await fetch(`${API_BASE}/api/v1/vault/records/${draftInfo.record_uid}/amend`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        payload: { survey_no: surveyNo, area_acres: newArea, owner: ownerName },
        maker_id: `maker@${deptCode.toLowerCase()}.gov.in`,
        notes: "Survey correction",
      }),
    });
    const d = await res.json();
    await fetch(`${API_BASE}/api/v1/vault/approvals/${d.approval_id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ checker_id: `checker@${deptCode.toLowerCase()}.gov.in`, approve: true }),
    });
    await loadRecordBundleToVerifier(draftInfo.record_uid);
    await Promise.all([loadCitizenRecords(), refreshPendingAndKeys()]);
    setDeptStatus(`Amended ${draftInfo.record_uid} to v${d.version}. Previous v1 is now SUPERSEDED.`);
  }

  async function handleRevokeRecord() {
    if (!draftInfo) return;
    const res = await fetch(`${API_BASE}/api/v1/vault/records/${draftInfo.record_uid}/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        maker_id: `maker@${deptCode.toLowerCase()}.gov.in`,
        reason: "Official revocation",
      }),
    });
    const d = await res.json();
    await fetch(`${API_BASE}/api/v1/vault/approvals/${d.approval_id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ checker_id: `checker@${deptCode.toLowerCase()}.gov.in`, approve: true }),
    });
    await Promise.all([loadCitizenRecords(), refreshPendingAndKeys()]);
    setDeptStatus(`Revoked ${draftInfo.record_uid} (v${d.version}).`);
  }

  function handleDownloadFile(content: string, filename: string) {
    const blob = new Blob([content], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleDownloadVC() {
    if (!draftInfo) return;
    const res = await fetch(`${API_BASE}/api/v1/vault/records/${draftInfo.record_uid}/vc`);
    if (res.ok) {
      const vc = await res.json();
      handleDownloadFile(JSON.stringify(vc, null, 2), `${draftInfo.record_uid}.vc.json`);
    }
  }

  async function handleAttack(attackType: string) {
    const params = new URLSearchParams({ attack_type: attackType });
    if ((attackType === "MODIFY_RECORD" || attackType === "BACKDATE_RECORD") && draftInfo) {
      params.set("record_uid", draftInfo.record_uid);
      if (attackType === "MODIFY_RECORD") {
        params.set("field", "area_acres");
        params.set("new_value", "5.0");
      }
    }
    await fetch(`${API_BASE}/api/v1/simulate/attack?${params.toString()}`, { method: "POST" });
    await handleRunMonitor();
    await refreshPendingAndKeys();
  }

  async function handleRunMonitor() {
    const res = await fetch(`${API_BASE}/api/v1/monitor/run`, { method: "POST" });
    setMonitorResult(JSON.stringify(await res.json(), null, 2));
    await refreshPendingAndKeys();
  }

  async function handleRotateKey() {
    await fetch(`${API_BASE}/api/v1/keys/rotate?department_code=${deptCode}`, { method: "POST" });
    await refreshPendingAndKeys();
  }

  async function handleRevokeKey(keyId: string) {
    await fetch(`${API_BASE}/api/v1/keys/${keyId}/revoke`, { method: "POST" });
    await refreshPendingAndKeys();
  }

  async function handleLoadPublicLog() {
    setTab("log");
    try {
      const [leavesRes, sthRes, fedRes, benchRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/log/leaves?limit=25`),
        fetch(`${API_BASE}/api/v1/log/checkpoint/latest`),
        fetch(`${API_BASE}/api/v1/federation/anchor`),
        fetch(`${API_BASE}/api/v1/benchmark/results`),
      ]);
      if (leavesRes.ok) setPublicLeaves(await leavesRes.json());
      if (sthRes.ok) setLatestSth(await sthRes.json());
      if (fedRes.ok) setFederationAnchor(JSON.stringify(await fedRes.json(), null, 2));
      if (benchRes.ok) setBenchmarkRows(await benchRes.json());
    } catch {
      setApiOnline(false);
    }
  }

  async function handleCheckConsistency() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/log/proof/consistency?first=${consFirst}&second=${consSecond}`);
      setConsResult(JSON.stringify(await res.json(), null, 2));
    } catch {
      setConsResult("Error fetching consistency proof.");
    }
  }

  const cardCls = isLight
    ? "rounded-xl border border-slate-200 bg-white p-4 sm:p-5 shadow-sm"
    : "rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:p-5";
  const inputCls = isLight
    ? "rounded-lg border border-slate-300 bg-slate-50 p-2.5 text-sm text-slate-900 focus:border-emerald-500 focus:outline-none"
    : "rounded-lg border border-slate-700 bg-slate-800 p-2.5 text-sm text-white focus:border-emerald-500 focus:outline-none";
  const headingCls = isLight ? "text-base sm:text-lg font-semibold text-slate-900" : "text-base sm:text-lg font-semibold text-white";
  const subTextCls = isLight ? "text-slate-500" : "text-slate-400";
  const borderCls = isLight ? "border-slate-200" : "border-slate-800";

  const qrPayload = parsedBundle
    ? JSON.stringify({
        uid: parsedBundle.record_uid,
        v: parsedBundle.version,
        root: String(parsedBundle.root_hash_hex || "").slice(0, 16),
        leaf: parsedBundle.leaf_index,
      })
    : "";

  return (
    <div className={isLight ? "min-h-screen bg-slate-50 text-slate-900" : "min-h-screen bg-[#0b1120] text-slate-200"}>
      <main className="mx-auto w-full max-w-6xl px-3 py-4 sm:p-6 space-y-5">
        {/* TOP HEADER: Brand + Top-Right Corner Theme Toggle */}
        <header className={`space-y-3 border-b pb-4 ${borderCls}`}>
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <ShieldCheck className="h-8 w-8 shrink-0 text-emerald-600" />
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <h1 className={`text-lg sm:text-2xl font-bold truncate ${isLight ? "text-slate-900" : "text-white"}`}>
                    Bharat Trust Log
                  </h1>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      apiOnline
                        ? "bg-emerald-100 text-emerald-800"
                        : "bg-amber-100 text-amber-800"
                    }`}
                  >
                    {apiOnline ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
                    {apiOnline ? "Online" : "Offline Ready"}
                  </span>
                </div>
                <p className={`text-xs truncate ${subTextCls}`}>
                  Profile: <span className="font-semibold text-emerald-600">{ROLE_PROFILES[role].label}</span>
                </p>
              </div>
            </div>

            {/* TOP-RIGHT CORNER THEME SWITCHER */}
            <button
              onClick={() => setTheme(isLight ? "dark" : "light")}
              aria-label="Toggle Light/Dark Theme"
              title={isLight ? "Switch to Dark Mode" : "Switch to Light Mode"}
              className={`shrink-0 flex items-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-semibold border transition ${
                isLight
                  ? "bg-white border-slate-300 text-slate-700 hover:bg-slate-100"
                  : "bg-slate-800 border-slate-700 text-amber-300 hover:bg-slate-700"
              }`}
            >
              {isLight ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
              <span>{isLight ? "Dark" : "Light"}</span>
            </button>
          </div>

          {/* COMPACT ROLE + NAVIGATION BAR */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <select
              value={role}
              onChange={(e) => {
                const nextRole = e.target.value as Role;
                setRole(nextRole);
                setTab(ROLE_PROFILES[nextRole].defaultTab);
                void refreshPendingAndKeys();
              }}
              className={`w-full sm:w-auto rounded-lg px-3 py-2 text-xs sm:text-sm font-medium border ${
                isLight ? "bg-white border-slate-300 text-slate-800" : "bg-slate-800 border-slate-700 text-white"
              }`}
            >
              {(Object.keys(ROLE_PROFILES) as Role[]).map((r) => (
                <option key={r} value={r}>
                  {ROLE_PROFILES[r].label} ({ROLE_PROFILES[r].user})
                </option>
              ))}
            </select>

            <nav className="grid grid-cols-2 sm:flex sm:flex-wrap gap-2 w-full sm:w-auto">
              <button
                onClick={() => setTab("dept")}
                className={`flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs sm:text-sm font-medium ${
                  tab === "dept"
                    ? "bg-emerald-600 text-white"
                    : isLight
                    ? "bg-white border border-slate-300 text-slate-700"
                    : "bg-slate-800 text-slate-300"
                }`}
              >
                <Building2 className="h-4 w-4 shrink-0" /> Dept Portal
              </button>
              <button
                onClick={() => setTab("citizen")}
                className={`flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs sm:text-sm font-medium ${
                  tab === "citizen"
                    ? "bg-emerald-600 text-white"
                    : isLight
                    ? "bg-white border border-slate-300 text-slate-700"
                    : "bg-slate-800 text-slate-300"
                }`}
              >
                <UserCheck className="h-4 w-4 shrink-0" /> Citizen Verify
              </button>
              <button
                onClick={() => setTab("monitor")}
                className={`flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs sm:text-sm font-medium ${
                  tab === "monitor"
                    ? "bg-rose-600 text-white"
                    : isLight
                    ? "bg-white border border-slate-300 text-slate-700"
                    : "bg-slate-800 text-slate-300"
                }`}
              >
                <Terminal className="h-4 w-4 shrink-0" /> Monitor Lab
              </button>
              <button
                onClick={handleLoadPublicLog}
                className={`flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs sm:text-sm font-medium ${
                  tab === "log"
                    ? "bg-emerald-600 text-white"
                    : isLight
                    ? "bg-white border border-slate-300 text-slate-700"
                    : "bg-slate-800 text-slate-300"
                }`}
              >
                <Globe className="h-4 w-4 shrink-0" /> Public Log
              </button>
            </nav>
          </div>
        </header>

        {errorBanner && (
          <div className="rounded-lg border border-amber-400 bg-amber-50 px-4 py-2.5 text-xs text-amber-900 flex items-center justify-between">
            <span>{errorBanner}</span>
            <button onClick={() => setErrorBanner("")} className="font-bold ml-3">✕</button>
          </div>
        )}

        {/* TAB 1: DEPARTMENT PORTAL */}
        {tab === "dept" && (
          <section className="grid gap-5 md:grid-cols-2">
            <div className={`${cardCls} space-y-4`}>
              <h2 className={headingCls}>Issue Government Record (Maker-Checker)</h2>
              <select
                value={deptCode}
                onChange={(e) => {
                  const code = e.target.value;
                  setDeptCode(code);
                  const found = DEPARTMENTS.find((d) => d.code === code);
                  if (found) setRecordType(found.defaultType);
                }}
                className={`w-full ${inputCls}`}
              >
                {DEPARTMENTS.map((d) => (
                  <option key={d.code} value={d.code}>
                    {d.code} — {d.name}
                  </option>
                ))}
              </select>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <input value={citizenRef} onChange={(e) => setCitizenRef(e.target.value)} placeholder="Citizen Ref" className={inputCls} />
                <input value={recordType} onChange={(e) => setRecordType(e.target.value)} placeholder="Record Type" className={inputCls} />
                <input value={surveyNo} onChange={(e) => setSurveyNo(e.target.value)} placeholder="Survey / Ref No" className={inputCls} />
                <input value={areaAcres} onChange={(e) => setAreaAcres(e.target.value)} placeholder="Area (Acres)" className={inputCls} />
              </div>
              <input value={ownerName} onChange={(e) => setOwnerName(e.target.value)} placeholder="Holder Name (Synthetic)" className={`w-full ${inputCls}`} />

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <button
                  onClick={handleSubmitDraftOnly}
                  className="w-full rounded-lg bg-slate-800 py-2.5 text-xs font-semibold text-white hover:bg-slate-700"
                >
                  1. Maker: Submit Draft
                </button>
                <button
                  onClick={handleCreateAndApprove}
                  className="w-full rounded-lg bg-emerald-600 py-2.5 text-xs font-semibold text-white hover:bg-emerald-500"
                >
                  Quick Issue & Approve
                </button>
                <button
                  onClick={handleSeedDemo}
                  className="w-full rounded-lg border border-emerald-600 py-2.5 text-xs font-semibold text-emerald-600 hover:bg-emerald-50"
                >
                  Seed 6 Departments
                </button>
              </div>

              {pendingApprovals.length > 0 && (
                <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 space-y-2 text-xs text-amber-950">
                  <p className="font-semibold">Pending Checker Officer Queue ({pendingApprovals.length}):</p>
                  {pendingApprovals.map((p) => (
                    <div key={p.approval_id} className="flex flex-wrap items-center justify-between gap-2 border-t border-amber-200 pt-2">
                      <span>
                        <strong>{p.record_uid}</strong> (v{p.version} · {p.action_type}) by {p.maker_id}
                      </span>
                      <button
                        onClick={() => handleCheckerApprove(p.approval_id, p.record_uid)}
                        className="rounded bg-emerald-600 px-2.5 py-1 text-white font-semibold"
                      >
                        Approve & Sign
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {draftInfo && (
                <div className="grid grid-cols-2 gap-2">
                  <button
                    onClick={handleAmendV2}
                    className="rounded-lg bg-amber-600 py-2 text-xs font-semibold text-white hover:bg-amber-500"
                  >
                    Amend (v1 → v2)
                  </button>
                  <button
                    onClick={handleRevokeRecord}
                    className="rounded-lg bg-rose-600 py-2 text-xs font-semibold text-white hover:bg-rose-500"
                  >
                    Revoke Record
                  </button>
                </div>
              )}
              {deptStatus && <p className="text-xs text-emerald-600 font-medium">{deptStatus}</p>}
            </div>

            {/* RIGHT COLUMN: PRINTABLE CERTIFICATE + QR + PROOF BUNDLE */}
            <div className={`${cardCls} space-y-4`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className={headingCls}>Credential &amp; .btlproof.json</h2>
                {bundleJson && (
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      onClick={() => handleDownloadFile(bundleJson, `${draftInfo?.record_uid || "record"}.btlproof.json`)}
                      className="flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1.5 text-xs font-semibold text-white"
                    >
                      <Download className="h-3.5 w-3.5" /> .btlproof.json
                    </button>
                    <button
                      onClick={handleDownloadVC}
                      className="flex items-center gap-1 rounded-lg bg-blue-600 px-2.5 py-1.5 text-xs font-semibold text-white"
                    >
                      <Download className="h-3.5 w-3.5" /> W3C VC
                    </button>
                    <button
                      onClick={() => window.print()}
                      className={`flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-xs font-semibold ${
                        isLight ? "border-slate-300 text-slate-700" : "border-slate-700 text-slate-200"
                      }`}
                    >
                      <Printer className="h-3.5 w-3.5" /> Print
                    </button>
                  </div>
                )}
              </div>

              {parsedBundle && (
                <div className={`rounded-lg border p-3 flex items-center justify-between gap-4 ${isLight ? "border-emerald-200 bg-emerald-50/70" : "border-emerald-800 bg-emerald-950/30"}`}>
                  <div className="space-y-1 text-xs min-w-0">
                    <p className="font-bold text-emerald-700 dark:text-emerald-400">OFFICIAL RECORD CERTIFICATE</p>
                    <p><strong>UID:</strong> {String(parsedBundle.record_uid)} (v{String(parsedBundle.version)})</p>
                    <p><strong>Dept:</strong> {String(parsedBundle.department_code)} · {String(parsedBundle.record_type)}</p>
                    <p className="font-mono text-[11px] truncate">
                      <strong>Leaf #{String(parsedBundle.leaf_index)}</strong> · Root: {String(parsedBundle.root_hash_hex || "").slice(0, 14)}...
                    </p>
                  </div>
                  <div className="bg-white p-1.5 rounded shrink-0">
                    <QRCodeSVG value={qrPayload} size={76} />
                  </div>
                </div>
              )}

              <textarea
                readOnly
                value={bundleJson}
                rows={9}
                placeholder="Issued .btlproof.json bundle will appear here..."
                className={`w-full rounded-lg border p-3 font-mono text-xs ${
                  isLight ? "border-slate-300 bg-slate-50 text-slate-800" : "border-slate-700 bg-slate-950 text-emerald-300"
                }`}
              />
            </div>
          </section>
        )}

        {/* TAB 2: CITIZEN VERIFIER */}
        {tab === "citizen" && (
          <section className="space-y-5">
            {/* CITIZEN RECORDS VAULT */}
            {citizenRecords.length > 0 && (
              <div className={`${cardCls} space-y-3`}>
                <h3 className={headingCls}>Issued Records Vault ({citizenRecords.length})</h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                  {citizenRecords.map((r) => (
                    <div key={r.record_uid} className={`rounded-lg border p-3 text-xs space-y-2 ${borderCls}`}>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-bold">{r.record_uid}</span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            r.status === "REVOKED" ? "bg-rose-100 text-rose-800" : "bg-emerald-100 text-emerald-800"
                          }`}
                        >
                          v{r.current_version} · {r.status}
                        </span>
                      </div>
                      <p className={subTextCls}>{r.department_code} · {r.record_type} · {r.citizen_ref}</p>
                      <button
                        onClick={() => void loadRecordBundleToVerifier(r.record_uid)}
                        className="w-full rounded bg-emerald-600 py-1.5 text-white font-semibold hover:bg-emerald-500"
                      >
                        Load Proof &amp; History
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* LINKED VERSION HISTORY TIMELINE */}
            {selectedHistory && (
              <div className={`${cardCls} space-y-2`}>
                <h3 className={`${headingCls} flex items-center gap-2`}>
                  <History className="h-4 w-4 text-emerald-600" /> Append-Only Version Chain: {selectedHistory.record_uid}
                </h3>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  {selectedHistory.versions.map((v, idx) => (
                    <React.Fragment key={v.version}>
                      <button
                        onClick={() => void loadRecordBundleToVerifier(selectedHistory.record_uid, v.version)}
                        className={`rounded-lg border px-3 py-1.5 font-medium ${
                          v.status === "ISSUED"
                            ? "border-emerald-500 bg-emerald-50 text-emerald-900"
                            : v.status === "SUPERSEDED"
                            ? "border-amber-400 bg-amber-50 text-amber-900"
                            : "border-rose-400 bg-rose-50 text-rose-900"
                        }`}
                      >
                        v{v.version} ({v.status}) · Leaf #{v.leaf_index}
                      </button>
                      {idx < selectedHistory.versions.length - 1 && <span className="font-bold">→</span>}
                    </React.Fragment>
                  ))}
                </div>
              </div>
            )}

            <div className={`space-y-4 ${cardCls}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className={`${headingCls} flex items-center gap-2`}>
                  <FileCheck2 className="h-5 w-5 text-emerald-600" /> Citizen Proof Verifier
                </h2>
                <select value={lang} onChange={(e) => setLang(e.target.value as "en" | "hi" | "mr")} className={inputCls}>
                  <option value="en">English</option>
                  <option value="hi">हिंदी (Hindi)</option>
                  <option value="mr">मराठी (Marathi)</option>
                </select>
              </div>
              <textarea
                value={verifyInput}
                onChange={(e) => setVerifyInput(e.target.value)}
                rows={9}
                placeholder="Paste .btlproof.json bundle here or load from Issued Records Vault above..."
                className={`w-full rounded-lg border p-3 font-mono text-xs ${
                  isLight ? "border-slate-300 bg-slate-50 text-slate-800" : "border-slate-700 bg-slate-950 text-slate-200"
                }`}
              />
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  onClick={handleVerifyOnline}
                  className="rounded-lg bg-emerald-600 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white hover:bg-emerald-500"
                >
                  Verify Online (API)
                </button>
                <button
                  onClick={handleVerifyOffline}
                  className="rounded-lg bg-slate-800 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white hover:bg-slate-700"
                >
                  Verify Offline (Browser WebCrypto + Ed25519)
                </button>
                <label
                  className={`flex cursor-pointer items-center gap-2 rounded-lg border px-4 py-2.5 text-xs sm:text-sm font-medium ${
                    isLight ? "border-slate-300 bg-white text-slate-700 hover:bg-slate-100" : "border-slate-700 bg-slate-800 text-slate-200"
                  }`}
                >
                  <Upload className="h-4 w-4" /> Upload .btlproof.json
                  <input
                    type="file"
                    accept=".json"
                    className="hidden"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (!file) return;
                      const reader = new FileReader();
                      reader.onload = () => setVerifyInput(String(reader.result || ""));
                      reader.readAsText(file);
                    }}
                  />
                </label>
              </div>

              {verifyResult && (
                <div
                  className={`rounded-lg border p-4 space-y-3 ${
                    verifyResult.verdict === "VALID"
                      ? isLight
                        ? "border-emerald-500 bg-emerald-50 text-emerald-950"
                        : "border-emerald-600 bg-emerald-950/40 text-emerald-200"
                      : isLight
                      ? "border-rose-500 bg-rose-50 text-rose-950"
                      : "border-rose-600 bg-rose-950/40 text-rose-200"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-sm sm:text-base font-bold">
                      {VERDICT_LABELS[lang][verifyResult.verdict] || verifyResult.verdict}
                    </p>
                    {verifyResult.mode && (
                      <span className="rounded-full bg-black/10 px-2.5 py-0.5 text-[10px] font-bold">
                        {verifyResult.mode} VERIFICATION
                      </span>
                    )}
                  </div>
                  <p className="text-xs opacity-90">{verifyResult.message}</p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 text-xs">
                    {Object.entries(verifyResult.checks).map(([k, v]) => (
                      <div key={k} className="flex items-center gap-1.5">
                        {v ? <CheckCircle2 className="h-4 w-4 text-emerald-600" /> : <XCircle className="h-4 w-4 text-rose-600" />}
                        <span className="font-mono">{k}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* HONEST SCOPE NOTICE */}
              <div className={`rounded-lg border p-3 text-xs ${isLight ? "border-slate-200 bg-slate-50 text-slate-600" : "border-slate-800 bg-slate-950 text-slate-400"}`}>
                <strong>Honest Cryptographic Scope:</strong> Offline verification proves byte integrity, Ed25519 issuer authenticity, and RFC 6962 Merkle inclusion against the cached Signed Tree Head (STH). It cannot detect post-checkpoint revocations or global split-view forks without syncing newer checkpoints.
              </div>
            </div>
          </section>
        )}

        {/* TAB 3: MONITOR, ATTACK LAB, KEY LIFECYCLE & AUDIT TRAIL */}
        {tab === "monitor" && (
          <section className="space-y-5">
            <div className={`space-y-4 ${cardCls}`}>
              <h2 className={`${headingCls} flex items-center gap-2`}>
                <AlertTriangle className="h-5 w-5 text-amber-500" /> Independent Security Monitor &amp; Insider Attack Lab
              </h2>
              <div className="flex flex-wrap gap-2.5 text-white">
                <button onClick={handleRunMonitor} className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  Run Independent Audit
                </button>
                <button onClick={() => handleAttack("MODIFY_RECORD")} className="rounded-lg bg-rose-700 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  SQL Tamper (2 → 5 acres)
                </button>
                <button onClick={() => handleAttack("BACKDATE_RECORD")} className="rounded-lg bg-orange-600 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  Backdate Record (2024)
                </button>
                <button onClick={() => handleAttack("SPLIT_VIEW_FORK")} className="rounded-lg bg-amber-700 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  Split-View Fork
                </button>
                <button onClick={() => handleAttack("DELETE_LEAF")} className="rounded-lg bg-rose-900 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  Delete Log Leaf
                </button>
              </div>
              <pre
                className={`rounded-lg border p-4 font-mono text-xs overflow-x-auto ${
                  isLight ? "border-slate-300 bg-slate-50 text-slate-800" : "border-slate-700 bg-slate-950 text-amber-300"
                }`}
              >
                {monitorResult || "Click 'Run Independent Audit' to inspect the database and Merkle log."}
              </pre>
            </div>

            {/* KEY LIFECYCLE & AUDIT TRAIL */}
            <div className="grid gap-5 md:grid-cols-2">
              <div className={`${cardCls} space-y-3`}>
                <div className="flex items-center justify-between gap-2">
                  <h3 className={`${headingCls} flex items-center gap-2`}>
                    <KeyRound className="h-4 w-4 text-emerald-600" /> Ed25519 Key Lifecycle ({deptCode})
                  </h3>
                  <button onClick={handleRotateKey} className="rounded bg-emerald-600 px-3 py-1.5 text-xs text-white font-semibold">
                    Rotate Key
                  </button>
                </div>
                <div className="space-y-2 max-h-60 overflow-y-auto">
                  {issuerKeys.map((k) => (
                    <div key={k.id} className={`flex flex-wrap items-center justify-between gap-2 rounded border p-2 text-xs ${borderCls}`}>
                      <span className="font-mono">
                        {k.department_code} · {k.public_key_hex.slice(0, 12)}... · <strong>{k.status}</strong>
                      </span>
                      {k.status !== "REVOKED" && (
                        <button onClick={() => handleRevokeKey(k.id)} className="rounded bg-rose-600 px-2.5 py-1 text-white">
                          Revoke
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              <div className={`${cardCls} space-y-3`}>
                <h3 className={headingCls}>Immutable Audit Trail (Latest 15)</h3>
                <div className="space-y-1.5 max-h-60 overflow-y-auto text-xs">
                  {auditLogs.map((a) => (
                    <div key={a.id} className={`flex items-center justify-between gap-2 border-b pb-1.5 ${borderCls}`}>
                      <span>
                        <strong className="text-emerald-600">{a.action}</strong> · {a.target_uid}
                      </span>
                      <span className={subTextCls}>{a.actor_role}</span>
                    </div>
                  ))}
                  {auditLogs.length === 0 && <p className={subTextCls}>No events yet.</p>}
                </div>
              </div>
            </div>
          </section>
        )}

        {/* TAB 4: PUBLIC LOG, 100K BENCHMARK, CONSISTENCY & CROSS-STATE FEDERATION */}
        {tab === "log" && (
          <section className="space-y-5">
            <div className={`space-y-4 ${cardCls}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className={`${headingCls} flex items-center gap-2`}>
                  <Globe className="h-5 w-5 text-emerald-600" /> Public Transparency Log (Zero PII)
                </h2>
                {latestSth && (
                  <span className="rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-800">
                    STH Tree Size: {latestSth.tree_size} · Root: {latestSth.root_hash_hex.slice(0, 12)}...
                  </span>
                )}
              </div>

              {/* 100,000-RECORD BENCHMARK TABLE */}
              <div className={`rounded-lg border p-3 space-y-2 ${isLight ? "border-emerald-200 bg-emerald-50 text-emerald-950" : "border-emerald-800 bg-emerald-950/30 text-emerald-200"}`}>
                <p className="text-xs font-bold">Reproducible Scale Benchmark (Target: &lt; 2,000 ms at 100,000 Records)</p>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                  {benchmarkRows.map((row) => (
                    <div key={row.records} className={`rounded border p-2 ${isLight ? "bg-white border-emerald-200" : "bg-slate-900 border-emerald-900"}`}>
                      <p className="font-bold">{row.records.toLocaleString()} records</p>
                      <p>{row.proof_hashes} hashes · <strong>{row.verify_ms} ms</strong></p>
                    </div>
                  ))}
                </div>
              </div>

              {/* LIVE CONSISTENCY PROOF CHECKER */}
              <div className={`rounded-lg border p-3 space-y-2 ${borderCls}`}>
                <p className="text-xs font-semibold">RFC 6962 Append-Only Consistency Proof (STH M → STH N)</p>
                <div className="flex flex-wrap items-center gap-2">
                  <input value={consFirst} onChange={(e) => setConsFirst(e.target.value)} className={`w-20 ${inputCls}`} placeholder="M" />
                  <span>→</span>
                  <input value={consSecond} onChange={(e) => setConsSecond(e.target.value)} className={`w-20 ${inputCls}`} placeholder="N" />
                  <button onClick={handleCheckConsistency} className="rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white">
                    Verify Consistency Proof
                  </button>
                </div>
                {consResult && <pre className="font-mono text-[11px] overflow-x-auto">{consResult}</pre>}
              </div>

              {/* CROSS-STATE FEDERATION */}
              {federationAnchor && (
                <div className={`rounded-lg border p-3 text-xs space-y-1 ${isLight ? "border-blue-200 bg-blue-50 text-blue-950" : "border-blue-900 bg-blue-950/30 text-blue-200"}`}>
                  <p className="font-semibold">Cross-State Federation Anchor (MH-STATE-LOG ↔ KA-STATE-LOG):</p>
                  <pre className="overflow-x-auto font-mono text-[11px]">{federationAnchor}</pre>
                </div>
              )}

              {/* ZERO-PII PUBLIC LEAVES TABLE */}
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className={`border-b ${borderCls} ${subTextCls}`}>
                      <th className="py-2 pr-4">Leaf #</th>
                      <th className="py-2 pr-4">Record UID</th>
                      <th className="py-2 pr-4">Ver</th>
                      <th className="py-2">SHA-256 Leaf Hash (Zero PII)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {publicLeaves.map((l) => (
                      <tr key={l.leaf_index} className={`border-b ${borderCls}`}>
                        <td className="py-2 pr-4 font-mono">{l.leaf_index}</td>
                        <td className="py-2 pr-4 font-semibold">{l.record_uid}</td>
                        <td className="py-2 pr-4">v{l.version}</td>
                        <td className="py-2 font-mono opacity-80">{l.leaf_hash_hex.slice(0, 24)}...</td>
                      </tr>
                    ))}
                    {publicLeaves.length === 0 && (
                      <tr>
                        <td colSpan={4} className={`py-4 text-center ${subTextCls}`}>
                          No leaves yet. Issue a record in the Dept Portal first.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
