"use client";

import React, { useEffect, useRef, useState } from "react";
import * as ed from "@noble/ed25519";
import jsQR from "jsqr";
import { QRCodeSVG } from "qrcode.react";
import translations from "../i18n/translations.json";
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
  Languages,
  Volume2,
  Zap,
  Camera,
  QrCode,
} from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";
const TTS_URL = process.env.NEXT_PUBLIC_TTS_URL || "http://127.0.0.1:8001/tts";

const DEPARTMENTS = [
  { code: "MH-REV", name: "Land Revenue (7/12 Extract)", defaultType: "LAND_7_12" },
  { code: "MH-MUN", name: "Municipal Corporation", defaultType: "BIRTH_CERT" },
  { code: "MH-RTI", name: "RTI Commission", defaultType: "RTI_REPLY" },
  { code: "MH-EDU", name: "Higher & Technical Education", defaultType: "DEGREE_CERT" },
  { code: "MH-TRP", name: "Transport Authority", defaultType: "DRIVING_LIC" },
  { code: "MH-LIC", name: "Trade & Licensing", defaultType: "TRADE_LIC" },
];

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
  payload?: Record<string, unknown>;
  canonical_digest_hex: string;
  revocation_reason: string | null;
  created_at: string | null;
}

export default function HomePage() {
  const [role, setRole] = useState<Role>("MAKER");
  const [roleToken, setRoleToken] = useState<string>("");
  const [tab, setTab] = useState<"dept" | "citizen" | "monitor" | "log">("dept");
  const [lang, setLang] = useState<"en" | "hi" | "mr">("en");
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const isLight = theme === "light";
  const t = translations[lang];

  // Feedback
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
  const [checkpointHistory, setCheckpointHistory] = useState<Array<{ id: string; tree_size: number; root_hash_hex: string; timestamp_iso: string }>>([]);
  const [federationAnchor, setFederationAnchor] = useState<string>("");
  const [benchmarkRows, setBenchmarkRows] = useState<Array<{ records: number; proof_hashes: number; build_ms: number; proof_gen_ms: number; verify_ms: number }>>([]);
  const [consFirst, setConsFirst] = useState("1");
  const [consSecond, setConsSecond] = useState("2");
  const [consResult, setConsResult] = useState<string>("");
  const [liveBenchResult, setLiveBenchResult] = useState<string>("");
  const [benchRunning, setBenchRunning] = useState(false);
  const [witnessStatus, setWitnessStatus] = useState<{
    quorum_required: number;
    total_witnesses: number;
    latest_tree_size: number;
    latest_cosignature_count: number;
    quorum_met: boolean;
    witnesses: Array<{
      witness_id: string;
      display_name: string;
      public_key_hex: string;
      last_tree_size: number;
      status: string;
    }>;
  } | null>(null);
  const [batchSealResult, setBatchSealResult] = useState<string>("");
  const [batchRunning, setBatchRunning] = useState(false);
  const [cameraOpen, setCameraOpen] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const qrContainerRef = useRef<HTMLDivElement | null>(null);

  async function fetchRoleToken(targetRole: Role) {
    try {
      const profile = ROLE_PROFILES[targetRole];
      const res = await fetch(
        `${API_BASE}/api/v1/auth/token?actor_id=${encodeURIComponent(profile.user)}&role=${targetRole}`,
        { method: "POST" }
      );
      if (res.ok) {
        const d = await res.json();
        setRoleToken(d.token || "");
      }
    } catch {
      // ignore if offline
    }
  }

  function authHeaders(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = { ...(extra || {}) };
    if (roleToken) h["X-BTL-Token"] = roleToken;
    return h;
  }

  useEffect(() => {
    void checkHealthAndLoad();
    void fetchRoleToken("MAKER");
  }, []);

  async function checkHealthAndLoad() {
    try {
      const res = await fetch(`${API_BASE}/health`);
      if (res.ok) {
        setErrorBanner("");
        await Promise.all([refreshPendingAndKeys(), loadCitizenRecords()]);
      }
    } catch {
      // Backend optional for offline browser verification
    }
  }

  async function loadCitizenRecords() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/vault/records`);
      if (res.ok) setCitizenRecords(await res.json());
    } catch {
      // ignore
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
      // ignore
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

      // 4. Verify C2SP-style Witness Quorum Cosignatures offline (when attached to bundle)
      let witnessOk = true;
      let hasWitnesses = false;
      if (Array.isArray(b.witness_cosignatures) && b.witness_cosignatures.length > 0) {
        hasWitnesses = true;
        const verifiedWids = new Set<string>();
        for (const cs of b.witness_cosignatures) {
          if (
            cs?.witness_id &&
            cs?.witness_public_key_hex &&
            cs?.signature_hex &&
            cs?.cosigned_at_iso &&
            Number(cs.tree_size) === Number(b.tree_size) &&
            cs.root_hash_hex === b.root_hash_hex
          ) {
            const wMsg = enc.encode(
              `WITNESS|${cs.witness_id}|${cp?.log_id || "btl-incursion-2027"}|${b.tree_size}|${b.root_hash_hex}|${cs.cosigned_at_iso}`
            );
            const okW = await ed.verifyAsync(
              hexToBytes(cs.signature_hex),
              wMsg,
              hexToBytes(cs.witness_public_key_hex)
            );
            if (okW) verifiedWids.add(String(cs.witness_id));
          }
        }
        witnessOk = verifiedWids.size >= 2;
      }

      const allOk = issuerSigOk && sthSigOk && merkleOk && witnessOk;

      setVerifyResult({
        verdict: allOk ? "VALID" : "TAMPERED",
        mode: "OFFLINE",
        message: allOk
          ? hasWitnesses
            ? "Verified 100% OFFLINE in browser (SHA-256 + Ed25519 Issuer & STH + RFC 6962 Proof + Multi-Witness Quorum)."
            : "Verified 100% OFFLINE in browser (WebCrypto SHA-256 + Ed25519 Signatures + RFC 6962 Inclusion Proof)."
          : "Offline cryptographic verification failed: payload, signature, witness quorum, or Merkle proof was altered.",
        checks: {
          canonical_hash_salt: true,
          issuer_signature: issuerSigOk,
          sth_signature: sthSigOk,
          merkle_inclusion: merkleOk,
          ...(hasWitnesses ? { witness_quorum: witnessOk } : {}),
        },
      });
    } catch {
      setVerifyResult({ verdict: "TAMPERED", mode: "OFFLINE", message: "Invalid .btlproof.json bundle", checks: {} });
    }
  }

  async function handleVerifyOnline() {
    try {
      const trimmed = verifyInput.trim();
      let bundleToVerify: Record<string, unknown>;
      if (trimmed.startsWith("BTL-")) {
        const bRes = await fetch(`${API_BASE}/api/v1/vault/records/${trimmed}/bundle`);
        if (!bRes.ok) throw new Error("Not found");
        bundleToVerify = await bRes.json();
        setVerifyInput(JSON.stringify(bundleToVerify, null, 2));
      } else {
        const parsed = JSON.parse(trimmed);
        if (parsed.uid && !parsed.payload) {
          const bRes = await fetch(`${API_BASE}/api/v1/vault/records/${parsed.uid}/bundle?version=${parsed.v || 1}`);
          bundleToVerify = await bRes.json();
          setVerifyInput(JSON.stringify(bundleToVerify, null, 2));
        } else {
          bundleToVerify = parsed;
        }
      }
      const res = await fetch(`${API_BASE}/api/v1/verify/bundle`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bundleToVerify),
      });
      const data = await res.json();
      setVerifyResult({ ...data, mode: "ONLINE" });
    } catch {
      setErrorBanner("Backend offline or invalid input — use 'Verify Offline (Browser)' for .btlproof.json with zero network calls!");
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
      setErrorBanner("");
      setDeptStatus("Submitting Maker draft to Checker queue...");
      const res1 = await fetch(`${API_BASE}/api/v1/vault/records`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          department_code: deptCode,
          citizen_ref: citizenRef,
          record_type: recordType,
          payload: { survey_no: surveyNo, area_acres: parseFloat(areaAcres), owner: ownerName },
          maker_id: ROLE_PROFILES.MAKER.user,
        }),
      });
      if (!res1.ok) {
        const err = await res1.json().catch(() => ({ detail: "Unauthorized" }));
        setErrorBanner(`RBAC Blocked (${res1.status}): ${err.detail}`);
        return;
      }
      const d1 = await res1.json();
      setDraftInfo({ record_uid: d1.record_uid, approval_id: d1.approval_id });
      setDeptStatus(`Draft ${d1.record_uid} queued for Checker Officer approval.`);
      await refreshPendingAndKeys();
    } catch {
      setErrorBanner("Backend API unreachable.");
    }
  }

  async function handleCheckerApprove(approvalId: string, recordUid: string) {
    setErrorBanner("");
    const res = await fetch(`${API_BASE}/api/v1/vault/approvals/${approvalId}/decide`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ checker_id: ROLE_PROFILES.CHECKER.user, approve: true }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "Unauthorized" }));
      setErrorBanner(`RBAC Blocked (${res.status}): ${err.detail} — Switch profile to Checker (Officer) first!`);
      return;
    }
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

  async function handleResetDemo() {
    await fetch(`${API_BASE}/api/v1/demo/reset`, { method: "POST" });
    setDraftInfo(null);
    setBundleJson("");
    setParsedBundle(null);
    setVerifyInput("");
    setVerifyResult(null);
    setSelectedHistory(null);
    setMonitorResult("Demo database and Monitor store reset cleanly.");
    setDeptStatus("");
    setErrorBanner("");
    await Promise.all([loadCitizenRecords(), refreshPendingAndKeys()]);
  }

  async function handleRunFullStory() {
    setMonitorResult("Running full 6-step GW-4 demo story...");
    const res = await fetch(`${API_BASE}/api/v1/demo/full-story`, { method: "POST" });
    if (res.ok) {
      setMonitorResult(JSON.stringify(await res.json(), null, 2));
      await Promise.all([loadCitizenRecords(), refreshPendingAndKeys()]);
    }
  }

  async function handleRotateKey() {
    setErrorBanner("");
    const res = await fetch(`${API_BASE}/api/v1/keys/rotate?department_code=${deptCode}`, {
      method: "POST",
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "Unauthorized" }));
      setErrorBanner(`RBAC Blocked (${res.status}): ${err.detail} — Switch profile to Dept Admin (Keys)!`);
      return;
    }
    await refreshPendingAndKeys();
  }

  async function handleRevokeKey(keyId: string) {
    setErrorBanner("");
    const res = await fetch(`${API_BASE}/api/v1/keys/${keyId}/revoke`, {
      method: "POST",
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "Unauthorized" }));
      setErrorBanner(`RBAC Blocked (${res.status}): ${err.detail} — Switch profile to Dept Admin (Keys)!`);
      return;
    }
    await refreshPendingAndKeys();
  }

  async function handleLoadPublicLog() {
    setTab("log");
    try {
      const [leavesRes, sthRes, sthsRes, fedRes, benchRes, witRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/log/leaves?limit=25`),
        fetch(`${API_BASE}/api/v1/log/checkpoint/latest`),
        fetch(`${API_BASE}/api/v1/log/checkpoints?limit=10`),
        fetch(`${API_BASE}/api/v1/federation/anchor`),
        fetch(`${API_BASE}/api/v1/benchmark/results`),
        fetch(`${API_BASE}/api/v1/witnesses/status`),
      ]);
      if (leavesRes.ok) setPublicLeaves(await leavesRes.json());
      if (sthRes.ok) setLatestSth(await sthRes.json());
      if (sthsRes.ok) setCheckpointHistory(await sthsRes.json());
      if (fedRes.ok) setFederationAnchor(JSON.stringify(await fedRes.json(), null, 2));
      if (benchRes.ok) setBenchmarkRows(await benchRes.json());
      if (witRes.ok) setWitnessStatus(await witRes.json());
    } catch {
      // ignore
    }
  }

  async function handleRunWitnessCosign() {
    setErrorBanner("");
    const res = await fetch(`${API_BASE}/api/v1/witnesses/cosign`, {
      method: "POST",
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "Unauthorized" }));
      setErrorBanner(`RBAC Blocked (${res.status}): ${err.detail} — Switch profile to Dept Admin or Independent Auditor!`);
      return;
    }
    const d = await res.json();
    setBatchSealResult(JSON.stringify(d, null, 2));
    await handleLoadPublicLog();
  }

  async function handleBatchIssue50() {
    setErrorBanner("");
    setBatchRunning(true);
    try {
      const items = Array.from({ length: 50 }, (_, i) => ({
        citizen_ref: `CIT-BATCH-${String(i + 1).padStart(3, "0")}`,
        record_type: recordType,
        payload: {
          survey_no: `${surveyNo}-B${i + 1}`,
          area_acres: Number((1.5 + i * 0.05).toFixed(2)),
          owner: `${ownerName} #${i + 1}`,
        },
      }));
      const res = await fetch(`${API_BASE}/api/v1/vault/batch-issue`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          department_code: deptCode,
          maker_id: ROLE_PROFILES.MAKER.user,
          checker_id: ROLE_PROFILES.CHECKER.user,
          items,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: "Unauthorized" }));
        setErrorBanner(`RBAC Blocked (${res.status}): ${err.detail} — Switch profile to Checker (Officer) or Dept Admin!`);
        return;
      }
      const d = await res.json();
      setBatchSealResult(JSON.stringify(d, null, 2));
      await Promise.all([handleLoadPublicLog(), loadCitizenRecords()]);
    } finally {
      setBatchRunning(false);
    }
  }

  function handleDownloadQrPng() {
    const svg = qrContainerRef.current?.querySelector("svg");
    if (!svg) return;
    const svgData = new XMLSerializer().serializeToString(svg);
    const img = new Image();
    const blob = new Blob([svgData], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = 240;
      canvas.height = 240;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(0, 0, 240, 240);
        ctx.drawImage(img, 12, 12, 216, 216);
        const pngUrl = canvas.toDataURL("image/png");
        const a = document.createElement("a");
        a.href = pngUrl;
        a.download = `${draftInfo?.record_uid || "certificate"}-qr.png`;
        a.click();
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  }

  async function processDecodedQr(data: string) {
    setVerifyInput(data);
    setErrorBanner("");
    try {
      const parsed = JSON.parse(data);
      if (parsed.uid) {
        await loadRecordBundleToVerifier(parsed.uid, parsed.v);
        const bRes = await fetch(`${API_BASE}/api/v1/vault/records/${parsed.uid}/bundle?version=${parsed.v || 1}`);
        if (bRes.ok) {
          const bundle = await bRes.json();
          const vRes = await fetch(`${API_BASE}/api/v1/verify/bundle`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(bundle),
          });
          if (vRes.ok) {
            setVerifyResult({ ...(await vRes.json()), mode: "ONLINE" });
          }
        }
      }
    } catch {
      // raw string/full JSON already placed in verifyInput
    }
  }

  async function startCameraQrScan() {
    setCameraOpen(true);
    setErrorBanner("");
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      const scanFrame = () => {
        const video = videoRef.current;
        if (!video || video.readyState !== video.HAVE_ENOUGH_DATA) {
          if (stream.active) requestAnimationFrame(scanFrame);
          return;
        }
        const canvas = document.createElement("canvas");
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = jsQR(imgData.data, imgData.width, imgData.height);
          if (code?.data) {
            stream.getTracks().forEach((tr) => tr.stop());
            setCameraOpen(false);
            void processDecodedQr(code.data);
            return;
          }
        }
        if (stream.active) requestAnimationFrame(scanFrame);
      };
      requestAnimationFrame(scanFrame);
    } catch {
      setCameraOpen(false);
      setErrorBanner("Camera access denied or unavailable — use 'Scan QR Image' to upload a QR photo.");
    }
  }

  function handleQrImageUpload(file: File) {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, imageData.width, imageData.height);
        if (code?.data) {
          void processDecodedQr(code.data);
        } else {
          setErrorBanner("No QR code detected in the uploaded image.");
        }
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  }

  function handleSimulateTamperInVerifier() {
    try {
      const b = JSON.parse(verifyInput);
      if (b.payload && typeof b.payload === "object") {
        b.payload.area_acres = 5.0;
        b.payload.tampered_demo = true;
      }
      setVerifyInput(JSON.stringify(b, null, 2));
      setVerifyResult(null);
    } catch {
      setErrorBanner("Load or paste a valid .btlproof.json bundle first.");
    }
  }

  async function handleSpeakVerdict(text: string) {
    // Try local Kokoro TTS server first; fallback cleanly to browser Web Speech API
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1500);
      const res = await fetch(TTS_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, voice: "af_heart" }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (res.ok) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const audio = new Audio(url);
        audio.onended = () => URL.revokeObjectURL(url);
        await audio.play();
        return;
      }
    } catch {
      // Kokoro not running — fallback to built-in browser speech
    }
    if (typeof window !== "undefined" && "speechSynthesis" in window) {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(text);
      utter.lang = lang === "hi" ? "hi-IN" : lang === "mr" ? "mr-IN" : "en-IN";
      window.speechSynthesis.speak(utter);
    }
  }

  async function handleRunLiveBenchmark() {
    setBenchRunning(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/benchmark/run?n=100000`, { method: "POST" });
      if (res.ok) setLiveBenchResult(JSON.stringify(await res.json(), null, 2));
    } catch {
      setErrorBanner("Could not run live benchmark.");
    } finally {
      setBenchRunning(false);
    }
  }

  function applyDeptPreset(preset: "land" | "rti" | "tender" | "edu") {
    if (preset === "land") {
      setDeptCode("MH-REV");
      setRecordType("LAND_7_12");
      setSurveyNo("42/1");
      setAreaAcres("2.0");
      setOwnerName("Ramesh Patil");
    } else if (preset === "rti") {
      setDeptCode("MH-RTI");
      setRecordType("RTI_REPLY");
      setSurveyNo("RTI-MH-2026-904");
      setAreaAcres("1.0");
      setOwnerName("Public Info Officer");
    } else if (preset === "tender") {
      setDeptCode("MH-MUN");
      setRecordType("TENDER_AWARD");
      setSurveyNo("TND-PMC-441");
      setAreaAcres("14.5");
      setOwnerName("InfraWorks Pvt Ltd");
    } else {
      setDeptCode("MH-EDU");
      setRecordType("DEGREE_CERT");
      setSurveyNo("SPPU-2026-881");
      setAreaAcres("8.9");
      setOwnerName("Sneha Deshmukh");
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
        {/* TOP HEADER: Brand + Top-Right Corner Language & Theme Switchers */}
        <header className={`space-y-3 border-b pb-4 ${borderCls}`}>
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <ShieldCheck className="h-8 w-8 shrink-0 text-emerald-600" />
              <div className="min-w-0">
                <h1 className={`text-lg sm:text-2xl font-bold truncate ${isLight ? "text-slate-900" : "text-white"}`}>
                  {t.appTitle}
                </h1>
                <p className={`text-xs truncate ${subTextCls}`}>
                  {t.profilePrefix}: <span className="font-semibold text-emerald-600">{ROLE_PROFILES[role].label}</span>
                </p>
              </div>
            </div>

            {/* TOP-RIGHT CORNER LANGUAGE + THEME SWITCHERS */}
            <div className="shrink-0 flex items-center gap-1.5">
              <div
                className={`flex items-center gap-1 rounded-full border px-2 py-1 text-xs font-semibold ${
                  isLight ? "bg-white border-slate-300 text-slate-700" : "bg-slate-800 border-slate-700 text-slate-200"
                }`}
              >
                <Languages className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                <select
                  aria-label="Select Language"
                  value={lang}
                  onChange={(e) => setLang(e.target.value as "en" | "hi" | "mr")}
                  className="bg-transparent focus:outline-none cursor-pointer text-xs font-semibold"
                >
                  <option value="en" className="text-slate-900">EN</option>
                  <option value="hi" className="text-slate-900">हिं</option>
                  <option value="mr" className="text-slate-900">मरा</option>
                </select>
              </div>

              <button
                onClick={() => setTheme(isLight ? "dark" : "light")}
                aria-label="Toggle Light/Dark Theme"
                title={isLight ? "Switch to Dark Mode" : "Switch to Light Mode"}
                className={`flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border transition ${
                  isLight
                    ? "bg-white border-slate-300 text-slate-700 hover:bg-slate-100"
                    : "bg-slate-800 border-slate-700 text-amber-300 hover:bg-slate-700"
                }`}
              >
                {isLight ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
                <span>{isLight ? "Dark" : "Light"}</span>
              </button>
            </div>
          </div>

          {/* COMPACT ROLE + NAVIGATION BAR */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <select
              value={role}
              onChange={(e) => {
                const nextRole = e.target.value as Role;
                setRole(nextRole);
                setTab(ROLE_PROFILES[nextRole].defaultTab);
                setErrorBanner("");
                void fetchRoleToken(nextRole);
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
                <Building2 className="h-4 w-4 shrink-0" /> {t.tabDept}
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
                <UserCheck className="h-4 w-4 shrink-0" /> {t.tabCitizen}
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
                <Terminal className="h-4 w-4 shrink-0" /> {t.tabMonitor}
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
                <Globe className="h-4 w-4 shrink-0" /> {t.tabLog}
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
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className={headingCls}>{t.issueTitle}</h2>
                <div className="flex flex-wrap gap-1">
                  <button onClick={() => applyDeptPreset("land")} className="rounded border border-slate-300 px-2 py-0.5 text-[10px] font-semibold hover:bg-emerald-50">7/12 Land</button>
                  <button onClick={() => applyDeptPreset("rti")} className="rounded border border-slate-300 px-2 py-0.5 text-[10px] font-semibold hover:bg-emerald-50">RTI Reply</button>
                  <button onClick={() => applyDeptPreset("tender")} className="rounded border border-slate-300 px-2 py-0.5 text-[10px] font-semibold hover:bg-emerald-50">Tender</button>
                  <button onClick={() => applyDeptPreset("edu")} className="rounded border border-slate-300 px-2 py-0.5 text-[10px] font-semibold hover:bg-emerald-50">Degree</button>
                </div>
              </div>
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
                  {t.btnSubmitDraft}
                </button>
                <button
                  onClick={handleCreateAndApprove}
                  className="w-full rounded-lg bg-emerald-600 py-2.5 text-xs font-semibold text-white hover:bg-emerald-500"
                >
                  {t.btnQuickIssue}
                </button>
                <button
                  onClick={handleSeedDemo}
                  className="w-full rounded-lg border border-emerald-600 py-2.5 text-xs font-semibold text-emerald-600 hover:bg-emerald-50"
                >
                  {t.btnSeed6}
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
                    {t.btnAmend}
                  </button>
                  <button
                    onClick={handleRevokeRecord}
                    className="rounded-lg bg-rose-600 py-2 text-xs font-semibold text-white hover:bg-rose-500"
                  >
                    {t.btnRevoke}
                  </button>
                </div>
              )}
              {deptStatus && <p className="text-xs text-emerald-600 font-medium">{deptStatus}</p>}
            </div>

            {/* RIGHT COLUMN: PRINTABLE CERTIFICATE + QR + PROOF BUNDLE */}
            <div className={`${cardCls} space-y-4`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className={headingCls}>{t.credentialTitle}</h2>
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
                    <button
                      onClick={handleDownloadQrPng}
                      className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-1 text-[10px] font-semibold text-white mt-1"
                    >
                      <QrCode className="h-3 w-3" /> Download QR PNG
                    </button>
                  </div>
                  <div ref={qrContainerRef} className="bg-white p-1.5 rounded shrink-0">
                    <QRCodeSVG value={qrPayload} size={80} />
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

            {/* LINKED VERSION HISTORY TIMELINE + FIELD DIFF INSPECTOR */}
            {selectedHistory && (
              <div className={`${cardCls} space-y-3`}>
                <h3 className={`${headingCls} flex items-center gap-2`}>
                  <History className="h-4 w-4 text-emerald-600" /> {t.versionChainTitle}: {selectedHistory.record_uid}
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
                {selectedHistory.versions.length >= 2 && selectedHistory.versions[0].payload && selectedHistory.versions[1].payload && (
                  <div className={`rounded-lg border p-3 text-xs space-y-1 ${isLight ? "border-amber-200 bg-amber-50 text-amber-950" : "border-amber-900 bg-amber-950/30 text-amber-200"}`}>
                    <p className="font-semibold">Field-by-Field Diff (v1 → v2):</p>
                    {Array.from(
                      new Set([
                        ...Object.keys(selectedHistory.versions[0].payload),
                        ...Object.keys(selectedHistory.versions[1].payload),
                      ])
                    ).map((key) => {
                      const oldVal = JSON.stringify(selectedHistory.versions[0].payload?.[key]);
                      const newVal = JSON.stringify(selectedHistory.versions[1].payload?.[key]);
                      if (oldVal === newVal) return null;
                      return (
                        <p key={key} className="font-mono">
                          <strong>{key}:</strong> <span className="line-through opacity-70">{oldVal}</span> →{" "}
                          <span className="font-bold text-emerald-700 dark:text-emerald-300">{newVal}</span>
                        </p>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            <div className={`space-y-4 ${cardCls}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className={`${headingCls} flex items-center gap-2`}>
                  <FileCheck2 className="h-5 w-5 text-emerald-600" /> {t.verifierTitle}
                </h2>
              </div>
              <textarea
                value={verifyInput}
                onChange={(e) => setVerifyInput(e.target.value)}
                rows={9}
                placeholder={t.verifierPlaceholder}
                className={`w-full rounded-lg border p-3 font-mono text-xs ${
                  isLight ? "border-slate-300 bg-slate-50 text-slate-800" : "border-slate-700 bg-slate-950 text-slate-200"
                }`}
              />
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  onClick={handleVerifyOnline}
                  className="rounded-lg bg-emerald-600 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white hover:bg-emerald-500"
                >
                  {t.btnVerifyOnline}
                </button>
                <button
                  onClick={handleVerifyOffline}
                  className="rounded-lg bg-slate-800 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white hover:bg-slate-700"
                >
                  {t.btnVerifyOffline}
                </button>
                <button
                  onClick={handleSimulateTamperInVerifier}
                  className="rounded-lg bg-rose-600 px-3.5 py-2.5 text-xs sm:text-sm font-semibold text-white hover:bg-rose-500"
                >
                  {t.btnTamperTest}
                </button>
                <label
                  className={`flex cursor-pointer items-center gap-2 rounded-lg border px-4 py-2.5 text-xs sm:text-sm font-medium ${
                    isLight ? "border-slate-300 bg-white text-slate-700 hover:bg-slate-100" : "border-slate-700 bg-slate-800 text-slate-200"
                  }`}
                >
                  <Upload className="h-4 w-4" /> {t.btnUpload}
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
                <label
                  className={`flex cursor-pointer items-center gap-2 rounded-lg border px-4 py-2.5 text-xs sm:text-sm font-medium ${
                    isLight ? "border-slate-300 bg-white text-slate-700 hover:bg-slate-100" : "border-slate-700 bg-slate-800 text-slate-200"
                  }`}
                >
                  <Upload className="h-4 w-4" /> Scan QR Image
                  <input
                    type="file"
                    accept="image/*"
                    className="hidden"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) handleQrImageUpload(file);
                    }}
                  />
                </label>
                <button
                  onClick={startCameraQrScan}
                  className={`flex items-center gap-2 rounded-lg border px-4 py-2.5 text-xs sm:text-sm font-medium ${
                    isLight ? "border-slate-300 bg-white text-slate-700 hover:bg-slate-100" : "border-slate-700 bg-slate-800 text-slate-200"
                  }`}
                >
                  <Camera className="h-4 w-4" /> Camera QR
                </button>
              </div>
              {cameraOpen && (
                <div className="rounded-lg border border-emerald-500 p-3 space-y-2">
                  <div className="flex items-center justify-between text-xs font-semibold">
                    <span>Point camera at certificate QR code...</span>
                    <button
                      onClick={() => {
                        const stream = videoRef.current?.srcObject as MediaStream | null;
                        stream?.getTracks().forEach((tr) => tr.stop());
                        setCameraOpen(false);
                      }}
                      className="text-rose-600 font-bold"
                    >
                      Close Camera
                    </button>
                  </div>
                  <video ref={videoRef} className="w-full max-w-xs rounded bg-black" muted playsInline />
                </div>
              )}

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
                      {(t.verdicts as Record<string, string>)[verifyResult.verdict] || verifyResult.verdict}
                    </p>
                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() =>
                          void handleSpeakVerdict(
                            (t.verdicts as Record<string, string>)[verifyResult.verdict] || verifyResult.message
                          )
                        }
                        title="Listen (Kokoro TTS / Browser Voice)"
                        className="inline-flex items-center gap-1 rounded-full bg-black/10 px-2.5 py-0.5 text-[11px] font-semibold hover:bg-black/20"
                      >
                        <Volume2 className="h-3.5 w-3.5" /> {t.listenBtn}
                      </button>
                      {verifyResult.mode && (
                        <span className="rounded-full bg-black/10 px-2.5 py-0.5 text-[10px] font-bold">
                          {verifyResult.mode}
                        </span>
                      )}
                    </div>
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
                  {parsedBundle && Array.isArray(parsedBundle.audit_path_hex) && (
                    <div className="border-t border-black/10 pt-2.5 space-y-1.5 text-[11px]">
                      <p className="font-semibold">{t.merklePathTitle} (Leaf #{String(parsedBundle.leaf_index)} → Tree Size {String(parsedBundle.tree_size)}):</p>
                      <div className="flex flex-wrap items-center gap-1.5 font-mono">
                        <span className="rounded bg-black/10 px-2 py-0.5">Leaf #{String(parsedBundle.leaf_index)}</span>
                        {(parsedBundle.audit_path_hex as string[]).map((h, i) => (
                          <React.Fragment key={i}>
                            <span>+</span>
                            <span className="rounded bg-black/10 px-2 py-0.5">{h.slice(0, 8)}..</span>
                          </React.Fragment>
                        ))}
                        <span>=</span>
                        <span className="rounded bg-emerald-600 text-white px-2 py-0.5">
                          Root {String(parsedBundle.root_hash_hex || "").slice(0, 10)}..
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* HONEST SCOPE NOTICE */}
              <div className={`rounded-lg border p-3 text-xs ${isLight ? "border-slate-200 bg-slate-50 text-slate-600" : "border-slate-800 bg-slate-950 text-slate-400"}`}>
                <strong>{t.honestScopeTitle}</strong> {t.honestScopeBody}
              </div>
            </div>
          </section>
        )}

        {/* TAB 3: MONITOR, ATTACK LAB, KEY LIFECYCLE & AUDIT TRAIL */}
        {tab === "monitor" && (
          <section className="space-y-5">
            <div className={`space-y-4 ${cardCls}`}>
              <h2 className={`${headingCls} flex items-center gap-2`}>
                <AlertTriangle className="h-5 w-5 text-amber-500" /> {t.monitorTitle}
              </h2>
              <div className="flex flex-wrap gap-2.5 text-white">
                <button onClick={handleRunMonitor} className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  {t.btnRunAudit}
                </button>
                <button onClick={() => handleAttack("MODIFY_RECORD")} className="rounded-lg bg-rose-700 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  {t.btnTamperSql}
                </button>
                <button onClick={() => handleAttack("BACKDATE_RECORD")} className="rounded-lg bg-orange-600 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  {t.btnBackdate}
                </button>
                <button onClick={() => handleAttack("SPLIT_VIEW_FORK")} className="rounded-lg bg-amber-700 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  {t.btnSplitView}
                </button>
                <button onClick={() => handleAttack("DELETE_LEAF")} className="rounded-lg bg-rose-900 px-3.5 py-2 text-xs sm:text-sm font-semibold">
                  {t.btnDeleteLeaf}
                </button>
                <button
                  onClick={async () => {
                    const res = await fetch(`${API_BASE}/api/v1/simulate/attack?attack_type=FORGED_POST_REVOKE`, { method: "POST" });
                    const d = await res.json();
                    if (d.forged_record_uid) {
                      await loadRecordBundleToVerifier(d.forged_record_uid);
                      await loadCitizenRecords();
                      setMonitorResult(JSON.stringify(d, null, 2));
                    }
                  }}
                  className="rounded-lg bg-purple-700 px-3.5 py-2 text-xs sm:text-sm font-semibold"
                >
                  Post-Revoke Key Forgery
                </button>
                <button
                  onClick={handleResetDemo}
                  className="rounded-lg bg-slate-700 px-3.5 py-2 text-xs sm:text-sm font-semibold"
                >
                  Reset Demo
                </button>
                <button
                  onClick={handleRunFullStory}
                  className="rounded-lg bg-blue-600 px-3.5 py-2 text-xs sm:text-sm font-semibold"
                >
                  Run Full GW-4 Demo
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
                    <KeyRound className="h-4 w-4 text-emerald-600" /> {t.keyLifecycleTitle} ({deptCode})
                  </h3>
                  <button onClick={handleRotateKey} className="rounded bg-emerald-600 px-3 py-1.5 text-xs text-white font-semibold">
                    {t.btnRotateKey}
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
                <h3 className={headingCls}>{t.auditTrailTitle}</h3>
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
                  <Globe className="h-5 w-5 text-emerald-600" /> {t.publicLogTitle}
                </h2>
                {latestSth && (
                  <span className="rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-800">
                    STH Tree Size: {latestSth.tree_size} · Root: {latestSth.root_hash_hex.slice(0, 12)}...
                  </span>
                )}
              </div>

              {/* C2SP MULTI-WITNESS QUORUM & BATCH SEALING */}
              <div className={`rounded-lg border p-3.5 space-y-3 ${isLight ? "border-indigo-200 bg-indigo-50/70 text-indigo-950" : "border-indigo-900 bg-indigo-950/30 text-indigo-100"}`}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-bold">{t.witnessQuorumTitle}</p>
                  {witnessStatus && (
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                        witnessStatus.quorum_met
                          ? "bg-emerald-600 text-white"
                          : "bg-rose-600 text-white"
                      }`}
                    >
                      Quorum {witnessStatus.latest_cosignature_count}/{witnessStatus.total_witnesses} ({witnessStatus.quorum_met ? "VERIFIED" : "REJECTED"})
                    </span>
                  )}
                </div>
                {witnessStatus && (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
                    {witnessStatus.witnesses.map((w) => (
                      <div key={w.witness_id} className={`rounded border p-2.5 ${isLight ? "bg-white border-indigo-200" : "bg-slate-900 border-indigo-900"}`}>
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-bold truncate">{w.witness_id}</span>
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                              w.status === "ACTIVE" ? "bg-emerald-100 text-emerald-800" : "bg-rose-100 text-rose-800"
                            }`}
                          >
                            {w.status}
                          </span>
                        </div>
                        <p className={`text-[11px] truncate ${subTextCls}`}>{w.display_name}</p>
                        <p className="font-mono text-[10px] mt-1">
                          Last STH: #{w.last_tree_size} · Key {w.public_key_hex.slice(0, 10)}..
                        </p>
                      </div>
                    ))}
                  </div>
                )}
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={handleRunWitnessCosign}
                    className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
                  >
                    {t.btnWitnessCosign}
                  </button>
                  <button
                    onClick={handleBatchIssue50}
                    disabled={batchRunning}
                    className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    {batchRunning ? "Sealing 50 records..." : t.btnBatchIssue50}
                  </button>
                </div>
                {batchSealResult && (
                  <pre className="rounded bg-black/10 p-2 font-mono text-[11px] overflow-x-auto max-h-48 overflow-y-auto">
                    {batchSealResult}
                  </pre>
                )}
              </div>

              {/* 100,000-RECORD BENCHMARK TABLE */}
              <div className={`rounded-lg border p-3 space-y-2 ${isLight ? "border-emerald-200 bg-emerald-50 text-emerald-950" : "border-emerald-800 bg-emerald-950/30 text-emerald-200"}`}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-bold">{t.benchmarkTitle}</p>
                  <button
                    onClick={handleRunLiveBenchmark}
                    disabled={benchRunning}
                    className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Zap className="h-3 w-3" /> {benchRunning ? "Running..." : t.runLiveBenchBtn}
                  </button>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                  {benchmarkRows.map((row) => (
                    <div key={row.records} className={`rounded border p-2 ${isLight ? "bg-white border-emerald-200" : "bg-slate-900 border-emerald-900"}`}>
                      <p className="font-bold">{row.records.toLocaleString()} records</p>
                      <p>{row.proof_hashes} hashes · <strong>{row.verify_ms} ms</strong></p>
                    </div>
                  ))}
                </div>
                {liveBenchResult && (
                  <pre className="rounded bg-black/10 p-2 font-mono text-[11px] overflow-x-auto">{liveBenchResult}</pre>
                )}
              </div>

              {/* LIVE CONSISTENCY PROOF CHECKER */}
              <div className={`rounded-lg border p-3 space-y-2 ${borderCls}`}>
                <p className="text-xs font-semibold">{t.consistencyTitle}</p>
                <div className="flex flex-wrap items-center gap-2">
                  <input value={consFirst} onChange={(e) => setConsFirst(e.target.value)} className={`w-20 ${inputCls}`} placeholder="M" />
                  <span>→</span>
                  <input value={consSecond} onChange={(e) => setConsSecond(e.target.value)} className={`w-20 ${inputCls}`} placeholder="N" />
                  <button onClick={handleCheckConsistency} className="rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white">
                    {t.btnVerifyConsistency}
                  </button>
                </div>
                {consResult && <pre className="font-mono text-[11px] overflow-x-auto">{consResult}</pre>}
              </div>

              {/* CROSS-STATE FEDERATION */}
              {federationAnchor && (
                <div className={`rounded-lg border p-3 text-xs space-y-1 ${isLight ? "border-blue-200 bg-blue-50 text-blue-950" : "border-blue-900 bg-blue-950/30 text-blue-200"}`}>
                  <p className="font-semibold">{t.federationTitle}:</p>
                  <pre className="overflow-x-auto font-mono text-[11px]">{federationAnchor}</pre>
                </div>
              )}

              {/* STH CHECKPOINT HISTORY */}
              {checkpointHistory.length > 0 && (
                <div className={`rounded-lg border p-3 space-y-2 ${borderCls}`}>
                  <p className="text-xs font-semibold">Signed Tree Head (STH) Checkpoint History (Latest 10)</p>
                  <div className="space-y-1 max-h-40 overflow-y-auto text-[11px] font-mono">
                    {checkpointHistory.map((c) => (
                      <div key={c.id} className={`flex flex-wrap items-center justify-between gap-2 border-b pb-1 ${borderCls}`}>
                        <span>Tree Size: <strong>{c.tree_size}</strong> · Root: {c.root_hash_hex.slice(0, 16)}...</span>
                        <span className={subTextCls}>{c.timestamp_iso}</span>
                      </div>
                    ))}
                  </div>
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
