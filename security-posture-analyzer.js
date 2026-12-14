/**
 * AegisSec Reusable Security Posture & Gap Analyzer
 * -------------------------------------------------
 * Zero-dependency, deterministic client-side ES module for evaluating:
 *   1. HTTP Security Headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, etc.)
 *   2. package.json manifests (unpinned versions, deprecated/risky packages, missing helmet)
 *   3. Stack / architecture descriptions (auth, Zero-Trust, logging, CI/CD, compliance gaps)
 *
 * Designed as a standalone open-source module that can be imported into any web app,
 * CLI tool, or Agentic Web `site-actions.js` / `bridge-actions.js` widget.
 *
 * @module security-posture-analyzer
 * @license MIT
 */

export const SEVERITY_PENALTY = Object.freeze({
  critical: 22,
  high: 15,
  medium: 9,
  low: 4,
});

export const SAMPLE_POSTURE_INPUTS = Object.freeze({
  headers: {
    label: "Sample Insecure Headers",
    mode: "headers",
    content: [
      "HTTP/1.1 200 OK",
      "Server: nginx/1.18.0",
      "X-Powered-By: Express",
      "Content-Type: text/html; charset=utf-8",
      "Cache-Control: no-store",
    ].join("\n"),
  },
  package_json: {
    label: "Sample Risky package.json",
    mode: "package_json",
    content: JSON.stringify(
      {
        name: "acme-saas-api",
        version: "1.0.0",
        dependencies: {
          express: "^4.18.2",
          request: "^2.88.2",
          lodash: "4.17.15",
          jsonwebtoken: "8.5.1",
          "node-uuid": "*",
        },
      },
      null,
      2
    ),
  },
  stack: {
    label: "Sample SaaS Stack",
    mode: "stack",
    content:
      "Node.js REST API behind HTTP load balancer, password-only login for admins, legacy OpenVPN for engineers, no centralized SIEM logging, and preparing for SOC 2 Type II audit.",
  },
});

function addFinding(findings, finding) {
  if (!findings.some((f) => f.id === finding.id)) {
    findings.push(finding);
  }
}

function detectMode(text, requestedMode) {
  if (requestedMode && requestedMode !== "auto") {
    return requestedMode;
  }
  const trimmed = text.trim();
  if (trimmed.startsWith("{") && (trimmed.includes('"dependencies"') || trimmed.includes('"devDependencies"') || trimmed.includes('"name"'))) {
    return "package_json";
  }
  if (/^(http\/\d|content-security-policy|strict-transport-security|x-frame-options|x-content-type-options|server:|x-powered-by:|content-type:)/im.test(trimmed)) {
    return "headers";
  }
  return "stack";
}

function analyzeHeaders(text, findings) {
  const lower = text.toLowerCase();

  if (!lower.includes("content-security-policy")) {
    addFinding(findings, {
      id: "missing-csp",
      title: "Missing Content-Security-Policy (CSP) header",
      severity: "high",
      category: "HTTP Headers",
      standard: "OWASP",
      remediation: "Set a strict Content-Security-Policy with default-src 'self' and explicit script-src/frame-ancestors.",
      recommendedToolIds: ["cloudflare-zt-waf", "owasp-asvs-checklist"],
    });
  } else if (lower.includes("unsafe-inline") || lower.includes("unsafe-eval") || /content-security-policy:[^\n]*\*/i.test(text)) {
    addFinding(findings, {
      id: "weak-csp",
      title: "Permissive Content-Security-Policy (unsafe-inline / unsafe-eval / wildcard)",
      severity: "medium",
      category: "HTTP Headers",
      standard: "OWASP",
      remediation: "Replace 'unsafe-inline' and wildcards with nonces or hashes in Content-Security-Policy.",
      recommendedToolIds: ["owasp-asvs-checklist", "cloudflare-zt-waf"],
    });
  }

  const hstsMatch = text.match(/strict-transport-security:\s*([^\r\n]+)/i);
  if (!hstsMatch) {
    addFinding(findings, {
      id: "missing-hsts",
      title: "Missing Strict-Transport-Security (HSTS) header",
      severity: "high",
      category: "Transport Security",
      standard: "OWASP",
      remediation: "Enable Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
      recommendedToolIds: ["cloudflare-zt-waf", "owasp-asvs-checklist"],
    });
  } else {
    const maxAge = hstsMatch[1].match(/max-age=(\d+)/i);
    if (maxAge && Number(maxAge[1]) < 15552000) {
      addFinding(findings, {
        id: "short-hsts",
        title: "HSTS max-age is shorter than 180 days",
        severity: "low",
        category: "Transport Security",
        standard: "OWASP",
        remediation: "Increase HSTS max-age to at least 31536000 (1 year).",
        recommendedToolIds: ["cloudflare-zt-waf"],
      });
    }
  }

  if (!lower.includes("x-frame-options") && !lower.includes("frame-ancestors")) {
    addFinding(findings, {
      id: "missing-clickjacking-protection",
      title: "Missing X-Frame-Options or CSP frame-ancestors",
      severity: "medium",
      category: "HTTP Headers",
      standard: "OWASP",
      remediation: "Add X-Frame-Options: DENY (or CSP frame-ancestors 'none') to block clickjacking.",
      recommendedToolIds: ["owasp-asvs-checklist"],
    });
  }

  if (!/x-content-type-options:\s*nosniff/i.test(text)) {
    addFinding(findings, {
      id: "missing-nosniff",
      title: "Missing X-Content-Type-Options: nosniff",
      severity: "medium",
      category: "HTTP Headers",
      standard: "OWASP",
      remediation: "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
      recommendedToolIds: ["owasp-asvs-checklist"],
    });
  }

  if (!lower.includes("referrer-policy")) {
    addFinding(findings, {
      id: "missing-referrer-policy",
      title: "Missing Referrer-Policy header",
      severity: "low",
      category: "Privacy & Headers",
      standard: "OWASP",
      remediation: "Set Referrer-Policy: strict-origin-when-cross-origin.",
      recommendedToolIds: ["owasp-asvs-checklist"],
    });
  }

  if (!lower.includes("permissions-policy")) {
    addFinding(findings, {
      id: "missing-permissions-policy",
      title: "Missing Permissions-Policy header",
      severity: "low",
      category: "HTTP Headers",
      standard: "OWASP",
      remediation: "Restrict browser features (camera, microphone, geolocation) via Permissions-Policy.",
      recommendedToolIds: ["owasp-asvs-checklist"],
    });
  }

  if (/x-powered-by:/i.test(text) || /server:\s*\S+\/\d/i.test(text)) {
    addFinding(findings, {
      id: "server-banner-leak",
      title: "Server or X-Powered-By header exposes runtime version",
      severity: "low",
      category: "Information Disclosure",
      standard: "SOC 2",
      remediation: "Strip X-Powered-By and detailed Server version banners at the edge or reverse proxy.",
      recommendedToolIds: ["cloudflare-zt-waf"],
    });
  }
}

function parseSemverMajorMinor(versionStr) {
  const cleaned = String(versionStr || "").replace(/^[\^~>=<\s]+/, "");
  const parts = cleaned.split(".").map((n) => parseInt(n, 10));
  return {
    major: Number.isFinite(parts[0]) ? parts[0] : null,
    minor: Number.isFinite(parts[1]) ? parts[1] : 0,
    patch: Number.isFinite(parts[2]) ? parts[2] : 0,
  };
}

function analyzePackageJson(text, findings) {
  let pkg;
  try {
    pkg = JSON.parse(text);
  } catch {
    addFinding(findings, {
      id: "invalid-package-json",
      title: "Invalid JSON in package.json input",
      severity: "medium",
      category: "Supply Chain",
      standard: "OWASP",
      remediation: "Provide valid JSON from package.json so dependencies can be parsed accurately.",
      recommendedToolIds: ["trivy-cicd-scanner"],
    });
    return;
  }

  const allDeps = {
    ...(pkg.dependencies || {}),
    ...(pkg.devDependencies || {}),
  };
  const depNames = Object.keys(allDeps);

  if (depNames.length === 0) {
    addFinding(findings, {
      id: "empty-dependencies",
      title: "No dependencies found in package.json",
      severity: "low",
      category: "Supply Chain",
      standard: "OWASP",
      remediation: "Include dependencies or devDependencies to run supply-chain checks.",
      recommendedToolIds: ["trivy-cicd-scanner"],
    });
  }

  const unpinned = depNames.filter((name) => {
    const v = String(allDeps[name] || "").trim();
    return v === "*" || v === "latest" || v.startsWith(">");
  });
  if (unpinned.length > 0) {
    addFinding(findings, {
      id: "unpinned-dependencies",
      title: `Unpinned dependency versions (${unpinned.join(", ")})`,
      severity: "high",
      category: "Supply Chain",
      standard: "SOC 2",
      remediation: "Pin exact or caret-bounded versions and commit a lockfile with CI/CD vulnerability scanning.",
      recommendedToolIds: ["trivy-cicd-scanner", "owasp-asvs-checklist"],
    });
  }

  const deprecatedRisky = [
    { name: "request", reason: "Deprecated HTTP client with unpatched transitive vulnerabilities" },
    { name: "node-uuid", reason: "Deprecated UUID package; migrate to built-in crypto.randomUUID()" },
  ];
  for (const risky of deprecatedRisky) {
    if (allDeps[risky.name]) {
      addFinding(findings, {
        id: `deprecated-pkg-${risky.name}`,
        title: `Deprecated/risky package detected: ${risky.name}`,
        severity: "high",
        category: "Supply Chain",
        standard: "OWASP",
        remediation: risky.reason,
        recommendedToolIds: ["trivy-cicd-scanner"],
      });
    }
  }

  if (allDeps.lodash) {
    const v = parseSemverMajorMinor(allDeps.lodash);
    if (v.major !== null && (v.major < 4 || (v.major === 4 && (v.minor < 17 || (v.minor === 17 && v.patch < 21))))) {
      addFinding(findings, {
        id: "vulnerable-lodash",
        title: `Outdated lodash (${allDeps.lodash}) — prototype pollution risk`,
        severity: "critical",
        category: "Known CVE Risk",
        standard: "OWASP",
        remediation: "Upgrade lodash to >=4.17.21 or replace with native ES utilities, and enforce Trivy/Semgrep in CI.",
        recommendedToolIds: ["trivy-cicd-scanner", "owasp-api-pentest"],
      });
    }
  }

  if (allDeps.jsonwebtoken) {
    const v = parseSemverMajorMinor(allDeps.jsonwebtoken);
    if (v.major !== null && v.major < 9) {
      addFinding(findings, {
        id: "outdated-jsonwebtoken",
        title: `Outdated jsonwebtoken (${allDeps.jsonwebtoken}) — JWT validation advisories`,
        severity: "high",
        category: "Auth & Session",
        standard: "OWASP",
        remediation: "Upgrade jsonwebtoken to >=9.0.0 and audit JWT/OAuth verification flows.",
        recommendedToolIds: ["trivy-cicd-scanner", "owasp-api-pentest", "keycloak-zt-idp"],
      });
    }
  }

  if (allDeps.express && !allDeps.helmet) {
    addFinding(findings, {
      id: "express-without-helmet",
      title: "Express detected without Helmet security headers middleware",
      severity: "medium",
      category: "HTTP Headers",
      standard: "OWASP",
      remediation: "Install helmet middleware or enforce CSP/HSTS at an edge Zero-Trust WAF.",
      recommendedToolIds: ["owasp-asvs-checklist", "cloudflare-zt-waf"],
    });
  }

  if (!pkg.engines) {
    addFinding(findings, {
      id: "missing-node-engines",
      title: "Missing engines constraint in package.json",
      severity: "low",
      category: "Supply Chain",
      standard: "ISO 27001",
      remediation: "Specify supported Node.js LTS version in package.json engines and scan containers with Trivy.",
      recommendedToolIds: ["trivy-cicd-scanner"],
    });
  }
}

function analyzeStackDescription(text, findings) {
  const lower = text.toLowerCase();

  if (/\bhttp:\/\/|unencrypted|no tls|no https|plaintext\b/.test(lower) || /\bhttp load balancer\b/.test(lower)) {
    addFinding(findings, {
      id: "plaintext-http-transport",
      title: "Plaintext HTTP / unencrypted transport mentioned",
      severity: "critical",
      category: "Transport Security",
      standard: "OWASP",
      remediation: "Enforce TLS 1.3 + HSTS at the edge WAF and encrypt east-west service traffic.",
      recommendedToolIds: ["cloudflare-zt-waf", "tailscale-ztna-mesh"],
    });
  }

  if (/password[- ]only|no mfa|without mfa|no 2fa|no fido2|shared admin/.test(lower)) {
    addFinding(findings, {
      id: "missing-phishing-resistant-mfa",
      title: "Password-only authentication without phishing-resistant MFA (FIDO2)",
      severity: "critical",
      category: "Identity & Auth",
      standard: "FIDO2/WebAuthn",
      remediation: "Roll out FIDO2 hardware keys and WebAuthn-enforced OIDC identity for all admin and developer accounts.",
      recommendedToolIds: ["yubikey-5c-nfc", "solokey-v2-usb", "keycloak-zt-idp"],
    });
  }

  if (/legacy vpn|openvpn|ipsec vpn|bastion|static ssh|no zero[- ]trust/.test(lower)) {
    addFinding(findings, {
      id: "legacy-vpn-perimeter",
      title: "Legacy perimeter VPN or static SSH access instead of Zero-Trust",
      severity: "high",
      category: "Zero-Trust Network",
      standard: "Zero-Trust",
      remediation: "Replace flat VPNs and static SSH keys with identity-aware WireGuard mesh and ephemeral session brokers.",
      recommendedToolIds: ["tailscale-ztna-mesh", "teleport-pam-access", "osquery-fleet-baseline"],
    });
  }

  if (/no (centralized )?siem|no (audit )?log|missing log|no edr|no monitoring/.test(lower)) {
    addFinding(findings, {
      id: "missing-siem-telemetry",
      title: "Missing centralized SIEM logging and endpoint telemetry",
      severity: "high",
      category: "Detection & Response",
      standard: "SOC 2",
      remediation: "Deploy Wazuh SIEM + Osquery endpoint posture monitoring for audit trails and CVE correlation.",
      recommendedToolIds: ["wazuh-siem-stack", "osquery-fleet-baseline"],
    });
  }

  if (/soc ?2|audit|compliance/.test(lower)) {
    addFinding(findings, {
      id: "soc2-readiness-gap",
      title: "SOC 2 Type II policy, evidence & IAM audit readiness needed",
      severity: "medium",
      category: "Compliance",
      standard: "SOC 2",
      remediation: "Adopt SOC 2 Type II policy templates and run a Cloud Posture & IAM Hardening Audit.",
      recommendedToolIds: ["soc2-type2-kit", "cloud-iam-audit"],
    });
  }

  if (/iso ?27001|isms/.test(lower)) {
    addFinding(findings, {
      id: "iso27001-readiness-gap",
      title: "ISO 27001:2022 ISMS & Annex A controls required",
      severity: "medium",
      category: "Compliance",
      standard: "ISO 27001",
      remediation: "Use the ISO 27001:2022 ISMS Starter Pack for Statement of Applicability and Annex A mappings.",
      recommendedToolIds: ["iso27001-isms-pack", "cloud-iam-audit"],
    });
  }

  if (/api|rest|graphql|jwt|oauth|pentest/.test(lower)) {
    addFinding(findings, {
      id: "api-owasp-hardening",
      title: "API & auth surface requires OWASP ASVS / penetration testing",
      severity: "medium",
      category: "Application Security",
      standard: "OWASP",
      remediation: "Enforce OWASP ASVS engineering checklists, CI/CD supply-chain gates, and an OWASP API audit.",
      recommendedToolIds: ["owasp-asvs-checklist", "trivy-cicd-scanner", "owasp-api-pentest"],
    });
  }
}

/**
 * Deterministically analyzes HTTP headers, a package.json manifest, or a stack description.
 *
 * @param {object} params
 * @param {string} params.inputText - Raw headers, package.json string, or stack description.
 * @param {"auto"|"headers"|"package_json"|"stack"} [params.mode="auto"] - Optional analysis mode.
 * @returns {{
 *   ok: boolean,
 *   reason?: string,
 *   detectedMode?: string,
 *   score?: number,
 *   grade?: string,
 *   findings?: Array<object>,
 *   standardsAtRisk?: string[],
 *   recommendedToolIds?: string[],
 *   summary?: string
 * }}
 */
export function analyzeSecurityPosture({ inputText, mode = "auto" } = {}) {
  const text = typeof inputText === "string" ? inputText.trim() : "";
  if (text.length < 8) {
    return {
      ok: false,
      reason: "Provide at least 8 characters of HTTP headers, package.json, or stack description to analyze.",
    };
  }

  const detectedMode = detectMode(text, mode);
  const findings = [];

  if (detectedMode === "headers") {
    analyzeHeaders(text, findings);
  } else if (detectedMode === "package_json") {
    analyzePackageJson(text, findings);
  } else if (detectedMode === "stack") {
    analyzeStackDescription(text, findings);
  } else {
    return {
      ok: false,
      reason: `Unsupported analysis mode "${detectedMode}". Use auto, headers, package_json, or stack.`,
    };
  }

  if (findings.length === 0) {
    addFinding(findings, {
      id: "baseline-verification",
      title: "No critical gaps matched in pasted snippet — verify continuous controls",
      severity: "low",
      category: "Continuous Verification",
      standard: "OWASP",
      remediation: "Pair baseline hygiene with CI/CD supply-chain scanning and OWASP ASVS checks.",
      recommendedToolIds: ["owasp-asvs-checklist", "trivy-cicd-scanner"],
    });
  }

  const penalty = findings.reduce(
    (sum, item) => sum + (SEVERITY_PENALTY[item.severity] ?? 5),
    0
  );
  const score = Math.max(5, Math.min(100, 100 - penalty));

  let grade = "Strong";
  if (score < 45) grade = "Critical";
  else if (score < 70) grade = "Needs Hardening";
  else if (score < 88) grade = "Moderate";

  const standardsAtRisk = [...new Set(findings.map((f) => f.standard))];
  const recommendedToolIds = [
    ...new Set(findings.flatMap((f) => f.recommendedToolIds || [])),
  ];

  const criticalOrHigh = findings.filter(
    (f) => f.severity === "critical" || f.severity === "high"
  ).length;

  const summary = `Posture score ${score}/100 (${grade}) in ${detectedMode} mode: ${findings.length} finding(s) (${criticalOrHigh} critical/high) impacting ${standardsAtRisk.join(", ")}.`;

  return {
    ok: true,
    detectedMode,
    score,
    grade,
    findings,
    standardsAtRisk,
    recommendedToolIds,
    summary,
  };
}
