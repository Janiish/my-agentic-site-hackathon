import {
  CATALOG,
  CATEGORIES,
  CORE_FRAMEWORKS,
  DEPLOYMENT_MODES,
  PRESET_BUNDLES,
  SITE_INFO,
} from "./data.js";
import { analyzeSecurityPosture, SAMPLE_POSTURE_INPUTS } from "./security-posture-analyzer.js";

/**
 * AegisSec core application state and deterministic actions.
 * Single source of truth shared by the DOM UI and site-actions.js.
 */
export class App {
  /** Optional ISO timestamp override for deterministic tests. */
  static fixedNow = null;

  constructor() {
    this.plan = new Map(); // id -> quantity
    this.planVersion = 0;
    this.organizationName = "";
    this.deploymentMode = "Self-Hosted";
    this.latestSubmission = null;
    this.submissionSeq = 0;
    this.activeBundleId = null;
    this.bundleButtons = new Map();
    this.latestPostureReport = null;
    this.filters = {
      query: "",
      category: "All",
      maxBudget: "",
      licenseType: "All",
      fido2Only: false,
      zeroTrustOnly: false,
    };
  }

  now() {
    return App.fixedNow ? new Date(App.fixedNow) : new Date();
  }

  catalogIds() {
    return CATALOG.map((item) => item.id);
  }

  findTool(id) {
    return CATALOG.find((item) => item.id === id) || null;
  }

  searchTools(filters = {}) {
    const query = String(filters.query || "").trim().toLowerCase();
    const category = filters.category && filters.category !== "All" ? String(filters.category) : null;
    const maxBudget =
      filters.maxBudget !== undefined && filters.maxBudget !== "" && filters.maxBudget !== null
        ? Number(filters.maxBudget)
        : null;
    const licenseType =
      filters.licenseType && filters.licenseType !== "All" ? String(filters.licenseType) : null;
    const fido2Only = Boolean(filters.fido2Only);
    const zeroTrustOnly = Boolean(filters.zeroTrustOnly);
    const standard = filters.standard ? String(filters.standard).trim().toLowerCase() : null;

    if (maxBudget !== null && (Number.isNaN(maxBudget) || maxBudget < 0)) {
      return { ok: false, reason: "maxBudget must be a non-negative number." };
    }

    const items = CATALOG.filter((item) => {
      if (category && item.category !== category) return false;
      if (maxBudget !== null && item.price > maxBudget) return false;
      if (licenseType && item.licenseType !== licenseType) return false;
      if (fido2Only && !item.fido2Compatible) return false;
      if (zeroTrustOnly && !item.zeroTrustCompatible) return false;
      if (
        standard &&
        !item.complianceStandards.some((s) => s.toLowerCase().includes(standard))
      ) {
        return false;
      }
      if (query) {
        const haystack = [
          item.id,
          item.name,
          item.category,
          item.licenseType,
          item.description,
          ...item.features,
          ...item.complianceStandards,
          ...item.osSupport,
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(query)) return false;
      }
      return true;
    }).map((item) => ({ ...item }));

    return {
      ok: true,
      count: items.length,
      items,
    };
  }

  getToolDetails(id) {
    const tool = this.findTool(id);
    if (!tool) {
      return { ok: false, reason: `Unknown tool id "${id}".` };
    }
    return { ok: true, tool: { ...tool } };
  }

  analyzePosture({ inputText, mode = "auto" } = {}) {
    const report = analyzeSecurityPosture({ inputText, mode });
    if (!report.ok) {
      return report;
    }
    const recommendedTools = report.recommendedToolIds
      .map((id) => this.findTool(id))
      .filter(Boolean)
      .map((tool) => ({
        id: tool.id,
        name: tool.name,
        category: tool.category,
        price: tool.price,
        complianceStandards: tool.complianceStandards,
      }));
    const enriched = {
      ...report,
      recommendedTools,
    };
    this.latestPostureReport = enriched;
    this.renderPostureResults(enriched);
    return enriched;
  }

  applyRecommendedControls(toolIds = []) {
    const added = [];
    for (const id of toolIds) {
      if (this.plan.has(id)) continue;
      const res = this.addToPlan(id, 1);
      if (res.ok) {
        added.push(id);
      }
    }
    return { ok: true, added, plan: this.getPlanSummary() };
  }

  addToPlan(id, quantity = 1) {
    const tool = this.findTool(id);
    if (!tool) {
      return { ok: false, reason: `Unknown tool id "${id}".` };
    }
    const qty = Number(quantity);
    if (!Number.isInteger(qty) || qty < 1 || qty > 50) {
      return { ok: false, reason: "Quantity must be an integer between 1 and 50." };
    }
    const current = this.plan.get(id) || 0;
    const next = Math.min(99, current + qty);
    this.plan.set(id, next);
    this.planVersion += 1;
    this.renderPlan();
    this.showToast(`Added ${tool.name} to rollout plan`);
    return { ok: true, addedId: id, quantity: next, plan: this.getPlanSummary() };
  }

  removeFromPlan(id, quantity = null) {
    const tool = this.findTool(id);
    if (!tool) {
      return { ok: false, reason: `Unknown tool id "${id}".` };
    }
    if (!this.plan.has(id)) {
      return { ok: false, reason: `"${tool.name}" is not currently in your rollout plan.` };
    }
    const current = this.plan.get(id);
    if (quantity === null || quantity === undefined) {
      this.plan.delete(id);
    } else {
      const qty = Number(quantity);
      if (!Number.isInteger(qty) || qty < 1) {
        return { ok: false, reason: "Removal quantity must be a positive integer." };
      }
      if (qty >= current) {
        this.plan.delete(id);
      } else {
        this.plan.set(id, current - qty);
      }
    }
    this.planVersion += 1;
    this.renderPlan();
    this.showToast(`Removed ${tool.name} from rollout plan`);
    return { ok: true, removedId: id, plan: this.getPlanSummary() };
  }

  applyBundle(bundleId) {
    const bundle = PRESET_BUNDLES.find((b) => b.id === bundleId);
    if (!bundle) {
      return { ok: false, reason: `Unknown bundle id "${bundleId}".` };
    }

    const addedIds = [];
    for (const toolId of bundle.toolIds) {
      const tool = this.findTool(toolId);
      if (!tool) continue;
      if (!this.plan.has(toolId)) {
        this.plan.set(toolId, 1);
        addedIds.push(toolId);
      }
    }

    if (addedIds.length > 0) {
      this.planVersion += 1;
    }

    this.activeBundleId = bundle.id;
    this.updateBundleButtonsState();
    this.renderPlan();

    if (addedIds.length > 0) {
      this.showToast(`Applied "${bundle.name}" (${addedIds.length} controls added)`);
    } else {
      this.showToast(`"${bundle.name}" controls are already in your plan`);
    }

    return {
      ok: true,
      bundleId: bundle.id,
      bundleName: bundle.name,
      addedIds,
      plan: this.getPlanSummary(),
    };
  }

  getFrameworkReadiness(coveredStandards = null) {
    const standards = (
      coveredStandards || this.getPlanSummary().coveredStandards
    ).map((s) => String(s).toUpperCase());

    return CORE_FRAMEWORKS.map((framework) => {
      let covered = false;
      if (framework === "FIDO2/WebAuthn") {
        covered = standards.some((s) => s.includes("FIDO2") || s.includes("WEBAUTHN"));
      } else {
        covered = standards.some((s) => s.includes(framework.toUpperCase()));
      }
      return { framework, covered };
    });
  }

  buildRolloutReportData() {
    const useSubmission = this.plan.size === 0 && Boolean(this.latestSubmission);
    const source = useSubmission ? this.latestSubmission : this.getPlanSummary();

    return {
      site: SITE_INFO.name,
      generatedAt: this.now().toISOString(),
      requestId: useSubmission ? source.requestId : null,
      status: useSubmission ? source.status : "Draft",
      organizationName: source.organizationName || "Unspecified Organization",
      deploymentMode: source.deploymentMode,
      coverageScore: source.coverageScore,
      coveredStandards: [...source.coveredStandards],
      frameworkReadiness: this.getFrameworkReadiness(source.coveredStandards),
      items: source.items.map((item) => ({ ...item })),
      subtotal: source.subtotal,
      managedAuditFee: source.managedAuditFee,
      totalCost: source.totalCost,
      disclaimer: SITE_INFO.disclaimer,
    };
  }

  buildRolloutReportJson() {
    return JSON.stringify(this.buildRolloutReportData(), null, 2);
  }

  buildRolloutReportMarkdown() {
    const report = this.buildRolloutReportData();
    const lines = [
      `# ${report.site} Security Rollout Plan`,
      "",
      `- **Generated:** ${report.generatedAt}`,
      `- **Organization:** ${report.organizationName}`,
      `- **Deployment Mode:** ${report.deploymentMode}`,
      `- **Status:** ${report.status}`,
    ];
    if (report.requestId) {
      lines.push(`- **Request ID:** ${report.requestId}`);
    }

    lines.push(
      "",
      "## Summary",
      "",
      `- **Estimated Coverage Score:** ${report.coverageScore}%`,
      `- **Controls Subtotal:** $${report.subtotal}`,
      `- **Managed Audit Fee:** $${report.managedAuditFee}`,
      `- **Estimated Total:** $${report.totalCost}`,
      "",
      "## Compliance Framework Readiness",
      ""
    );

    for (const fw of report.frameworkReadiness) {
      lines.push(`- [${fw.covered ? "x" : " "}] ${fw.framework}`);
    }

    lines.push("", "## Selected Controls", "");
    if (report.items.length === 0) {
      lines.push("_No controls selected yet._");
    } else {
      for (const item of report.items) {
        const priceDesc = item.unitPrice === 0 ? "Free" : `$${item.unitPrice}`;
        lines.push(
          `- **${item.name}** (${item.category}) — Qty ${item.quantity} × ${priceDesc} = $${item.lineTotal}`
        );
      }
    }

    lines.push(
      "",
      "## Covered Standards",
      "",
      report.coveredStandards.length > 0
        ? report.coveredStandards.join(", ")
        : "None selected yet",
      "",
      "---",
      "",
      report.disclaimer
    );

    return lines.join("\n");
  }

  downloadRolloutReport(format = "md") {
    const isJson = format === "json";
    const filename = isJson ? "aegissec-rollout-plan.json" : "aegissec-rollout-plan.md";
    const content = isJson ? this.buildRolloutReportJson() : this.buildRolloutReportMarkdown();
    const mimeType = isJson
      ? "application/json;charset=utf-8"
      : "text/markdown;charset=utf-8";

    if (
      typeof document === "undefined" ||
      typeof Blob === "undefined" ||
      typeof URL === "undefined" ||
      typeof URL.createObjectURL !== "function"
    ) {
      return false;
    }

    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body?.appendChild(link);
    link.click?.();
    link.remove?.();
    URL.revokeObjectURL?.(url);
    this.showToast(`Exported ${filename}`);
    return true;
  }

  showToast(message) {
    if (typeof document === "undefined") return;
    const region = document.getElementById("toast-region");
    if (!region) return;

    const toast = document.createElement("div");
    toast.className = "toast";
    toast.textContent = String(message);
    region.appendChild(toast);

    while (region.children.length > 4) {
      const oldest = region.children.shift();
      if (oldest && typeof oldest.remove === "function") {
        oldest.remove();
      }
    }

    if (typeof setTimeout === "function") {
      const timer = setTimeout(() => {
        if (typeof toast.remove === "function") {
          toast.remove();
        }
      }, 3200);
      if (timer && typeof timer.unref === "function") {
        timer.unref();
      }
    }
  }

  setOrgAndMode({ organizationName, deploymentMode } = {}) {
    if (organizationName !== undefined) {
      this.organizationName = String(organizationName).trim();
    }
    if (deploymentMode !== undefined && DEPLOYMENT_MODES.includes(deploymentMode)) {
      this.deploymentMode = deploymentMode;
    }
    this.renderPlan();
  }

  getPlanSummary() {
    const items = [];
    let subtotal = 0;
    let rawCoverage = 0;
    const standardsSet = new Set();

    for (const [id, quantity] of this.plan.entries()) {
      const tool = this.findTool(id);
      if (!tool) continue;
      const lineTotal = tool.price * quantity;
      subtotal += lineTotal;
      rawCoverage += tool.coveragePoints;
      for (const std of tool.complianceStandards) {
        standardsSet.add(std);
      }
      items.push({
        id: tool.id,
        name: tool.name,
        category: tool.category,
        unitPrice: tool.price,
        billing: tool.billing,
        quantity,
        lineTotal,
        fido2Compatible: tool.fido2Compatible,
        zeroTrustCompatible: tool.zeroTrustCompatible,
      });
    }

    const managedAuditFee =
      items.length > 0 && this.deploymentMode === "Managed Audit"
        ? SITE_INFO.managedAuditBaseFee
        : 0;
    const totalCost = subtotal + managedAuditFee;
    const coverageScore = Math.min(100, rawCoverage);

    return {
      version: this.planVersion,
      items,
      itemCount: items.reduce((sum, item) => sum + item.quantity, 0),
      subtotal,
      managedAuditFee,
      totalCost,
      coverageScore,
      coveredStandards: Array.from(standardsSet),
      organizationName: this.organizationName,
      deploymentMode: this.deploymentMode,
      latestSubmission: this.latestSubmission ? { ...this.latestSubmission } : null,
    };
  }

  getState() {
    return {
      site: SITE_INFO,
      categories: CATEGORIES,
      deploymentModes: DEPLOYMENT_MODES,
      today: this.now().toISOString().slice(0, 10),
      catalog: CATALOG.map((item) => ({ ...item })),
      plan: this.getPlanSummary(),
    };
  }

  checkRolloutSubmission({
    organizationName,
    deploymentMode,
    expectedVersion,
    expectedTotal,
  } = {}) {
    const org = String(
      organizationName !== undefined ? organizationName : this.organizationName
    ).trim();
    if (!org) {
      return {
        ok: false,
        field: "organizationName",
        reason: "Please provide your team or organization name before submitting.",
      };
    }

    const mode = deploymentMode || this.deploymentMode;
    if (!DEPLOYMENT_MODES.includes(mode)) {
      return {
        ok: false,
        field: "deploymentMode",
        reason: `Deployment mode must be one of: ${DEPLOYMENT_MODES.join(", ")}.`,
      };
    }

    const prevMode = this.deploymentMode;
    this.deploymentMode = mode;
    const summary = this.getPlanSummary();
    this.deploymentMode = prevMode;

    if (summary.items.length === 0) {
      return {
        ok: false,
        field: "plan",
        reason: "Your Security Rollout Plan is empty. Add at least one tool or audit package first.",
      };
    }

    if (expectedVersion !== undefined && expectedVersion !== this.planVersion) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `The rollout plan changed (expected version ${expectedVersion}, current ${this.planVersion}). Read the latest plan summary and try again.`,
      };
    }

    if (expectedTotal !== undefined && Number(expectedTotal) !== summary.totalCost) {
      return {
        ok: false,
        field: "expectedTotal",
        reason: `The rollout total changed (expected $${expectedTotal}, current $${summary.totalCost}). Review the updated total before submitting.`,
      };
    }

    return {
      ok: true,
      organizationName: org,
      deploymentMode: mode,
      summary,
    };
  }

  submitRolloutPlan({
    organizationName,
    deploymentMode,
    expectedVersion,
    expectedTotal,
    notes = "",
  } = {}) {
    const check = this.checkRolloutSubmission({
      organizationName,
      deploymentMode,
      expectedVersion,
      expectedTotal,
    });
    if (!check.ok) {
      return check;
    }

    this.submissionSeq += 1;
    const datePart = this.now().toISOString().slice(0, 10).replace(/-/g, "");
    const requestId = `AEG-${datePart}-${String(this.submissionSeq).padStart(3, "0")}`;

    const submission = {
      requestId,
      submittedAt: this.now().toISOString(),
      organizationName: check.organizationName,
      deploymentMode: check.deploymentMode,
      items: check.summary.items,
      subtotal: check.summary.subtotal,
      managedAuditFee: check.summary.managedAuditFee,
      totalCost: check.summary.totalCost,
      coverageScore: check.summary.coverageScore,
      coveredStandards: check.summary.coveredStandards,
      notes: String(notes || "").trim(),
      status: "Simulated Request Recorded",
    };

    this.latestSubmission = submission;
    this.organizationName = check.organizationName;
    this.deploymentMode = check.deploymentMode;
    this.plan.clear();
    this.planVersion += 1;
    this.renderPlan();
    this.renderSubmissionReceipt();

    return {
      ok: true,
      submission: { ...submission },
      plan: this.getPlanSummary(),
    };
  }

  // ---- DOM UI Integration ----

  mount() {
    if (typeof document === "undefined") return;
    const catalogGrid = document.getElementById("catalog-grid");
    if (!catalogGrid) return;

    this.populateCategoryFilter();
    this.bindHeaderActions();
    this.bindExportActions();
    this.bindModalEvents();
    this.bindPostureAnalyzer();
    this.renderBundles();
    this.bindFilterEvents();
    this.bindPlanForm();
    this.renderCatalog();
    this.renderPlan();
    this.renderSubmissionReceipt();
  }

  bindPostureAnalyzer() {
    const inputEl = document.getElementById("posture-input");
    const modeEl = document.getElementById("posture-mode");
    const runBtn = document.getElementById("posture-scan-btn");
    const presetsEl = document.getElementById("posture-presets");
    if (!inputEl || !runBtn) return;

    presetsEl?.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-posture-preset]");
      if (!btn) return;
      const key = btn.getAttribute("data-posture-preset");
      const sample = SAMPLE_POSTURE_INPUTS[key];
      if (!sample) return;
      inputEl.value = sample.content;
      if (modeEl) modeEl.value = sample.mode;
      this.analyzePosture({ inputText: sample.content, mode: sample.mode });
    });

    runBtn.addEventListener("click", () => {
      const result = this.analyzePosture({
        inputText: inputEl.value,
        mode: modeEl?.value || "auto",
      });
      if (!result.ok) {
        this.renderPostureResults(result);
      }
    });
  }

  renderPostureResults(report) {
    const container = document.getElementById("posture-results");
    if (!container) return;
    container.hidden = false;

    if (!report || !report.ok) {
      const err = document.createElement("p");
      err.className = "feedback error";
      err.textContent = report?.reason || "Unable to analyze input.";
      container.replaceChildren(err);
      return;
    }

    const header = document.createElement("div");
    header.className = "posture-summary-row";

    const scoreBadge = document.createElement("div");
    const gradeSlug = report.grade.toLowerCase().replace(/\s+/g, "-");
    scoreBadge.className = `posture-score-badge grade-${gradeSlug}`;
    scoreBadge.textContent = `${report.score}/100 · ${report.grade}`;

    const meta = document.createElement("p");
    meta.className = "posture-meta";
    meta.textContent = `Mode: ${report.detectedMode} · Standards at risk: ${report.standardsAtRisk.join(", ")}`;

    header.append(scoreBadge, meta);

    const findingsList = document.createElement("ul");
    findingsList.className = "posture-findings-list";
    for (const f of report.findings) {
      const li = document.createElement("li");
      li.className = `posture-finding severity-${f.severity}`;

      const top = document.createElement("div");
      top.className = "finding-top";
      const sev = document.createElement("span");
      sev.className = `sev-pill sev-${f.severity}`;
      sev.textContent = f.severity.toUpperCase();
      const title = document.createElement("strong");
      title.textContent = f.title;
      const std = document.createElement("span");
      std.className = "finding-std";
      std.textContent = f.standard;
      top.append(sev, title, std);

      const rem = document.createElement("p");
      rem.className = "finding-remediation";
      rem.textContent = f.remediation;

      li.append(top, rem);
      findingsList.appendChild(li);
    }

    const recRow = document.createElement("div");
    recRow.className = "posture-rec-row";
    if (report.recommendedTools && report.recommendedTools.length > 0) {
      const recLabel = document.createElement("span");
      recLabel.className = "posture-rec-label";
      recLabel.textContent = `Recommended AegisSec controls (${report.recommendedTools.length}): ${report.recommendedTools.map((t) => t.name).join(", ")}`;

      const applyBtn = document.createElement("button");
      applyBtn.type = "button";
      applyBtn.className = "btn-primary";
      applyBtn.textContent = "Add Recommended Controls to Plan";
      applyBtn.addEventListener("click", () => {
        const res = this.applyRecommendedControls(report.recommendedToolIds);
        this.showToast(
          res.added.length > 0
            ? `Added ${res.added.length} recommended control(s) to your Rollout Plan.`
            : "All recommended controls are already in your Rollout Plan."
        );
      });
      recRow.append(recLabel, applyBtn);
    }

    container.replaceChildren(header, findingsList, recRow);
  }

  bindHeaderActions() {
    const jumpBtn = document.getElementById("jump-assistant-btn");
    jumpBtn?.addEventListener("click", () => {
      const assistant = document.getElementById("assistant");
      assistant?.scrollIntoView?.({ behavior: "smooth" });
    });
  }

  bindExportActions() {
    const mdBtn = document.getElementById("download-plan-md");
    const jsonBtn = document.getElementById("download-plan-json");
    mdBtn?.addEventListener("click", () => this.downloadRolloutReport("md"));
    jsonBtn?.addEventListener("click", () => this.downloadRolloutReport("json"));
  }

  bindModalEvents() {
    const dialog = document.getElementById("tool-detail-modal");
    if (!dialog) return;
    dialog.addEventListener("click", (event) => {
      if (event?.target === dialog) {
        if (typeof dialog.close === "function") dialog.close();
        else dialog.open = false;
      }
    });
    dialog.addEventListener("cancel", (event) => {
      event?.preventDefault?.();
      if (typeof dialog.close === "function") dialog.close();
      else dialog.open = false;
    });
  }

  renderBundles() {
    const bar = document.getElementById("bundles-bar");
    if (!bar) return;
    this.bundleButtons.clear();
    const nodes = [];

    for (const bundle of PRESET_BUNDLES) {
      const btn = document.createElement("button");
      const isActive = this.activeBundleId === bundle.id;
      btn.type = "button";
      btn.className = isActive ? "bundle-btn active" : "bundle-btn";
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
      btn.dataset.bundleId = bundle.id;

      const title = document.createElement("span");
      title.className = "bundle-title";
      title.textContent = bundle.name;

      const meta = document.createElement("span");
      meta.className = "bundle-meta";
      meta.textContent = `${bundle.tagline} · ${bundle.toolIds.length} controls`;

      btn.append(title, meta);
      btn.addEventListener("click", () => {
        this.applyBundle(bundle.id);
      });

      this.bundleButtons.set(bundle.id, btn);
      nodes.push(btn);
    }

    bar.replaceChildren(...nodes);
  }

  updateBundleButtonsState() {
    for (const [id, btn] of this.bundleButtons.entries()) {
      const isActive = id === this.activeBundleId;
      btn.className = isActive ? "bundle-btn active" : "bundle-btn";
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    }
  }

  openToolModal(toolId) {
    if (typeof document === "undefined") return;
    const detail = this.getToolDetails(toolId);
    if (!detail.ok) return;
    const dialog = document.getElementById("tool-detail-modal");
    if (!dialog) return;

    const tool = detail.tool;
    const closeModal = () => {
      if (typeof dialog.close === "function") {
        dialog.close();
      } else {
        dialog.open = false;
      }
    };

    const header = document.createElement("div");
    header.className = "tool-modal-header";
    const heading = document.createElement("h3");
    heading.textContent = tool.name;
    const closeX = document.createElement("button");
    closeX.type = "button";
    closeX.className = "tool-modal-close";
    closeX.setAttribute("aria-label", "Close tool details");
    closeX.textContent = "×";
    closeX.addEventListener("click", closeModal);
    header.append(heading, closeX);

    const priceLabel =
      tool.price === 0
        ? "Free"
        : `$${tool.price}${tool.billing === "per-year" ? "/yr" : ""}`;

    const meta = document.createElement("div");
    meta.className = "tool-modal-meta";
    const pills = [
      tool.category,
      priceLabel,
      tool.licenseType,
      `Setup: ${tool.setupDifficulty}`,
      `+${tool.coveragePoints}% coverage`,
    ];
    if (tool.fido2Compatible) pills.push("FIDO2");
    if (tool.zeroTrustCompatible) pills.push("Zero-Trust");
    for (const label of pills) {
      const span = document.createElement("span");
      span.className = label === "FIDO2" || label === "Zero-Trust" ? "meta-pill accent" : "meta-pill";
      span.textContent = label;
      meta.appendChild(span);
    }

    const desc = document.createElement("p");
    desc.className = "tool-desc";
    desc.textContent = tool.description;

    const featuresTitle = document.createElement("h4");
    featuresTitle.textContent = "Key Features";
    const featuresList = document.createElement("ul");
    featuresList.className = "tool-modal-features";
    for (const feat of tool.features) {
      const li = document.createElement("li");
      li.textContent = feat;
      featuresList.appendChild(li);
    }

    const standardsP = document.createElement("p");
    standardsP.className = "tool-standards";
    const stdStrong = document.createElement("strong");
    stdStrong.textContent = "Standards: ";
    standardsP.append(stdStrong, tool.complianceStandards.join(", "));

    const platformsP = document.createElement("p");
    platformsP.className = "tool-platforms";
    const platStrong = document.createElement("strong");
    platStrong.textContent = "Platforms: ";
    platformsP.append(platStrong, tool.osSupport.join(", "));

    const actions = document.createElement("div");
    actions.className = "tool-actions";
    const addBtn = document.createElement("button");
    addBtn.type = "button";
    addBtn.className = "btn-primary";
    addBtn.textContent = "Add to Plan";
    addBtn.addEventListener("click", () => {
      this.addToPlan(tool.id, 1);
      closeModal();
    });
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn-secondary";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", closeModal);
    actions.append(addBtn, closeBtn);

    dialog.replaceChildren(
      header,
      meta,
      desc,
      featuresTitle,
      featuresList,
      standardsP,
      platformsP,
      actions
    );
    if (typeof dialog.showModal === "function") {
      dialog.showModal();
    } else {
      dialog.open = true;
    }
  }

  populateCategoryFilter() {
    const select = document.getElementById("filter-category");
    if (!select || select.options?.length > 1) return;
    for (const cat of CATEGORIES) {
      const opt = document.createElement("option");
      opt.value = cat;
      opt.textContent = cat;
      select.appendChild(opt);
    }
  }

  bindFilterEvents() {
    const searchInput = document.getElementById("filter-search");
    const catSelect = document.getElementById("filter-category");
    const budgetInput = document.getElementById("filter-budget");
    const licenseSelect = document.getElementById("filter-license");
    const fidoCheck = document.getElementById("filter-fido2");
    const ztCheck = document.getElementById("filter-zerotrust");
    const resetBtn = document.getElementById("filter-reset");

    const syncFilters = () => {
      this.filters.query = searchInput?.value || "";
      this.filters.category = catSelect?.value || "All";
      this.filters.maxBudget = budgetInput?.value || "";
      this.filters.licenseType = licenseSelect?.value || "All";
      this.filters.fido2Only = Boolean(fidoCheck?.checked);
      this.filters.zeroTrustOnly = Boolean(ztCheck?.checked);
      this.renderCatalog();
    };

    searchInput?.addEventListener("input", syncFilters);
    catSelect?.addEventListener("change", syncFilters);
    budgetInput?.addEventListener("input", syncFilters);
    licenseSelect?.addEventListener("change", syncFilters);
    fidoCheck?.addEventListener("change", syncFilters);
    ztCheck?.addEventListener("change", syncFilters);

    resetBtn?.addEventListener("click", () => {
      if (searchInput) searchInput.value = "";
      if (catSelect) catSelect.value = "All";
      if (budgetInput) budgetInput.value = "";
      if (licenseSelect) licenseSelect.value = "All";
      if (fidoCheck) fidoCheck.checked = false;
      if (ztCheck) ztCheck.checked = false;
      syncFilters();
    });
  }

  bindPlanForm() {
    const form = document.getElementById("rollout-form");
    const orgInput = document.getElementById("org-name");
    const modeSelect = document.getElementById("deployment-mode");
    const feedback = document.getElementById("rollout-feedback");

    orgInput?.addEventListener("input", () => {
      this.organizationName = orgInput.value.trim();
    });

    modeSelect?.addEventListener("change", () => {
      if (DEPLOYMENT_MODES.includes(modeSelect.value)) {
        this.deploymentMode = modeSelect.value;
        this.renderPlan();
      }
    });

    form?.addEventListener("submit", (event) => {
      event.preventDefault();
      const result = this.submitRolloutPlan({
        organizationName: orgInput?.value || "",
        deploymentMode: modeSelect?.value || this.deploymentMode,
        expectedVersion: this.planVersion,
      });
      if (feedback) {
        if (result.ok) {
          feedback.textContent = `Submitted rollout request ${result.submission.requestId} for ${result.submission.organizationName}.`;
          feedback.className = "feedback success";
        } else {
          feedback.textContent = result.reason;
          feedback.className = "feedback error";
        }
      }
    });
  }

  renderCatalog() {
    const grid = document.getElementById("catalog-grid");
    const countEl = document.getElementById("catalog-count");
    if (!grid) return;

    const result = this.searchTools({
      query: this.filters.query,
      category: this.filters.category,
      maxBudget: this.filters.maxBudget,
      licenseType: this.filters.licenseType,
      fido2Only: this.filters.fido2Only,
      zeroTrustOnly: this.filters.zeroTrustOnly,
    });

    const items = result.ok ? result.items : [];
    if (countEl) {
      countEl.textContent = `Showing ${items.length} of ${CATALOG.length} security controls`;
    }

    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "No security tools match your current filters. Try raising the budget or clearing filters.";
      grid.replaceChildren(empty);
      return;
    }

    const cards = [];
    for (const item of items) {
      const card = document.createElement("article");
      card.className = "tool-card";
      card.dataset.toolId = item.id;

      const priceLabel =
        item.price === 0
          ? "Free"
          : `$${item.price}${item.billing === "per-year" ? "/yr" : ""}`;

      card.innerHTML = `
        <div class="tool-card-header">
          <span class="badge category-badge">${this.escapeHtml(item.category)}</span>
          <span class="price-tag">${this.escapeHtml(priceLabel)}</span>
        </div>
        <h3>${this.escapeHtml(item.name)}</h3>
        <p class="tool-desc">${this.escapeHtml(item.description)}</p>
        <div class="tool-meta">
          <span class="meta-pill">${this.escapeHtml(item.licenseType)}</span>
          <span class="meta-pill">Setup: ${this.escapeHtml(item.setupDifficulty)}</span>
          ${item.fido2Compatible ? '<span class="meta-pill accent">FIDO2</span>' : ""}
          ${item.zeroTrustCompatible ? '<span class="meta-pill accent">Zero-Trust</span>' : ""}
        </div>
        <div class="tool-standards">
          <strong>Standards:</strong> ${this.escapeHtml(item.complianceStandards.join(", "))}
        </div>
        <div class="tool-platforms">
          <strong>Platforms:</strong> ${this.escapeHtml(item.osSupport.join(", "))}
        </div>
      `;

      const footer = document.createElement("div");
      footer.className = "tool-card-footer";
      const cov = document.createElement("span");
      cov.className = "coverage-chip";
      cov.textContent = `+${item.coveragePoints}% coverage`;

      const actions = document.createElement("div");
      actions.className = "tool-actions";

      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn-secondary";
      inspectBtn.textContent = "Inspect";
      inspectBtn.addEventListener("click", () => {
        this.openToolModal(item.id);
      });

      const addBtn = document.createElement("button");
      addBtn.type = "button";
      addBtn.className = "btn-add";
      addBtn.textContent = "Add to Plan";
      addBtn.addEventListener("click", () => {
        this.addToPlan(item.id, 1);
      });

      actions.append(inspectBtn, addBtn);
      footer.append(cov, actions);
      card.appendChild(footer);

      cards.push(card);
    }
    grid.replaceChildren(...cards);
  }

  renderPlan() {
    const list = document.getElementById("plan-items");
    const subtotalEl = document.getElementById("plan-subtotal");
    const feeRow = document.getElementById("plan-fee-row");
    const feeEl = document.getElementById("plan-fee");
    const totalEl = document.getElementById("plan-total");
    const scoreEl = document.getElementById("plan-coverage");
    const barEl = document.getElementById("coverage-bar-fill");
    const standardsEl = document.getElementById("plan-standards");
    const frameworkEl = document.getElementById("framework-readiness");
    const countBadge = document.getElementById("plan-count-badge");
    if (!list) return;

    const summary = this.getPlanSummary();
    if (countBadge) countBadge.textContent = String(summary.itemCount);
    if (subtotalEl) subtotalEl.textContent = `$${summary.subtotal}`;
    if (feeRow) feeRow.style.display = summary.managedAuditFee > 0 ? "flex" : "none";
    if (feeEl) feeEl.textContent = `$${summary.managedAuditFee}`;
    if (totalEl) totalEl.textContent = `$${summary.totalCost}`;
    if (scoreEl) scoreEl.textContent = `${summary.coverageScore}%`;
    if (barEl) barEl.style.width = `${summary.coverageScore}%`;
    if (standardsEl) {
      standardsEl.textContent =
        summary.coveredStandards.length > 0
          ? summary.coveredStandards.join(", ")
          : "None selected yet";
    }

    if (frameworkEl) {
      const pills = this.getFrameworkReadiness(summary.coveredStandards).map((fw) => {
        const pill = document.createElement("span");
        pill.className = fw.covered ? "framework-pill covered" : "framework-pill missing";
        pill.textContent = fw.framework;
        pill.setAttribute(
          "aria-label",
          `${fw.framework}: ${fw.covered ? "covered" : "not yet covered"}`
        );
        return pill;
      });
      frameworkEl.replaceChildren(...pills);
    }

    if (summary.items.length === 0) {
      const li = document.createElement("li");
      li.className = "plan-empty";
      li.textContent = "No tools in your rollout plan yet. Add controls from the catalog or ask the assistant.";
      list.replaceChildren(li);
      return;
    }

    const listItems = [];
    for (const item of summary.items) {
      const li = document.createElement("li");
      li.className = "plan-item";
      const info = document.createElement("div");
      info.className = "plan-item-info";
      const title = document.createElement("strong");
      title.textContent = item.name;
      const meta = document.createElement("span");
      meta.textContent = `Qty ${item.quantity} · $${item.lineTotal}`;
      info.append(title, meta);

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "btn-remove";
      removeBtn.setAttribute("aria-label", `Remove ${item.name}`);
      removeBtn.textContent = "Remove";
      removeBtn.addEventListener("click", () => {
        this.removeFromPlan(item.id);
      });

      li.append(info, removeBtn);
      listItems.push(li);
    }
    list.replaceChildren(...listItems);
  }

  renderSubmissionReceipt() {
    const box = document.getElementById("latest-receipt");
    if (!box) return;
    if (!this.latestSubmission) {
      box.hidden = true;
      return;
    }
    const s = this.latestSubmission;
    box.hidden = false;

    const heading = document.createElement("h3");
    heading.textContent = `Latest Rollout Request: ${s.requestId}`;

    const orgP = document.createElement("p");
    const orgLabel = document.createElement("strong");
    orgLabel.textContent = "Organization: ";
    const modeLabel = document.createElement("strong");
    modeLabel.textContent = "Mode: ";
    orgP.append(orgLabel, `${s.organizationName} · `, modeLabel, s.deploymentMode);

    const costP = document.createElement("p");
    const totalLabel = document.createElement("strong");
    totalLabel.textContent = "Total: ";
    const scoreLabel = document.createElement("strong");
    scoreLabel.textContent = "Coverage Score: ";
    costP.append(totalLabel, `$${s.totalCost} · `, scoreLabel, `${s.coverageScore}%`);

    const noteP = document.createElement("p");
    noteP.className = "receipt-note";
    noteP.textContent = SITE_INFO.disclaimer;

    const actions = document.createElement("div");
    actions.className = "download-actions";
    const mdBtn = document.createElement("button");
    mdBtn.type = "button";
    mdBtn.className = "btn-download";
    mdBtn.textContent = "Download Receipt (.md)";
    mdBtn.addEventListener("click", () => this.downloadRolloutReport("md"));
    const jsonBtn = document.createElement("button");
    jsonBtn.type = "button";
    jsonBtn.className = "btn-download";
    jsonBtn.textContent = "Download Receipt (.json)";
    jsonBtn.addEventListener("click", () => this.downloadRolloutReport("json"));
    actions.append(mdBtn, jsonBtn);

    box.replaceChildren(heading, orgP, costP, noteP, actions);
  }

  escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
}

App.page = new App();

// Cleanly documented, deterministic action exports sharing App.page
export const searchTools = (filters) => App.page.searchTools(filters);
export const getToolDetails = (id) => App.page.getToolDetails(id);
export const addToPlan = (id, quantity) => App.page.addToPlan(id, quantity);
export const removeFromPlan = (id, quantity) => App.page.removeFromPlan(id, quantity);
export const getPlanSummary = () => App.page.getPlanSummary();
export const submitRolloutPlan = (payload) => App.page.submitRolloutPlan(payload);
export const analyzePosture = (params) => App.page.analyzePosture(params);

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => App.page.mount());
  } else {
    App.page.mount();
  }
}
