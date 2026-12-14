// Conformance & integration tests for the agentified AegisSec site.
// Run: node --test "agentic-web/my-agentic-site/tests/*.test.mjs"
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { ActionRegistry } from "../runtime/actions.js";
import { AgentNetwork, validateNetwork } from "../runtime/kernel.js";
import { buildToolTable, dispatchToolCall, runAgent } from "../runtime/runner.js";
import { TraceBus } from "../runtime/trace.js";
import { StubDocument } from "./stub_document.mjs";
import { ScriptedModel } from "./scripted_model.mjs";

const NETWORK_NAME = "aegissec";
const BASE = "http://127.0.0.1:8080";

const PAGE_HTML = await readFile(new URL("../index.html", import.meta.url), "utf8");
globalThis.document = StubDocument.fromHtml(PAGE_HTML, `${BASE}/`);

const { App, searchTools, getToolDetails, addToPlan, removeFromPlan, getPlanSummary, submitRolloutPlan } =
  await import("../app.js");
const { registerActions } = await import("../site-actions.js");
const { registerActions: registerBridgeActions } = await import("../bridge/bridge-actions.js");
const { AssistantMount } = await import("../site.js");

App.fixedNow = "2026-12-14T14:00:00Z";

async function loadSite() {
  const config = JSON.parse(
    await readFile(new URL(`../${NETWORK_NAME}.network.json`, import.meta.url), "utf8")
  );
  const manifest = JSON.parse(
    await readFile(new URL("../agent-manifest.json", import.meta.url), "utf8")
  );
  return { config, manifest, network: new AgentNetwork(config, NETWORK_NAME) };
}

async function createRegistry() {
  const registry = new ActionRegistry();
  await registerActions({
    register: registry.register.bind(registry, { base: BASE, network: NETWORK_NAME }),
  });
  return registry;
}

function createContext(loaded, registry, model, confirm) {
  return {
    network: loaded.network,
    manifest: loaded.manifest,
    actions: registry,
    baseOrigin: BASE,
    displayOrigin: new URL(BASE).host,
    trace: new TraceBus(),
    isTop: true,
    frontMan: loaded.network.findFrontMan(),
    history: [],
    llm: model,
    confirmWebsiteActions: confirm,
  };
}

test("network, manifest, and discovery files validate cleanly", async () => {
  const { manifest, network } = await loadSite();
  const validation = validateNetwork(network);
  assert.deepEqual(validation.errors, []);
  assert.deepEqual(validation.warnings, []);
  assert.equal(network.findFrontMan(), "aegissec_assistant");
  assert.deepEqual(manifest.actions.agentTools, [
    "search_tools",
    "get_tool_details",
    "get_plan_summary",
    "add_to_plan",
    "remove_from_plan",
    "submit_rollout_plan",
    "analyze_security_posture",
  ]);
  assert.ok(manifest.allowed_peers.includes("http://localhost:8081"));
  const linksJson = JSON.parse(
    await readFile(new URL("../links.json", import.meta.url), "utf8")
  );
  assert.equal(linksJson.networks.aegissec.policy_verifier, "http://localhost:8081/policy_verifier");
  const wellKnown = JSON.parse(
    await readFile(new URL("../.well-known/nsdeploy.json", import.meta.url), "utf8")
  );
  assert.equal(wellKnown.exports[0].network, NETWORK_NAME);
});

test("deterministic app.js functions filter catalog and manage rollout plan", () => {
  const fidoRes = searchTools({
    maxBudget: 150,
    fido2Only: true,
    zeroTrustOnly: true,
    standard: "SOC 2",
  });
  assert.equal(fidoRes.ok, true);
  assert.ok(fidoRes.items.some((t) => t.id === "solokey-v2-usb"));
  assert.ok(fidoRes.items.some((t) => t.id === "keycloak-zt-idp"));
  assert.ok(fidoRes.items.every((t) => t.price <= 150 && t.fido2Compatible && t.zeroTrustCompatible));

  const badBudget = searchTools({ maxBudget: -10 });
  assert.equal(badBudget.ok, false);

  const detail = getToolDetails("solokey-v2-usb");
  assert.equal(detail.ok, true);
  assert.equal(detail.tool.name, "SoloKey v2 Open-Source FIDO2 Key");

  const added = addToPlan("solokey-v2-usb", 2);
  assert.equal(added.ok, true);
  assert.equal(added.plan.subtotal, 90);

  const addedKeycloak = addToPlan("keycloak-zt-idp", 1);
  assert.equal(addedKeycloak.ok, true);
  assert.equal(addedKeycloak.plan.coverageScore, 26);

  const removed = removeFromPlan("solokey-v2-usb", 1);
  assert.equal(removed.ok, true);
  assert.equal(removed.plan.subtotal, 45);
});

test("submitRolloutPlan refuses stale version/total and succeeds with valid confirmation", () => {
  const summary = getPlanSummary();
  const stale = submitRolloutPlan({
    organizationName: "Acme Cloud Team",
    deploymentMode: "Self-Hosted",
    expectedVersion: summary.version + 99,
    expectedTotal: summary.totalCost,
  });
  assert.equal(stale.ok, false);

  const dialog = AssistantMount.dialogContent({
    action: "submit_rollout_plan",
    origin: BASE,
    arguments: {
      organizationName: "Acme Cloud Team",
      deploymentMode: "Self-Hosted",
      expectedVersion: summary.version,
      expectedTotal: summary.totalCost,
    },
  });
  assert.equal(dialog.refusal, "");
  assert.equal(dialog.details.Organization, "Acme Cloud Team");
  assert.equal(dialog.details["Estimated total"], `$${summary.totalCost}`);

  const submitted = submitRolloutPlan({
    organizationName: "Acme Cloud Team",
    deploymentMode: "Self-Hosted",
    expectedVersion: summary.version,
    expectedTotal: summary.totalCost,
  });
  assert.equal(submitted.ok, true);
  assert.equal(submitted.submission.requestId, "AEG-20261214-001");
  assert.equal(getPlanSummary().items.length, 0);
});

test("runtime runner dispatches website_* tools and requires confirmation for submit_rollout_plan", async () => {
  const loaded = await loadSite();
  const registry = await createRegistry();
  const confirmedActions = [];

  const model = new ScriptedModel([
    {
      tool: "website_add_to_plan",
      arguments: { id: "yubikey-5c-nfc", quantity: 1 },
    },
    {
      tool: "website_get_plan_summary",
      arguments: {},
    },
    {
      tool: "website_submit_rollout_plan",
      arguments: {
        organizationName: "BlueTeam Ops",
        deploymentMode: "Managed Audit",
        expectedVersion: getPlanSummary().version + 1,
        expectedTotal: 360,
      },
    },
    {
      text: "Submitted rollout request for BlueTeam Ops.",
    },
  ]);

  const ctx = createContext(loaded, registry, model, async (items) => {
    confirmedActions.push(items.map((i) => i.action));
    return true;
  });

  const spec = loaded.network.getAgentSpec("aegissec_assistant");
  const table = await buildToolTable(ctx, spec, [], null);
  assert.ok(table.toolByName.has("website_search_tools"));
  assert.ok(table.toolByName.has("website_submit_rollout_plan"));

  const reply = await runAgent(
    ctx,
    "aegissec_assistant",
    "Add YubiKey 5C NFC and submit for BlueTeam Ops as Managed Audit."
  );
  assert.match(reply.text, /BlueTeam Ops/);
  assert.deepEqual(confirmedActions, [["submit_rollout_plan"]]);
  assert.equal(getPlanSummary().latestSubmission.organizationName, "BlueTeam Ops");
  assert.equal(getPlanSummary().latestSubmission.totalCost, 360);
});

test("bridge-actions exposes only public read-only catalog tools", async () => {
  const bridgeRegistry = new ActionRegistry();
  const scope = { base: BASE, network: NETWORK_NAME };
  await registerBridgeActions({
    register: bridgeRegistry.register.bind(bridgeRegistry, scope),
  });
  const defs = Array.from(bridgeRegistry.entries.values());
  assert.deepEqual(
    defs.map((d) => d.name),
    ["search_tools", "get_tool_details"]
  );
  assert.ok(defs.every((d) => d.effect === "read"));
});

test("applyBundle, framework readiness tracker, and tool modal update state and DOM cleanly", () => {
  const badBundle = App.page.applyBundle("nonexistent-bundle");
  assert.equal(badBundle.ok, false);

  const applied = App.page.applyBundle("startup-zerotrust");
  assert.equal(applied.ok, true);
  assert.equal(applied.bundleId, "startup-zerotrust");
  assert.deepEqual(applied.addedIds, [
    "yubikey-5c-nfc",
    "keycloak-zt-idp",
    "tailscale-ztna-mesh",
    "osquery-fleet-baseline",
  ]);
  assert.equal(applied.plan.items.length, 4);

  const bundlesBar = document.getElementById("bundles-bar");
  const activeBtn = bundlesBar.children.find(
    (btn) => btn.dataset?.bundleId === "startup-zerotrust"
  );
  assert.ok(activeBtn);
  assert.equal(activeBtn.getAttribute("aria-pressed"), "true");

  const toastRegion = document.getElementById("toast-region");
  assert.ok(toastRegion.children.length > 0);
  assert.match(
    toastRegion.children[toastRegion.children.length - 1].textContent,
    /Startup Zero-Trust Starter/
  );

  // Re-applying the same bundle does not duplicate controls.
  const reapplied = App.page.applyBundle("startup-zerotrust");
  assert.equal(reapplied.ok, true);
  assert.deepEqual(reapplied.addedIds, []);
  assert.equal(reapplied.plan.items.length, 4);

  // All 4 core frameworks are covered when keycloak-zt-idp + yubikey-5c-nfc are included.
  const readinessAll = App.page.getFrameworkReadiness();
  assert.deepEqual(readinessAll, [
    { framework: "FIDO2/WebAuthn", covered: true },
    { framework: "SOC 2", covered: true },
    { framework: "ISO 27001", covered: true },
    { framework: "OWASP", covered: true },
  ]);

  const frameworkEl = document.getElementById("framework-readiness");
  assert.equal(frameworkEl.children.length, 4);
  assert.ok(frameworkEl.children.every((pill) => pill.className === "framework-pill covered"));

  // Removing keycloak-zt-idp leaves OWASP missing while keeping the other 3 covered.
  const removed = removeFromPlan("keycloak-zt-idp");
  assert.equal(removed.ok, true);
  const readinessPartial = App.page.getFrameworkReadiness();
  assert.deepEqual(readinessPartial, [
    { framework: "FIDO2/WebAuthn", covered: true },
    { framework: "SOC 2", covered: true },
    { framework: "ISO 27001", covered: true },
    { framework: "OWASP", covered: false },
  ]);
  const owaspPill = frameworkEl.children.find((pill) => pill.textContent === "OWASP");
  assert.ok(owaspPill);
  assert.equal(owaspPill.className, "framework-pill missing");

  // Inspect modal populates safely under StubDocument.
  App.page.openToolModal("yubikey-5c-nfc");
  const modal = document.getElementById("tool-detail-modal");
  assert.equal(modal.open, true);
  assert.ok(modal.children.length > 0);
});

test("buildRolloutReportJson and buildRolloutReportMarkdown export draft and submitted plans", () => {
  App.page.setOrgAndMode({ organizationName: "SecOps Guild", deploymentMode: "Self-Hosted" });

  const draftJson = JSON.parse(App.page.buildRolloutReportJson());
  assert.equal(draftJson.site, "AegisSec");
  assert.equal(draftJson.generatedAt, "2026-12-14T14:00:00.000Z");
  assert.equal(draftJson.status, "Draft");
  assert.equal(draftJson.requestId, null);
  assert.equal(draftJson.organizationName, "SecOps Guild");
  assert.equal(draftJson.deploymentMode, "Self-Hosted");
  assert.equal(draftJson.items.length, 3);
  assert.equal(draftJson.subtotal, 182);
  assert.equal(draftJson.totalCost, 182);
  assert.deepEqual(draftJson.frameworkReadiness, [
    { framework: "FIDO2/WebAuthn", covered: true },
    { framework: "SOC 2", covered: true },
    { framework: "ISO 27001", covered: true },
    { framework: "OWASP", covered: false },
  ]);

  const draftMd = App.page.buildRolloutReportMarkdown();
  assert.match(draftMd, /# AegisSec Security Rollout Plan/);
  assert.match(draftMd, /- \*\*Organization:\*\* SecOps Guild/);
  assert.match(draftMd, /- \*\*Status:\*\* Draft/);
  assert.match(draftMd, /- \[x\] FIDO2\/WebAuthn/);
  assert.match(draftMd, /- \[ \] OWASP/);
  assert.match(draftMd, /YubiKey 5C NFC Enterprise Pack \(2x\)/);
  assert.match(draftMd, /- \*\*Estimated Total:\*\* \$182/);

  const summary = getPlanSummary();
  const submitted = submitRolloutPlan({
    organizationName: "SecOps Guild",
    deploymentMode: "Self-Hosted",
    expectedVersion: summary.version,
    expectedTotal: summary.totalCost,
  });
  assert.equal(submitted.ok, true);

  const receiptJson = JSON.parse(App.page.buildRolloutReportJson());
  assert.equal(receiptJson.status, "Simulated Request Recorded");
  assert.equal(receiptJson.requestId, submitted.submission.requestId);
  assert.equal(receiptJson.items.length, 3);
  assert.equal(receiptJson.totalCost, 182);

  const receiptMd = App.page.buildRolloutReportMarkdown();
  assert.match(receiptMd, /- \*\*Status:\*\* Simulated Request Recorded/);
  assert.match(receiptMd, new RegExp(`- \\*\\*Request ID:\\*\\* ${submitted.submission.requestId}`));
});

test("security posture analyzer scores headers, package.json, and stack gaps deterministically", async () => {
  const { analyzeSecurityPosture } = await import("../security-posture-analyzer.js");

  const empty = analyzeSecurityPosture({ inputText: "hi" });
  assert.equal(empty.ok, false);

  const headersReport = analyzeSecurityPosture({
    inputText: "HTTP/1.1 200 OK\nServer: nginx/1.18.0\nX-Powered-By: Express",
  });
  assert.equal(headersReport.ok, true);
  assert.equal(headersReport.detectedMode, "headers");
  assert.ok(headersReport.score < 70);
  assert.ok(headersReport.findings.some((f) => f.id === "missing-csp"));
  assert.ok(headersReport.findings.some((f) => f.id === "missing-hsts"));

  const pkgReport = analyzeSecurityPosture({
    inputText: JSON.stringify({
      name: "demo",
      dependencies: { express: "^4.18.2", request: "^2.88.2", lodash: "4.17.15" },
    }),
  });
  assert.equal(pkgReport.ok, true);
  assert.equal(pkgReport.detectedMode, "package_json");
  assert.ok(pkgReport.findings.some((f) => f.id === "vulnerable-lodash"));
  assert.ok(pkgReport.findings.some((f) => f.id === "deprecated-pkg-request"));

  const stackReport = App.page.analyzePosture({
    inputText: "Node.js API over HTTP with password-only admin login, legacy OpenVPN, no SIEM, targeting SOC 2.",
  });
  assert.equal(stackReport.ok, true);
  assert.equal(stackReport.detectedMode, "stack");
  assert.ok(stackReport.recommendedToolIds.includes("yubikey-5c-nfc"));
  assert.ok(stackReport.recommendedTools.length > 0);
});

test("website_analyze_security_posture is registered in site-actions and runs cleanly", async () => {
  const loaded = await loadSite();
  const registry = await createRegistry();
  const model = new ScriptedModel([
    {
      tool: "website_analyze_security_posture",
      arguments: {
        inputText: "Server: nginx/1.18.0\nX-Powered-By: Express",
        mode: "headers",
      },
    },
    { text: "Analyzed headers and found missing CSP and HSTS." },
  ]);
  const ctx = createContext(loaded, registry, model, async () => true);
  const res = await runAgent(ctx, "aegissec_assistant", "Analyze these headers.");
  assert.match(res.text, /Analyzed headers/);
});
