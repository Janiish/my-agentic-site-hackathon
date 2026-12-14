# AegisSec — Open Agentic Cyber-Hygiene & Security Audit Hub

AegisSec is a static, client-side **Agentic Web** application for discovering FIDO2 hardware keys, Zero-Trust blueprints, compliance templates, and audit packages—paired with an interactive **Security Posture & Gap Analyzer** and cross-origin **Multi-Site Policy Verification**.

Built with zero runtime build dependencies on top of the open-source Agentic Web browser runtime (`./runtime/`).

## Live Demo

- **Primary AegisSec Hub (GitHub Pages):** `https://<your-github-username>.github.io/aegissec/` *(replace with your published Pages URL)*
- **Companion Policy Verifier Site:** `https://<your-github-username>.github.io/aegissec-policy-verifier/` *(see [Multi-Site Agentic Web](#multi-site-agentic-web))*

## Architecture Overview

```text
+-------------------------------------------------------------------+
| AegisSec Browser Page (http://127.0.0.1:8080)                     |
|                                                                   |
|  [Security Posture & Gap Analyzer]  <-- security-posture-analyzer |
|  [Catalog & Filters]  [Rollout Plan & Export (.md / .json)]       |
|                                                                   |
|  [In-Browser Agent Runtime (./runtime/)]                          |
|    ├─ website_analyze_security_posture                            |
|    ├─ website_search_tools / website_get_tool_details             |
|    ├─ website_add_to_plan / remove_from_plan / get_plan_summary   |
|    └─ website_submit_rollout_plan (browser confirmation dialog)   |
+---------------------------------+---------------------------------+
                                  |
         User Consent Card        | nsdeploy-link/v1 (links.json)
       (140-char request preview) |
                                  v
+-------------------------------------------------------------------+
| Partner Site: AegisSec Policy Verifier (http://localhost:8081)    |
|  ├─ bridge/action-bridge.html + bridge/bridge-actions.js          |
|  ├─ verify_compliance_policy (SOC 2, ISO 27001, OWASP, NIST)      |
|  └─ check_cve_advisories (CVE/CWE policy rules)                   |
+-------------------------------------------------------------------+
```

### Key Files

| File / Folder | Purpose |
| --- | --- |
| `index.html`, `styles.css`, `app.js`, `data.js` | AegisSec UI, deterministic catalog filtering, rollout plan state, and coverage scoring |
| `security-posture-analyzer.js` | **Reusable open-source ES module** for client-side HTTP header, `package.json`, and stack gap analysis |
| `site-actions.js`, `site.js` | Registers `website_*` agent tools and boots the browser agent runtime |
| `aegissec.hocon`, `aegissec.network.json` | Agent network definition, grounding rules, partner rules, and CRUSE presentation rules |
| `agent-manifest.json`, `links.json`, `.well-known/` | Discovery manifests, `allowed_peers`, and cross-site network links |
| `bridge/` | Cross-origin action bridge exposing public read-only catalog tools (`search_tools`, `get_tool_details`) |
| `tests/agentified.test.mjs` | Conformance & integration tests (Node test runner) |

## Reusable Open-Source Module: `security-posture-analyzer.js`

`security-posture-analyzer.js` is a zero-dependency, MIT-licensed ES module that you can drop into any web app, Node script, or Agentic Web `site-actions.js`:

```js
import { analyzeSecurityPosture } from "./security-posture-analyzer.js";

const report = analyzeSecurityPosture({
  inputText: "Server: nginx/1.18.0\nX-Powered-By: Express",
  mode: "auto", // "auto" | "headers" | "package_json" | "stack"
});

console.log(report.score, report.grade, report.findings, report.recommendedToolIds);
```

It deterministically checks:
1. **HTTP Security Headers:** Missing/weak CSP, HSTS, `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and leaky server banners.
2. **`package.json` Manifests:** Unpinned `*`/`latest` dependencies, deprecated/vulnerable packages (`request`, `node-uuid`, outdated `lodash` / `jsonwebtoken`), Express without `helmet`, and missing `engines`.
3. **Stack Descriptions:** Plaintext HTTP, password-only auth without FIDO2/WebAuthn, legacy VPNs without Zero-Trust, missing SIEM/EDR telemetry, and SOC 2 / ISO 27001 / OWASP ASVS gaps.

## Local Run Instructions

Serve both sites from the repository root (`agentic-web/`) on **different hostnames** (`127.0.0.1` and `localhost`) so the browser isolates each site's key storage:

```shell
# Terminal 1 — Primary AegisSec Hub
node skills/agentify-website/scripts/serve_site.mjs my-agentic-site --port 8080 --open-as 127.0.0.1

# Terminal 2 — Companion Compliance & CVE Policy Verifier
node skills/agentify-website/scripts/serve_site.mjs aegissec-policy-verifier --port 8081 --open-as localhost
```

Open `http://127.0.0.1:8080/` in your browser. In **AI model settings**, enter your Otari (or OpenAI-compatible) API key and click **Save and start**.

### Multi-Site Agentic Web (`links.json` + `bridge/`)

1. Ask the assistant: *"Ask the Policy Verifier partner site which SOC 2 Type II and OWASP ASVS controls are mandatory for FIDO2 and Zero-Trust."*
2. A **User Consent Card** appears showing the partner label (`AegisSec Policy Verifier`), host (`localhost:8081`), and the first 140 characters of the request.
3. Click **Allow**. The runtime fetches the partner's manifest, opens `bridge/action-bridge.html` in a hidden frame, and runs `policy_verifier` using only its shared read-only bridge actions.

> **Before deploying to GitHub Pages:** Replace `http://localhost:8081/policy_verifier` and `http://localhost:8081` in `aegissec.hocon`, `agent-manifest.json`, and `links.json` with your live `https://` GitHub Pages URL, then rebuild:
> ```shell
> node skills/agentify-website/scripts/build_network.mjs my-agentic-site/aegissec.hocon --manifest my-agentic-site/agent-manifest.json
> ```

## Running Tests

From the `agentic-web/` root:

```shell
node --test "my-agentic-site/tests/*.test.mjs"
node --test "aegissec-policy-verifier/tests/*.test.mjs"
node skills/agentify-website/scripts/build_network.mjs my-agentic-site/aegissec.hocon --manifest my-agentic-site/agent-manifest.json --check
```

## 90-Second Demo Video Shot List

1. **0:00–0:15 — Problem & Live Hub:** Open the live GitHub Pages URL; show the catalog, framework readiness meter, and AI assistant status.
2. **0:15–0:40 — Interactive Posture Analyzer:** Click **Sample SaaS Stack** (or paste a `package.json`), run **Run Posture Scan**, show the deterministic score + findings, and click **Add Recommended Controls to Plan** (or ask the AI assistant to analyze and assemble the plan).
3. **0:40–1:10 — Multi-Site Agentic Web:** Ask the assistant to verify SOC 2 / OWASP rules on the **AegisSec Policy Verifier** partner site; highlight the **User Consent Card** and the cross-origin response from `bridge/bridge-actions.js`.
4. **1:10–1:30 — Confirmed Rollout & Export:** Submit the rollout plan via the confirmation dialog, show the generated request ID, and export the `.md` / `.json` report.

## License

MIT License — see [LICENSE](./LICENSE). The bundled runtime in `./runtime/` is licensed separately under [runtime/LICENSE.txt](./runtime/LICENSE.txt).
