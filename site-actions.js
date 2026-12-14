import { App } from "./app.js";
import { CATEGORIES, DEPLOYMENT_MODES } from "./data.js";

/**
 * Registers AegisSec's read, write, and irreversible rollout actions with the agent runtime.
 * Only names listed in agent-manifest.json under actions.agentTools become website_* tools.
 */
class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.searchToolsAction());
    actions.register(SiteActions.getToolDetailsAction());
    actions.register(SiteActions.getPlanSummaryAction());
    actions.register(SiteActions.addToPlanAction());
    actions.register(SiteActions.removeFromPlanAction());
    actions.register(SiteActions.submitRolloutPlanAction());
    actions.register(SiteActions.analyzeSecurityPostureAction());
  }

  static searchToolsAction() {
    return {
      name: "search_tools",
      description:
        "Search and filter AegisSec's catalog of security tools, hardware keys, compliance templates, and audit packages by query, category, maxBudget, licenseType, fido2Only, zeroTrustOnly, or compliance standard. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: {
            type: "string",
            maxLength: 120,
            description: "Optional keyword to match name, description, features, platforms, or standards.",
          },
          category: {
            type: "string",
            enum: ["All", ...CATEGORIES],
            description: "Optional category filter.",
          },
          maxBudget: {
            type: "number",
            minimum: 0,
            description: "Maximum price in USD (0 for free tools only).",
          },
          licenseType: {
            type: "string",
            enum: ["All", "Open Source", "Commercial", "Hardware + Firmware"],
            description: "Optional license type filter.",
          },
          fido2Only: {
            type: "boolean",
            description: "Set true to return only FIDO2/WebAuthn-compatible tools.",
          },
          zeroTrustOnly: {
            type: "boolean",
            description: "Set true to return only Zero-Trust-compatible tools.",
          },
          standard: {
            type: "string",
            maxLength: 40,
            description: "Optional compliance standard filter such as SOC 2, ISO 27001, or OWASP.",
          },
        },
      },
      execute: (args) => App.page.searchTools(args || {}),
    };
  }

  static getToolDetailsAction() {
    return {
      name: "get_tool_details",
      description:
        "Get full metadata for a single security tool or audit package by its exact id from website_search_tools.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id"],
        properties: {
          id: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Tool id from website_search_tools.",
          },
        },
      },
      execute: (args) => App.page.getToolDetails(args.id),
    };
  }

  static getPlanSummaryAction() {
    return {
      name: "get_plan_summary",
      description:
        "Read the current Security Rollout Plan (items, quantities, subtotal, Managed Audit fee, totalCost, coverageScore, coveredStandards, plan version, organizationName, deploymentMode, and latestSubmission). Call this before answering about the user's current plan or before submitting.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: () => App.page.getPlanSummary(),
    };
  }

  static addToPlanAction() {
    return {
      name: "add_to_plan",
      description:
        "Add a security tool or audit package to the Security Rollout Plan by its exact id. Returns the updated plan summary and new version.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id"],
        properties: {
          id: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Tool id from website_search_tools.",
          },
          quantity: {
            type: "integer",
            minimum: 1,
            maximum: 50,
            description: "Number of units/licenses to add (defaults to 1).",
          },
        },
      },
      execute: (args) => App.page.addToPlan(args.id, args.quantity ?? 1),
    };
  }

  static removeFromPlanAction() {
    return {
      name: "remove_from_plan",
      description:
        "Remove a security tool from the Security Rollout Plan, or decrement its quantity. Returns the updated plan summary.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id"],
        properties: {
          id: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Tool id currently in the rollout plan.",
          },
          quantity: {
            type: "integer",
            minimum: 1,
            maximum: 99,
            description: "Optional quantity to remove; omit to remove the item completely.",
          },
        },
      },
      execute: (args) => App.page.removeFromPlan(args.id, args.quantity ?? null),
    };
  }

  static submitRolloutPlanAction() {
    return {
      name: "submit_rollout_plan",
      description:
        "Submit the current Security Rollout Plan for an organization. First call website_get_plan_summary in this turn to get the current version and totalCost. Ask the visitor for organizationName and deploymentMode (Self-Hosted or Managed Audit) if not already provided. The browser shows a confirmation dialog before executing.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["organizationName", "deploymentMode", "expectedVersion", "expectedTotal"],
        properties: {
          organizationName: {
            type: "string",
            maxLength: 100,
            description: "Team or organization name.",
          },
          deploymentMode: {
            type: "string",
            enum: DEPLOYMENT_MODES,
            description: "Self-Hosted or Managed Audit.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Current plan version from website_get_plan_summary.",
          },
          expectedTotal: {
            type: "number",
            minimum: 0,
            description: "Expected total cost in USD (including $250 fee if Managed Audit).",
          },
          notes: {
            type: "string",
            maxLength: 300,
            description: "Optional rollout notes.",
          },
        },
      },
      execute: (args) => App.page.submitRolloutPlan(args),
    };
  }

  static analyzeSecurityPostureAction() {
    return {
      name: "analyze_security_posture",
      description:
        "Run deterministic client-side security posture checks on pasted HTTP headers, a package.json manifest, or a stack description. Returns posture score (0-100), grade, findings, standardsAtRisk, and recommendedToolIds from the AegisSec catalog. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["inputText"],
        properties: {
          inputText: {
            type: "string",
            maxLength: 8000,
            description: "HTTP security headers, package.json JSON, or plain-English stack description.",
          },
          mode: {
            type: "string",
            enum: ["auto", "headers", "package_json", "stack"],
            description: "Optional input mode (defaults to auto-detection).",
          },
        },
      },
      execute: (args) => App.page.analyzePosture(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
