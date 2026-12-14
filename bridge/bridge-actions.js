import { App } from "../app.js";

/**
 * Shares AegisSec's public read-only catalog search and detail tools with other agent sites.
 * Runs inside a hidden bridge frame on AegisSec's origin; does not expose page-local cart state.
 */
class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.searchToolsAction());
    actions.register(BridgeActions.getToolDetailsAction());
  }

  static searchToolsAction() {
    return {
      name: "search_tools",
      description:
        "Search and filter AegisSec's public catalog of security tools, hardware keys, compliance templates, and audit packages.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: { type: "string", maxLength: 120 },
          category: { type: "string", maxLength: 60 },
          maxBudget: { type: "number", minimum: 0 },
          licenseType: { type: "string", maxLength: 40 },
          fido2Only: { type: "boolean" },
          zeroTrustOnly: { type: "boolean" },
          standard: { type: "string", maxLength: 40 },
        },
      },
      execute: (args) => new App().searchTools(args || {}),
    };
  }

  static getToolDetailsAction() {
    return {
      name: "get_tool_details",
      description: "Get full metadata for a single AegisSec catalog item by id.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id"],
        properties: {
          id: { type: "string", maxLength: 60 },
        },
      },
      execute: (args) => new App().getToolDetails(args.id),
    };
  }
}

export const registerActions = BridgeActions.registerActions;
