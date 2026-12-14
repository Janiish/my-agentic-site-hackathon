import { App } from "./app.js";
import { ChatFollow } from "./chat-follow.js";

/**
 * Boots the browser runtime in #agent-app, wires sample prompts, and renders
 * AegisSec's confirmation dialog for irreversible rollout submissions.
 */
export class AssistantMount {
  static GREETING =
    "I can help you filter AegisSec's security catalog (including FIDO2 keys, zero-trust blueprints, compliance templates, and audit packages), manage your Security Rollout Plan, and submit a simulated rollout request.";

  static DIALOGS = {
    submit_rollout_plan: {
      title: "Confirm Security Rollout Submission?",
      sentence:
        "Review your itemized Security Rollout Plan below. Submitting records a simulated request in this browser session.",
      confirm: "Confirm & Submit",
      decline: "Keep editing",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const headerStatus = document.querySelector("#header-assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    AssistantMount.bindSamplePrompts();
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      ChatFollow.start(document.querySelector("#agent-app"));
      const needsKey = AssistantMount.needsKey(booted.engine);
      status.textContent = needsKey
        ? "Assistant needs your AI provider key. Add it in AI model settings below."
        : "Assistant connected to this page.";
      if (headerStatus) {
        headerStatus.className = needsKey ? "live-status-dot needs-key" : "live-status-dot online";
        headerStatus.textContent = needsKey ? "AI Key Needed" : "AI Online";
        headerStatus.setAttribute("title", status.textContent);
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      status.textContent = "The assistant could not load. You can still use the page directly.";
      if (headerStatus) {
        headerStatus.className = "live-status-dot needs-key";
        headerStatus.textContent = "AI Offline";
        headerStatus.setAttribute("title", status.textContent);
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static bindSamplePrompts() {
    const container = document.querySelector("#sample-prompts");
    if (!container) return;
    container.addEventListener("click", (event) => {
      const btn = event.target.closest(".sample-prompt-btn");
      if (!btn) return;
      const prompt = btn.getAttribute("data-prompt");
      const input = document.querySelector("#agent-app .ns-input");
      const sendBtn = document.querySelector("#agent-app .ns-send");
      if (!input || !prompt) return;
      input.value = prompt;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.focus();
      if (sendBtn && !sendBtn.disabled) {
        sendBtn.click();
      }
    });
  }

  static needsKey(engine) {
    return (
      !engine.mockLLM &&
      !engine.publisherFundedLLM &&
      (!engine.byokKey || engine.byokKey === "demo")
    );
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(
            `Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" needs its own confirmation, so ask the assistant to do that on its own.`
          );
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      if (content.refusal) {
        throw new Error(content.refusal);
      }
      confirmed = await new Promise(AssistantMount.openDialog.bind(null, content));
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    const answer = AssistantMount.defaultConsent(info);
    AssistantMount.focusConsentCard();
    const decision = await answer;
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static focusConsentCard() {
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (!title) return;
    card.setAttribute("role", "group");
    card.setAttribute("aria-label", title.textContent);
    const active = document.activeElement;
    if (active && active !== document.body && !active.closest("#agent-app")) return;
    title.tabIndex = -1;
    title.focus();
  }

  static dialogContent(item) {
    let details = {};
    try {
      details = AssistantMount.reviewDetails(item.action, item.arguments) || {};
    } catch (error) {
      console.error("Could not add details to the confirmation dialog", error);
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details: details.details || {},
      refusal: details.refusal || "",
      callText: JSON.stringify(
        { action: item.action, arguments: item.arguments || {} },
        null,
        2
      ),
    };
  }

  static reviewDetails(action, args) {
    if (action !== "submit_rollout_plan") {
      return {};
    }
    const check = App.page.checkRolloutSubmission(args || {});
    if (!check.ok) {
      return { refusal: check.reason };
    }
    const summary = check.summary;
    const itemLines = summary.items
      .map((item) => `${item.quantity}x ${item.name} ($${item.lineTotal})`)
      .join(", ");

    const details = {
      Organization: check.organizationName,
      "Deployment mode": check.deploymentMode,
      Controls: itemLines,
      "Controls subtotal": `$${summary.subtotal}`,
      "Managed Audit fee": `$${summary.managedAuditFee}`,
      "Estimated total": `$${summary.totalCost}`,
      "Coverage score": `${summary.coverageScore}%`,
    };
    if (args?.notes) {
      details.Notes = String(args.notes);
    }
    return { details };
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";

    const heading = document.createElement("h2");
    heading.textContent = content.title;

    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;

    const list = document.createElement("dl");
    for (const [label, value] of Object.entries(content.details)) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = String(value);
      list.append(dt, dd);
    }

    const technical = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = "Technical action payload";
    const pre = document.createElement("pre");
    pre.textContent = content.callText;
    technical.append(summary, pre);

    const actions = document.createElement("div");
    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "btn-primary";
    confirmBtn.textContent = content.confirm;

    const declineBtn = document.createElement("button");
    declineBtn.type = "button";
    declineBtn.className = "assistant-decline";
    declineBtn.textContent = content.decline;

    const finish = (accepted) => {
      dialog.close();
      dialog.remove();
      resolve(accepted);
    };

    confirmBtn.addEventListener("click", () => finish(true));
    declineBtn.addEventListener("click", () => finish(false));
    dialog.addEventListener("cancel", (event) => {
      event.preventDefault();
      finish(false);
    });

    actions.append(confirmBtn, declineBtn);
    dialog.append(heading, sentence, list, technical, actions);
    document.body.appendChild(dialog);
    dialog.showModal();
  }

  static keepFocusInChat() {
    const input = document.querySelector("#agent-app .ns-input");
    if (input && typeof input.focus === "function") {
      input.focus();
    }
  }
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => AssistantMount.start());
  } else {
    AssistantMount.start();
  }
}
