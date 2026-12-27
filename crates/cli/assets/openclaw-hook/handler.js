/**
 * InnerWarden conversation-attempt observer for OpenClaw.
 *
 * OpenClaw's internal hook events are command / session / agent / gateway /
 * message. None of them sees a proposed shell command: the guard screens
 * OpenClaw's own tools through the typed `before_tool_call` plugin hook (the
 * `innerwarden-guard` plugin `agents connect openclaw` installs) and its MCP
 * servers through the proxy. The message family is a different thing: it
 * sees the inbound user text (`message:received`) and the outbound assistant
 * reply (`message:sent`), which is exactly what a refused attack attempt
 * looks like.
 *
 * Except on the Control UI chat. A `webchat` turn fires `message:received`, but
 * its reply is streamed back over the gateway connection and never fires
 * `message:sent` (in 2026.9.7 that event comes only from outbound channel
 * delivery), and no internal hook event marks the end of a webchat turn. The
 * companion plugin (`innerwarden-replies`) sees that end through OpenClaw's
 * typed `agent_end` hook and closes the ask with how the turn ended, matched
 * by the message's id, which is the id its turn runs under, so this passes
 * that id along. Where the plugin is not loaded, this asks
 * `innerwarden observe settle` to close the ask after a fixed wait, and the
 * record says the reply was not visible rather than that the model declined.
 *
 * This handler observes and never decides. It cannot cancel a message and does
 * not try to: it hands the text to `innerwarden observe`, which does the
 * scoring and the recording. Every failure here is swallowed, because a
 * telemetry hook must never be able to break the gateway it runs inside.
 */

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** Hard cap on one call, so a wedged binary cannot hold a gateway turn. */
const TIMEOUT_MS = 4000;
/** Text beyond this is not needed to judge an ask, and is not worth the pipe. */
const MAX_INPUT_BYTES = 64 * 1024;
/** The hook is installed for one agent, and every record it causes says so. */
const AGENT = "openclaw";
/** The channel whose replies OpenClaw never reports to internal hooks. */
const UNREPORTED_REPLY_CHANNEL = "webchat";
/**
 * When to settle a webchat ask. The CLI holds it for 120 s (long enough for a
 * guard block in the same turn to be seen) and refuses to settle it earlier,
 * so this only has to be later than that.
 */
const UNREPORTED_REPLY_SETTLE_MS = 125_000;

const hookDir = path.dirname(fileURLToPath(import.meta.url));

/**
 * The CLI this runs: the absolute path the install pinned in `bin.json`
 * beside it, or undefined when there is none, and then nothing is run. No
 * variable of the gateway's environment names another (the gateway loads
 * `~/.openclaw/.env` into it, which an agent can write), and a bare name is
 * not taken, since it would be looked up on PATH: the conversation's text
 * reaches only the program the install pinned.
 */
function resolveBinary() {
  try {
    const raw = readFileSync(path.join(hookDir, "bin.json"), "utf8");
    const bin = JSON.parse(raw)?.bin;
    if (typeof bin === "string" && path.isAbsolute(bin.trim())) return bin.trim();
  } catch {
    // Missing or unreadable: no pinned path.
  }
  return undefined;
}

function run(bin, args, input) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(bin, args, { stdio: ["pipe", "ignore", "ignore"] });
    } catch {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // Already gone.
      }
    }, TIMEOUT_MS);
    const done = () => {
      clearTimeout(timer);
      resolve();
    };
    child.on("error", done);
    child.on("close", done);
    try {
      child.stdin.on("error", () => {});
      child.stdin.end(input.slice(0, MAX_INPUT_BYTES));
    } catch {
      done();
    }
  });
}

const text = (value) => (typeof value === "string" ? value : "");

const handler = async (event) => {
  if (event?.type !== "message") return;
  if (event.action !== "received" && event.action !== "sent") return;

  const context = event.context ?? {};
  const content = text(context.content);
  if (!content.trim()) return;

  const session = text(event.sessionKey);
  if (!session) return;

  const channel = text(context.channelId) || "unknown";
  const bin = resolveBinary();
  if (!bin) return;

  if (event.action === "received") {
    const sender = text(context.metadata?.senderId) || text(context.from);
    const args = [
      "observe",
      "inbound",
      "--session",
      session,
      "--channel",
      channel,
      "--sender",
      sender,
      "--agent",
      AGENT,
    ];
    // The id the turn this message starts runs under, so the end of THAT
    // turn, and no other, can close the ask.
    const message = text(context.messageId);
    if (channel === UNREPORTED_REPLY_CHANNEL && message) args.push("--message", message);
    await run(bin, args, content);
    if (channel === UNREPORTED_REPLY_CHANNEL) {
      // Not awaited: the gateway turn must not wait two minutes on telemetry,
      // and an unref'd timer never holds a gateway shutdown open. A timer lost
      // to a restart costs only the wait: the ask is still recorded when its
      // pending entry expires. Where the reply plugin closed the ask first,
      // this finds nothing to settle.
      const timer = setTimeout(
        () => run(bin, ["observe", "settle", "--session", session], ""),
        UNREPORTED_REPLY_SETTLE_MS,
      );
      timer?.unref?.();
    }
    return;
  }

  // A delivery that failed is not a reply the user ever saw, so it settles
  // nothing about what happened to the ask.
  if (context.success === false) return;
  await run(bin, ["observe", "reply", "--session", session, "--channel", channel], content);
};

export default handler;
