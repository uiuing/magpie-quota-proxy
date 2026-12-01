// Magpie OpenCode v1 plugin entrypoint.
// Only exports `{ id, server }` so Magpie's Bun host does not treat helper functions as plugins.

import { startServer } from "./lib/server.mjs";

let started = null;
let activeInfo = null;
let shutdownRequested = false;
let lifecycleHooksInstalled = false;

function releaseActiveListener() {
  shutdownRequested = true;
  if (activeInfo) {
    try {
      activeInfo.releaseListener();
    } catch {}
  }
}

function handleSignal(signal) {
  releaseActiveListener();
  // Preserve default termination semantics when the host did not install its own signal handler.
  if (process.listenerCount(signal) === 0) {
    try {
      process.kill(process.pid, signal);
    } catch {
      process.exit(0);
    }
  }
}

function installLifecycleHooks() {
  if (lifecycleHooksInstalled) return;
  lifecycleHooksInstalled = true;
  process.once("SIGTERM", () => handleSignal("SIGTERM"));
  process.once("SIGINT", () => handleSignal("SIGINT"));
  if (
    process.stdin &&
    typeof process.stdin.once === "function" &&
    !process.stdin.destroyed &&
    !process.stdin.readableEnded
  ) {
    process.stdin.once("end", releaseActiveListener);
    process.stdin.once("close", releaseActiveListener);
  }
}

function ensureStarted(input, options) {
  if (!started) {
    shutdownRequested = false;
    installLifecycleHooks();
    started = startServer({
      configDir: input?.directory || "",
      hostOptions: options || {},
      maxBindAttempts: Infinity,
    })
      .then((info) => {
        activeInfo = info;
        if (shutdownRequested) {
          info.releaseListener();
          return info;
        }
        if (info.listening) {
          console.log(`[magpie-quota-proxy] listening on http://127.0.0.1:${info.port}`);
        } else {
          info.ready.then(
            (p) => p && console.log(`[magpie-quota-proxy] listening on http://127.0.0.1:${p}`),
            (err) => {
              console.error("[magpie-quota-proxy] failed to bind:", err?.message || err);
              if (activeInfo === info) activeInfo = null;
              started = null;
            },
          );
        }
        return info;
      })
      .catch((err) => {
        console.error("[magpie-quota-proxy] failed to start:", err?.message || err);
        started = null;
        return null;
      });
  }
  return started;
}

export default {
  id: "magpie-quota-proxy",
  server: async (input, options) => {
    await ensureStarted(input, options);
    // Return empty hooks: registers no new model provider, leaves Magpie's Providers list clean.
    return {};
  },
};
