import fs from "node:fs";
import { randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import type { Express } from "express";
import { z } from "zod";
import { signPrinterAgentPayload, verifyPrinterAgentPayloadSignature } from "../services/printerAgentSigningService";
import { loadAgentState } from "./state";

const statusPath = "/lifecycle/status";
const stopPath = "/lifecycle/stop";
const challengeSchema = z.string().regex(/^[a-f0-9]{64}$/);
const runtimeSchema = z.object({
  pid: z.number().int().positive(),
  version: z.string(),
  phase: z.enum(["running", "stopping"]),
  connected: z.boolean(),
  challenge: challengeSchema,
}).strict();
const stopSchema = z.object({
  challenge: challengeSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{1,512}$/),
}).strict();
const stopStatement = (pid: number, challenge: string) =>
  JSON.stringify(["mscqr.connector.ordinary-stop.v1", pid, challenge]);

export const registerOrdinaryLifecycle = (app: Express, options: {
  version: string;
  connected: () => boolean;
  stopping: () => boolean;
  beginStop: () => boolean;
  drain: () => void;
}) => {
  const challenge = randomBytes(32).toString("hex");

  app.get(statusPath, (_req, res) => {
    res.set("Cache-Control", "no-store").json({
      pid: process.pid, version: options.version, phase: options.stopping() ? "stopping" : "running",
      connected: options.connected(), challenge,
    });
  });

  app.post(stopPath, async (req, res) => {
    res.set("Cache-Control", "no-store");
    const proof = stopSchema.safeParse(req.body);
    if (req.get("origin") || req.get("sec-fetch-site") || !proof.success || proof.data.challenge !== challenge) {
      return res.status(403).json({ error: "An authorized local shutdown proof is required." });
    }
    try {
      const state = await loadAgentState({ initialize: false });
      if (!verifyPrinterAgentPayloadSignature({
        publicKeyPem: state.publicKeyPem,
        payload: stopStatement(process.pid, challenge),
        signature: proof.data.signature,
      })) throw new Error("Invalid proof");
    } catch {
      return res.status(403).json({ error: "An authorized local shutdown proof is required." });
    }
    if (!options.beginStop()) {
      return res.status(409).json({ error: "Ordinary shutdown is unavailable while another stop, maintenance transition, or incompatible print drain is active." });
    }
    res.status(202).json({ phase: "stopping" });
    options.drain();
  });
};

const readOwner = (lockPath: string) => {
  try {
    return z.object({ pid: z.number().int().positive(), version: z.string() }).parse(
      JSON.parse(fs.readFileSync(lockPath, "utf8"))
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new Error("Cannot verify the connector instance lock.");
  }
};

const processExited = (pid: number) => {
  try {
    process.kill(pid, 0); // Query existence only.
    return false;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ESRCH") return true;
    throw new Error("Cannot verify that the connector process has exited.");
  }
};

const runCommand = async (operation: "status" | "stop", baseUrl: string, lockPath: string) => {
  const request = (route: string, init?: RequestInit) => fetch(`${baseUrl}${route}`, {
    ...init, redirect: "error", signal: AbortSignal.timeout(3_000),
  });
  const owner = readOwner(lockPath);
  let response: Response;
  try {
    response = await request(statusPath);
  } catch (error) {
    if (!owner && !readOwner(lockPath) && (error as Error & { cause?: NodeJS.ErrnoException }).cause?.code === "ECONNREFUSED") {
      return { phase: "stopped" };
    }
    throw new Error("The connector lifecycle endpoint could not be reached. The connector may be starting or may require a compatible release.");
  }
  if (!response.ok || !owner) throw new Error("No compatible running connector could be verified for this installation.");
  const runtime = runtimeSchema.parse(await response.json());
  if (runtime.pid !== owner.pid || runtime.version !== owner.version) {
    throw new Error("The connector listener does not match the installed instance lock.");
  }
  if (operation === "status") {
    return { phase: runtime.phase, version: runtime.version, connected: runtime.connected };
  }
  if (runtime.phase === "running") {
    const state = await loadAgentState({ initialize: false });
    const result = await request(stopPath, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge: runtime.challenge,
        signature: signPrinterAgentPayload(state.privateKeyPem, stopStatement(runtime.pid, runtime.challenge)),
      }),
    });
    if (result.status !== 202) throw new Error(`The connector refused ordinary shutdown (HTTP ${result.status}).`);
  }
  const deadline = Date.now() + 45_000;
  do {
    if (processExited(owner.pid) && !readOwner(lockPath)) return { phase: "stopped" };
    await delay(200);
  } while (Date.now() < deadline);
  throw new Error("The connector has not exited. Shutdown may still be draining. Check STATUS before trying again.");
};

export const runOrdinaryLifecycleCommand = async (operation: "status" | "stop" | "wait", baseUrl: string, lockPath: string) => {
  if (operation !== "wait") return runCommand(operation, baseUrl, lockPath);
  const deadline = Date.now() + 20_000;
  do {
    const status = await runCommand("status", baseUrl, lockPath).catch(() => null);
    if (status?.phase === "running") return status;
    await delay(200);
  } while (Date.now() < deadline);
  throw new Error("The connector did not report running. Check STATUS and the connector log.");
};
