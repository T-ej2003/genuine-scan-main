import { createHash, randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import type { ServerResponse } from "node:http";
import path from "node:path";
import { z } from "zod";
import { maintenanceHoldBindingSchema, maintenanceHoldChallengeSchema, maintenanceHoldSigningBytes } from "../services/connectorUpgradeDeviceProof";
import { signPrinterAgentPayload } from "../services/printerAgentSigningService";
import { maintenanceMarkerPath } from "./maintenanceFence";

type Binding = z.infer<typeof maintenanceHoldBindingSchema>;
const hash = (text: string) => createHash("sha256").update(text).digest("hex");
const sha = z.string().regex(/^[a-f0-9]{64}$/);
const uuid = z.string().uuid();
const ticketSchema = z.object({ attemptId: uuid, printerId: uuid, registrationId: uuid,
  token: sha, queue: z.string().min(1), runtimeSha256: sha, launcherSha256: sha,
  phase: z.enum(["prepared", "held", "release-pending", "released"]), binding: maintenanceHoldBindingSchema.optional(),
  journalSha256: sha.optional() }).strict();
type Ticket = z.infer<typeof ticketSchema>;
const ticketPath = () => path.join(path.dirname(maintenanceMarkerPath()), "maintenance-hold.json");

export const readMaintenanceHoldTicket = () => {
  try {
    const file = ticketPath();
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.size > 16_384) throw new Error("Invalid maintenance hold state.");
    return ticketSchema.parse(JSON.parse(fs.readFileSync(file, "utf8")));
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
};

const saveTicket = (ticket: Ticket) => {
  const file = ticketPath();
  const staged = `${file}.${randomUUID()}.part`;
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const fd = fs.openSync(staged, "wx", 0o600);
  try {
    try { fs.writeFileSync(fd, JSON.stringify(ticketSchema.parse(ticket))); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    fs.renameSync(staged, file);
    if (process.platform !== "win32") {
      const directory = fs.openSync(path.dirname(file), "r");
      try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
    }
  } finally { if (fs.existsSync(staged)) fs.unlinkSync(staged); }
};

export const maintenanceHoldStatus = async (origin: string, token: string, binding: Binding, request = fetch) => {
  const endpoint = new URL(origin);
  if (endpoint.protocol !== "https:" || endpoint.origin !== origin) throw new Error("The maintenance API origin is unavailable.");
  const response = await request(new URL("/api/connector-upgrade/handoff", endpoint), { method: "POST", redirect: "error",
    headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(7000),
    body: JSON.stringify({ action: "hold-status", token, binding }) });
  if (!response.ok) throw new Error("The backend did not authorize the exact maintenance ticket.");
  const payload = z.object({ success: z.literal(true), data: z.object({ authorized: z.literal(true),
    released: z.boolean(), dispatchFenced: z.boolean(), binding: maintenanceHoldBindingSchema }) }).parse(await response.json());
  const data = payload.data;
  if (JSON.stringify(data.binding) !== JSON.stringify(maintenanceHoldBindingSchema.parse(binding)) ||
      data.dispatchFenced === data.released) throw new Error("Maintenance receipt binding or status differs.");
  return { dispatchFenced: data.dispatchFenced, released: data.released };
};

export const afterMaintenanceResponse = (response: ServerResponse, restart: () => void) => {
  if (response.destroyed || response.writableFinished) {
    restart();
    return;
  }
  const done = () => {
    response.off("finish", done);
    response.off("close", done);
    restart();
  };
  response.once("finish", done);
  response.once("close", done);
};

type Identity = { agentId: string; deviceFingerprint: string; privateKeyPem: string; queue: string;
  version: string; runtimeSha256: string; launcherSha256: string };
type Session = { registrationId: string | null; selectedPrinterId: string | null; connected: boolean };
export const createMaintenanceHold = (deps: {
  identity: () => Promise<Identity>; session: () => Session; status: typeof maintenanceHoldStatus;
  origin: string; pause: () => void; fence: () => Promise<void> | void; checkpoint: () => { fenced: boolean; active: number; idle: boolean; socketClosed: boolean };
  drain: (queue: string) => Promise<void>; journal: () => Promise<{ sha256: string }>;
  release: (commit: () => void) => void; localReleasePending: () => boolean; now?: () => number;
}) => {
  let sequence: Promise<unknown> = Promise.resolve();
  let retryingRequest = false;
  const run = <T>(work: () => Promise<T>) => {
    const next = sequence.then(work);
    sequence = next.catch(() => undefined);
    return next;
  };
  const validate = async (ticket: Ticket, state?: Identity) => {
    state ??= await deps.identity();
    if (ticket.queue !== state.queue || ticket.runtimeSha256 !== state.runtimeSha256 || ticket.launcherSha256 !== state.launcherSha256 ||
        (ticket.binding && (ticket.binding.registrationId !== ticket.registrationId || ticket.binding.agentId !== state.agentId ||
          ticket.binding.deviceFingerprint !== state.deviceFingerprint || ticket.binding.version !== state.version ||
          ticket.binding.printerId !== ticket.printerId || ticket.binding.attemptId !== ticket.attemptId ||
          ticket.binding.runtimeSha256 !== ticket.runtimeSha256 || ticket.binding.tokenHash !== hash(ticket.token)))) {
      throw new Error("The maintenance ticket no longer identifies this connector.");
    }
    return state;
  };
  const status = (ticket: Ticket) => {
    if (!ticket.binding) throw new Error("The maintenance ticket is unbound.");
    return deps.status(deps.origin, ticket.token, ticket.binding);
  };
  const sameSession = (ticket: Ticket) => {
    const session = deps.session();
    return session.connected && session.registrationId === ticket.registrationId && session.selectedPrinterId === ticket.queue;
  };
  return {
    ticket: (input: unknown) => run(async () => {
      const { printerId, create } = z.object({ printerId: uuid, create: z.boolean() }).strict().parse(input);
      let ticket = readMaintenanceHoldTicket();
      let state: Identity | undefined;
      if (create && ticket?.phase === "prepared" && !ticket.binding) {
        state = await deps.identity();
        if (ticket.runtimeSha256 !== state.runtimeSha256 || ticket.launcherSha256 !== state.launcherSha256 ||
            ticket.queue !== state.queue || ticket.printerId !== printerId ||
            ticket.registrationId !== deps.session().registrationId) ticket = null;
      }
      if (!ticket || (create && ticket.phase === "released")) {
        if (!create) throw new Error("No maintenance ticket exists.");
        state ??= await deps.identity();
        const session = deps.session();
        if (deps.checkpoint().fenced || !session.connected || !session.registrationId || state.queue !== session.selectedPrinterId) throw new Error("A trusted printer session is required.");
        ticket = ticketSchema.parse({ attemptId: randomUUID(), printerId, registrationId: session.registrationId,
          token: randomBytes(32).toString("hex"), queue: state.queue, runtimeSha256: state.runtimeSha256,
          launcherSha256: state.launcherSha256, phase: "prepared" });
        saveTicket(ticket);
      }
      if (ticket.printerId !== printerId) throw new Error("Maintenance ticket belongs to another printer.");
      await validate(ticket, state);
      const receipt = ticket.binding ? await status(ticket).catch(() => null) : null;
      return { attemptId: ticket.attemptId, tokenHash: hash(ticket.token), ...receipt };
    }),
    proof: (input: unknown) => run(async () => {
      const challenge = maintenanceHoldChallengeSchema.parse(input);
      const ticket = readMaintenanceHoldTicket();
      const now = deps.now || Date.now;
      const expiry = Date.parse(challenge.expiresAt);
      if (!ticket || !["prepared", "held"].includes(ticket.phase) || !(expiry > now() && expiry <= now() + 120_000)) throw new Error("Maintenance challenge is unavailable or expired.");
      const bound = { ...ticket, binding: challenge.binding };
      const identity = await validate(bound);
      if (ticket.binding && JSON.stringify(ticket.binding) !== JSON.stringify(challenge.binding)) throw new Error("Maintenance challenge differs from the retained binding.");
      let windowsDrain = null;
      if (challenge.action === "hold-request") {
        if (ticket.phase !== "prepared" || !sameSession(ticket) ||
          (deps.checkpoint().fenced && !(retryingRequest && ticket.binding))) throw new Error("Maintenance hold cannot be requested in this state.");
        saveTicket(bound);
      } else {
        if (!(await status(bound)).dispatchFenced || !ticket.binding) throw new Error("The backend has not fenced the exact printer.");
        saveTicket({ ...bound, phase: "held" });
        const socketClosed = deps.fence();
        if (socketClosed) {
          let timeout: ReturnType<typeof setTimeout> | undefined;
          try {
            await Promise.race([socketClosed, new Promise<never>((_, reject) => {
              timeout = setTimeout(() => reject(new Error("Connector socket is still draining.")),
                Math.min(20_000, Math.max(0, expiry - now())));
            })]);
          } finally { clearTimeout(timeout); }
        }
        if (expiry <= now()) throw new Error("The maintenance challenge expired while draining.");
        const checkpoint = () => {
          const evidence = deps.checkpoint();
          if (!evidence.fenced || evidence.active !== 0 || !evidence.idle || !evidence.socketClosed) throw new Error("Connector work is still draining.");
        };
        checkpoint();
        const before = await deps.journal();
        await deps.drain(ticket.queue);
        checkpoint();
        const after = await deps.journal();
        if (before.sha256 !== after.sha256 || !(await status(bound)).dispatchFenced || expiry <= now()) throw new Error("The Windows drain evidence changed or expired.");
        saveTicket({ ...bound, phase: "held", journalSha256: after.sha256 });
        windowsDrain = { journalSha256: after.sha256, localWorkIdle: true, socketClosed: true, deviceIdle: true };
      }
      const statement = maintenanceHoldSigningBytes({ challenge, windowsDrain });
      return { statement, signature: signPrinterAgentPayload(identity.privateKeyPem, statement) };
    }),
    finish: (input: unknown) => run(async () => {
      const { printerId } = z.object({ printerId: uuid }).strict().parse(input);
      const ticket = readMaintenanceHoldTicket();
      if (!ticket || ticket.printerId !== printerId || !ticket.journalSha256 || ticket.phase === "prepared") throw new Error("No completed drain exists for this printer.");
      await validate(ticket);
      const receipt = await status(ticket);
      if (!receipt.released || receipt.dispatchFenced) throw new Error("The maintenance handoff has not released the connector.");
      if (ticket.phase === "released" && !deps.localReleasePending()) return { restart: false };
      if (!deps.checkpoint().fenced || !deps.checkpoint().idle || !deps.checkpoint().socketClosed ||
          (await deps.journal()).sha256 !== ticket.journalSha256) throw new Error("Maintenance evidence changed before restart.");
      saveTicket({ ...ticket, phase: "release-pending" });
      return { restart: true, launcherSha256: ticket.launcherSha256 };
    }),
    recoverAtStartup: () => run(async () => {
      const ticket = readMaintenanceHoldTicket();
      if (!ticket || (ticket.phase === "released" && !deps.localReleasePending()) || (ticket.phase === "prepared" && !ticket.binding)) return "normal";
      await validate(ticket);
      const receipt = await status(ticket).catch(error => {
        if (ticket.phase !== "prepared") throw error;
        deps.pause();
        retryingRequest = true;
        return null;
      });
      if (!receipt) return "retry-request";
      if (receipt.dispatchFenced) {
        saveTicket({ ...ticket, phase: "held" });
        deps.fence();
        return "held";
      }
      if ((ticket.phase === "release-pending" || (ticket.phase === "released" && deps.localReleasePending())) && ticket.journalSha256 && receipt.released) return "verify-restart";
      throw new Error("The maintenance hold needs operator reconciliation after restart.");
    }),
    verifyRestart: () => run(async () => {
      const ticket = readMaintenanceHoldTicket();
      if (!ticket || (ticket.phase !== "release-pending" && !(ticket.phase === "released" && deps.localReleasePending())) || !sameSession(ticket)) throw new Error("The restarted connector session is not trusted for release.");
      await validate(ticket);
      const receipt = await status(ticket);
      if (!receipt.released || receipt.dispatchFenced || !deps.checkpoint().fenced || !deps.checkpoint().idle ||
          (await deps.journal()).sha256 !== ticket.journalSha256) throw new Error("The restarted installation did not preserve maintenance evidence.");
      deps.release(() => saveTicket({ ...ticket, phase: "released" }));
    }),
  };
};
