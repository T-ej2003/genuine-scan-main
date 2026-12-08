import fs from "fs";
import os from "os";
import path from "path";

export const maintenanceMarkerPath = () => path.join(path.resolve(path.dirname(process.env.PRINT_AGENT_STATE_FILE || path.join(os.homedir(), ".mscqr", "local-print-agent-state.json"))), "maintenance-fence.json");
export const maintenanceHoldPendingPath = () => `${maintenanceMarkerPath()}.hold-release-pending`;
let fenced = false;
let active = 0;
let stopping = false;

// Ordinary process shutdown closes acquisition without changing any durable fence.
export const ordinaryConnectorStopping = () => stopping;
export const closeOrdinaryConnectorAdmission = () => { stopping = true; };
export const connectorWorkIdle = () => active === 0;
export const assertOrdinarySubmissionOpen = () => {
  if (stopping) throw Object.assign(new Error("Connector stopped acquiring work before submission."), { errorCode: "connector_stopping" });
};

export const maintenanceFenced = () => {
  if (fenced) return true;
  try {
    fs.lstatSync(maintenanceMarkerPath());
    fenced = true;
  } catch (error: any) {
    if (error?.code !== "ENOENT") fenced = true;
    else {
      try { fs.lstatSync(maintenanceHoldPendingPath()); fenced = true; }
      catch (pendingError: any) { if (pendingError?.code !== "ENOENT") fenced = true; }
    }
  }
  return fenced;
};

export const maintenanceCheckpoint = () => ({ fenced: maintenanceFenced(), active, idle: active === 0 });
export const blockMaintenanceWork = () => { fenced = true; };

export const enterMaintenanceFence = () => {
  blockMaintenanceWork();
  const file = maintenanceMarkerPath();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, "wx", 0o600);
    fs.writeSync(fd, JSON.stringify({ version: 1, state: "FENCED", createdAt: new Date().toISOString() }));
    fs.fsyncSync(fd);
  } catch (error: any) {
    if (error?.code !== "EEXIST") throw error;
    if (!fs.lstatSync(file).isFile()) throw new Error("Existing maintenance fence is not a regular file.");
    const marker = JSON.parse(fs.readFileSync(file, "utf8"));
    if (marker?.version !== 1 || marker?.state !== "FENCED") throw new Error("Existing maintenance fence is invalid.");
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  if (process.platform !== "win32") {
    const directory = fs.openSync(path.dirname(file), "r");
    try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
  }
  return maintenanceCheckpoint();
};

// Only the authenticated hold manager calls this after restart and validation.
export const completeMaintenanceFenceRelease = (commit: () => void) => {
  if (active !== 0) throw new Error("Connector work has not drained.");
  const file = maintenanceMarkerPath();
  const pending = maintenanceHoldPendingPath();
  if (fs.existsSync(file)) {
    if (fs.existsSync(pending)) throw new Error("Conflicting maintenance markers.");
    fs.renameSync(file, pending);
  }
  if (!fs.lstatSync(pending).isFile() || JSON.parse(fs.readFileSync(pending, "utf8")).state !== "FENCED") {
    throw new Error("The pending maintenance marker is invalid.");
  }
  commit();
  fs.unlinkSync(pending);
  fenced = false;
};

export const trackConnectorWork = async <T>(work: () => Promise<T>): Promise<T> => {
  active += 1;
  try { return await work(); } finally { active -= 1; }
};

export const runUnfencedWork = async <T>(work: () => Promise<T>): Promise<T> => {
  if (maintenanceFenced()) throw Object.assign(new Error("Connector maintenance fence prevents new print work."), { errorCode: "maintenance_fenced" });
  if (ordinaryConnectorStopping()) throw Object.assign(new Error("Connector is shutting down."), { errorCode: "connector_stopping" });
  return trackConnectorWork(work);
};
