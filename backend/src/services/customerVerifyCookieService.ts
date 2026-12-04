import { Request, Response } from "express";
import { openCookieToken, sealCookieToken } from "./auth/cookieTokenProtectionService";
import { randomOpaqueToken } from "../utils/security";
import { readCookie } from "../utils/cookies";

export const CUSTOMER_VERIFY_SESSION_COOKIE_NAME =
  String(process.env.CUSTOMER_VERIFY_SESSION_COOKIE_NAME || "").trim() || "mscqr_verify_session";
export const CUSTOMER_VERIFY_CSRF_COOKIE_NAME =
  String(process.env.CUSTOMER_VERIFY_CSRF_COOKIE_NAME || "").trim() || "mscqr_verify_csrf";

const parseBoolEnv = (value: unknown, fallback: boolean) => {
  const normalized = String(value || "").trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  return fallback;
};

const parseIntEnv = (key: string, fallbackHours: number) => {
  const parsed = Number(String(process.env[key] || "").trim());
  if (!Number.isFinite(parsed) || parsed <= 0) return fallbackHours;
  return Math.floor(parsed);
};

const customerVerifyTokenTtlHours = () => parseIntEnv("CUSTOMER_VERIFY_TOKEN_TTL_HOURS", 24 * 30);

const customerVerifyCookieOptions = (maxAgeMs: number) => ({
  httpOnly: true,
  sameSite: "lax" as const,
  secure: parseBoolEnv(process.env.COOKIE_SECURE, process.env.NODE_ENV === "production"),
  path: "/api",
  maxAge: maxAgeMs,
});

const customerVerifyCsrfCookieOptions = (maxAgeMs: number) => ({
  httpOnly: false,
  sameSite: "lax" as const,
  secure: parseBoolEnv(process.env.COOKIE_SECURE, process.env.NODE_ENV === "production"),
  path: "/",
  maxAge: maxAgeMs,
});

export const isCustomerVerifyCookieAuthEnabled = () =>
  parseBoolEnv(process.env.VERIFY_CUSTOMER_COOKIE_AUTH_ENABLED, true);

export const isCustomerVerifyBearerCompatEnabled = () =>
  parseBoolEnv(process.env.VERIFY_CUSTOMER_BEARER_COMPAT_ENABLED, false);

export const readCustomerVerifySessionCookie = (req: Request) => {
  if (!isCustomerVerifyCookieAuthEnabled()) return null;
  const raw = String(readCookie(req, CUSTOMER_VERIFY_SESSION_COOKIE_NAME) || "").trim();
  return raw ? openCookieToken(raw, "customer-verify.session") : null;
};

export const readCustomerVerifyCsrfCookie = (req: Request) => {
  const raw = String(readCookie(req, CUSTOMER_VERIFY_CSRF_COOKIE_NAME) || "").trim();
  return raw || null;
};

export const setCustomerVerifyCsrfCookie = (res: Response, maxAgeMs: number) => {
  res.cookie(CUSTOMER_VERIFY_CSRF_COOKIE_NAME, randomOpaqueToken(24), customerVerifyCsrfCookieOptions(maxAgeMs));
};

export const setCustomerVerifySessionCookie = (res: Response, token: string) => {
  if (!isCustomerVerifyCookieAuthEnabled()) return;
  const normalizedToken = String(token || "").trim();
  if (!normalizedToken) return;
  const maxAgeMs = customerVerifyTokenTtlHours() * 60 * 60 * 1000;
  res.cookie(
    CUSTOMER_VERIFY_SESSION_COOKIE_NAME,
    sealCookieToken(normalizedToken, "customer-verify.session"),
    customerVerifyCookieOptions(maxAgeMs)
  );
  setCustomerVerifyCsrfCookie(res, maxAgeMs);
};

export const clearCustomerVerifySessionCookie = (res: Response) => {
  if (!isCustomerVerifyCookieAuthEnabled()) return;
  res.clearCookie(CUSTOMER_VERIFY_SESSION_COOKIE_NAME, customerVerifyCookieOptions(0));
  res.clearCookie(CUSTOMER_VERIFY_CSRF_COOKIE_NAME, customerVerifyCsrfCookieOptions(0));
};
