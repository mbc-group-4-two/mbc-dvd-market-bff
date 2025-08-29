import express from "express";
import cors from "cors";
import axios from "axios";
import cookieParser from "cookie-parser";
import multer from "multer";
import FormData from "form-data";
import AsyncLock from "async-lock";
import * as url from "node:url";

const app = express();
const BACKEND  = process.env.BACKEND_URL || "http://192.168.0.173:81";
const FRONTEND = process.env.FRONT_URL   || "http://192.168.0.173:3000";

const lock = new AsyncLock();

const PROTECTED_PATH_RE =
    /^\/api\/(member|cart|orders)(\/|$)|^\/api\/auth\/logout$/i;

const ALLOWED_ORIGINS = [
    FRONTEND,
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://192.168.0.173:3000"
];

const corsOption = {
    origin(origin, cb) {
        if (!origin) return cb(null, true);
        if (ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
        console.warn("[CORS] Blocked origin:", origin);
        return cb(null, false);
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
};
app.use(cors(corsOption));
app.options(/.*/, cors(corsOption));

app.use(express.json());
app.use(cookieParser());

app.use((req, _res, next) => {
    if (req.method === "OPTIONS") {
        console.log("[CORS preflight]", req.headers.origin, req.path);
    }
    next();
});

const upstream = axios.create({
    baseURL: BACKEND,
    timeout: 10000,
    withCredentials: true,
});

const COOKIE_BASE = {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    secure: process.env.NODE_ENV === "production",
};

const refreshLocks = new Map();
function withRefreshLock(key, task) {
      const prev = refreshLocks.get(key) || Promise.resolve();
          const next = prev.catch(() => {}).then(() => task());
      refreshLocks.set(key, next);
      return next.finally(() => {
            if (refreshLocks.get(key) === next) refreshLocks.delete(key);
          });
    }

function mask(t) {
    if (!t || typeof t !== "string") return String(t);
    if (t.length <= 12) return "***";
    return t.slice(0, 6) + "..." + t.slice(-6);
}

function setAuthCookies(res, tokens) {
    const opts = { ...COOKIE_BASE };
    res.cookie("AT", tokens.accessToken, { ...opts, maxAge: 1000 * 60 * 30 }); // 30분
    res.cookie("RT", tokens.refreshToken, { ...opts, maxAge: 1000 * 60 * 60 * 24 * 7 }); // 7일
    // 실제 만료를 결정하는 건 아니라네요 쿠키 보관 기간일 뿐
}

function clearAuthCookies(res, reason = "") {
    console.warn("[AUTH] clearAuthCookies:", reason);
    const opts = { ...COOKIE_BASE };
    res.clearCookie("AT", opts);
    res.clearCookie("RT", opts);
}

async function callUp(req, method, url, extra = {}, overrideAT) {
    const at = overrideAT ?? req.cookies?.AT;
    const headers = { ...(extra.headers || {}) };

    if (at) headers.Authorization = `Bearer ${at}`;

    if (req.headers["user-agent"]) headers["User-Agent"] = req.headers["user-agent"];
    if (req.headers["x-forwarded-for"] || req.socket?.remoteAddress) {
        headers["X-Forwarded-For"] = req.headers["x-forwarded-for"] ?? req.socket.remoteAddress;
    }

    console.log("[UP CALL]", method, url, "Auth:", headers.Authorization ? mask(headers.Authorization) : "-");

    return upstream.request({
        method,
        url,
        headers,
        params: extra.params ?? req.query,
        data: extra.data ?? req.body,
    });
}

async function proxyWithAutoRefresh(req, res, method, url, extra = {}) {
    try {
        const r = await callUp(req, method, url, extra);
        return res.status(r.status).json(r.data);
    } catch (e) {
        const st = e?.response?.status ?? 500;
        const pathTried = req.originalUrl || url;
        const isProtected = PROTECTED_PATH_RE.test(pathTried);
        console.warn("[UPSTREAM ERR]", method, pathTried, "status:", st);

        if (st !== 401 || !isProtected) {
            return res.status(st).json(e?.response?.data ?? { isSuccess:false });
        }

        const rt = req.cookies?.RT;
        if (!rt) {
            clearAuthCookies(res, "no-rt-cookie");
            return res.status(401).json({ isSuccess:false, resMessage:"Unauthorized: No RT cookie" });
        }

        try {
            const tokens = await withRefreshLock(rt, async () => {
                console.log("[REFRESH] using RT cookie:", mask(rt));
                const rr = await upstream.post("/api/auth/refresh", { refreshToken: rt });

                       console.log("[REFRESH] upstream status:", rr?.status);
                       console.log("[REFRESH] upstream body:", JSON.stringify(rr?.data));

                const raw = rr?.data ?? {};
                const payload = raw.result ?? raw;
                const at2 = payload?.accessToken ?? payload?.access_token;
                const rt2 = payload?.refreshToken ?? payload?.refresh_token;
                if (!at2 || !rt2) throw new Error("refresh-no-tokens");
                return { at: at2, rt: rt2 };
            });

            setAuthCookies(res, { accessToken: tokens.at, refreshToken: tokens.rt });
            console.log("[RETRY] with new AT:", mask(tokens.at), "→", method, url);
            const r2 = await callUp(req, method, url, extra, tokens.at);
            return res.status(r2.status).json(r2.data);

        } catch (e2) {
                 const st2 = e2?.response?.status ?? 0;
                 const body2 = e2?.response?.data;
                 console.warn("[REFRESH FAIL]", st2, body2 || String(e2));
                 // 인증 거절일 때만 쿠키 제거
                     if (st2 === 401 || st2 === 403) {
                       clearAuthCookies(res, "refresh-unauth");
                     } else {
                       console.warn("[REFRESH] keep cookies (non-auth failure)");
                     }
            return res.status(401).json({ isSuccess:false, resMessage:"Unauthorized" });
        }
    }
}

function handleApiError(res, e) {
    const st = e?.response?.status ?? 500;
    res.status(st).json(e?.response?.data ?? {isSuccess: false, resMessage: String(e)});
}

// ===== Security

app.get("/ping", (_req, res) => res.json({ message: "bff test" }));

app.post("/api/auth/login", async (req, res) => {
    try {
        const r = await upstream.post("/api/auth/v1/login", req.body);
        const at = r?.data?.result?.accessToken;
        const rt = r?.data?.result?.refreshToken;
        if (!at || !rt) {
            return res.status(502).json({ isSuccess: false, resMessage: "토큰 없음" });
        }

        setAuthCookies(res, { accessToken: at, refreshToken: rt });

   let meData = null;
          try {
                 const meRes = await callUp(req, "GET", "/api/member/me", {}, at);
                 meData = meRes?.data?.result ?? meRes?.data ?? null;
               } catch (e) {
                 console.warn("[LOGIN] /me failed (ignored):", e?.response?.status);
               }

        return res.json({
            isSuccess: true,
            resCode: 200,
            resMessage: "OK",
            result: { user: meData }
        });
    } catch (e) {
        handleApiError(res, e);
    }
});

app.post("/api/auth/logout", async (_req, res) => {
    try { await upstream.post("/api/auth/v1/logout"); } catch (_) {}
    clearAuthCookies(res, "logout");
    return res.json({ isSuccess: true });
});

app.post("/api/auth/refresh", async (req, res) => {
    const rt = req.cookies?.RT;
    if (!rt) {
        return res.status(401).json({ isSuccess: false, resMessage: "No RT cookie" });
    }
    try {
        const tokens = await withRefreshLock(rt, async () => {
            const r = await upstream.post("/api/auth/refresh", { refreshToken: rt });
            const payload = r?.data?.result ?? r?.data;
            const at = payload?.accessToken;
            const newRT = payload?.refreshToken;
            if (!at || !newRT) throw new Error("갱신 실패");
            return { at, newRT };
        });
        setAuthCookies(res, { accessToken: tokens.at, refreshToken: tokens.newRT });
        return res.json({ isSuccess: true, resCode: 200 });
    } catch (e) {

            const st = e?.response?.status ?? 0;
            if (st === 401 || st === 403) clearAuthCookies(res, "refresh-endpoint-unauth");
            // 기타 에러는 쿠키 유지하게끔
               handleApiError(res, e);
    }
});

// ===== Member / Items / Cart / Orders

app.get("/api/member/me",    (req, res) => proxyWithAutoRefresh(req, res, "GET",    "/api/member/me"));
app.put("/api/member/me",    (req, res) => proxyWithAutoRefresh(req, res, "PUT",    "/api/member/me"));
app.delete("/api/member/me", (req, res) => proxyWithAutoRefresh(req, res, "DELETE", "/api/member/me", { data: req.body }));

app.get("/api/items",        (req, res) => proxyWithAutoRefresh(req, res, "GET",  "/api/item"));
app.get("/api/items/:id",    (req, res) => proxyWithAutoRefresh(req, res, "GET",  `/api/item/${req.params.id}`));

app.post("/api/cart/items",       (req, res) => proxyWithAutoRefresh(req, res, "POST",   "/api/cart/items"));
app.get("/api/cart/items",        (req, res) => proxyWithAutoRefresh(req, res, "GET",    "/api/cart/items"));
app.put("/api/cart/items/:id",    (req, res) => proxyWithAutoRefresh(req, res, "PUT",    `/api/cart/items/${req.params.id}`));
app.delete("/api/cart/items/:id", (req, res) => proxyWithAutoRefresh(req, res, "DELETE", `/api/cart/items/${req.params.id}`));

app.post("/api/orders",      (req, res) => proxyWithAutoRefresh(req, res, "POST", "/api/orders"));
app.get("/api/orders",       (req, res) => proxyWithAutoRefresh(req, res, "GET",  "/api/orders"));
app.put("/api/orders/:id",   (req, res) => proxyWithAutoRefresh(req, res, "PUT",  `/api/orders/${req.params.id}`));

const upload = multer();

app.post("/api/items", upload.array("images"), async (req, res) => {
    try {
        const fd = new FormData();
        if (req.body?.data) {
            const jsonStr = typeof req.body.data === "string" ? req.body.data : JSON.stringify(req.body.data);
            fd.append("data", jsonStr, { contentType: "application/json" });
        }
        (req.files || []).forEach(f => {
            fd.append("images", f.buffer, { filename: f.originalname, contentType: f.mimetype });
        });

        const at = req.cookies?.AT;
        const headers = { ...fd.getHeaders() };
        if (at) headers.Authorization = `Bearer ${at}`;

        const r = await upstream.post("/api/item", fd, { headers });
        res.status(r.status).json(r.data);
    } catch (e) {
        handleApiError(res, e);
    }
});

app.put("/api/items/:id", upload.array("images"), async (req, res) => {
    try {
        const fd = new FormData();
        if (req.body?.data) {
            const jsonStr = typeof req.body.data === "string" ? req.body.data : JSON.stringify(req.body.data);
            fd.append("data", jsonStr, { contentType: "application/json" });
        }
        (req.files || []).forEach(f => {
            fd.append("images", f.buffer, { filename: f.originalname, contentType: f.mimetype });
        });

        const at = req.cookies?.AT;
        const headers = { ...fd.getHeaders() };
        if (at) headers.Authorization = `Bearer ${at}`;

        const r = await upstream.put(`/api/item/${req.params.id}`, fd, { headers });
        res.status(r.status).json(r.data);
    } catch (e) {
        handleApiError(res, e);
    }
});

app.delete("/api/items/:id", (req, res) =>
    proxyWithAutoRefresh(req, res, "DELETE", `/api/item/${req.params.id}`)
);

app.get(/^\/images\/(.*)$/, async (req, res) => {
    try {
        const target = `/images/${req.params[0]}`;
        const r = await upstream.get(target, { responseType: "stream" });
        Object.entries(r.headers || {}).forEach(([k, v]) => res.setHeader(k, v));
        r.data.pipe(res);
    } catch (e) {
        res.status(e?.response?.status ?? 500).end();
    }
});

app.use((req, res) => res.status(404).json({ isSuccess: false, resCode: 404, resMessage: "bff 404" }));

app.listen(4000, () => {
    console.log("bff 시작");
    console.log(`FRONTEND: ${FRONTEND}`);
    console.log(`BACKEND: ${BACKEND}`);
});