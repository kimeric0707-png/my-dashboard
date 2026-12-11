try {
  process.loadEnvFile();
} catch (e) {}

const express = require("express");
const crypto = require("crypto");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(express.static("public"));

const MASTER_PIN = (process.env.ADMIN_PIN || "1234").trim();
const TOKEN_SECRET = (process.env.TOKEN_SECRET || MASTER_PIN || "my-dashboard-secret-key").trim();

const LOCATION = {
  name: "영종도",
  lat: 37.4922,
  lon: 126.4945,
  tideStation: "DT_0001"
};

// 🔐 암호화 & 인증 유틸
const hashSecret = (plain) => {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(plain, salt, 64).toString("hex");
  return `${salt}:${hash}`;
};

const verifySecret = (plain, stored) => {
  if (!plain || !stored || !stored.includes(":")) return false;
  const [salt, originalHash] = stored.split(":");
  if (!salt || !originalHash) return false;
  const hash = crypto.scryptSync(plain, salt, 64).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(originalHash, "hex"));
};

const isRecoveryAuthorized = (inputCode, userRecoveryHash) => {
  const clean = (inputCode || "").trim();
  if (!clean) return false;
  if (clean === MASTER_PIN) return true;
  return verifySecret(clean, userRecoveryHash);
};

const createToken = (userId, username) => {
  const payload = Buffer.from(
    JSON.stringify({ userId, username, exp: Date.now() + 1000 * 60 * 60 * 24 * 14 })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
};

const verifyToken = (token) => {
  if (!token || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  const expectedSig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  if (sig !== expectedSig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf-8"));
    if (data.exp < Date.now()) return null;
    return data;
  } catch (e) {
    return null;
  }
};

const requireAuth = (req, res, next) => {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  const user = verifyToken(token);
  if (!user) {
    return res.status(401).json({ error: "로그인이 필요하거나 세션이 만료되었습니다." });
  }
  req.user = user;
  next();
};

// 👤 회원 인증 & 찾기/삭제 API
app.post("/api/auth/register", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";
    const recoveryCode = (req.body.recoveryCode || "").trim();

    if (username.length < 2 || password.length < 4) {
      return res.status(400).json({ error: "아이디는 2자 이상, 비밀번호는 4자 이상 입력해 주세요." });
    }
    if (recoveryCode.length < 2) {
      return res.status(400).json({ error: "복구 코드(2자 이상)를 입력해 주세요." });
    }

    const existing = await db.findUserByUsername(username);
    if (existing) {
      return res.status(409).json({ error: "이미 사용 중인 아이디입니다." });
    }

    const userId = await db.createUser(username, hashSecret(password), hashSecret(recoveryCode));
    res.json({ token: createToken(userId, username), username });
  } catch (e) {
    res.status(500).json({ error: "회원가입 처리 중 오류가 발생했습니다." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";
    const user = await db.findUserByUsername(username);
    if (!user || !verifySecret(password, user.password_hash)) {
      return res.status(401).json({ error: "아이디 또는 비밀번호가 일치하지 않습니다." });
    }
    res.json({ token: createToken(Number(user.id), user.username), username: user.username });
  } catch (e) {
    res.status(500).json({ error: "로그인 처리 중 오류가 발생했습니다." });
  }
});

app.post("/api/auth/find-id", async (req, res) => {
  try {
    const recoveryCode = (req.body.recoveryCode || "").trim();
    if (!recoveryCode) return res.status(400).json({ error: "복구 코드를 입력해 주세요." });

    const allUsers = await db.getAllUsers();
    const matchedUsernames =
      recoveryCode === MASTER_PIN
        ? allUsers.map((u) => u.username)
        : allUsers.filter((u) => verifySecret(recoveryCode, u.recovery_hash)).map((u) => u.username);

    if (matchedUsernames.length === 0) {
      return res.status(404).json({ error: "일치하는 계정을 찾을 수 없습니다." });
    }
    res.json({ usernames: matchedUsernames });
  } catch (e) {
    res.status(500).json({ error: "아이디 조회 중 오류가 발생했습니다." });
  }
});

app.post("/api/auth/reset-password", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const recoveryCode = (req.body.recoveryCode || "").trim();
    const newPassword = req.body.newPassword || "";

    if (!username || !recoveryCode || newPassword.length < 4) {
      return res.status(400).json({ error: "아이디, 복구 코드, 새 비밀번호(4자 이상)를 입력해 주세요." });
    }

    const user = await db.findUserByUsername(username);
    if (!user || !isRecoveryAuthorized(recoveryCode, user.recovery_hash)) {
      return res.status(401).json({ error: "아이디 또는 복구 코드가 일치하지 않습니다." });
    }

    await db.updatePassword(Number(user.id), hashSecret(newPassword));
    res.json({ ok: true, message: "비밀번호가 변경되었습니다! 새 비밀번호로 로그인하세요." });
  } catch (e) {
    res.status(500).json({ error: "비밀번호 재설정 중 오류가 발생했습니다." });
  }
});

app.post("/api/auth/delete-account-public", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const secret = (req.body.secret || "").trim();

    const user = await db.findUserByUsername(username);
    if (!user) return res.status(404).json({ error: "존재하지 않는 아이디입니다." });

    if (!verifySecret(secret, user.password_hash) && !isRecoveryAuthorized(secret, user.recovery_hash)) {
      return res.status(401).json({ error: "비밀번호 또는 복구 코드가 일치하지 않습니다." });
    }

    await db.deleteUserAndData(Number(user.id));
    res.json({ ok: true, message: `'${username}' 계정과 모든 데이터가 영구 삭제되었습니다.` });
  } catch (e) {
    res.status(500).json({ error: "계정 삭제 중 오류가 발생했습니다." });
  }
});

app.patch("/api/account/recovery-code", requireAuth, async (req, res) => {
  const newCode = (req.body.recoveryCode || "").trim();
  if (newCode.length < 2) return res.status(400).json({ error: "복구 코드는 2자 이상 입력해 주세요." });
  await db.updateRecoveryHash(req.user.userId, hashSecret(newCode));
  res.json({ ok: true, message: "복구 코드가 저장되었습니다!" });
});

app.delete("/api/account/todos", requireAuth, async (req, res) => {
  await db.deleteAllTodosByUser(req.user.userId);
  res.json({ ok: true });
});

app.delete("/api/account", requireAuth, async (req, res) => {
  await db.deleteUserAndData(req.user.userId);
  res.json({ ok: true });
});

// 🌊 인천·영종도 물때표 계산 (날짜·요일 표시 + 오늘/내일 2일치 생성!)
const WEEKDAYS = ["일", "월", "화", "수", "목", "금", "토"];

const getWestSeaMulName = (lunarAge) => {
  const halfCycle = lunarAge >= 14.765 ? lunarAge - 14.765 : lunarAge;
  const idx = Math.floor((halfCycle / 14.765) * 15) % 15;
  const names = [
    "7물 (사리)", "8물", "9물", "10물", "11물",
    "12물", "13물", "조금", "무시", "1물",
    "2물", "3물", "4물", "5물", "6물"
  ];
  return names[idx] || "보통 물때";
};

const formatHHMM = (dateObj) => {
  const kst = new Date(dateObj.getTime() + 9 * 60 * 60 * 1000);
  const hh = String(kst.getUTCHours()).padStart(2, "0");
  const mm = String(kst.getUTCMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
};

// 특정 일자(dayOffset: 0 = 오늘, 1 = 내일)의 영종도 물때 계산
const calculateDayTide = (dayOffset = 0) => {
  const now = new Date();
  const targetKst = new Date(now.getTime() + 9 * 3600 * 1000 + dayOffset * 86400000);
  const y = targetKst.getUTCFullYear();
  const m = targetKst.getUTCMonth();
  const d = targetKst.getUTCDate();
  const weekday = WEEKDAYS[targetKst.getUTCDay()];

  const startOfDayUtc = Date.UTC(y, m, d, 0, 0, 0) - 9 * 3600 * 1000;
  const endOfDayUtc = startOfDayUtc + 24 * 3600 * 1000;
  const noonUtc = startOfDayUtc + 12 * 3600 * 1000;

  const KNOWN_NEW_MOON = Date.UTC(2000, 0, 6, 18, 14, 0);
  const SYNODIC_DAYS = 29.530588853;
  const daysSince = (noonUtc - KNOWN_NEW_MOON) / 86400000;
  const lunarAge = ((daysSince % SYNODIC_DAYS) + SYNODIC_DAYS) % SYNODIC_DAYS;
  const mulName = getWestSeaMulName(lunarAge);

  const M2_MS = 12.4206012 * 3600 * 1000;
  const INCHEON_HIGH_OFFSET_MS = 16.95 * 3600 * 1000;

  const springFactor = Math.cos((2 * Math.PI * lunarAge) / (SYNODIC_DAYS / 2));
  const amplitude = Math.round(335 + 115 * springFactor);
  const meanLevel = 465;

  const baseHighIndex = Math.floor((startOfDayUtc - KNOWN_NEW_MOON - INCHEON_HIGH_OFFSET_MS) / M2_MS) - 1;
  const events = [];

  for (let i = baseHighIndex; i <= baseHighIndex + 5; i++) {
    const highTime = KNOWN_NEW_MOON + INCHEON_HIGH_OFFSET_MS + i * M2_MS;
    const lowTime = highTime + M2_MS / 2;

    if (highTime >= startOfDayUtc && highTime < endOfDayUtc) {
      events.push({
        type: "만조",
        time: formatHHMM(new Date(highTime)),
        timestamp: highTime,
        level: meanLevel + amplitude
      });
    }
    if (lowTime >= startOfDayUtc && lowTime < endOfDayUtc) {
      events.push({
        type: "간조",
        time: formatHHMM(new Date(lowTime)),
        timestamp: lowTime,
        level: Math.max(25, meanLevel - amplitude)
      });
    }
  }

  events.sort((a, b) => a.timestamp - b.timestamp);

  return {
    dayLabel: dayOffset === 0 ? "오늘" : "내일",
    date: `${y}-${String(m + 1).padStart(2, "0")}-${String(d).padStart(2, "0")}`,
    displayDate: `${m + 1}월 ${d}일 (${weekday})`,
    mul: mulName,
    rawEvents: events,
    events: events.map(({ type, time, level }) => ({ type, time, level }))
  };
};

const fetchSingleKhoaDay = async (khoaKey, dayObj) => {
  if (!khoaKey) return dayObj;
  try {
    const ymd = dayObj.date.replace(/-/g, "");
    const url = `http://www.khoa.go.kr/api/oceangrid/tideObsPreTab/search.do?ServiceKey=${encodeURIComponent(
      khoaKey
    )}&ObsCode=${LOCATION.tideStation}&Date=${ymd}&ResultType=json`;
    const res = await fetch(url, { signal: AbortSignal.timeout(4000) });
    const data = await res.json();
    const rows = data?.result?.data;
    if (Array.isArray(rows) && rows.length > 0) {
      return {
        ...dayObj,
        events: rows.map((r) => ({
          type: r.hl_code === "고조" ? "만조" : "간조",
          time: String(r.tph_time || "").slice(11, 16),
          level: Number(r.tph_level)
        }))
      };
    }
  } catch (e) {}
  return dayObj;
};

const fetchYeongjongTide = async () => {
  const khoaKey = (process.env.KHOA_API_KEY || "").trim();
  const todayCalc = calculateDayTide(0);
  const tomorrowCalc = calculateDayTide(1);

  // 현재 시각 기준 다음 만조/간조 안내 (오늘 남은 물때가 없으면 내일 첫 물때로 안내!)
  const nowMs = Date.now();
  const upcoming = [...todayCalc.rawEvents, ...tomorrowCalc.rawEvents].find((ev) => ev.timestamp > nowMs);
  let currentFlow = "🌊 조석 전환 중";
  if (upcoming) {
    const isTomorrow = upcoming.timestamp >= tomorrowCalc.rawEvents[0]?.timestamp && !todayCalc.rawEvents.some((e) => e.timestamp === upcoming.timestamp);
    const prefix = isTomorrow ? "내일 " : "";
    currentFlow =
      upcoming.type === "만조"
        ? `🔼 밀물 진행 중 (${prefix}${upcoming.time} 만조)`
        : `🔽 썰물 진행 중 (${prefix}${upcoming.time} 간조 · 갯벌 열림)`;
  }

  const [today, tomorrow] = await Promise.all([
    fetchSingleKhoaDay(khoaKey, todayCalc),
    fetchSingleKhoaDay(khoaKey, tomorrowCalc)
  ]);

  // 클라이언트로 보낼 때 불필요한 내부 rawEvents 제거
  const cleanDay = ({ rawEvents, ...rest }) => rest;

  return {
    station: khoaKey ? "영종도·인천(국립해양조사원)" : "영종도(인천항 기준)",
    currentFlow,
    days: [cleanDay(today), cleanDay(tomorrow)]
  };
};

// 🌤️ 날씨 & 환율 & 2일치 물때 통합 API
const getWeatherText = (code) => {
  if (code === 0) return "☀️ 맑음";
  if (code <= 3) return "⛅ 구름조금";
  if (code <= 48) return "🌫️ 안개";
  if (code <= 67 || (code >= 80 && code <= 82)) return "🌧️ 비";
  if (code <= 77 || code >= 85) return "❄️ 눈";
  return "🌤️ 보통";
};

const fetchUsdRate = async () => {
  try {
    const res = await fetch("https://open.er-api.com/v6/latest/USD", {
      signal: AbortSignal.timeout(5000)
    });
    const data = await res.json();
    return data?.rates?.KRW ? Math.round(data.rates.KRW) : "-";
  } catch (e) {
    return "-";
  }
};

const fetchLocalWeather = async () => {
  try {
    const res = await fetch(
      `https://api.open-meteo.com/v1/forecast?latitude=${LOCATION.lat}&longitude=${LOCATION.lon}&current=temperature_2m,weather_code`,
      {
        headers: { "User-Agent": "MyDashboardApp/2.3" },
        signal: AbortSignal.timeout(4000)
      }
    );
    const data = await res.json();
    if (data?.current && typeof data.current.temperature_2m === "number") {
      return {
        temp: data.current.temperature_2m,
        weather: getWeatherText(data.current.weather_code)
      };
    }
  } catch (e) {}

  try {
    const res = await fetch(
      `https://api.met.no/weatherapi/locationforecast/2.0/compact?lat=${LOCATION.lat}&lon=${LOCATION.lon}`,
      {
        headers: { "User-Agent": "MyDashboardApp/2.3 (github.com/kimeric0707-png)" },
        signal: AbortSignal.timeout(5000)
      }
    );
    const data = await res.json();
    const current = data?.properties?.timeseries?.[0]?.data;
    if (current) {
      const temp = current.instant.details.air_temperature;
      const symbol = current.next_1_hours?.summary?.symbol_code || "";
      let weather = "🌤️ 보통";
      if (symbol.includes("clearsky") || symbol.includes("fair")) weather = "☀️ 맑음";
      else if (symbol.includes("cloud")) weather = "⛅ 구름";
      else if (symbol.includes("fog")) weather = "🌫️ 안개";
      else if (symbol.includes("rain") || symbol.includes("sleet")) weather = "🌧️ 비";
      else if (symbol.includes("snow")) weather = "❄️ 눈";
      return { temp, weather };
    }
  } catch (e) {}

  return { temp: "-", weather: "날씨 점검중" };
};

app.get("/api/info", async (req, res) => {
  const [usdToKrw, weatherInfo, tide] = await Promise.all([
    fetchUsdRate(),
    fetchLocalWeather(),
    fetchYeongjongTide()
  ]);
  res.json({
    location: LOCATION.name,
    usdToKrw,
    temp: weatherInfo.temp,
    weather: weatherInfo.weather,
    tide
  });
});

// 📝 할 일 CRUD API
app.get("/api/todos", requireAuth, async (req, res) => {
  try {
    res.json(await db.getTodosByUser(req.user.userId));
  } catch (e) {
    res.status(500).json([]);
  }
});

app.post("/api/todos", requireAuth, async (req, res) => {
  await db.addTodo(req.user.userId, req.body.title, req.body.category, req.body.dueDate);
  res.json({ ok: true });
});

app.patch("/api/todos/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  if (req.body && typeof req.body.title === "string") {
    await db.updateTodo(req.user.userId, id, req.body.title, req.body.dueDate);
  } else {
    await db.toggleTodo(req.user.userId, id);
  }
  res.json({ ok: true });
});

app.delete("/api/todos/:id", requireAuth, async (req, res) => {
  await db.deleteTodo(req.user.userId, Number(req.params.id));
  res.json({ ok: true });
});

// 🤖 Gemini AI 호출
const getCleanApiKey = () => {
  return (process.env.GEMINI_API_KEY || "")
    .trim()
    .replace(/^GEMINI_API_KEY\s*=\s*/i, "")
    .replace(/^["']|["']$/g, "")
    .trim();
};

const callGemini = async (contents, systemText = "") => {
  const apiKey = getCleanApiKey();
  if (!apiKey) throw new Error("서버에 GEMINI_API_KEY가 설정되지 않았습니다!");

  const models = ["gemini-3.5-flash-lite", "gemini-3.5-flash"];
  let lastError = "AI 응답 오류";

  for (const model of models) {
    const payload = { contents };
    if (systemText) {
      payload.systemInstruction = { parts: [{ text: systemText }] };
    }

    const aiRes = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(15000)
      }
    );

    const aiData = await aiRes.json();
    if (!aiRes.ok) {
      lastError = `[${model}] ` + (aiData?.error?.message || `HTTP ${aiRes.status}`);
      continue;
    }

    const parts = aiData?.candidates?.[0]?.content?.parts || [];
    const reply = parts
      .filter((p) => !p.thought && p.text)
      .map((p) => p.text)
      .join("\n")
      .trim();

    if (reply) return reply;
  }
  throw new Error(lastError);
};

const formatTideDaysForPrompt = (tide) => {
  return (tide.days || [])
    .map(
      (d) =>
        `[${d.dayLabel} ${d.displayDate} · ${d.mul}] ` +
        d.events.map((e) => `${e.type} ${e.time}(${e.level}cm)`).join(", ")
    )
    .join(" / ");
};

app.post("/api/ai-briefing", requireAuth, async (req, res) => {
  try {
    const [todos, tide] = await Promise.all([
      db.getTodosByUser(req.user.userId),
      fetchYeongjongTide()
    ]);
    const weather = req.body?.weather || "맑음";
    const temp = req.body?.temp ?? "-";

    const remaining = todos
      .filter((t) => !t.done)
      .map((t) => {
        const due = t.due_date ? ` (마감: ${t.due_date})` : "";
        return `[${t.category || "일반"}] ${t.title}${due}`;
      });

    const todoListText = remaining.length > 0 ? remaining.join(", ") : "남은 할 일 없음 (모두 완료!)";

    const prompt = `사용자 이름: ${req.user.username}
현재 인천 ${LOCATION.name} 날씨: ${weather} (${temp}°C)
${LOCATION.name} 오늘·내일 물때표: ${formatTideDaysForPrompt(tide)}
남은 할 일 목록: ${todoListText}

사용자 이름을 다정하게 부르며 ${LOCATION.name} 날씨와 오늘·내일 물때(갯벌/바다 산책 참고용 한마디)를 가볍게 언급하고, 남은 할 일 중 무엇부터 어떤 순서로 하면 좋을지 3~4문장으로 기분 좋게 브리핑해 주세요.`;

    const briefing = await callGemini([{ role: "user", parts: [{ text: prompt }] }]);
    res.json({ briefing });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post("/api/ai-chat", requireAuth, async (req, res) => {
  try {
    const history = Array.isArray(req.body?.messages) ? req.body.messages : [];
    const weather = req.body?.weather || "맑음";
    const temp = req.body?.temp ?? "-";

    if (history.length === 0) {
      return res.status(400).json({ error: "메시지를 입력해 주세요." });
    }

    const kstToday = new Date(Date.now() + 9 * 60 * 60 * 1000).toISOString().slice(0, 10);
    const [todos, tide] = await Promise.all([
      db.getTodosByUser(req.user.userId),
      fetchYeongjongTide()
    ]);

    const todoSummary =
      todos
        .map(
          (t) =>
            `(ID:${t.id}) ${t.done ? "[완료]" : "[진행중]"} [${t.category || "📌 일반"}] ${t.title}${
              t.due_date ? ` (마감:${t.due_date})` : ""
            }`
        )
        .join("\n") || "등록된 할 일 없음";

    const systemPrompt = `당신은 '${req.user.username}'님의 다정하고 유능한 개인 AI 비서(에이전트)입니다.
현재 인천 ${LOCATION.name} 날씨: ${weather} (${temp}°C)
현재 조석 흐름: ${tide.currentFlow}
영종도 오늘·내일 물때표: ${formatTideDaysForPrompt(tide)}
오늘 날짜(한국 기준): ${kstToday}

[현재 사용자의 할 일 목록]
${todoSummary}

[역할 및 명령 실행 규칙]
1. 일상 대화, 영종도 오늘·내일 물때(갯벌/해루질/만조/간조) 질문, 일정 상담에는 친근하고 간결하게(2~4문장) 한국어로 답변하세요.
2. 사용자가 할 일 **추가 / 완료(또는 취소) / 삭제**를 요청하면, 친절한 답변 뒤 **반드시 응답 맨 마지막 줄에** <ACTION_JSON> 태그를 붙여 출력하세요.
   - 허용 카테고리: "📌 일반", "🍲 맛집", "💻 공부", "🏃 운동" 중 자동 선택
   - 날짜 언급이 있으면 오늘(${kstToday}) 기준으로 계산해 "YYYY-MM-DD" 형식으로 넣고, 없으면 ""로 넣으세요.
   - 추가 예시: <ACTION_JSON>[{"type":"add","title":"을왕리 갯벌 산책","category":"🏃 운동","dueDate":"${kstToday}"}]</ACTION_JSON>
   - 완료 토글 예시: <ACTION_JSON>[{"type":"toggle","id":3}]</ACTION_JSON>
   - 삭제 예시: <ACTION_JSON>[{"type":"delete","id":3}]</ACTION_JSON>
3. 할 일 변경 요청이 없는 일반 대화일 때는 <ACTION_JSON> 태그를 절대 출력하지 마세요.`;

    const contents = history.slice(-10).map((m) => ({
      role: m.role === "assistant" ? "model" : "user",
      parts: [{ text: String(m.text || "") }]
    }));

    const rawReply = await callGemini(contents, systemPrompt);

    let cleanReply = rawReply;
    let didMutate = false;
    const actionMatch = rawReply.match(/<ACTION_JSON>([\s\S]*?)<\/ACTION_JSON>/);

    if (actionMatch) {
      cleanReply = rawReply.replace(/<ACTION_JSON>[\s\S]*?<\/ACTION_JSON>/g, "").trim();
      try {
        const actions = JSON.parse(actionMatch[1].trim());
        const allowedCats = ["📌 일반", "🍲 맛집", "💻 공부", "🏃 운동"];

        if (Array.isArray(actions)) {
          for (const act of actions) {
            if (act.type === "add" && act.title) {
              const cat = allowedCats.includes(act.category) ? act.category : "📌 일반";
              const due = /^\d{4}-\d{2}-\d{2}$/.test(act.dueDate || "") ? act.dueDate : "";
              await db.addTodo(req.user.userId, String(act.title).trim(), cat, due);
              didMutate = true;
            } else if (act.type === "toggle" && act.id) {
              await db.toggleTodo(req.user.userId, Number(act.id));
              didMutate = true;
            } else if (act.type === "delete" && act.id) {
              await db.deleteTodo(req.user.userId, Number(act.id));
              didMutate = true;
            }
          }
        }
      } catch (parseErr) {
        console.error("AI 액션 파싱 오류:", parseErr.message);
      }
    }

    res.json({
      reply: cleanReply || "✅ 요청하신 일정을 반영했습니다!",
      didMutate
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🌊 영종도 2일치 물때표 + AI 에이전트 서버 오픈! http://localhost:${PORT}`);
});