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
  lon: 126.4945
};

// 🔐 암호화(해싱) & 검증 함수 (비밀번호와 복구 코드 모두 암호화하여 안전하게 저장)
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

// 본인 복구 코드 또는 서버 마스터 PIN(ADMIN_PIN) 일치 여부 확인
const isRecoveryAuthorized = (inputCode, userRecoveryHash) => {
  const clean = (inputCode || "").trim();
  if (!clean) return false;
  if (clean === MASTER_PIN) return true;
  return verifySecret(clean, userRecoveryHash);
};

// 🎫 토큰 발급 & 검증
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

// 👤 1. 회원가입 (아이디 + 비밀번호 + 본인확인용 복구 코드)
app.post("/api/auth/register", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";
    const recoveryCode = (req.body.recoveryCode || "").trim();

    if (username.length < 2 || password.length < 4) {
      return res.status(400).json({ error: "아이디는 2자 이상, 비밀번호는 4자 이상 입력해 주세요." });
    }
    if (recoveryCode.length < 2) {
      return res.status(400).json({ error: "아이디/비밀번호 찾기용 복구 코드(2자 이상)를 입력해 주세요." });
    }

    const existing = await db.findUserByUsername(username);
    if (existing) {
      return res.status(409).json({ error: "이미 사용 중인 아이디입니다." });
    }

    const passwordHash = hashSecret(password);
    const recoveryHash = hashSecret(recoveryCode);
    const userId = await db.createUser(username, passwordHash, recoveryHash);
    const token = createToken(userId, username);

    res.json({ token, username });
  } catch (e) {
    console.error("회원가입 오류:", e.message);
    res.status(500).json({ error: "회원가입 처리 중 오류가 발생했습니다." });
  }
});

// 🔑 2. 로그인
app.post("/api/auth/login", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";

    const user = await db.findUserByUsername(username);
    if (!user || !verifySecret(password, user.password_hash)) {
      return res.status(401).json({ error: "아이디 또는 비밀번호가 일치하지 않습니다." });
    }

    const token = createToken(Number(user.id), user.username);
    res.json({ token, username: user.username });
  } catch (e) {
    res.status(500).json({ error: "로그인 처리 중 오류가 발생했습니다." });
  }
});

// 🔍 3. 아이디 찾기 (내가 설정한 복구 코드와 일치하는 아이디 조회)
app.post("/api/auth/find-id", async (req, res) => {
  try {
    const recoveryCode = (req.body.recoveryCode || "").trim();
    if (!recoveryCode) {
      return res.status(400).json({ error: "가입 시 입력한 복구 코드를 입력해 주세요." });
    }

    const allUsers = await db.getAllUsers();
    let matchedUsernames = [];

    if (recoveryCode === MASTER_PIN) {
      matchedUsernames = allUsers.map((u) => u.username);
    } else {
      matchedUsernames = allUsers
        .filter((u) => verifySecret(recoveryCode, u.recovery_hash))
        .map((u) => u.username);
    }

    if (matchedUsernames.length === 0) {
      return res.status(404).json({ error: "일치하는 계정을 찾을 수 없습니다. 복구 코드를 확인해 주세요." });
    }

    res.json({ usernames: matchedUsernames });
  } catch (e) {
    res.status(500).json({ error: "아이디 조회 중 오류가 발생했습니다." });
  }
});

// 🔄 4. 비밀번호 재설정 (아이디 + 복구 코드로 새 비밀번호 설정)
app.post("/api/auth/reset-password", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const recoveryCode = (req.body.recoveryCode || "").trim();
    const newPassword = req.body.newPassword || "";

    if (!username || !recoveryCode || newPassword.length < 4) {
      return res.status(400).json({ error: "아이디, 복구 코드, 새 비밀번호(4자 이상)를 모두 입력해 주세요." });
    }

    const user = await db.findUserByUsername(username);
    if (!user || !isRecoveryAuthorized(recoveryCode, user.recovery_hash)) {
      return res.status(401).json({ error: "아이디 또는 복구 코드가 일치하지 않습니다." });
    }

    await db.updatePassword(Number(user.id), hashSecret(newPassword));
    res.json({ ok: true, message: "비밀번호가 성공적으로 변경되었습니다! 새 비밀번호로 로그인하세요." });
  } catch (e) {
    res.status(500).json({ error: "비밀번호 재설정 중 오류가 발생했습니다." });
  }
});

// 🗑️ 5. 로그인 전 계정 및 데이터 영구 삭제 (아이디 + 비밀번호 또는 복구 코드 확인)
app.post("/api/auth/delete-account-public", async (req, res) => {
  try {
    const username = (req.body.username || "").trim();
    const secret = (req.body.secret || "").trim();

    const user = await db.findUserByUsername(username);
    if (!user) {
      return res.status(404).json({ error: "존재하지 않는 아이디입니다." });
    }

    const validPw = verifySecret(secret, user.password_hash);
    const validRecovery = isRecoveryAuthorized(secret, user.recovery_hash);

    if (!validPw && !validRecovery) {
      return res.status(401).json({ error: "비밀번호 또는 복구 코드가 일치하지 않습니다." });
    }

    await db.deleteUserAndData(Number(user.id));
    res.json({ ok: true, message: `'${username}' 계정과 모든 할 일 데이터가 영구 삭제되었습니다.` });
  } catch (e) {
    res.status(500).json({ error: "계정 삭제 중 오류가 발생했습니다." });
  }
});

// ⚙️ 6. 로그인 상태 계정 관리 API (복구 코드 변경 / 할 일 전체 삭제 / 내 계정 영구 삭제)
app.patch("/api/account/recovery-code", requireAuth, async (req, res) => {
  const newCode = (req.body.recoveryCode || "").trim();
  if (newCode.length < 2) {
    return res.status(400).json({ error: "새 복구 코드는 2자 이상 입력해 주세요." });
  }
  await db.updateRecoveryHash(req.user.userId, hashSecret(newCode));
  res.json({ ok: true, message: "복구 코드가 안전하게 저장되었습니다!" });
});

app.delete("/api/account/todos", requireAuth, async (req, res) => {
  await db.deleteAllTodosByUser(req.user.userId);
  res.json({ ok: true });
});

app.delete("/api/account", requireAuth, async (req, res) => {
  await db.deleteUserAndData(req.user.userId);
  res.json({ ok: true });
});

// 🌤️ 날씨 & 환율 API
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
        headers: { "User-Agent": "MyDashboardApp/2.1" },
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
        headers: { "User-Agent": "MyDashboardApp/2.1 (github.com/kimeric0707-png)" },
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
  const [usdToKrw, weatherInfo] = await Promise.all([fetchUsdRate(), fetchLocalWeather()]);
  res.json({
    location: LOCATION.name,
    usdToKrw,
    temp: weatherInfo.temp,
    weather: weatherInfo.weather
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

app.post("/api/ai-briefing", requireAuth, async (req, res) => {
  try {
    const todos = await db.getTodosByUser(req.user.userId);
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
남은 할 일 목록: ${todoListText}

사용자 이름을 다정하게 부르며 ${LOCATION.name} 날씨를 가볍게 언급하고, 마감일(D-Day)이 임박한 일정을 고려해 어떤 순서로 처리하면 좋을지 3~4문장으로 짧고 기분 좋게 브리핑해 주세요.`;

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

    // 한국 표준시(KST) 기준 오늘 날짜 계산 ("내일", "모레" D-Day 자동 계산용)
    const kstToday = new Date(Date.now() + 9 * 60 * 60 * 1000).toISOString().slice(0, 10);

    const todos = await db.getTodosByUser(req.user.userId);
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
오늘 날짜(한국 기준): ${kstToday}

[현재 사용자의 할 일 목록]
${todoSummary}

[역할 및 명령 실행 규칙]
1. 일상 대화나 질문에는 친근하고 간결하게(2~4문장) 한국어로 답변하세요.
2. 사용자가 할 일 **추가 / 완료(또는 취소) / 삭제**를 요청하면, 친절한 안내 답변을 작성한 뒤 **반드시 응답 맨 마지막 줄에** 아래 형식의 <ACTION_JSON> 태그를 정확히 붙여 출력하세요. (여러 개 동시 요청도 배열에 담아 한 번에 처리 가능)
   - 허용 카테고리: "📌 일반", "🍲 맛집", "💻 공부", "🏃 운동" 중 문맥에 가장 잘 맞는 것 자동 선택
   - 날짜 언급("내일", "다음 주 금요일", "12월 25일" 등)이 있으면 오늘(${kstToday}) 기준으로 계산해 "YYYY-MM-DD" 형식으로 넣고, 언급이 없으면 ""(빈 문자열)로 넣으세요.
   - 완료/삭제 요청 시 위 할 일 목록에서 제목이 일치하는 항목의 숫자 ID를 찾아 넣으세요.

출력 예시 (할 일 추가 요청 시):
네! 내일 일정에 운동으로 등록해 두었어요 💪
<ACTION_JSON>[{"type":"add","title":"헬스장 가기","category":"🏃 운동","dueDate":"2026-12-12"}]</ACTION_JSON>

출력 예시 (완료 또는 삭제 요청 시):
스시 먹기 일정을 완료 처리했습니다! 🍣
<ACTION_JSON>[{"type":"toggle","id":3}]</ACTION_JSON>
(삭제일 경우: {"type":"delete","id":3})

주의: 할 일 변경 요청이 없는 일반 대화일 때는 <ACTION_JSON> 태그를 절대 출력하지 마세요.`;

    const contents = history.slice(-10).map((m) => ({
      role: m.role === "assistant" ? "model" : "user",
      parts: [{ text: String(m.text || "") }]
    }));

    const rawReply = await callGemini(contents, systemPrompt);

    // 🛠️ AI 응답에서 <ACTION_JSON> 명령표를 추출하여 실제 DB에 반영!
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
  console.log(`🚀 계정 찾기 & 데이터 삭제 지원 서버 오픈! http://localhost:${PORT}`);
});