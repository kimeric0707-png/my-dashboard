try {
  process.loadEnvFile();
} catch (e) {
  // Render 클라우드에서는 Environment 설정값을 자동 사용
}

const express = require("express");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(express.static("public"));

const SECRET_PIN = (process.env.ADMIN_PIN || "1234").trim();

// 📍 날씨 기준 지역 설정: 인천 영종도 (운서·영종하늘도시 중심 좌표)
const LOCATION = {
  name: "영종도",
  lat: 37.4922,
  lon: 126.4945
};

const checkPin = (req, res, next) => {
  if (req.headers["x-pin"] !== SECRET_PIN) {
    return res.status(401).json({ error: "비밀번호가 틀렸습니다!" });
  }
  next();
};

const getWeatherText = (code) => {
  if (code === 0) return "☀️ 맑음";
  if (code <= 3) return "⛅ 구름조금";
  if (code <= 48) return "🌫️ 안개";
  if (code <= 67 || (code >= 80 && code >= 82)) return "🌧️ 비";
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
        headers: { "User-Agent": "MyDashboardApp/1.0" },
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
        headers: { "User-Agent": "MyDashboardApp/1.0 (github.com/kimeric0707-png)" },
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
  const [usdToKrw, weatherInfo] = await Promise.all([
    fetchUsdRate(),
    fetchLocalWeather()
  ]);
  res.json({
    location: LOCATION.name,
    usdToKrw,
    temp: weatherInfo.temp,
    weather: weatherInfo.weather
  });
});

app.get("/api/todos", async (req, res) => {
  try {
    res.json(await db.getTodos());
  } catch (e) {
    console.error("DB 조회 오류:", e.message);
    res.status(500).json([]);
  }
});

app.post("/api/todos", checkPin, async (req, res) => {
  await db.addTodo(req.body.title, req.body.category);
  res.json({ ok: true });
});

app.patch("/api/todos/:id", checkPin, async (req, res) => {
  const id = Number(req.params.id);
  if (req.body && req.body.title) {
    await db.updateTodoTitle(id, req.body.title);
  } else {
    await db.toggleTodo(id);
  }
  res.json({ ok: true });
});

app.delete("/api/todos/:id", checkPin, async (req, res) => {
  await db.deleteTodo(Number(req.params.id));
  res.json({ ok: true });
});

const getCleanApiKey = () => {
  return (process.env.GEMINI_API_KEY || "")
    .trim()
    .replace(/^GEMINI_API_KEY\s*=\s*/i, "")
    .replace(/^["']|["']$/g, "")
    .trim();
};

app.get("/api/ai-status", (req, res) => {
  const apiKey = getCleanApiKey();
  res.json({
    ready: Boolean(apiKey),
    keyPrefix: apiKey ? apiKey.slice(0, 6) + "..." : "없음",
    message: apiKey
      ? "✅ Gemini AI 비서 열쇠가 정상 등록되었습니다!"
      : "⚠️ 아직 GEMINI_API_KEY가 없습니다. (.env 또는 Render Environment 확인)"
  });
});

// 🤖 [AI 일정 브리핑 — 영종도 실시간 날씨 기준!]
app.post("/api/ai-briefing", checkPin, async (req, res) => {
  const apiKey = getCleanApiKey();
  if (!apiKey) {
    return res.status(500).json({
      error: "서버에 GEMINI_API_KEY가 설정되지 않았습니다!"
    });
  }

  try {
    const todos = await db.getTodos();
    const weather = req.body?.weather || "맑음";
    const temp = req.body?.temp ?? "-";

    const remaining = todos
      .filter((t) => !t.done)
      .map((t) => `[${t.category || "일반"}] ${t.title}`);

    const todoListText =
      remaining.length > 0 ? remaining.join(", ") : "남은 할 일 없음 (모두 완료!)";

    const prompt = `당신은 다정하고 센스 있는 개인 일정 관리 AI 비서입니다.
현재 인천 ${LOCATION.name} 날씨: ${weather} (${temp}°C)
사용자의 남은 할 일 목록: ${todoListText}

오늘 ${LOCATION.name} 날씨와 기온(바닷바람 등 체감 느낌)을 가볍게 언급하면서, 남은 할 일 중 무엇부터 어떤 순서로 하면 좋을지 3~4문장 이내로 짧고 기분 좋게 한국어로 브리핑해 주세요. 이모지도 적절히 섞어주세요.`;

    const models = ["gemini-3.5-flash-lite", "gemini-3.5-flash"];
    let lastError = "알 수 없는 오류";

    for (const model of models) {
      const aiRes = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": apiKey
          },
          body: JSON.stringify({
            contents: [{ parts: [{ text: prompt }] }]
          }),
          signal: AbortSignal.timeout(15000)
        }
      );

      const aiData = await aiRes.json();

      if (!aiRes.ok) {
        lastError = `[${model}] ` + (aiData?.error?.message || `HTTP ${aiRes.status}`);
        continue;
      }

      const parts = aiData?.candidates?.[0]?.content?.parts || [];
      const briefing = parts
        .filter((p) => !p.thought && p.text)
        .map((p) => p.text)
        .join("\n")
        .trim();

      if (briefing) {
        return res.json({ briefing });
      }
      lastError = `[${model}] 응답 텍스트가 비어 있습니다.`;
    }

    return res.status(500).json({ error: lastError });
  } catch (e) {
    console.error("AI 브리핑 서버 오류:", e.message);
    return res.status(500).json({ error: "AI 통신 오류: " + e.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`✈️ 영종도 AI 대시보드 오픈! http://localhost:${PORT}`);
});