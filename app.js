const express = require("express");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(express.static("public"));

// 환경변수 복사 시 앞뒤 공백이 들어가도 안전하게 제거(.trim)
const SECRET_PIN = (process.env.ADMIN_PIN || "1234").trim();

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
  if (code <= 67 || (code >= 80 && code <= 82)) return "🌧️ 비";
  if (code <= 77 || code >= 85) return "❄️ 눈";
  return "🌤️ 보통";
};

// 1. 환율 독립 조회 (날씨가 실패해도 환율은 무조건 표시!)
const fetchUsdRate = async () => {
  try {
    const res = await fetch("https://open.er-api.com/v6/latest/USD");
    const data = await res.json();
    return data?.rates?.KRW ? Math.round(data.rates.KRW) : "-";
  } catch (e) {
    return "-";
  }
};

// 2. 서울 날씨 2중 백업 조회 (1순위 막히면 2순위 기상청으로 자동 우회!)
const fetchSeoulWeather = async () => {
  try {
    const res = await fetch(
      "https://api.open-meteo.com/v1/forecast?latitude=37.5665&longitude=126.9780&current=temperature_2m,weather_code",
      { headers: { "User-Agent": "MyDashboardApp/1.0" } }
    );
    const data = await res.json();
    if (data?.current && typeof data.current.temperature_2m === "number") {
      return {
        temp: data.current.temperature_2m,
        weather: getWeatherText(data.current.weather_code)
      };
    }
  } catch (e) {
    // 1순위 실패 시 아래 2순위로 자동 이동
  }

  try {
    const res = await fetch(
      "https://api.met.no/weatherapi/locationforecast/2.0/compact?lat=37.5665&lon=126.9780",
      { headers: { "User-Agent": "MyDashboardApp/1.0 (github.com/kimeric0707-png)" } }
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
  } catch (e) {
    // 2순위도 실패 시 기본 문구 반환
  }

  return { temp: "-", weather: "날씨 점검중" };
};

app.get("/api/info", async (req, res) => {
  const [usdToKrw, weatherInfo] = await Promise.all([
    fetchUsdRate(),
    fetchSeoulWeather()
  ]);
  res.json({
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

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`☁️ 클라우드 DB 연동 서버 오픈! http://localhost:${PORT}`);
});