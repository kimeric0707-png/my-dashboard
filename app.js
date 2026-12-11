const express = require("express");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(express.static("public"));

const SECRET_PIN = process.env.ADMIN_PIN || "1234";

const checkPin = (req, res, next) => {
  if (req.headers["x-pin"] !== SECRET_PIN) {
    return res.status(401).json({ error: "비밀번호가 틀렸습니다!" });
  }
  next();
};

// 날씨 숫자 코드를 예쁜 이모지로 바꿔주는 도우미 함수
const getWeatherText = (code) => {
  if (code === 0) return "☀️ 맑음";
  if (code <= 3) return "⛅ 구름조금";
  if (code <= 48) return "🌫️ 안개";
  if (code <= 67 || (code >= 80 && code <= 82)) return "🌧️ 비";
  if (code <= 77 || code >= 85) return "❄️ 눈";
  return "🌤️ 보통";
};

// [상단 전광판 API] 환율 + 서울 실시간 날씨 한 번에 가져오기!
app.get("/api/info", async (req, res) => {
  try {
    // 환율과 서울 날씨를 동시에 요청!
    const [rateRes, weatherRes] = await Promise.all([
      fetch("https://open.er-api.com/v6/latest/USD"),
      fetch("https://api.open-meteo.com/v1/forecast?latitude=37.5665&longitude=126.9780&current=temperature_2m,weather_code")
    ]);

    const rateData = await rateRes.json();
    const weatherData = await weatherRes.json();

    res.json({
      usdToKrw: Math.round(rateData.rates.KRW),
      temp: weatherData.current.temperature_2m,
      weather: getWeatherText(weatherData.current.weather_code)
    });
  } catch (error) {
    res.json({ usdToKrw: "-", temp: "-", weather: "날씨 조회 실패" });
  }
});

// [Read] 목록 조회
app.get("/api/todos", (req, res) => {
  res.json(db.getTodos());
});

// [Create] 카테고리 + 제목 추가
app.post("/api/todos", checkPin, (req, res) => {
  db.addTodo(req.body.title, req.body.category);
  res.json({ ok: true });
});

// [Update] 새 제목이 들어오면 '글자 수정', 없으면 '완료 체크 토글'!
app.patch("/api/todos/:id", checkPin, (req, res) => {
  const id = Number(req.params.id);
  if (req.body && req.body.title) {
    db.updateTodoTitle(id, req.body.title);
  } else {
    db.toggleTodo(id);
  }
  res.json({ ok: true });
});

// [Delete] 삭제
app.delete("/api/todos/:id", checkPin, (req, res) => {
  db.deleteTodo(Number(req.params.id));
  res.json({ ok: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🌤️ 풀옵션 대시보드 오픈! http://localhost:${PORT}`);
});