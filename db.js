const { createClient } = require("@libsql/client");

const client = createClient({
  url: (process.env.TURSO_DATABASE_URL || "file:todos.db").trim(),
  authToken: process.env.TURSO_AUTH_TOKEN ? process.env.TURSO_AUTH_TOKEN.trim() : undefined
});
    category TEXT DEFAULT '📌 일반',
    done INTEGER DEFAULT 0
  )
`);

// 기존에 쓰던 todos.db 파일에 category 칸이 없으면 자동으로 추가해 주는 안전장치!
try {
  db.exec("ALTER TABLE todos ADD COLUMN category TEXT DEFAULT '📌 일반'");
} catch (e) {
  // 이미 칸이 있으면 그냥 넘어감
}

module.exports = {
  // [조회]
  getTodos: () => db.prepare("SELECT * FROM todos ORDER BY id DESC").all(),

  // [추가] 제목과 카테고리를 함께 저장!
  addTodo: (title, category) =>
    db.prepare("INSERT INTO todos (title, category) VALUES (?, ?)").run(title, category || "📌 일반"),

  // [수정 1] 완료/취소 상태 뒤집기
  toggleTodo: (id) =>
    db.prepare("UPDATE todos SET done = 1 - done WHERE id = ?").run(id),

  // [수정 2 - 신규!] 할 일 제목 글자 고치기
  updateTodoTitle: (id, newTitle) =>
    db.prepare("UPDATE todos SET title = ? WHERE id = ?").run(newTitle, id),

  // [삭제]
  deleteTodo: (id) =>
    db.prepare("DELETE FROM todos WHERE id = ?").run(id)
};