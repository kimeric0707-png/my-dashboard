const { createClient } = require("@libsql/client");

// 클라우드 주소(TURSO)가 있으면 영구 클라우드 DB로, 내 컴퓨터면 로컬 todos.db로 연결!
const client = createClient({
  url: (process.env.TURSO_DATABASE_URL || "file:todos.db").trim(),
  authToken: process.env.TURSO_AUTH_TOKEN ? process.env.TURSO_AUTH_TOKEN.trim() : undefined
});

// 서버 켜질 때 테이블(표) 자동 준비
const initDb = async () => {
  try {
    await client.execute(`
      CREATE TABLE IF NOT EXISTS todos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        category TEXT DEFAULT '📌 일반',
        done INTEGER DEFAULT 0
      )
    `);
    await client.execute("ALTER TABLE todos ADD COLUMN category TEXT DEFAULT '📌 일반'");
  } catch (e) {
    // 이미 category 칸이 있으면 통과
  }
};
initDb();

module.exports = {
  getTodos: async () => {
    const result = await client.execute("SELECT * FROM todos ORDER BY id DESC");
    return result.rows;
  },

  addTodo: async (title, category) => {
    await client.execute({
      sql: "INSERT INTO todos (title, category) VALUES (?, ?)",
      args: [title, category || "📌 일반"]
    });
  },

  toggleTodo: async (id) => {
    await client.execute({
      sql: "UPDATE todos SET done = 1 - done WHERE id = ?",
      args: [id]
    });
  },

  updateTodoTitle: async (id, newTitle) => {
    await client.execute({
      sql: "UPDATE todos SET title = ? WHERE id = ?",
      args: [newTitle, id]
    });
  },

  deleteTodo: async (id) => {
    await client.execute({
      sql: "DELETE FROM todos WHERE id = ?",
      args: [id]
    });
  }
};