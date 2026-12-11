const { createClient } = require("@libsql/client");

const client = createClient({
  url: (process.env.TURSO_DATABASE_URL || "file:todos.db").trim(),
  authToken: process.env.TURSO_AUTH_TOKEN ? process.env.TURSO_AUTH_TOKEN.trim() : undefined
});

const initDb = async () => {
  try {
    await client.execute(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        recovery_hash TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await client.execute(`
      CREATE TABLE IF NOT EXISTS todos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        title TEXT NOT NULL,
        category TEXT DEFAULT '📌 일반',
        due_date TEXT DEFAULT '',
        done INTEGER DEFAULT 0
      )
    `);
  } catch (e) {
    console.error("테이블 초기화 오류:", e.message);
  }

  // 기존 DB 데이터 손실 없이 새 컬럼 자동 추가
  const alterQueries = [
    "ALTER TABLE users ADD COLUMN recovery_hash TEXT DEFAULT ''",
    "ALTER TABLE todos ADD COLUMN category TEXT DEFAULT '📌 일반'",
    "ALTER TABLE todos ADD COLUMN user_id INTEGER",
    "ALTER TABLE todos ADD COLUMN due_date TEXT DEFAULT ''"
  ];
  for (const sql of alterQueries) {
    try {
      await client.execute(sql);
    } catch (e) {}
  }
};
initDb();

module.exports = {
  // 👤 회원 조회 & 생성
  findUserByUsername: async (username) => {
    const res = await client.execute({
      sql: "SELECT * FROM users WHERE username = ?",
      args: [username]
    });
    return res.rows[0] || null;
  },

  findUserById: async (id) => {
    const res = await client.execute({
      sql: "SELECT * FROM users WHERE id = ?",
      args: [id]
    });
    return res.rows[0] || null;
  },

  getAllUsers: async () => {
    const res = await client.execute("SELECT id, username, recovery_hash FROM users ORDER BY id ASC");
    return res.rows;
  },

  createUser: async (username, passwordHash, recoveryHash) => {
    const res = await client.execute({
      sql: "INSERT INTO users (username, password_hash, recovery_hash) VALUES (?, ?, ?)",
      args: [username, passwordHash, recoveryHash || ""]
    });
    const newUserId = Number(res.lastInsertRowid);

    // 최초 1호 가입자에게 기존 할 일 자동 연결
    const countRes = await client.execute("SELECT COUNT(*) AS cnt FROM users");
    if (Number(countRes.rows[0].cnt) === 1) {
      await client.execute({
        sql: "UPDATE todos SET user_id = ? WHERE user_id IS NULL",
        args: [newUserId]
      });
    }
    return newUserId;
  },

  // 🔑 비밀번호 및 복구 코드 재설정
  updatePassword: async (userId, newPasswordHash) => {
    await client.execute({
      sql: "UPDATE users SET password_hash = ? WHERE id = ?",
      args: [newPasswordHash, userId]
    });
  },

  updateRecoveryHash: async (userId, newRecoveryHash) => {
    await client.execute({
      sql: "UPDATE users SET recovery_hash = ? WHERE id = ?",
      args: [newRecoveryHash, userId]
    });
  },

  // 🗑️ 데이터 초기화(할 일만 전체 삭제) 및 계정 영구 삭제(할 일 + 계정 동시 삭제)
  deleteAllTodosByUser: async (userId) => {
    await client.execute({
      sql: "DELETE FROM todos WHERE user_id = ?",
      args: [userId]
    });
  },

  deleteUserAndData: async (userId) => {
    await client.execute({
      sql: "DELETE FROM todos WHERE user_id = ?",
      args: [userId]
    });
    await client.execute({
      sql: "DELETE FROM users WHERE id = ?",
      args: [userId]
    });
  },

  // 📝 개인별 할 일 CRUD
  getTodosByUser: async (userId) => {
    const result = await client.execute({
      sql: "SELECT * FROM todos WHERE user_id = ? ORDER BY done ASC, CASE WHEN due_date = '' OR due_date IS NULL THEN 1 ELSE 0 END, due_date ASC, id DESC",
      args: [userId]
    });
    return result.rows;
  },

  addTodo: async (userId, title, category, dueDate) => {
    await client.execute({
      sql: "INSERT INTO todos (user_id, title, category, due_date) VALUES (?, ?, ?, ?)",
      args: [userId, title, category || "📌 일반", dueDate || ""]
    });
  },

  toggleTodo: async (userId, id) => {
    await client.execute({
      sql: "UPDATE todos SET done = 1 - done WHERE id = ? AND user_id = ?",
      args: [id, userId]
    });
  },

  updateTodo: async (userId, id, newTitle, newDueDate) => {
    await client.execute({
      sql: "UPDATE todos SET title = ?, due_date = ? WHERE id = ? AND user_id = ?",
      args: [newTitle, newDueDate ?? "", id, userId]
    });
  },

  deleteTodo: async (userId, id) => {
    await client.execute({
      sql: "DELETE FROM todos WHERE id = ? AND user_id = ?",
      args: [id, userId]
    });
  }
};