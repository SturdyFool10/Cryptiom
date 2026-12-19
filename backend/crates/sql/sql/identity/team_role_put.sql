INSERT INTO team_roles (id, name, permissions, position) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(id) DO UPDATE SET name = ?2, permissions = ?3, position = ?4
