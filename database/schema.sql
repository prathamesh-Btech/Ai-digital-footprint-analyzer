PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
	user_id INTEGER PRIMARY KEY AUTOINCREMENT,
	full_name TEXT NOT NULL,
	email TEXT UNIQUE NOT NULL,
	password TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessments (
	assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	password_reuse TEXT,
	two_factor_auth TEXT,
	public_social_media TEXT,
	unknown_links TEXT,
	public_phone TEXT,
	risk_score INTEGER NOT NULL,
	risk_level TEXT NOT NULL,
	assessment_date DATETIME DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY(user_id) REFERENCES users(user_id)
);

CREATE TABLE IF NOT EXISTS breach_records (
	breach_id INTEGER PRIMARY KEY AUTOINCREMENT,
	email TEXT UNIQUE NOT NULL,
	breach_source TEXT NOT NULL,
	breach_date TEXT NOT NULL,
	severity TEXT NOT NULL,
	notes TEXT
);

CREATE TABLE IF NOT EXISTS url_checks (
	check_id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER,
	input_url TEXT NOT NULL,
	normalized_url TEXT NOT NULL,
	is_threat INTEGER NOT NULL,
	threat_type TEXT,
	platform_type TEXT,
	threat_entry_type TEXT,
	checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
	error_message TEXT,
	FOREIGN KEY(user_id) REFERENCES users(user_id)
);

CREATE INDEX IF NOT EXISTS idx_breach_records_email ON breach_records(email);
CREATE INDEX IF NOT EXISTS idx_url_checks_user_id ON url_checks(user_id);
