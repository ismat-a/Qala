//! Linter for user migrations (`qala db lint`, run before `qala db migrate` / `push`). It reads
//! the SQL as tokens (comments, string and dollar-quoted bodies removed), splits statements at
//! top-level `;`, and flags statements that cannot work inside the migration transaction, that
//! weaken the security model, or that lose data / lock tables. It is a guard rail, not a parser:
//! dynamic SQL (`EXECUTE`) and function bodies are not inspected.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Warning,
    /// Blocks the migration unless the rule is allowed explicitly.
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub rule: &'static str,
    /// 1-based line where the statement starts.
    pub line: usize,
    pub message: &'static str,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.level {
            Level::Error => "error",
            Level::Warning => "warning",
        };
        write!(
            f,
            "line {}: {level} [{}] {}",
            self.line, self.rule, self.message
        )
    }
}

/// Every rule, for `--allow <rule>` validation.
pub const RULES: &[&str] = &[
    "transaction-control",
    "non-transactional",
    "rls-weakened",
    "grant-public",
    "security-definer-search-path",
    "role-change",
    "drop",
    "unbounded-write",
    "column-type-change",
    "not-null-without-default",
    "index-locks-writes",
    "rename",
    "table-without-rls",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    /// Unquoted word, upper case.
    Word(String),
    /// `"quoted"` identifier, as written.
    Quoted(String),
    Punct(char),
    /// String or dollar-quoted literal (content dropped).
    Literal,
}

struct Statement {
    line: usize,
    toks: Vec<Tok>,
}

fn statements(sql: &str) -> Vec<Statement> {
    let b = sql.as_bytes();
    let (mut i, mut line) = (0usize, 1usize);
    let mut out = Vec::new();
    let mut cur = Statement {
        line: 1,
        toks: Vec::new(),
    };
    let mut depth = 0usize;
    let count = |s: &[u8]| s.iter().filter(|&&c| c == b'\n').count();
    while i < b.len() {
        let c = b[i];
        if cur.toks.is_empty() && !c.is_ascii_whitespace() {
            cur.line = line;
        }
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            _ if c.is_ascii_whitespace() => i += 1,
            b'-' if b.get(i + 1) == Some(&b'-') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let start = i;
                let mut nest = 0usize;
                while i < b.len() {
                    if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                        nest += 1;
                        i += 2;
                    } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        nest -= 1;
                        i += 2;
                        if nest == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                line += count(&b[start..i.min(b.len())]);
            }
            b'\'' => {
                // E'..' escapes: the E was already read as a word; a backslash escapes the next
                // character only there, but skipping `\'` in plain strings is harmless here.
                let escapes = matches!(cur.toks.last(), Some(Tok::Word(w)) if w == "E");
                let start = i;
                i += 1;
                while i < b.len() {
                    if escapes && b[i] == b'\\' {
                        i += 2;
                    } else if b[i] == b'\'' {
                        if b.get(i + 1) == Some(&b'\'') {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                line += count(&b[start..i.min(b.len())]);
                if escapes {
                    cur.toks.pop();
                }
                cur.toks.push(Tok::Literal);
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < b.len() {
                    if b[i] == b'"' {
                        if b.get(i + 1) == Some(&b'"') {
                            i += 2;
                        } else {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                let text = String::from_utf8_lossy(&b[start..i.min(b.len())]).replace("\"\"", "\"");
                line += count(&b[start..i.min(b.len())]);
                i += 1;
                cur.toks.push(Tok::Quoted(text));
            }
            b'$' => {
                // `$tag$ ... $tag$` (tag empty or an identifier); `$1` is a parameter.
                let mut j = i + 1;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j < b.len() && b[j] == b'$' && !b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    let tag = &b[i..=j];
                    let start = j + 1;
                    let end = b[start..]
                        .windows(tag.len())
                        .position(|w| w == tag)
                        .map_or(b.len(), |p| start + p);
                    line += count(&b[i..end]);
                    i = (end + tag.len()).min(b.len());
                    cur.toks.push(Tok::Literal);
                } else {
                    i = j.max(i + 1);
                    cur.toks.push(Tok::Punct('$'));
                }
            }
            b';' if depth == 0 => {
                if !cur.toks.is_empty() {
                    out.push(std::mem::replace(
                        &mut cur,
                        Statement {
                            line,
                            toks: Vec::new(),
                        },
                    ));
                }
                i += 1;
            }
            _ if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 => {
                let start = i;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric()
                        || b[i] == b'_'
                        || b[i] == b'$'
                        || b[i] >= 0x80)
                {
                    i += 1;
                }
                let w = String::from_utf8_lossy(&b[start..i]).to_uppercase();
                cur.toks.push(Tok::Word(w));
            }
            _ => {
                match c {
                    b'(' => depth += 1,
                    b')' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                cur.toks.push(Tok::Punct(c as char));
                i += 1;
            }
        }
    }
    if !cur.toks.is_empty() {
        out.push(cur);
    }
    out
}

impl Statement {
    fn word(&self, i: usize) -> Option<&str> {
        match self.toks.get(i) {
            Some(Tok::Word(w)) => Some(w),
            _ => None,
        }
    }

    /// The statement starts with these words.
    fn starts(&self, words: &[&str]) -> bool {
        words
            .iter()
            .enumerate()
            .all(|(i, w)| self.word(i) == Some(w))
    }

    /// These words appear next to each other somewhere (at any parenthesis depth).
    fn has(&self, words: &[&str]) -> bool {
        self.find(words).is_some()
    }

    fn find(&self, words: &[&str]) -> Option<usize> {
        (0..self.toks.len()).find(|&i| {
            words
                .iter()
                .enumerate()
                .all(|(k, w)| self.word(i + k) == Some(w))
        })
    }

    /// The (lower case, unqualified when in `public`) object name at token `i`: `name`,
    /// `"Name"`, `public.name`.
    fn name_at(&self, i: usize) -> Option<String> {
        let one = |t: Option<&Tok>| match t {
            Some(Tok::Word(w)) => Some(w.to_lowercase()),
            Some(Tok::Quoted(q)) => Some(q.clone()),
            _ => None,
        };
        let first = one(self.toks.get(i))?;
        if self.toks.get(i + 1) == Some(&Tok::Punct('.')) {
            let second = one(self.toks.get(i + 2))?;
            return Some(if first == "public" {
                second
            } else {
                format!("{first}.{second}")
            });
        }
        Some(first)
    }

    /// Index of the token after `CREATE TABLE [IF NOT EXISTS]` etc.
    fn after(&self, words: &[&str]) -> Option<usize> {
        let mut i = self.find(words)? + words.len();
        if self.starts_at(i, &["IF", "NOT", "EXISTS"]) {
            i += 3;
        } else if self.starts_at(i, &["IF", "EXISTS"]) {
            i += 2;
        }
        if self.starts_at(i, &["ONLY"]) {
            i += 1;
        }
        Some(i)
    }

    fn starts_at(&self, i: usize, words: &[&str]) -> bool {
        words
            .iter()
            .enumerate()
            .all(|(k, w)| self.word(i + k) == Some(w))
    }
}

/// Lints one migration file.
pub fn lint(sql: &str) -> Vec<Finding> {
    let stmts = statements(sql);
    let mut out = Vec::new();
    let mut created: Vec<String> = Vec::new();
    let (mut rls_on, mut rls_forced): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut new_tables: Vec<(String, usize)> = Vec::new();
    for s in &stmts {
        let mut flag = |level, rule, message| {
            out.push(Finding {
                level,
                rule,
                line: s.line,
                message,
            });
        };
        let e = Level::Error;
        let w = Level::Warning;

        if s.starts(&["BEGIN"])
            || s.starts(&["START", "TRANSACTION"])
            || s.starts(&["COMMIT"])
            || s.starts(&["ROLLBACK"])
            || s.starts(&["END"])
            || s.starts(&["ABORT"])
            || s.starts(&["SAVEPOINT"])
            || s.starts(&["RELEASE"])
            || s.starts(&["PREPARE", "TRANSACTION"])
        {
            flag(
                e,
                "transaction-control",
                "each migration already runs in one transaction; BEGIN / COMMIT / ROLLBACK would end it early",
            );
        }
        if s.has(&["CONCURRENTLY"])
            || s.starts(&["VACUUM"])
            || s.starts(&["ALTER", "SYSTEM"])
            || s.starts(&["CREATE", "DATABASE"])
            || s.starts(&["DROP", "DATABASE"])
            || s.starts(&["CREATE", "TABLESPACE"])
        {
            flag(
                e,
                "non-transactional",
                "this statement cannot run inside a transaction (CONCURRENTLY, VACUUM, ALTER SYSTEM, databases)",
            );
        }
        if s.starts(&["ALTER", "TABLE"])
            && (s.has(&["DISABLE", "ROW", "LEVEL", "SECURITY"])
                || s.has(&["NO", "FORCE", "ROW", "LEVEL", "SECURITY"]))
        {
            flag(
                e,
                "rls-weakened",
                "turning RLS off removes the table from the Data API or lets the owner bypass policies",
            );
        }
        if s.starts(&["GRANT"])
            && s.find(&["TO"])
                .is_some_and(|to| s.toks[to..].contains(&Tok::Word("PUBLIC".into())))
        {
            flag(
                e,
                "grant-public",
                "PUBLIC includes every role of every project on the server; grant to the project's roles",
            );
        }
        if (s.starts(&["CREATE", "FUNCTION"])
            || s.starts(&["CREATE", "OR", "REPLACE", "FUNCTION"])
            || s.starts(&["CREATE", "PROCEDURE"])
            || s.starts(&["CREATE", "OR", "REPLACE", "PROCEDURE"])
            || s.starts(&["ALTER", "FUNCTION"]))
            && s.has(&["SECURITY", "DEFINER"])
            && !s.has(&["SEARCH_PATH"])
        {
            flag(
                e,
                "security-definer-search-path",
                "a SECURITY DEFINER function needs SET search_path = pg_catalog, pg_temp (or a fixed list), or callers can hijack it",
            );
        }
        if s.starts(&["SET", "ROLE"])
            || s.starts(&["SET", "SESSION", "AUTHORIZATION"])
            || s.starts(&["RESET", "ROLE"])
            || s.starts(&["SET", "LOCAL", "ROLE"])
        {
            flag(
                w,
                "role-change",
                "migrations run as the project owner; changing the role only lowers privileges and may break the rest of the file",
            );
        }
        if s.starts(&["DROP", "TABLE"])
            || s.starts(&["DROP", "SCHEMA"])
            || s.starts(&["TRUNCATE"])
            || (s.starts(&["ALTER", "TABLE"]) && s.has(&["DROP", "COLUMN"]))
        {
            flag(
                w,
                "drop",
                "drops data; make sure a backup exists and clients no longer use it",
            );
        }
        if (s.starts(&["DELETE", "FROM"]) || s.starts(&["UPDATE"])) && !s.has(&["WHERE"]) {
            flag(
                w,
                "unbounded-write",
                "changes every row of the table (no WHERE)",
            );
        }
        if s.starts(&["ALTER", "TABLE"])
            && (s.has(&["TYPE"]) && s.has(&["ALTER", "COLUMN"]) || s.has(&["SET", "DATA", "TYPE"]))
        {
            flag(
                w,
                "column-type-change",
                "changing a column type usually rewrites the table under an exclusive lock",
            );
        }
        if s.starts(&["ALTER", "TABLE"])
            && s.has(&["ADD"])
            && s.has(&["NOT", "NULL"])
            && !s.has(&["DEFAULT"])
            && !s.has(&["GENERATED"])
            && !s.has(&["ALTER", "COLUMN"])
        {
            let table = s.after(&["ALTER", "TABLE"]).and_then(|i| s.name_at(i));
            if !table.is_some_and(|t| created.contains(&t)) {
                flag(
                    w,
                    "not-null-without-default",
                    "adding a NOT NULL column without a DEFAULT fails if the table has rows",
                );
            }
        }
        if (s.starts(&["CREATE", "INDEX"]) || s.starts(&["CREATE", "UNIQUE", "INDEX"]))
            && !s.has(&["CONCURRENTLY"])
        {
            let table = s.find(&["ON"]).and_then(|i| {
                let i = if s.starts_at(i + 1, &["ONLY"]) {
                    i + 2
                } else {
                    i + 1
                };
                s.name_at(i)
            });
            if !table.is_some_and(|t| created.contains(&t)) {
                flag(
                    w,
                    "index-locks-writes",
                    "building an index on an existing table blocks writes to it until it finishes",
                );
            }
        }
        if (s.starts(&["ALTER", "TABLE"]) && s.has(&["RENAME"]))
            || (s.starts(&["ALTER", "VIEW"]) && s.has(&["RENAME"]))
        {
            flag(
                w,
                "rename",
                "renaming changes the Data API path or response keys that clients use",
            );
        }

        let created_at = if s.starts(&["CREATE", "TABLE"]) {
            s.after(&["CREATE", "TABLE"])
        } else if s.starts(&["CREATE", "UNLOGGED", "TABLE"]) {
            s.after(&["CREATE", "UNLOGGED", "TABLE"])
        } else {
            None
        };
        if let Some(name) = created_at.and_then(|i| s.name_at(i)) {
            if !name.contains('.') {
                new_tables.push((name.clone(), s.line));
            }
            created.push(name);
        }
        if s.starts(&["ALTER", "TABLE"])
            && let Some(name) = s.after(&["ALTER", "TABLE"]).and_then(|i| s.name_at(i))
        {
            if s.has(&["ENABLE", "ROW", "LEVEL", "SECURITY"]) {
                rls_on.push(name.clone());
            }
            if s.has(&["FORCE", "ROW", "LEVEL", "SECURITY"])
                && !s.has(&["NO", "FORCE", "ROW", "LEVEL", "SECURITY"])
            {
                rls_forced.push(name);
            }
        }
    }
    for (t, line) in new_tables {
        if !(rls_on.contains(&t) && rls_forced.contains(&t)) {
            out.push(Finding {
                level: Level::Warning,
                rule: "table-without-rls",
                line,
                message: "a table without ENABLE and FORCE ROW LEVEL SECURITY is not served by the Data API",
            });
        }
    }
    out.sort_by_key(|f| f.line);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(sql: &str) -> Vec<&'static str> {
        lint(sql).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn clean_migration_passes() {
        let sql = "-- notes; DROP TABLE x in a comment
            CREATE TABLE notes (id bigint PRIMARY KEY, body text NOT NULL, owner uuid NOT NULL);
            ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.notes FORCE ROW LEVEL SECURITY;
            CREATE INDEX notes_owner ON notes (owner);
            ALTER TABLE notes ADD COLUMN tag text NOT NULL;
            CREATE POLICY p ON notes USING (body <> 'DELETE FROM notes; COMMIT');
            CREATE FUNCTION f() RETURNS void LANGUAGE sql SECURITY DEFINER
              SET search_path = pg_catalog, pg_temp AS $$ DELETE FROM notes $$;
            COMMENT ON TABLE notes IS E'it''s \\' ; BEGIN';
            /* nested /* comment */ ; COMMIT */
            INSERT INTO notes VALUES (1, $tag$ ; ROLLBACK $tag$, gen_random_uuid());";
        assert_eq!(lint(sql), vec![]);
    }

    #[test]
    fn findings() {
        assert_eq!(
            rules("BEGIN; CREATE TABLE t (id int); COMMIT;"),
            [
                "transaction-control",
                "transaction-control",
                "table-without-rls"
            ]
        );
        assert!(rules("create index concurrently i on t (a)").contains(&"non-transactional"));
        assert_eq!(rules("VACUUM t"), ["non-transactional"]);
        assert_eq!(
            rules("ALTER TABLE t DISABLE ROW LEVEL SECURITY"),
            ["rls-weakened"]
        );
        assert_eq!(
            rules("alter table t no force row level security"),
            ["rls-weakened"]
        );
        assert_eq!(rules("GRANT SELECT ON t TO PUBLIC"), ["grant-public"]);
        assert_eq!(
            rules("GRANT SELECT ON public.t TO p_1_user"),
            Vec::<&str>::new()
        );
        assert_eq!(
            rules(
                "CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$"
            ),
            ["security-definer-search-path"]
        );
        assert_eq!(rules("RESET ROLE"), ["role-change"]);
        assert_eq!(rules("DROP TABLE t"), ["drop"]);
        assert_eq!(rules("ALTER TABLE t DROP COLUMN a"), ["drop"]);
        assert_eq!(rules("TRUNCATE t"), ["drop"]);
        assert_eq!(rules("DELETE FROM t"), ["unbounded-write"]);
        assert_eq!(rules("UPDATE t SET a = 1"), ["unbounded-write"]);
        assert_eq!(rules("UPDATE t SET a = 1 WHERE id = 2"), Vec::<&str>::new());
        assert_eq!(
            rules("ALTER TABLE t ALTER COLUMN a TYPE bigint"),
            ["column-type-change"]
        );
        assert_eq!(
            rules("ALTER TABLE t ADD COLUMN a int NOT NULL"),
            ["not-null-without-default"]
        );
        assert_eq!(
            rules("ALTER TABLE t ADD COLUMN a int NOT NULL DEFAULT 0"),
            Vec::<&str>::new()
        );
        assert_eq!(rules("CREATE INDEX i ON t (a)"), ["index-locks-writes"]);
        assert_eq!(
            rules("CREATE UNIQUE INDEX i ON ONLY public.t (a)"),
            ["index-locks-writes"]
        );
        assert_eq!(rules("ALTER TABLE t RENAME COLUMN a TO b"), ["rename"]);
        assert_eq!(
            rules("CREATE TABLE \"T\" (id int); ALTER TABLE \"T\" ENABLE ROW LEVEL SECURITY;"),
            ["table-without-rls"]
        );
        // Line numbers point at the statement.
        let f = lint(
            "CREATE TABLE a (id int);\nALTER TABLE a ENABLE ROW LEVEL SECURITY;\nALTER TABLE a FORCE ROW LEVEL SECURITY;\n\n  DROP TABLE a;",
        );
        assert_eq!((f.len(), f[0].line, f[0].rule), (1, 5, "drop"));
        assert!(f[0].to_string().starts_with("line 5: warning [drop]"));
        // Unterminated quotes do not panic.
        for s in ["'abc", "$$abc", "\"abc", "/* abc", "E'\\"] {
            lint(s);
        }
        for r in rules("BEGIN; DROP TABLE x; GRANT ALL ON x TO PUBLIC") {
            assert!(RULES.contains(&r), "{r}");
        }
    }
}
