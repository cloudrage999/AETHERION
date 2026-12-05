package dataexp

import (
	"strings"
	"unicode"
)

// Verdict is what the guard knows about one SQL statement before it runs.
type Verdict struct {
	Kind        string   `json:"kind"`      // read | write | ddl
	Statement   string   `json:"statement"` // the leading keyword, e.g. SELECT
	Destructive bool     `json:"destructive"`
	Warnings    []string `json:"warnings"`
	words       map[string]bool
}

// References reports whether the statement mentions the identifier (case-insensitive).
func (c *Verdict) References(name string) bool { return c.words[strings.ToLower(name)] }

type token struct {
	text  string // lowercased for words; the unquoted name for quoted identifiers
	kind  byte   // 'w' word, 'q' quoted identifier, 's' string literal, 'p' punctuation, 'n' number
	depth int    // parenthesis depth
}

// lex splits SQL into tokens, dropping comments and the contents of string literals, so that
// keywords hidden inside literals or comments never change the classification.
func lex(sql string) ([]token, error) {
	var out []token
	r := []rune(sql)
	depth := 0
	for i := 0; i < len(r); {
		c := r[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '-' && i+1 < len(r) && r[i+1] == '-':
			for i < len(r) && r[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(r) && r[i+1] == '*':
			n := 0
			for i < len(r) {
				if r[i] == '/' && i+1 < len(r) && r[i+1] == '*' {
					n++
					i += 2
				} else if r[i] == '*' && i+1 < len(r) && r[i+1] == '/' {
					n--
					i += 2
					if n == 0 {
						break
					}
				} else {
					i++
				}
			}
			if n != 0 {
				return nil, bad("unterminated comment")
			}
		case c == '\'' || ((c == 'e' || c == 'E') && i+1 < len(r) && r[i+1] == '\''):
			escapes := c != '\''
			if escapes {
				i++
			}
			i++
			closed := false
			for i < len(r) {
				if escapes && r[i] == '\\' {
					i += 2
					continue
				}
				if r[i] == '\'' {
					if i+1 < len(r) && r[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, bad("unterminated string literal")
			}
			out = append(out, token{kind: 's', depth: depth})
		case c == '"':
			i++
			var b strings.Builder
			closed := false
			for i < len(r) {
				if r[i] == '"' {
					if i+1 < len(r) && r[i+1] == '"' {
						b.WriteRune('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteRune(r[i])
				i++
			}
			if !closed {
				return nil, bad("unterminated quoted identifier")
			}
			out = append(out, token{text: strings.ToLower(b.String()), kind: 'q', depth: depth})
		case c == '$' && i+1 < len(r) && (r[i+1] == '$' || unicode.IsLetter(r[i+1]) || r[i+1] == '_'):
			j := i + 1
			for j < len(r) && r[j] != '$' && (unicode.IsLetter(r[j]) || unicode.IsDigit(r[j]) || r[j] == '_') {
				j++
			}
			if j >= len(r) || r[j] != '$' {
				out = append(out, token{text: "$", kind: 'p', depth: depth})
				i++
				continue
			}
			tag := string(r[i : j+1])
			rest := string(r[j+1:])
			end := strings.Index(rest, tag)
			if end < 0 {
				return nil, bad("unterminated dollar-quoted string")
			}
			i = j + 1 + len([]rune(rest[:end])) + len([]rune(tag))
			out = append(out, token{kind: 's', depth: depth})
		case unicode.IsLetter(c) || c == '_':
			j := i
			for j < len(r) && (unicode.IsLetter(r[j]) || unicode.IsDigit(r[j]) || r[j] == '_' || r[j] == '$') {
				j++
			}
			out = append(out, token{text: strings.ToLower(string(r[i:j])), kind: 'w', depth: depth})
			i = j
		case unicode.IsDigit(c):
			j := i
			for j < len(r) && (unicode.IsDigit(r[j]) || r[j] == '.' || r[j] == 'e' || r[j] == 'E') {
				j++
			}
			out = append(out, token{kind: 'n', depth: depth})
			i = j
		default:
			if c == ')' {
				depth--
			}
			out = append(out, token{text: string(c), kind: 'p', depth: depth})
			if c == '(' {
				depth++
			}
			i++
		}
	}
	return out, nil
}

var (
	readStarts  = map[string]bool{"select": true, "with": true, "show": true, "table": true, "values": true, "explain": true}
	writeStarts = map[string]bool{"insert": true, "update": true, "delete": true, "merge": true}
	ddlStarts   = map[string]bool{"create": true, "alter": true, "drop": true, "truncate": true, "grant": true, "revoke": true, "comment": true,
		"reindex": true, "cluster": true, "vacuum": true, "analyze": true, "analyse": true, "refresh": true, "call": true, "do": true, "security": true}
	// Session and transaction control is never accepted: the worker owns the transaction.
	blockedStarts = map[string]string{"begin": "transaction control", "start": "transaction control", "commit": "transaction control",
		"end": "transaction control", "rollback": "transaction control", "abort": "transaction control", "savepoint": "transaction control",
		"release": "transaction control", "prepare": "prepared statements", "execute": "prepared statements", "deallocate": "prepared statements",
		"set": "session settings", "reset": "session settings", "discard": "session settings", "copy": "COPY", "listen": "LISTEN/NOTIFY",
		"notify": "LISTEN/NOTIFY", "unlisten": "LISTEN/NOTIFY", "lock": "explicit locks", "load": "LOAD", "checkpoint": "CHECKPOINT",
		"declare": "cursors", "fetch": "cursors", "move": "cursors", "close": "cursors", "import": "IMPORT FOREIGN SCHEMA"}
	// Administrative functions are allowed only as approved writes, whatever the statement looks like.
	adminFuncs = map[string]bool{"pg_terminate_backend": true, "pg_cancel_backend": true, "pg_reload_conf": true, "pg_rotate_logfile": true,
		"pg_read_file": true, "pg_read_binary_file": true, "pg_ls_dir": true, "pg_stat_file": true, "lo_import": true, "lo_export": true,
		"pg_switch_wal": true, "pg_create_restore_point": true, "pg_promote": true, "pg_wal_replay_pause": true, "pg_wal_replay_resume": true,
		"pg_drop_replication_slot": true, "pg_create_physical_replication_slot": true, "pg_create_logical_replication_slot": true,
		"pg_advisory_lock": true, "pg_advisory_xact_lock": true, "pg_logical_emit_message": true, "set_config": true, "dblink": true,
		"dblink_exec": true, "dblink_connect": true, "pg_file_write": true}
)

// Classify inspects a single SQL statement. It rejects multiple statements, transaction and
// session control, and anything it does not recognise.
func Classify(sql string) (*Verdict, error) {
	toks, err := lex(sql)
	if err != nil {
		return nil, err
	}
	for len(toks) > 0 && toks[len(toks)-1].text == ";" && toks[len(toks)-1].kind == 'p' {
		toks = toks[:len(toks)-1]
	}
	if len(toks) == 0 {
		return nil, bad("empty statement")
	}
	for _, t := range toks {
		if t.kind == 'p' && t.text == ";" {
			return nil, bad("only one statement per query is allowed")
		}
	}
	c := &Verdict{Warnings: []string{}, words: map[string]bool{}}
	has := map[string]bool{}
	for i, t := range toks {
		if t.kind == 'w' || t.kind == 'q' {
			c.words[t.text] = true
		}
		if t.kind == 'w' {
			has[t.text] = true
			if adminFuncs[t.text] && i+1 < len(toks) && toks[i+1].text == "(" {
				c.Warnings = append(c.Warnings, "calls administrative function "+t.text)
			}
		}
	}
	first := toks[0].text
	if toks[0].kind != 'w' {
		return nil, bad("statement must start with a keyword")
	}
	if why, ok := blockedStarts[first]; ok {
		return nil, bad("%s is not allowed in the data explorer", why)
	}
	c.Statement = strings.ToUpper(first)
	body := toks
	switch {
	case first == "explain":
		// EXPLAIN ANALYZE executes the statement, so it takes the inner statement's kind.
		j := 1
		analyze := false
		if j < len(toks) && toks[j].text == "(" {
			for j < len(toks) && toks[j].text != ")" {
				if toks[j].text == "analyze" || toks[j].text == "analyse" {
					analyze = true
				}
				j++
			}
			j++
		}
		for j < len(toks) && map[string]bool{"analyze": true, "analyse": true, "verbose": true}[toks[j].text] {
			if toks[j].text != "verbose" {
				analyze = true
			}
			j++
		}
		if j >= len(toks) {
			return nil, bad("EXPLAIN needs a statement")
		}
		inner, err := Classify(joinTokens(sql, toks[j:]))
		if err != nil {
			return nil, err
		}
		c.Kind = "read"
		if analyze && inner.Kind != "read" {
			c.Kind, c.Destructive = inner.Kind, inner.Destructive
			c.Warnings = append(c.Warnings, "EXPLAIN ANALYZE executes the statement")
		}
		c.Warnings = append(c.Warnings, inner.Warnings...)
		return c, nil
	case readStarts[first]:
		c.Kind = "read"
		if has["insert"] || has["update"] || has["delete"] || has["merge"] {
			// WITH ... INSERT/UPDATE/DELETE: a data-modifying CTE is a write.
			for _, t := range toks {
				if t.kind == 'w' && writeStarts[t.text] {
					c.Kind = "write"
					c.Statement = "WITH " + strings.ToUpper(t.text)
					break
				}
			}
		}
		if first == "select" && has["into"] {
			c.Kind, c.Statement = "ddl", "SELECT INTO"
		}
	case writeStarts[first]:
		c.Kind = "write"
	case ddlStarts[first]:
		c.Kind = "ddl"
	default:
		return nil, bad("unsupported statement %q", strings.ToUpper(first))
	}
	c.Destructive, c.Warnings = destructive(first, body, has, c.Warnings)
	if len(c.Warnings) > 0 && c.Kind == "read" {
		for _, w := range c.Warnings {
			if strings.HasPrefix(w, "calls administrative function") {
				c.Kind = "write"
				break
			}
		}
	}
	return c, nil
}

func destructive(first string, toks []token, has map[string]bool, warnings []string) (bool, []string) {
	d := false
	switch first {
	case "drop":
		d, warnings = true, append(warnings, "DROP removes objects and their data")
	case "truncate":
		d, warnings = true, append(warnings, "TRUNCATE removes every row")
	case "delete", "update":
		if !has["where"] {
			d, warnings = true, append(warnings, strings.ToUpper(first)+" without WHERE affects every row")
		}
	case "alter":
		if has["drop"] {
			d, warnings = true, append(warnings, "ALTER ... DROP removes a column, constraint or object")
		}
		if has["type"] {
			warnings = append(warnings, "ALTER ... TYPE may rewrite the table and hold a lock")
		}
	case "merge":
		if has["delete"] {
			d, warnings = true, append(warnings, "MERGE with DELETE removes rows")
		}
	case "with":
		for i, t := range toks {
			if t.kind == 'w' && (t.text == "delete" || t.text == "update") {
				where := false
				for _, u := range toks[i+1:] {
					if u.kind == 'w' && u.text == "where" && u.depth == t.depth {
						where = true
						break
					}
					if u.kind == 'p' && u.text == ")" && u.depth < t.depth {
						break
					}
				}
				if !where {
					d, warnings = true, append(warnings, strings.ToUpper(t.text)+" without WHERE affects every row")
				}
			}
		}
	}
	return d, warnings
}

// joinTokens returns the original text from the first token on. Tokens do not keep offsets, so
// this re-finds the keyword in the source; it is only used for EXPLAIN's inner statement.
func joinTokens(sql string, toks []token) string {
	if len(toks) == 0 {
		return ""
	}
	low := strings.ToLower(sql)
	// The inner statement starts at the last occurrence of its first keyword that is followed
	// by the remaining tokens; the first occurrence after the options is good enough.
	kw := toks[0].text
	idx := strings.Index(low, kw)
	for idx >= 0 {
		cand := sql[idx:]
		if t, err := lex(cand); err == nil && len(t) == len(toks) {
			return cand
		}
		next := strings.Index(low[idx+1:], kw)
		if next < 0 {
			break
		}
		idx += next + 1
	}
	return sql
}
