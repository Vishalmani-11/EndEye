package javascript

import (
	"strconv"
	"strings"
)

type tokenKind int

const (
	tokenIdent tokenKind = iota
	tokenString
	tokenNumber
	tokenPunct
	tokenRegex
)

type token struct {
	kind tokenKind
	text string
	line int
	col  int
}

type lexer struct {
	source    string
	pos       int
	line      int
	col       int
	tokens    []token
	truncated bool
}

func tokenize(source string) ([]token, bool) {
	l := &lexer{source: source, line: 1, col: 1}
	for l.pos < len(source) {
		if len(l.tokens) >= MaxTokens {
			l.truncated = true
			break
		}
		c := source[l.pos]
		if c == '\n' {
			l.advance()
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
			l.advance()
			continue
		}
		if c == '/' && l.peek(1) == '/' {
			l.skipLineComment()
			continue
		}
		if c == '/' && l.peek(1) == '*' {
			l.skipBlockComment()
			continue
		}
		if c == '/' && l.regexAllowed() {
			l.scanRegex()
			continue
		}
		switch {
		case c == '\'' || c == '"':
			l.scanString(c)
		case c == '`':
			l.scanTemplate()
		case isIdentStart(c):
			l.scanIdent()
		case c >= '0' && c <= '9':
			l.scanNumber()
		default:
			l.emit(tokenPunct, string(c))
			l.advance()
		}
	}
	return l.tokens, l.truncated
}

func (l *lexer) emit(kind tokenKind, text string) {
	l.tokens = append(l.tokens, token{kind: kind, text: text, line: l.line, col: l.col})
}

func (l *lexer) advance() {
	if l.pos >= len(l.source) {
		return
	}
	if l.source[l.pos] == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	l.pos++
}

func (l *lexer) peek(offset int) byte {
	index := l.pos + offset
	if index < 0 || index >= len(l.source) {
		return 0
	}
	return l.source[index]
}

func (l *lexer) skipLineComment() {
	for l.pos < len(l.source) && l.source[l.pos] != '\n' {
		l.advance()
	}
}

func (l *lexer) skipBlockComment() {
	l.advance()
	l.advance()
	for l.pos < len(l.source) {
		if l.source[l.pos] == '*' && l.peek(1) == '/' {
			l.advance()
			l.advance()
			return
		}
		l.advance()
	}
}

// regexAllowed applies the conventional JavaScript lexer heuristic: a slash
// begins a regex literal only where an expression may begin. After an
// identifier, number, string, closing parenthesis or closing bracket, the
// slash is division.
func (l *lexer) regexAllowed() bool {
	if len(l.tokens) == 0 {
		return true
	}
	last := l.tokens[len(l.tokens)-1]
	switch last.kind {
	case tokenIdent:
		switch last.text {
		case "return", "typeof", "instanceof", "in", "of", "new", "delete",
			"void", "throw", "case", "do", "else", "yield", "await":
			return true
		default:
			return false
		}
	case tokenNumber, tokenString, tokenRegex:
		return false
	case tokenPunct:
		switch last.text {
		case ")":
			// A regex may begin a statement after a control-flow condition,
			// but after an ordinary call or grouping parenthesis the slash is
			// division.
			return l.parenStartsControl()
		case "]":
			return false
		default:
			return true
		}
	default:
		return false
	}
}

// parenStartsControl reports whether the last token closes a parenthesized
// control-flow condition such as if (x) or while (x).
func (l *lexer) parenStartsControl() bool {
	depth := 0
	for i := len(l.tokens) - 1; i >= 0; i-- {
		tok := l.tokens[i]
		if tok.kind != tokenPunct {
			continue
		}
		switch tok.text {
		case ")":
			depth++
		case "(":
			depth--
			if depth != 0 {
				continue
			}
			if i == 0 || l.tokens[i-1].kind != tokenIdent {
				return false
			}
			switch l.tokens[i-1].text {
			case "if", "while", "for", "with", "switch", "catch":
				return true
			default:
				return false
			}
		}
	}
	return false
}

// scanRegex consumes a regex literal without storing its body. Quotes, slashes
// and backticks inside a regex must never become JavaScript string tokens.
func (l *lexer) scanRegex() {
	startLine, startCol := l.line, l.col
	l.advance() // opening slash
	inClass := false
	for l.pos < len(l.source) {
		c := l.source[l.pos]
		if c == '\\' {
			l.advance()
			if l.pos < len(l.source) && l.source[l.pos] != '\n' {
				l.advance()
			}
			continue
		}
		if c == '\n' {
			break
		}
		if c == '[' {
			inClass = true
			l.advance()
			continue
		}
		if c == ']' {
			inClass = false
			l.advance()
			continue
		}
		if c == '/' && !inClass {
			l.advance()
			break
		}
		l.advance()
	}
	for l.pos < len(l.source) && isIdentPart(l.source[l.pos]) {
		l.advance()
	}
	l.tokens = append(l.tokens, token{kind: tokenRegex, line: startLine, col: startCol})
}

func (l *lexer) scanString(quote byte) {
	startLine, startCol := l.line, l.col
	l.advance()
	var b strings.Builder
	for l.pos < len(l.source) {
		c := l.source[l.pos]
		if c == '\\' {
			l.advance()
			if l.pos >= len(l.source) {
				break
			}
			l.decodeEscape(&b)
			continue
		}
		if c == quote {
			l.advance()
			break
		}
		if c == '\n' {
			// Malformed unterminated string. Preserve the token up to the
			// newline so later analysis still sees a bounded source.
			break
		}
		b.WriteByte(c)
		l.advance()
	}
	l.tokens = append(l.tokens, token{kind: tokenString, text: b.String(), line: startLine, col: startCol})
}

func (l *lexer) scanTemplate() {
	startLine, startCol := l.line, l.col
	l.advance()
	var b strings.Builder
	for l.pos < len(l.source) {
		c := l.source[l.pos]
		if c == '\\' {
			l.advance()
			if l.pos >= len(l.source) {
				break
			}
			l.decodeEscape(&b)
			continue
		}
		if c == '`' {
			l.advance()
			break
		}
		b.WriteByte(c)
		l.advance()
	}
	l.tokens = append(l.tokens, token{kind: tokenString, text: b.String(), line: startLine, col: startCol})
}

func (l *lexer) decodeEscape(b *strings.Builder) {
	c := l.source[l.pos]
	switch c {
	case 'n':
		b.WriteByte('\n')
		l.advance()
	case 'r':
		b.WriteByte('\r')
		l.advance()
	case 't':
		b.WriteByte('\t')
		l.advance()
	case 'b':
		b.WriteByte('\b')
		l.advance()
	case 'f':
		b.WriteByte('\f')
		l.advance()
	case 'v':
		b.WriteByte('\v')
		l.advance()
	case '0':
		b.WriteByte(0)
		l.advance()
	case 'x':
		l.advance()
		if l.pos+1 < len(l.source) {
			if value, err := strconv.ParseUint(l.source[l.pos:l.pos+2], 16, 8); err == nil {
				b.WriteByte(byte(value))
			}
			l.advance()
			l.advance()
		}
	case 'u':
		l.advance()
		if l.pos+3 < len(l.source) {
			if value, err := strconv.ParseUint(l.source[l.pos:l.pos+4], 16, 32); err == nil {
				b.WriteRune(rune(value))
			}
			for i := 0; i < 4 && l.pos < len(l.source); i++ {
				l.advance()
			}
		}
	case '\n':
		l.advance()
	default:
		b.WriteByte(c)
		l.advance()
	}
}

func (l *lexer) scanIdent() {
	startLine, startCol := l.line, l.col
	start := l.pos
	for l.pos < len(l.source) && isIdentPart(l.source[l.pos]) {
		l.advance()
	}
	l.tokens = append(l.tokens, token{kind: tokenIdent, text: l.source[start:l.pos], line: startLine, col: startCol})
}

func (l *lexer) scanNumber() {
	startLine, startCol := l.line, l.col
	start := l.pos
	for l.pos < len(l.source) {
		c := l.source[l.pos]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
			c == 'x' || c == 'X' || c == '.' || c == '_' {
			l.advance()
			continue
		}
		break
	}
	l.tokens = append(l.tokens, token{kind: tokenNumber, text: l.source[start:l.pos], line: startLine, col: startCol})
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c >= 0x80
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func hasNext(tokens []token, index int, parts ...string) bool {
	if index < 0 || index+len(parts) >= len(tokens) {
		return false
	}
	for i, part := range parts {
		if tokens[index+1+i].text != part {
			return false
		}
	}
	return true
}

func hasPrevious(tokens []token, index int, parts ...string) bool {
	if index < 0 || index-len(parts) < 0 {
		return false
	}
	for i, part := range parts {
		if tokens[index-1-i].text != part {
			return false
		}
	}
	return true
}

func matchingParen(tokens []token, open int) int {
	if open < 0 || open >= len(tokens) || tokens[open].text != "(" {
		return -1
	}
	depth := 0
	for i := open; i < len(tokens); i++ {
		if tokens[i].kind != tokenPunct {
			continue
		}
		switch tokens[i].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
