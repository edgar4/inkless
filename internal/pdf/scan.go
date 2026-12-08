package pdf

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
)

const (
	maxNesting       = 32
	maxOpaqueDepth   = 10000
	maxStringOpeners = 16
	maxObjStmBytes   = 32 << 20
)

var (
	objStmRE    = regexp.MustCompile(`/Type\s*/ObjStm\b`)
	typeRefRE   = regexp.MustCompile(`/Type\s*\d+\s+\d+\s+R\b`)
	nameEscRE   = regexp.MustCompile(`#[0-9A-Fa-f]{2}`)
	commentRE   = regexp.MustCompile(`%[^\r\n]*`)
	flateOnlyRE = regexp.MustCompile(`/Filter\s*(?:/FlateDecode|\[\s*/FlateDecode\s*\])(?:[\s/>\[]|$)`)
	errNotSafe  = errors.New("pdf structure is not safe to parse")
	errTooLarge = errors.New("object stream is too large")
)

// scan checks b at byte level, without trusting the PDF parser, so that
// every position the parser may start from, including offsets planted in
// the cross-reference data, is safe: delimiters are balanced and nested at
// most maxNesting deep inside objects, and text the parser would read as
// tokens when started inside a comment, string or stream cannot open
// unbounded arrays or reach an unmatched endobj. Object streams are
// inflated and checked the same way.
func scan(b []byte) error {
	budget := maxObjStmBytes
	return scanTokens(b, false, &budget)
}

func isSpace(c byte) bool {
	return c == 0 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' '
}

func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func scanTokens(b []byte, inObjStm bool, budget *int) error {
	var stack []byte
	var dictStart, dictEnd int
	push := func(closer byte, at int) error {
		if len(stack) == 0 {
			dictStart = at
		}
		stack = append(stack, closer)
		if len(stack) > maxNesting {
			return fmt.Errorf("%w: nesting deeper than %d", errNotSafe, maxNesting)
		}
		return nil
	}
	pop := func(closer byte, at int) error {
		if len(stack) == 0 || stack[len(stack)-1] != closer {
			return fmt.Errorf("%w: unbalanced %q", errNotSafe, closer)
		}
		stack = stack[:len(stack)-1]
		if len(stack) == 0 {
			dictEnd = at
		}
		return nil
	}
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case isSpace(c):
			i++
		case c == '%':
			j := i
			for j < len(b) && b[j] != '\r' && b[j] != '\n' {
				j++
			}
			if bytes.ContainsAny(b[i:j], "[<") {
				return fmt.Errorf("%w: delimiter in comment", errNotSafe)
			}
			i = j
		case c == '(':
			end, err := scanString(b, i)
			if err != nil {
				return err
			}
			i = end
		case c == '<' && i+1 < len(b) && b[i+1] == '<':
			if err := push('>', i); err != nil {
				return err
			}
			i += 2
		case c == '<':
			j := i + 1
			for j < len(b) && b[j] != '>' {
				if h := b[j]; !isSpace(h) && (h < '0' || h > '9') && (h < 'a' || h > 'f') && (h < 'A' || h > 'F') {
					return fmt.Errorf("%w: bad hex string", errNotSafe)
				}
				j++
			}
			if j == len(b) {
				return fmt.Errorf("%w: unterminated hex string", errNotSafe)
			}
			i = j + 1
		case c == '>' && i+1 < len(b) && b[i+1] == '>':
			if err := pop('>', i+2); err != nil {
				return err
			}
			i += 2
		case c == '[':
			if err := push(']', i); err != nil {
				return err
			}
			i++
		case c == ']':
			if err := pop(']', i+1); err != nil {
				return err
			}
			i++
		case c == '/':
			j := i + 1
			for j < len(b) && !isSpace(b[j]) && !isDelim(b[j]) {
				j++
			}
			i = j
		case isDelim(c):
			return fmt.Errorf("%w: unexpected delimiter %q", errNotSafe, c)
		default:
			j := i
			for j < len(b) && !isSpace(b[j]) && !isDelim(b[j]) {
				j++
			}
			word := string(b[i:j])
			if word == "obj" {
				dictStart, dictEnd = 0, 0
			}
			var dict []byte
			if dictStart < dictEnd {
				dict = b[dictStart:dictEnd]
			}
			next, err := scanKeyword(b, word, j, len(stack) == 0, inObjStm, dict, budget)
			if err != nil {
				return err
			}
			i = next
		}
	}
	if len(stack) != 0 {
		return fmt.Errorf("%w: unterminated array or dictionary", errNotSafe)
	}
	return nil
}

func scanKeyword(b []byte, word string, next int, topLevel, inObjStm bool, dict []byte, budget *int) (int, error) {
	switch word {
	case "obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref":
		if !topLevel || inObjStm {
			return 0, fmt.Errorf("%w: misplaced %s", errNotSafe, word)
		}
	default:
		return next, nil
	}
	if word != "stream" {
		return next, nil
	}
	start := next
	if start < len(b) && b[start] == '\r' {
		start++
	}
	if start < len(b) && b[start] == '\n' {
		start++
	}
	n := bytes.Index(b[start:], []byte("endstream"))
	if n < 0 {
		return 0, fmt.Errorf("%w: unterminated stream", errNotSafe)
	}
	data := b[start : start+n]
	if err := scanOpaque(data); err != nil {
		return 0, err
	}
	dict = nameEscRE.ReplaceAllFunc(dict, func(e []byte) []byte {
		v, _ := strconv.ParseUint(string(e[1:]), 16, 8)
		return []byte{byte(v)}
	})
	uncommented := commentRE.ReplaceAll(dict, nil)
	if typeRefRE.Match(dict) || typeRefRE.Match(uncommented) {
		return 0, fmt.Errorf("%w: indirect stream type", errNotSafe)
	}
	if objStmRE.Match(dict) || objStmRE.Match(uncommented) {
		if err := scanObjStm(data, dict, budget); err != nil {
			return 0, err
		}
	}
	return start + n, nil
}

func scanOpaque(data []byte) error {
	if bytes.Contains(data, []byte("endobj")) {
		return fmt.Errorf("%w: endobj inside stream data", errNotSafe)
	}
	depth := 0
	for _, c := range data {
		switch c {
		case '[', '<':
			depth++
			if depth > maxOpaqueDepth {
				return fmt.Errorf("%w: delimiter flood in stream data", errNotSafe)
			}
		case ']', '>':
			depth = max(0, depth-1)
		}
	}
	return nil
}

func scanString(b []byte, start int) (int, error) {
	depth, openers := 0, 0
	for j := start; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				if bytes.Contains(b[start:j], []byte("endobj")) {
					return 0, fmt.Errorf("%w: endobj inside string", errNotSafe)
				}
				return j + 1, nil
			}
		case '[', '<':
			openers++
			if openers > maxStringOpeners {
				return 0, fmt.Errorf("%w: delimiter flood in string", errNotSafe)
			}
		}
	}
	return 0, fmt.Errorf("%w: unterminated string", errNotSafe)
}

func scanObjStm(data, dict []byte, budget *int) error {
	if bytes.Count(dict, []byte("/Filter")) != 1 || !flateOnlyRE.Match(dict) || bytes.Contains(dict, []byte("/DecodeParms")) {
		return fmt.Errorf("%w: unsupported object stream encoding", errNotSafe)
	}
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("%w: object stream: %w", errNotSafe, err)
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, int64(*budget)+1))
	if err != nil {
		return fmt.Errorf("%w: object stream: %w", errNotSafe, err)
	}
	if len(out) > *budget {
		return errTooLarge
	}
	*budget -= len(out)
	return scanTokens(out, true, budget)
}
