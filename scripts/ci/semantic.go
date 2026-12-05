//go:build ignore

// Optional stdlib-only classifier, not part of the STL binary or its module
// dependency graph. It may only reduce qualification for proven unchanged
// tokens or direct human-rendering literals; otherwise the planner falls back.
package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/doc"
	"go/format"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
)

type lexeme struct {
	kind token.Token
	text string
}

// Do not reduce qualification for command-bearing or opaque guidance. Those
// literals can be consumed verbatim even in a human-rendering call.
func humanCopy(text string) bool {
	for _, marker := range []string{"://", "stl ", "sudo ", "bash ", "curl ", "\n", "\r", "\x1b"} {
		if strings.Contains(text, marker) {
			return false
		}
	}
	return true
}

func tokens(source string, display, testFile bool) ([]lexeme, bool) {
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, "source.go", source, parser.ParseComments)
	if err != nil {
		return nil, false
	}
	// Cgo preambles are code, not ordinary comments.
	for _, imp := range parsed.Imports {
		if imp.Path.Value == `"C"` {
			return nil, false
		}
	}
	file := set.File(parsed.Pos())
	copyOffsets := map[int]bool{}
	if display {
		ast.Inspect(parsed, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			fn, ok := call.Fun.(*ast.Ident)
			if !ok || fn.Obj != nil {
				return true
			}
			// Only the label/prose/title argument of established human-only
			// helpers, never a choice, input token, format, or field value.
			switch fn.Name {
			case "menuProse", "menuSection", "menuField", "menuActionSection":
				if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					text, err := strconv.Unquote(lit.Value)
					if err == nil && humanCopy(text) {
						copyOffsets[file.Offset(lit.Pos())] = true
					}
				}
			}
			return true
		})
	}
	var scan scanner.Scanner
	scan.Init(file, []byte(source), nil, scanner.ScanComments)
	var result []lexeme
	for {
		pos, kind, literal := scan.Scan()
		if kind == token.EOF {
			break
		}
		// Preserve every directive, block comment, legacy build constraint
		// and unusual comment. Ordinary line comments cannot change code.
		if kind == token.COMMENT && strings.HasPrefix(literal, "// ") &&
			!strings.HasPrefix(strings.TrimSpace(literal[2:]), "+build") &&
			!strings.HasPrefix(literal, "// Code generated ") {
			continue
		}
		if kind == token.STRING && copyOffsets[file.Offset(pos)] {
			literal = "<human-rendering-literal>"
		}
		result = append(result, lexeme{kind, literal})
	}
	// Go's Example tests use the final Output comment as executable test
	// data. Ordinary lexical comment equality alone is insufficient.
	// Use the same go/doc interpretation as go test, including multiline,
	// unordered and explicitly empty expectations.
	if testFile {
		for _, example := range doc.Examples(parsed) {
			result = append(result, lexeme{token.COMMENT, "example:" +
				strconv.Quote(example.Name) + ":" + strconv.Quote(example.Output) + ":" +
				strconv.FormatBool(example.Unordered) + ":" + strconv.FormatBool(example.EmptyOutput)})
		}
	}
	return result, scan.ErrorCount == 0
}

func buildPrefix(source string) string {
	set := token.NewFileSet()
	f, err := parser.ParseFile(set, "source.go", source, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return source
	}
	prefix := source[:set.Position(f.Package).Offset]
	if strings.Contains(prefix, "//go:build") || strings.Contains(prefix, "+build") {
		return prefix
	}
	return ""
}

func classify(path string, pair [2]string) string {
	if buildPrefix(pair[0]) != buildPrefix(pair[1]) {
		return ""
	}
	// Do not let a whitespace/comment-only route bypass formatting. If the
	// runner's preinstalled Go cannot parse/format it, use pinned full CI.
	formatted, err := format.Source([]byte(pair[1]))
	if err != nil || !bytes.Equal(formatted, []byte(pair[1])) {
		return ""
	}
	testFile := strings.HasSuffix(path, "_test.go")
	old, ok1 := tokens(pair[0], false, testFile)
	new, ok2 := tokens(pair[1], false, testFile)
	if ok1 && ok2 && slices.Equal(old, new) {
		return "comment"
	}
	if !strings.HasPrefix(path, "cmd/stl/menu_") || strings.HasSuffix(path, "_test.go") {
		return ""
	}
	old, ok1 = tokens(pair[0], true, false)
	new, ok2 = tokens(pair[1], true, false)
	if ok1 && ok2 && slices.Equal(old, new) {
		return "display"
	}
	return ""
}

func main() {
	var inputs map[string][2]string
	if json.NewDecoder(os.Stdin).Decode(&inputs) != nil {
		os.Exit(1)
	}
	result := map[string]string{}
	for path, pair := range inputs {
		if class := classify(path, pair); class != "" {
			result[path] = class
		}
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
}
