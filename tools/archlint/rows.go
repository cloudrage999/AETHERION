package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
)

// uncheckedRows finds `for rows.Next()` loops whose function never looks at rows.Err()
// afterwards. Next also returns false when the connection drops or the statement times out,
// so without the check part of a result passes for all of it: entities look deleted and a
// backup looks complete.
func uncheckedRows(roots ...string) ([]string, error) {
	var out []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
					for _, pos := range rowLoops(fn.Body) {
						out = append(out, fmt.Sprintf("%s: rows.Next() without a rows.Err() check after the loop", fset.Position(pos)))
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func rowLoops(body *ast.BlockStmt) []token.Pos {
	type loop struct {
		name     string
		pos, end token.Pos
	}
	var loops []loop
	errs, sets := map[string][]token.Pos{}, map[string][]token.Pos{}
	call := func(e ast.Node, method string) string {
		c, ok := e.(*ast.CallExpr)
		if !ok || len(c.Args) != 0 {
			return ""
		}
		if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == method {
			if id, ok := s.X.(*ast.Ident); ok {
				return id.Name
			}
		}
		return ""
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.ForStmt:
			cond := v.Cond
			if b, ok := cond.(*ast.BinaryExpr); ok {
				cond = b.X
			}
			if cond != nil {
				if name := call(cond, "Next"); name != "" {
					loops = append(loops, loop{name, v.Pos(), v.End()})
				}
			}
		case *ast.CallExpr:
			if name := call(v, "Err"); name != "" {
				errs[name] = append(errs[name], v.Pos())
			}
		case *ast.AssignStmt:
			for _, l := range v.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					sets[id.Name] = append(sets[id.Name], v.Pos())
				}
			}
		}
		return true
	})
	var out []token.Pos
	for _, l := range loops {
		next := body.End() // the variable may be reused for another query
		for _, p := range sets[l.name] {
			if p > l.end && p < next {
				next = p
			}
		}
		ok := false
		for _, p := range errs[l.name] {
			ok = ok || (p > l.end && p < next)
		}
		if !ok {
			out = append(out, l.pos)
		}
	}
	return out
}
