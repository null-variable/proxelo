package model

import (
	"fmt"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
	exprv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/expr/v1"
)

// exprEnv is the CEL environment of route expressions: `request` is a
// proxelo.expr.v1.Request, with the standard library and the network
// extension. The proxy evaluates the same expressions with the same library;
// Go only type-checks them.
var exprEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Types(&exprv1.Request{}),
		cel.Variable("request", cel.ObjectType("proxelo.expr.v1.Request")),
		ext.Network(),
	)
})

// authEnv is exprEnv with `auth`, a proxelo.expr.v1.Auth, for authorization
// policies.
var authEnv = sync.OnceValues(func() (*cel.Env, error) {
	env, err := exprEnv()
	if err != nil {
		return nil, err
	}
	return env.Extend(
		cel.Types(&exprv1.Auth{}),
		cel.Variable("auth", cel.ObjectType("proxelo.expr.v1.Auth")),
	)
})

// logEnv is exprEnv with `response`, a proxelo.expr.v1.Response, for access
// logs.
var logEnv = sync.OnceValues(func() (*cel.Env, error) {
	env, err := exprEnv()
	if err != nil {
		return nil, err
	}
	return env.Extend(
		cel.Types(&exprv1.Response{}),
		cel.Variable("response", cel.ObjectType("proxelo.expr.v1.Response")),
	)
})

// CheckExpr parses and type-checks a route expression, which must be a bool.
func CheckExpr(src string) error { return checkExpr(exprEnv, src) }

// CheckAuthExpr is CheckExpr for the expressions of authorization policies.
func CheckAuthExpr(src string) error { return checkExpr(authEnv, src) }

// CheckLogExpr is CheckExpr for the expressions of access logs.
func CheckLogExpr(src string) error { return checkExpr(logEnv, src) }

func checkExpr(get func() (*cel.Env, error), src string) error {
	env, err := get()
	if err != nil {
		return err
	}
	ast, iss := env.Compile(src)
	if iss.Err() != nil {
		return iss.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return fmt.Errorf("must be a bool expression, not %s", ast.OutputType())
	}
	return nil
}
