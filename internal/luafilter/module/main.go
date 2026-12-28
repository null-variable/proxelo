// Command module is Envoy's Lua HTTP filter as a proxy-wasm plugin, whose
// configuration is the script and whose VM configuration is the route's
// metadata for the filter, a JSON object. In a plugin a script is held to the
// time and memory the proxy gives it, whatever it does.
//
// Build it with go generate ./internal/luafilter.
package main

import (
	"crypto"
	"crypto/rsa"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
	lua "github.com/yuin/gopher-lua"
)

func main() {}

func init() { proxywasm.SetVMContext(&vm{}) }

type vm struct{ types.DefaultVMContext }

func (*vm) NewPluginContext(uint32) types.PluginContext { return &plugin{} }

type plugin struct {
	types.DefaultPluginContext
	l        *lua.LState
	needBody bool
	// headers is the metatable of header maps, handle that of streams.
	headers, handle *lua.LTable
	metadata        routeMetadata
}

func (p *plugin) OnPluginStart(int) types.OnPluginStartStatus {
	conf, err := proxywasm.GetPluginConfiguration()
	if err != nil && !errors.Is(err, types.ErrorStatusNotFound) {
		proxywasm.LogCriticalf("script: %v", err)
		return types.OnPluginStartStatusFailed
	}
	meta, err := proxywasm.GetVMConfiguration()
	if err == nil && len(meta) > 0 {
		err = json.Unmarshal(meta, &p.metadata)
	}
	if err != nil && !errors.Is(err, types.ErrorStatusNotFound) {
		proxywasm.LogCriticalf("metadata: %v", err)
		return types.OnPluginStartStatusFailed
	}
	if err := p.load(string(conf)); err != nil {
		proxywasm.LogCriticalf("script: %v", err)
		return types.OnPluginStartStatusFailed
	}
	return types.OnPluginStartStatusOK
}

func (p *plugin) NewHttpContext(uint32) types.HttpContext {
	return &stream{p: p}
}

// load runs the script, which defines its functions.
func (p *plugin) load(script string) error {
	p.l = lua.NewState(lua.Options{SkipOpenLibs: true})
	p.needBody = strings.Contains(script, "body")
	for _, lib := range []struct {
		name string
		open lua.LGFunction
	}{
		{lua.BaseLibName, lua.OpenBase}, {lua.TabLibName, lua.OpenTable}, {lua.StringLibName, lua.OpenString},
		{lua.MathLibName, lua.OpenMath}, {lua.CoroutineLibName, lua.OpenCoroutine}, {lua.OsLibName, lua.OpenOs},
	} {
		if err := p.l.CallByParam(lua.P{Fn: p.l.NewFunction(lib.open), Protect: true}, lua.LString(lib.name)); err != nil {
			return err
		}
	}
	for _, name := range []string{"dofile", "loadfile", "require", "module"} {
		p.l.SetGlobal(name, lua.LNil)
	}
	// Of os, only what tells the time.
	os, clock := p.l.GetGlobal("os").(*lua.LTable), p.l.NewTable()
	for _, name := range []string{"time", "date", "clock", "difftime"} {
		clock.RawSetString(name, os.RawGetString(name))
	}
	p.l.SetGlobal("os", clock)
	// For the scripts the control plane writes.
	regexps := map[string]*regexp.Regexp{}
	compiled := func(l *lua.LState, expr string) *regexp.Regexp {
		re := regexps[expr]
		if re == nil {
			var err error
			if re, err = regexp.Compile(expr); err != nil {
				l.RaiseError("%v", err)
			}
			regexps[expr] = re
		}
		return re
	}
	p.l.SetGlobal("regexFullMatch", p.l.NewFunction(func(l *lua.LState) int {
		l.Push(lua.LBool(compiled(l, l.CheckString(2)).MatchString(l.CheckString(1))))
		return 1
	}))
	p.l.SetGlobal("regexReplace", p.l.NewFunction(func(l *lua.LState) int {
		l.Push(lua.LString(compiled(l, l.CheckString(2)).ReplaceAllString(l.CheckString(1), l.CheckString(3))))
		return 1
	}))
	// nil for what is not base64.
	p.l.SetGlobal("base64Decode", p.l.NewFunction(func(l *lua.LState) int {
		if v, err := base64.StdEncoding.DecodeString(l.CheckString(1)); err == nil {
			l.Push(lua.LString(v))
		} else {
			l.Push(lua.LNil)
		}
		return 1
	}))
	for name, f := range filterFuncs {
		p.l.SetGlobal(name, p.l.NewFunction(f))
	}
	p.l.SetGlobal("print", p.l.NewFunction(func(l *lua.LState) int {
		var out []string
		for i := 1; i <= l.GetTop(); i++ {
			out = append(out, l.ToStringMeta(l.Get(i)).String())
		}
		proxywasm.LogInfo(strings.Join(out, "\t"))
		return 0
	}))
	p.headers = p.class(headerMethods)
	p.handle = p.class(streamMethods)
	// Envoy's LuaJIT has pairs() ask the object, which Lua 5.1 does not.
	plain := p.l.GetGlobal("pairs")
	p.l.SetGlobal("pairs", p.l.NewFunction(func(l *lua.LState) int {
		if ud, ok := l.Get(1).(*lua.LUserData); ok {
			switch v := ud.Value.(type) {
			case *headerMap:
				return v.pairs(l)
			case routeMetadata:
				return v.pairs(l)
			}
		}
		l.Push(plain)
		l.Push(l.Get(1))
		l.Call(1, 3)
		return 3
	}))
	if err := p.l.DoString(protected); err != nil {
		return err
	}
	return p.l.DoString(script)
}

// protected replaces pcall and xpcall with ones a script may wait for an
// httpCall in, as LuaJIT's allow.
const protected = `
local create, resume, status, yield = coroutine.create, coroutine.resume, coroutine.status, coroutine.yield
local function finish(co, ok, ...)
  if not ok then return false, ... end
  if status(co) == "dead" then return true, ... end
  return finish(co, resume(co, yield(...)))
end
function pcall(f, ...)
  local co = create(function(...) return f(...) end)
  return finish(co, resume(co, ...))
end
local function handled(handler, ok, ...)
  if ok then return true, ... end
  return false, handler(...)
end
local pcall = pcall
function xpcall(f, handler) return handled(handler, pcall(f)) end
`

func (p *plugin) class(methods map[string]lua.LGFunction) *lua.LTable {
	mt := p.l.NewTable()
	mt.RawSetString("__index", p.l.SetFuncs(p.l.NewTable(), methods))
	return mt
}

// object is v as a value with the methods of mt.
func object(l *lua.LState, v any, mt *lua.LTable) *lua.LUserData {
	ud := l.NewUserData()
	ud.Value, ud.Metatable = v, mt
	return ud
}

func self[T any](l *lua.LState) T {
	v, ok := l.CheckUserData(1).Value.(T)
	if !ok {
		l.ArgError(1, "called on another object")
	}
	return v
}

// check raises err in the script.
func check(l *lua.LState, err error) {
	if err != nil {
		l.RaiseError("%v", err)
	}
}

// stream is one request with its response.
type stream struct {
	types.DefaultHttpContext
	p        *plugin
	response bool
	// noBody: the request, or the response, has none.
	noBody    bool
	inBody    bool
	bodySize  int
	responded bool
	// waiting: the script stopped for the answer to an httpCall.
	waiting bool
	next    func(answer ...lua.LValue) types.Action
	// untilTrailers: it stopped for the response's trailers instead, which
	// does not hold the response up.
	untilTrailers bool
	trailers      lua.LValue
}

func (s *stream) OnHttpRequestHeaders(_ int, end bool) types.Action {
	if s.noBody = end; s.p.needBody && !end {
		// The script runs once, when the body it may ask for is there.
		return types.ActionPause
	}
	return s.run("envoy_on_request")
}

func (s *stream) OnHttpRequestBody(size int, end bool) types.Action {
	if !s.p.needBody || s.inBody {
		return types.ActionContinue
	}
	if !end {
		return types.ActionPause
	}
	s.inBody, s.bodySize = true, size
	return s.run("envoy_on_request")
}

func (s *stream) OnHttpResponseHeaders(_ int, end bool) types.Action {
	s.response, s.inBody, s.bodySize = true, false, 0
	if s.noBody = end; s.p.needBody && !end {
		return types.ActionPause
	}
	return s.run("envoy_on_response")
}

func (s *stream) OnHttpResponseBody(size int, end bool) types.Action {
	if !s.p.needBody || s.inBody {
		return types.ActionContinue
	}
	if !end {
		return types.ActionPause
	}
	s.inBody, s.bodySize = true, size
	return s.run("envoy_on_response")
}

func (s *stream) OnHttpResponseTrailers(int) types.Action {
	return s.gotTrailers(object(s.p.l, &headerMap{response: true, trailers: true}, s.p.headers))
}

// OnHttpStreamDone: a response that ended without trailers has none.
func (s *stream) OnHttpStreamDone() { s.gotTrailers(lua.LNil) }

// gotTrailers goes on with a script that waits for the trailers.
func (s *stream) gotTrailers(t lua.LValue) types.Action {
	s.trailers = t
	if !s.untilTrailers {
		return types.ActionContinue
	}
	next := s.next
	s.untilTrailers, s.next = false, nil
	return next(t)
}

// run calls the script's function name. As in Envoy, one that fails is
// logged and the request goes on.
func (s *stream) run(name string) types.Action {
	l := s.p.l
	fn, ok := l.GetGlobal(name).(*lua.LFunction)
	if !ok {
		return types.ActionContinue
	}
	s.responded = false
	th, _ := l.NewThread()
	return s.resume(name, th, fn, object(l, s, s.p.handle))
}

// resume runs the script in th until it ends or waits for an httpCall.
func (s *stream) resume(name string, th *lua.LState, fn *lua.LFunction, args ...lua.LValue) types.Action {
	s.waiting = false
	state, err, _ := s.p.l.Resume(th, fn, args...)
	s.p.l.SetTop(0)
	switch {
	case s.responded:
		return types.ActionPause
	case state == lua.ResumeYield && s.waiting:
		s.next = func(answer ...lua.LValue) types.Action { return s.resume(name, th, fn, answer...) }
		if s.untilTrailers {
			return types.ActionContinue
		}
		return types.ActionPause
	case state == lua.ResumeYield:
		proxywasm.LogErrorf("%s: script performed an unexpected yield", name)
	case err != nil:
		proxywasm.LogErrorf("%s: %v", name, err)
	}
	return types.ActionContinue
}

// call is httpCall(cluster, headers, body, timeout_ms, asynchronous), or with
// a table of options as the last argument.
func call(l *lua.LState) int {
	s := self[*stream](l)
	cluster, given, body := l.CheckString(2), l.CheckTable(3), l.OptString(4, "")
	timeout := l.CheckInt(5)
	if timeout < 0 {
		l.ArgError(5, "http call timeout must be >= 0")
	}
	async, duplicates := lua.LVAsBool(l.Get(6)), false
	if o, ok := l.Get(6).(*lua.LTable); ok {
		async = lua.LVAsBool(o.RawGetString("asynchronous"))
		duplicates = lua.LVAsBool(o.RawGetString("return_duplicate_headers"))
	}
	var headers [][2]string
	required := map[string]bool{":method": true, ":path": true, ":authority": true}
	given.ForEach(func(k, v lua.LValue) {
		delete(required, k.String())
		if t, ok := v.(*lua.LTable); ok {
			t.ForEach(func(_, v lua.LValue) { headers = append(headers, [2]string{k.String(), v.String()}) })
			return
		}
		headers = append(headers, [2]string{k.String(), v.String()})
	})
	if len(required) > 0 {
		l.RaiseError("http call headers must include ':method', ':path', and ':authority'")
	}
	_, err := proxywasm.DispatchHttpCall(cluster, headers, []byte(body), nil, uint32(timeout), func(_, size, _ int) {
		if !async {
			s.answered(size, duplicates)
		}
	})
	if err != nil {
		l.RaiseError("http call to cluster %q: %v", cluster, err)
	}
	if async {
		return 0
	}
	s.waiting = true
	return l.Yield()
}

// answered goes on with the script after its httpCall. A call that failed
// is a 503, as in Envoy.
func (s *stream) answered(size int, duplicates bool) {
	next := s.next
	if next == nil {
		return
	}
	s.next = nil
	list, _ := proxywasm.GetHttpCallResponseHeaders()
	var body []byte
	if len(list) == 0 {
		list, body = [][2]string{{":status", "503"}}, []byte("upstream failure")
	} else if size > 0 {
		var err error
		if body, err = proxywasm.GetHttpCallResponseBody(0, size); err != nil {
			proxywasm.LogErrorf("http call: %v", err)
		}
	}
	headers := s.p.l.NewTable()
	for _, h := range list {
		value := lua.LValue(lua.LString(h[1]))
		if old := headers.RawGetString(h[0]); duplicates && old != lua.LNil {
			t, ok := old.(*lua.LTable)
			if !ok {
				t = s.p.l.NewTable()
				t.Append(old)
			}
			t.Append(value)
			value = t
		}
		headers.RawSetString(h[0], value)
	}
	response := s.response
	if next(headers, lua.LString(body)) == types.ActionPause {
		return
	}
	resume := proxywasm.ResumeHttpRequest
	if response {
		resume = proxywasm.ResumeHttpResponse
	}
	if err := resume(); err != nil {
		proxywasm.LogErrorf("http call: %v", err)
	}
}

func logs(log func(string)) lua.LGFunction {
	return func(l *lua.LState) int {
		log(l.CheckString(2))
		return 0
	}
}

func unsupported(name string) lua.LGFunction {
	return func(l *lua.LState) int {
		l.RaiseError("%s is not supported", name)
		return 0
	}
}

var streamMethods = map[string]lua.LGFunction{
	"headers": func(l *lua.LState) int {
		s := self[*stream](l)
		l.Push(object(l, &headerMap{response: s.response}, s.p.headers))
		return 1
	},
	"body": func(l *lua.LState) int {
		s := self[*stream](l)
		if s.noBody && !l.ToBool(2) {
			return 0
		}
		l.Push(s.body(l))
		return 1
	},
	// The body is there whole, so it is one chunk.
	"bodyChunks": func(l *lua.LState) int {
		s := self[*stream](l)
		done := s.noBody
		l.Push(l.NewFunction(func(l *lua.LState) int {
			if done {
				return 0
			}
			done = true
			l.Push(s.body(l))
			return 1
		}))
		return 1
	},
	"respond": func(l *lua.LState) int {
		s := self[*stream](l)
		status, headers := uint32(0), [][2]string{}
		l.CheckTable(2).ForEach(func(k, v lua.LValue) {
			if k.String() == ":status" {
				n, _ := strconv.ParseUint(v.String(), 10, 32)
				status = uint32(n)
				return
			}
			if t, ok := v.(*lua.LTable); ok {
				t.ForEach(func(_, v lua.LValue) { headers = append(headers, [2]string{k.String(), v.String()}) })
				return
			}
			headers = append(headers, [2]string{k.String(), v.String()})
		})
		if status < 200 || status > 599 {
			l.RaiseError(":status must be between 200-599")
		}
		check(l, proxywasm.SendHttpResponse(status, headers, []byte(l.OptString(3, "")), -1))
		s.responded = true
		// Nothing after respond runs.
		l.RaiseError("responded")
		return 0
	},
	"streamInfo": func(l *lua.LState) int {
		s := self[*stream](l)
		l.Push(object(l, s, s.p.class(infoMethods)))
		return 1
	},
	"logTrace":    logs(proxywasm.LogTrace),
	"logDebug":    logs(proxywasm.LogDebug),
	"logInfo":     logs(proxywasm.LogInfo),
	"logWarn":     logs(proxywasm.LogWarn),
	"logErr":      logs(proxywasm.LogError),
	"logCritical": logs(proxywasm.LogCritical),
	"base64Escape": func(l *lua.LState) int {
		l.Push(lua.LString(base64.StdEncoding.EncodeToString([]byte(l.CheckString(2)))))
		return 1
	},
	"timestamp": func(l *lua.LState) int {
		l.Push(lua.LNumber(time.Now().UnixMilli()))
		return 1
	},
	"httpCall": call,
	// The proxy sends no request trailers on, so requests have none.
	"trailers": func(l *lua.LState) int {
		s := self[*stream](l)
		switch {
		case !s.response:
			l.Push(lua.LNil)
			return 1
		case s.trailers != nil:
			l.Push(s.trailers)
			return 1
		}
		s.waiting, s.untilTrailers = true, true
		return l.Yield()
	},
	"metadata": func(l *lua.LState) int {
		s := self[*stream](l)
		l.Push(object(l, s.p.metadata, s.p.class(routeMetadataMethods)))
		return 1
	},
	"connection": func(l *lua.LState) int {
		s := self[*stream](l)
		l.Push(object(l, s, s.p.class(connectionMethods)))
		return 1
	},
	"importPublicKey": importPublicKey,
	"verifySignature": verifySignature,
}

// connectionMethods: a waypoint gets requests out of ztunnel's tunnel, so
// the connection itself has no TLS, for which Envoy gives nil too.
var connectionMethods = map[string]lua.LGFunction{
	"ssl": func(l *lua.LState) int {
		l.Push(lua.LNil)
		return 1
	},
}

// publicKey is what importPublicKey made of a DER key; nil if it is none.
type publicKey struct{ key *rsa.PublicKey }

// sized is the string argument i cut to the length in the argument after it.
func sized(l *lua.LState, i int) string {
	v, n := l.CheckString(i), l.CheckInt(i+1)
	if n < 0 || n > len(v) {
		l.ArgError(i+1, "longer than the string")
	}
	return v[:n]
}

func importPublicKey(l *lua.LState) int {
	s := self[*stream](l)
	k := &publicKey{}
	if key, err := x509.ParsePKIXPublicKey([]byte(sized(l, 2))); err == nil {
		k.key, _ = key.(*rsa.PublicKey)
	}
	l.Push(object(l, k, s.p.class(nil)))
	return 1
}

var hashes = map[string]crypto.Hash{
	"sha1": crypto.SHA1, "sha224": crypto.SHA224, "sha256": crypto.SHA256,
	"sha384": crypto.SHA384, "sha512": crypto.SHA512,
}

// verifySignature takes a hash's name, a key, a signature and the data, the
// latter two with their lengths. It returns whether the signature is right
// and, if not, why.
func verifySignature(l *lua.LState) int {
	self[*stream](l)
	fail := func(why string) int {
		l.Push(lua.LFalse)
		l.Push(lua.LString(why))
		return 2
	}
	name := l.CheckString(2)
	k, ok := l.CheckUserData(3).Value.(*publicKey)
	if !ok {
		l.ArgError(3, "not a public key")
	}
	signature, data := sized(l, 4), sized(l, 6)
	hash, ok := hashes[strings.ToLower(name)]
	if !ok {
		return fail(name + " is not supported.")
	}
	if k.key == nil {
		return fail("Failed to initialize digest verify.")
	}
	h := hash.New()
	h.Write([]byte(data))
	if rsa.VerifyPKCS1v15(k.key, hash, h.Sum(nil), []byte(signature)) != nil {
		return fail("Failed to verify digest.")
	}
	l.Push(lua.LTrue)
	l.Push(lua.LString(""))
	return 2
}

// body is the buffered body, as the script has it now.
func (s *stream) body(l *lua.LState) *lua.LUserData {
	var b []byte
	if s.bodySize > 0 {
		var err error
		if s.response {
			b, err = proxywasm.GetHttpResponseBody(0, s.bodySize)
		} else {
			b, err = proxywasm.GetHttpRequestBody(0, s.bodySize)
		}
		check(l, err)
	}
	return object(l, &buffer{s, b}, s.p.class(bufferMethods))
}

// buffer is the body of s's request or response.
type buffer struct {
	s *stream
	b []byte
}

var bufferMethods = map[string]lua.LGFunction{
	"length": func(l *lua.LState) int {
		l.Push(lua.LNumber(len(self[*buffer](l).b)))
		return 1
	},
	"getBytes": func(l *lua.LState) int {
		b, i, n := self[*buffer](l).b, l.CheckInt(2), l.CheckInt(3)
		if i < 0 || n < 0 || i > len(b) || n > len(b)-i {
			l.RaiseError("index/length must be >= 0 and (index + length) must be <= buffer size")
		}
		l.Push(lua.LString(b[i : i+n]))
		return 1
	},
	"setBytes": func(l *lua.LState) int {
		b := self[*buffer](l)
		b.b = []byte(l.CheckString(2))
		if b.s.response {
			check(l, proxywasm.ReplaceHttpResponseBody(b.b))
		} else {
			check(l, proxywasm.ReplaceHttpRequestBody(b.b))
		}
		b.s.bodySize = len(b.b)
		l.Push(lua.LNumber(len(b.b)))
		return 1
	},
}

func property(path ...string) lua.LGFunction {
	return func(l *lua.LState) int {
		v, err := proxywasm.GetProperty(path)
		check(l, err)
		l.Push(lua.LString(v))
		return 1
	}
}

var infoMethods = map[string]lua.LGFunction{
	"protocol":                      property("request", "protocol"),
	"downstreamRemoteAddress":       property("source", "address"),
	"downstreamDirectRemoteAddress": property("source", "address"),
	"downstreamLocalAddress":        property("destination", "address"),
	"downstreamSslConnection":       connectionMethods["ssl"],
	"dynamicMetadata": func(l *lua.LState) int {
		s := self[*stream](l)
		l.Push(object(l, s, s.p.class(metadataMethods)))
		return 1
	},
}

// dynamicMetadata is the property the filters of a request share, in JSON.
var dynamicMetadata = []string{"dynamic_metadata"}

func readMetadata(l *lua.LState) map[string]map[string]any {
	m := map[string]map[string]any{}
	v, err := proxywasm.GetProperty(dynamicMetadata)
	if errors.Is(err, types.ErrorStatusNotFound) {
		return m
	}
	check(l, err)
	check(l, json.Unmarshal(v, &m))
	return m
}

func writeMetadata(l *lua.LState, m map[string]map[string]any) {
	conf, err := json.Marshal(m)
	check(l, err)
	check(l, proxywasm.SetProperty(dynamicMetadata, conf))
}

// metadataMethods keep values from the request to the response, and for the
// filters that follow.
var metadataMethods = map[string]lua.LGFunction{
	"get": func(l *lua.LState) int {
		if ns, ok := readMetadata(l)[l.CheckString(2)]; ok {
			l.Push(value(l, ns))
		} else {
			l.Push(lua.LNil)
		}
		return 1
	},
	"set": func(l *lua.LState) int {
		m, name := readMetadata(l), l.CheckString(2)
		if m[name] == nil {
			m[name] = map[string]any{}
		}
		v, err := plain(l.CheckAny(4), 0)
		check(l, err)
		m[name][l.CheckString(3)] = v
		writeMetadata(l, m)
		return 0
	},
}

// plain is v as JSON has it, the reverse of value.
func plain(v lua.LValue, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("metadata is nested too deeply")
	}
	switch v := v.(type) {
	case *lua.LNilType:
		return nil, nil
	case lua.LString:
		return string(v), nil
	case lua.LNumber:
		return float64(v), nil
	case lua.LBool:
		return bool(v), nil
	case *lua.LTable:
		var err error
		if n := v.Len(); n > 0 {
			list := make([]any, n)
			for i := range list {
				if list[i], err = plain(v.RawGetInt(i+1), depth+1); err != nil {
					return nil, err
				}
			}
			return list, nil
		}
		m := map[string]any{}
		v.ForEach(func(k, e lua.LValue) {
			if err == nil {
				m[k.String()], err = plain(e, depth+1)
			}
		})
		return m, err
	}
	return nil, errors.New("metadata cannot hold a " + v.Type().String())
}

// routeMetadata is what the route's metadata has for the filter.
type routeMetadata map[string]any

var routeMetadataMethods = map[string]lua.LGFunction{
	"get": func(l *lua.LState) int {
		l.Push(value(l, self[routeMetadata](l)[l.CheckString(2)]))
		return 1
	},
}

func (m routeMetadata) pairs(l *lua.LState) int {
	keys := slices.Sorted(maps.Keys(m))
	l.Push(l.NewFunction(func(l *lua.LState) int {
		if len(keys) == 0 {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(keys[0]))
		l.Push(value(l, m[keys[0]]))
		keys = keys[1:]
		return 2
	}))
	return 1
}

// value is v, parsed JSON, in Lua.
func value(l *lua.LState, v any) lua.LValue {
	switch v := v.(type) {
	case string:
		return lua.LString(v)
	case float64:
		return lua.LNumber(v)
	case bool:
		return lua.LBool(v)
	case []any:
		t := l.NewTable()
		for i, e := range v {
			t.RawSetInt(i+1, value(l, e))
		}
		return t
	case map[string]any:
		t := l.NewTable()
		for k, e := range v {
			t.RawSetString(k, value(l, e))
		}
		return t
	}
	return lua.LNil
}

// headerMap is the live header map of the request or the response.
type headerMap struct{ response, trailers bool }

func (h *headerMap) all(l *lua.LState) [][2]string {
	get := proxywasm.GetHttpRequestHeaders
	if h.response {
		get = proxywasm.GetHttpResponseHeaders
	}
	if h.trailers {
		get = proxywasm.GetHttpResponseTrailers
	}
	hs, err := get()
	check(l, err)
	return hs
}

func (h *headerMap) values(l *lua.LState, name string) []string {
	var out []string
	for _, e := range h.all(l) {
		if strings.EqualFold(e[0], name) {
			out = append(out, e[1])
		}
	}
	return out
}

func (h *headerMap) pairs(l *lua.LState) int {
	hs, i := h.all(l), 0
	l.Push(l.NewFunction(func(l *lua.LState) int {
		if i == len(hs) {
			l.Push(lua.LNil)
			return 1
		}
		l.Push(lua.LString(strings.ToLower(hs[i][0])))
		l.Push(lua.LString(hs[i][1]))
		i++
		return 2
	}))
	return 1
}

// change is a method that calls one of three functions with a name and value.
func change(request, response, trailer func(k, v string) error) lua.LGFunction {
	return func(l *lua.LState) int {
		h, k, v := self[*headerMap](l), l.CheckString(2), l.CheckString(3)
		if h.trailers {
			check(l, trailer(k, v))
		} else if h.response {
			check(l, response(k, v))
		} else {
			check(l, request(k, v))
		}
		return 0
	}
}

var headerMethods = map[string]lua.LGFunction{
	"get": func(l *lua.LState) int {
		vs := self[*headerMap](l).values(l, l.CheckString(2))
		if len(vs) == 0 {
			l.Push(lua.LNil)
		} else {
			l.Push(lua.LString(strings.Join(vs, ",")))
		}
		return 1
	},
	"getAtIndex": func(l *lua.LState) int {
		vs, i := self[*headerMap](l).values(l, l.CheckString(2)), l.CheckInt(3)
		if i < 0 || i >= len(vs) {
			l.Push(lua.LNil)
		} else {
			l.Push(lua.LString(vs[i]))
		}
		return 1
	},
	"getNumValues": func(l *lua.LState) int {
		l.Push(lua.LNumber(len(self[*headerMap](l).values(l, l.CheckString(2)))))
		return 1
	},
	"add":     change(proxywasm.AddHttpRequestHeader, proxywasm.AddHttpResponseHeader, proxywasm.AddHttpResponseTrailer),
	"replace": change(proxywasm.ReplaceHttpRequestHeader, proxywasm.ReplaceHttpResponseHeader, proxywasm.ReplaceHttpResponseTrailer),
	"remove": func(l *lua.LState) int {
		h, k := self[*headerMap](l), l.CheckString(2)
		if len(h.values(l, k)) == 0 {
			return 0
		}
		if h.trailers {
			check(l, proxywasm.RemoveHttpResponseTrailer(k))
		} else if h.response {
			check(l, proxywasm.RemoveHttpResponseHeader(k))
		} else {
			check(l, proxywasm.RemoveHttpRequestHeader(k))
		}
		return 0
	},
	// Requests have none, and an empty one leaves the usual.
	"setHttp1ReasonPhrase": func(l *lua.LState) int {
		h, phrase := self[*headerMap](l), l.CheckString(2)
		if h.response && !h.trailers && phrase != "" {
			check(l, proxywasm.SetProperty([]string{"response", "reason"}, []byte(phrase)))
		}
		return 0
	},
}
