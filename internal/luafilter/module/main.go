// Command module is Envoy's Lua HTTP filter as a proxy-wasm plugin, whose
// configuration is the script. In a plugin a script is held to the time and
// memory the proxy gives it, whatever it does.
//
// Build it with go generate ./internal/luafilter.
package main

import (
	"encoding/base64"
	"errors"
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
}

func (p *plugin) OnPluginStart(int) types.OnPluginStartStatus {
	conf, err := proxywasm.GetPluginConfiguration()
	if err != nil && !errors.Is(err, types.ErrorStatusNotFound) {
		proxywasm.LogCriticalf("script: %v", err)
		return types.OnPluginStartStatusFailed
	}
	if err := p.load(string(conf)); err != nil {
		proxywasm.LogCriticalf("script: %v", err)
		return types.OnPluginStartStatusFailed
	}
	return types.OnPluginStartStatusOK
}

func (p *plugin) NewHttpContext(uint32) types.HttpContext {
	return &stream{p: p, metadata: p.l.NewTable()}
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
			if h, ok := ud.Value.(*headerMap); ok {
				return h.pairs(l)
			}
		}
		l.Push(plain)
		l.Push(l.Get(1))
		l.Call(1, 3)
		return 3
	}))
	return p.l.DoString(script)
}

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
	// noBody: the request has none.
	noBody    bool
	inBody    bool
	bodySize  int
	responded bool
	metadata  *lua.LTable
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

func (s *stream) OnHttpResponseHeaders(int, bool) types.Action {
	s.response = true
	return s.run("envoy_on_response")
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
	err := l.CallByParam(lua.P{Fn: fn, Protect: true}, object(l, s, s.p.handle))
	l.SetTop(0)
	if s.responded {
		return types.ActionPause
	}
	if err != nil {
		proxywasm.LogErrorf("%s: %v", name, err)
	}
	return types.ActionContinue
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
		if s.response {
			l.RaiseError("the response body is not supported")
		}
		if s.noBody && !l.ToBool(2) {
			return 0
		}
		var b []byte
		if s.bodySize > 0 {
			var err error
			b, err = proxywasm.GetHttpRequestBody(0, s.bodySize)
			check(l, err)
		}
		l.Push(object(l, b, s.p.class(bufferMethods)))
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
	"httpCall":        unsupported("httpCall"),
	"bodyChunks":      unsupported("bodyChunks"),
	"trailers":        unsupported("trailers"),
	"metadata":        unsupported("metadata"),
	"connection":      unsupported("connection"),
	"importPublicKey": unsupported("importPublicKey"),
	"verifySignature": unsupported("verifySignature"),
}

var bufferMethods = map[string]lua.LGFunction{
	"length": func(l *lua.LState) int {
		l.Push(lua.LNumber(len(self[[]byte](l))))
		return 1
	},
	"getBytes": func(l *lua.LState) int {
		b, i, n := self[[]byte](l), l.CheckInt(2), l.CheckInt(3)
		if i < 0 || n < 0 || i > len(b) || n > len(b)-i {
			l.RaiseError("index/length must be >= 0 and (index + length) must be <= buffer size")
		}
		l.Push(lua.LString(b[i : i+n]))
		return 1
	},
	"setBytes": unsupported("setBytes"),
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
	"dynamicMetadata": func(l *lua.LState) int {
		s := self[*stream](l)
		l.Push(object(l, s, s.p.class(metadataMethods)))
		return 1
	},
}

// metadataMethods keep values from the request to the response.
var metadataMethods = map[string]lua.LGFunction{
	"get": func(l *lua.LState) int {
		l.Push(self[*stream](l).metadata.RawGetString(l.CheckString(2)))
		return 1
	},
	"set": func(l *lua.LState) int {
		m, name := self[*stream](l).metadata, l.CheckString(2)
		t, ok := m.RawGetString(name).(*lua.LTable)
		if !ok {
			t = l.NewTable()
			m.RawSetString(name, t)
		}
		t.RawSetString(l.CheckString(3), l.CheckAny(4))
		return 0
	},
}

// headerMap is the live header map of the request or the response.
type headerMap struct{ response bool }

func (h *headerMap) all(l *lua.LState) [][2]string {
	get := proxywasm.GetHttpRequestHeaders
	if h.response {
		get = proxywasm.GetHttpResponseHeaders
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

// change is a method that calls one of two functions with a name and value.
func change(request, response func(k, v string) error) lua.LGFunction {
	return func(l *lua.LState) int {
		h, k, v := self[*headerMap](l), l.CheckString(2), l.CheckString(3)
		if h.response {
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
	"add":     change(proxywasm.AddHttpRequestHeader, proxywasm.AddHttpResponseHeader),
	"replace": change(proxywasm.ReplaceHttpRequestHeader, proxywasm.ReplaceHttpResponseHeader),
	"remove": func(l *lua.LState) int {
		h, k := self[*headerMap](l), l.CheckString(2)
		if len(h.values(l, k)) == 0 {
			return 0
		}
		if h.response {
			check(l, proxywasm.RemoveHttpResponseHeader(k))
		} else {
			check(l, proxywasm.RemoveHttpRequestHeader(k))
		}
		return 0
	},
	"setHttp1ReasonPhrase": unsupported("setHttp1ReasonPhrase"),
}
