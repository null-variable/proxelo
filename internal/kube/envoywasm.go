package kube

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/null-variable/proxelo/internal/model"
)

// envoyWasm is the plugin of a wasm filter. Without one, requests are to
// be refused unless the filter fails open, as for a WasmPlugin.
func (b *builder) envoyWasm(e envoyEntry, clusters map[string]envoyAdded, ns string) (w *model.WasmPolicy, open bool, err error) {
	conf, _ := e.conf["config"].(map[string]any)
	policy, _ := conf["failure_policy"].(string)
	open = conf["fail_open"] == true || policy == "FAIL_OPEN"
	fail := func(err error) (*model.WasmPolicy, bool, error) { return nil, open, fmt.Errorf("wasm: %w", err) }
	vm, _ := conf["vm_config"].(map[string]any)
	code, _ := vm["code"].(map[string]any)
	remote, _ := code["remote"].(map[string]any)
	uri, _ := remote["http_uri"].(map[string]any)
	env, _ := vm["environment_variables"].(map[string]any)
	if err := cmp.Or(
		only(e.conf, "config"),
		only(conf, "name", "root_id", "configuration", "fail_open", "failure_policy", "reload_config", "vm_config"),
		only(vm, "vm_id", "runtime", "code", "configuration", "allow_precompiled", "nack_on_code_cache_miss", "environment_variables"),
		only(code, "remote"),
		only(env, "host_env_keys", "key_values"),
	); err != nil {
		return fail(err)
	}
	if vm["runtime"] == "envoy.wasm.runtime.null" {
		return fail(fmt.Errorf("plugins built into Envoy are not supported"))
	}
	p := &wasmPlugin{envoy: e.from, Metadata: e.from.Metadata}
	// One filter may have several plugins; each keeps its own module.
	p.Metadata.UID += "/" + strconv.Itoa(e.patch)
	p.Spec.URL, _ = uri["uri"].(string)
	p.Spec.SHA256, _ = remote["sha256"].(string)
	p.Spec.PluginName, _ = conf["root_id"].(string)
	if p.Spec.URL == "" {
		return fail(fmt.Errorf("vm_config.code.remote.http_uri.uri is required"))
	}
	if open {
		p.Spec.FailStrategy = "FAIL_OPEN"
	}
	spec := b.wasmSpec(p)
	if spec.Configuration, err = envoyText(conf["configuration"]); err != nil {
		return fail(fmt.Errorf("configuration: %w", err))
	}
	if spec.VMConfiguration, err = envoyText(vm["configuration"]); err != nil {
		return fail(fmt.Errorf("vm_config.configuration: %w", err))
	}
	if err := cmp.Or(decode(env["host_env_keys"], &spec.HostEnv), decode(env["key_values"], &spec.Env)); err != nil {
		return fail(err)
	}
	const token = "PROXELO_NODE_TOKEN"
	if slices.Contains(spec.HostEnv, token) {
		b.warnWasm(p, token+": the proxy's credential is not given to plugins")
		spec.HostEnv = slices.DeleteFunc(spec.HostEnv, func(k string) bool { return k == token })
	}
	got, err := b.wasmModule(p, spec)
	if err != nil {
		b.warnWasm(p, err.Error())
	}
	if got == nil {
		return nil, open, nil // reported
	}
	// Not from got: it may be the last that ran, and its upstreams gone.
	run := *got
	var problems []string
	run.Upstreams, problems = b.envoyUpstreams(jsonStrings([]byte(spec.Configuration)), clusters, ns)
	for _, problem := range problems {
		b.warnWasm(p, "configuration: "+problem)
	}
	return &run, open, nil
}

// envoyText is what a plugin gets of v, an Any: the text of a StringValue
// or BytesValue, the JSON of a Struct.
func envoyText(v any) (string, error) {
	if v == nil {
		return "", nil
	}
	typ, m := typedConfig(v)
	switch typ {
	case "google.protobuf.StringValue":
		s, _ := m["value"].(string)
		return s, nil
	case "google.protobuf.BytesValue":
		var b []byte
		err := decode(m["value"], &b)
		return string(b), err
	case "google.protobuf.Struct":
		b, err := json.Marshal(m["value"])
		return string(b), err
	}
	return "", fmt.Errorf("%s is not supported", cmp.Or(typ, fmt.Sprint(slices.Sorted(maps.Keys(m)))))
}
