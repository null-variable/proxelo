package kube

import (
	"cmp"

	"github.com/null-variable/proxelo/internal/model"
)

// envoyProxyStatus is a proxy_status_config merged into old. Its name stays
// empty when it is the server_name.
func envoyProxyStatus(conf map[string]any, old *model.ProxyStatus) (*model.ProxyStatus, error) {
	// remove_connection_termination_details changes nothing: the proxy has
	// no such details.
	if err := only(conf, "remove_details", "remove_connection_termination_details", "remove_response_flags",
		"set_recommended_response_code", "literal_proxy_name"); err != nil {
		return nil, err
	}
	var c struct {
		NoDetails   bool   `json:"remove_details"`
		NoFlags     bool   `json:"remove_response_flags"`
		Recommended bool   `json:"set_recommended_response_code"`
		Name        string `json:"literal_proxy_name"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, err
	}
	out := &model.ProxyStatus{Name: c.Name, NoDetails: c.NoDetails, NoFlags: c.NoFlags, RecommendedStatus: c.Recommended}
	if old != nil {
		// False, the zero value, does not change what is there.
		out.Name = cmp.Or(out.Name, old.Name)
		out.NoDetails = out.NoDetails || old.NoDetails
		out.NoFlags = out.NoFlags || old.NoFlags
		out.RecommendedStatus = out.RecommendedStatus || old.RecommendedStatus
	}
	if out.Name == "" {
		return out, nil
	}
	return out, out.Check()
}
