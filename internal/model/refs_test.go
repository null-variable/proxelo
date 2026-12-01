package model

import (
	"slices"
	"testing"
)

func TestRefsPostAction(t *testing.T) {
	post := &HTTPSettings{PostAction: &PostAction{Route: "rt_log"}}
	want := Ref{Kind: RouteKind.Plural, ID: "rt_log", Field: "spec.http.postAction.route"}
	for _, r := range []Resource{
		&Site{Spec: SiteSpec{HTTP: post}},
		&Route{Spec: RouteSpec{HTTP: post}},
	} {
		if refs := Refs(r); !slices.Contains(refs, want) {
			t.Errorf("Refs(%T) = %v, want %v among them", r, refs, want)
		}
	}
	// A URI target refers to nothing.
	uri := &Route{Spec: RouteSpec{HTTP: &HTTPSettings{PostAction: &PostAction{URI: "/x"}}}}
	if refs := Refs(uri); len(refs) != 0 {
		t.Errorf("Refs(uri post action) = %v, want none", refs)
	}
}
