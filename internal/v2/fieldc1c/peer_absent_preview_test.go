//go:build fieldc1c

package fieldc1c

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Exercise the product's role dispatcher with both kinds of schema swaps.
// A shape-only preview must never become an instance.
func TestFieldPeerAbsentPreviewCannotIssue(t *testing.T) {
	const revision = "winkyou-gate-c1c-peer-absent/1"
	raw, err := os.ReadFile("testdata/peer-absent.preview.json")
	if err != nil {
		t.Fatal(err)
	}
	var preview map[string]any
	if json.Unmarshal(raw, &preview) != nil || preview["authority_schema_revision"] != revision {
		t.Fatal("unexpected preview fixture")
	}
	full, build, now := routerV2Fixture(t)
	doc, _, _ := fixtureDocument(t)
	doc.AuthoritySchemaRevision = revision
	v1 := encodeFixture(t, doc)
	full["authority_schema_revision"] = revision
	v2 := encodeFixture(t, full)
	inputs := map[string][]byte{
		"preview":       raw,
		"v1_as_preview": v1,
		"v2_as_preview": v2,
	}
	for _, schema := range []string{Schema, SchemaV2} {
		preview["authority_schema_revision"] = schema
		inputs["preview_as_"+schema] = encodeFixture(t, preview)
	}
	for _, role := range []string{"initiator", "responder", "router"} {
		t.Run(role, func(t *testing.T) {
			for name, payload := range inputs {
				v, err := validate(payload, role, now, build)
				if v != nil || !errors.Is(err, ErrInvalid) {
					t.Errorf("%s entered an existing authorization path", name)
				}
			}
		})
	}
}
