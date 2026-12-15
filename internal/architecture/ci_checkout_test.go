package architecture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Use the same reviewed commit for every checkout, including release jobs.
// Unrelated actions have their own policies.
func ciCheckoutAllowed(step ciGoSetupStep) bool {
	repo, _, _ := strings.Cut(strings.TrimSpace(step.Uses), "@")
	if !strings.EqualFold(strings.TrimSuffix(repo, "/"), "actions/checkout") {
		return true
	}
	return step.Uses == ciFieldCheckout && step.With["persist-credentials"] == "false"
}

func TestCICheckoutPolicy(t *testing.T) {
	dir := filepath.Join(repositoryRoot(t), ".github", "workflows")
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, f := range files {
		if ext := filepath.Ext(f.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var workflow struct {
			Jobs map[string]struct{ Steps []ciGoSetupStep }
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Fatal(err)
		}
		for job, j := range workflow.Jobs {
			for i, step := range j.Steps {
				if !ciCheckoutAllowed(step) {
					t.Errorf("%s/%s step %d must pin checkout and disable credential persistence", f.Name(), job, i+1)
				}
				if step.Uses == ciFieldCheckout {
					found++
				}
			}
		}
	}
	if found == 0 {
		t.Fatal("missing checkout steps")
	}
	t.Logf("checked %d pinned checkout steps", found)
}

func TestCICheckoutPolicyMutations(t *testing.T) {
	step := ciGoSetupStep{Uses: ciFieldCheckout, With: map[string]string{"persist-credentials": "false", "fetch-depth": "0"}}
	if !ciCheckoutAllowed(step) || !ciCheckoutAllowed(ciGoSetupStep{Uses: ciGoSetupAction}) {
		t.Fatal("valid action rejected")
	}
	for _, ref := range []string{
		"actions/checkout@v4", strings.ToUpper("actions/checkout") + "@main", "actions/checkout",
		ciFieldCheckout[:len(ciFieldCheckout)-1], ciFieldCheckout + "0", strings.Replace(ciFieldCheckout, "11d5", "11d6", 1),
	} {
		bad := step
		bad.Uses = ref
		if ciCheckoutAllowed(bad) {
			t.Errorf("accepted changed action %q", ref)
		}
	}
	for _, value := range []string{"true", "", "${{ github.event_name }}"} {
		step.With["persist-credentials"] = value
		if ciCheckoutAllowed(step) {
			t.Error("accepted credential persistence override")
		}
	}
	delete(step.With, "persist-credentials")
	if ciCheckoutAllowed(step) {
		t.Fatal("accepted implicit credential persistence")
	}
}
