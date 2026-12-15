package architecture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const ciUploadArtifact = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" // v7.0.2

// Use the same reviewed commits in release jobs and the timing composite.
func ciCheckoutAllowed(step ciGoSetupStep) bool {
	// Identify the repository before checking the exact reference. A
	// subpath (even "/.") must not bypass the pin or the credential rule.
	path, _, _ := strings.Cut(strings.TrimSpace(step.Uses), "@")
	owner, rest, _ := strings.Cut(path, "/")
	repo, _, _ := strings.Cut(rest, "/")
	switch strings.ToLower(owner + "/" + repo) {
	case "actions/checkout":
		return step.Uses == ciFieldCheckout && step.With["persist-credentials"] == "false"
	case "actions/upload-artifact":
		return step.Uses == ciUploadArtifact
	}
	return true
}

func TestCICheckoutPolicy(t *testing.T) {
	dir := filepath.Join(repositoryRoot(t), ".github", "workflows")
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found, uploads := 0, 0
	check := func(name string, steps []ciGoSetupStep) {
		t.Helper()
		for i, step := range steps {
			if !ciCheckoutAllowed(step) {
				t.Errorf("%s step %d must pin the reviewed action and disable checkout credential persistence", name, i+1)
			}
			switch step.Uses {
			case ciFieldCheckout:
				found++
			case ciUploadArtifact:
				uploads++
			}
		}
	}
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
			check(f.Name()+"/"+job, j.Steps)
		}
	}
	data, err := os.ReadFile(filepath.Join(repositoryRoot(t), ".github", "actions", "fixture-timing", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var composite struct {
		Runs struct{ Steps []ciGoSetupStep }
	}
	if err := yaml.Unmarshal(data, &composite); err != nil {
		t.Fatal(err)
	}
	check("fixture-timing", composite.Runs.Steps)
	if found == 0 || uploads == 0 {
		t.Fatal("missing checkout or artifact upload steps")
	}
	t.Logf("checked %d pinned checkout and %d upload steps", found, uploads)
}

func TestCICheckoutPolicyMutations(t *testing.T) {
	step := ciGoSetupStep{Uses: ciFieldCheckout, With: map[string]string{"persist-credentials": "false", "fetch-depth": "0"}}
	if !ciCheckoutAllowed(step) || !ciCheckoutAllowed(ciGoSetupStep{Uses: ciGoSetupAction}) {
		t.Fatal("valid action rejected")
	}
	for _, ref := range []string{
		"actions/checkout@v4", strings.ToUpper("actions/checkout") + "@main", "actions/checkout",
		"actions/checkout/." + "@v4", "actions/checkout/subdir" + "@main", "Actions/CheckOut//" + "@v4",
		"actions/upload-artifact/." + "@v4", "actions/upload-artifact/other" + "@main",
		ciFieldCheckout[:len(ciFieldCheckout)-1], ciFieldCheckout + "0", strings.Replace(ciFieldCheckout, "3d3c", "3d3d", 1),
		"actions/upload-artifact@v4", ciUploadArtifact + "0", ciUploadArtifact[:len(ciUploadArtifact)-1],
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
