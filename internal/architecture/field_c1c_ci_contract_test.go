package architecture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const ciFieldCheckout = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262" // v4.4.0

func TestFieldC1cPinnedCheckout(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repositoryRoot(t), ".github", "workflows", "field-c1c.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []ciGoSetupStep
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"peer-absent", "field-c1c"} {
		steps := workflow.Jobs[name].Steps
		if len(steps) == 0 || steps[0].Uses != ciFieldCheckout || steps[0].With["persist-credentials"] != "false" {
			t.Fatalf("%s must use the reviewed checkout without persisting credentials", name)
		}
		for _, step := range steps[1:] {
			repo, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(step.Uses)), "@")
			if repo == "actions/checkout" || strings.HasPrefix(repo, "actions/checkout/") {
				t.Fatalf("extra checkout in %s", name)
			}
		}
	}
}

func TestFieldC1cRequiredCIBudgetAndAuthority(t *testing.T) {
	// The baseline preparation/build measurement is CI run 35594822353.
	// The expanded unit race was measured locally after adding cmd/wink/cmd,
	// internal/governor, and internal/v2/gatecorchestrator: 343s wall clock.
	// These are build/unit measurements only, not field I/O.
	const baselinePreparation = 63 * time.Second
	const symbolProof = 56 * time.Second
	const secondBuild = 23 * time.Second
	const expandedUnitRace = 343 * time.Second
	// The matrix term is the step's own -test.timeout=4m bound rather than
	// the 47s measured with peer-absent and both real mutations (first push
	// job 116764303085; discovery job 116761412269 took 287s): a job cap
	// derived from the bound can never pre-empt the test timeout's dump.
	const isolatedMatrix = 4 * time.Minute
	// Full-launcher version/ledger GREEN plus the real late-netns mutation:
	// first PR job 116763390045 measured 4s (whole job 296s, below 80% of
	// the 16-minute cap). The existing cap formula is unchanged.
	const roleViewProof = 4 * time.Second
	const oldImageBuild = 23 * time.Second
	// First real-image GREEN jobs 118564524958/118564501010 measured 3s;
	// whole jobs 341s/378s and matrix steps 57s, both below 80% of the cap.
	const imageIdentityProof = 3 * time.Second
	budget := (baselinePreparation + symbolProof + secondBuild + expandedUnitRace + isolatedMatrix + roleViewProof + oldImageBuild + imageIdentityProof) * 5 / 4
	minutes := int((budget + time.Minute - 1) / time.Minute)
	if minutes != 16 {
		t.Fatal("field proof CI derivation changed")
	}
	data, err := os.ReadFile(filepath.Join(repositoryRoot(t), ".github", "workflows", "field-c1c.yml"))
	if err != nil {
		t.Fatal("field proof workflow missing")
	}
	source := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, required := range []string{"timeout-minutes: 16", "WINKYOU_FIELD_C1C_REQUIRED=1", "WINKYOU_C1C_SCRIPTS_MOUNT_REQUIRED=1", "-test.run '^TestLinuxC1cFieldScriptRoleViewProof$'", "-test.timeout=2m", "-test.timeout=4m", "-test.count=1",
		"go build -race -buildvcs=true -tags=fieldc1c", "-X winkyou/internal/v2/fieldc1c.BuildSHA=", "-tags=natlab,c1bproof,fieldc1c",
		"run_gate_b3_required_linux.sh", "WINKYOU_GATE_B3_DISPOSABLE_RUNNER=github-hosted", "go-version-file: go.mod", "bash -n scripts/c1c-endpoint-init.sh scripts/c1c-endpoint-launch.sh", "role-view proof seconds=",
		"./cmd/wink/cmd", "./internal/governor", "./internal/v2/gatecorchestrator"} {
		if !strings.Contains(source, required) {
			t.Fatalf("missing field CI contract %s", required)
		}
	}
	for _, forbidden := range []string{"continue-on-error", "upload-artifact", "systemctl ", "service ssh", "apt-get install openssh-server"} {
		if strings.Contains(source, forbidden) {
			t.Fatal("field proof bypassed isolation or privacy")
		}
	}
}

func TestFieldC1cExitWaitOwnsBothRaceProcesses(t *testing.T) {
	const closeWindow = time.Second
	const drain = 2 * time.Second
	const twoRaceExits = 2 * time.Second
	limit := ((closeWindow+drain+twoRaceExits)*5/4 + time.Second - 1) / time.Second * time.Second
	if limit != 7*time.Second {
		t.Fatal("field exit wait derivation changed")
	}
	read := func(relative string) string {
		data, err := os.ReadFile(filepath.Join(repositoryRoot(t), filepath.FromSlash(relative)))
		if err != nil {
			t.Fatal("field exit contract source unavailable")
		}
		return strings.Join(strings.Fields(string(data)), " ")
	}
	if !strings.Contains(read("internal/v2/gatecorchestrator/liveness_clock.go"), "livenessWriteWindow = time.Second") ||
		!strings.Contains(read("internal/v2/gatecorchestrator/types.go"), "SessionDrainTimeout = 2 * time.Second") {
		t.Fatal("frozen field exit budget source changed")
	}
	harness := read("test/natlab/field_c1c_netns_linux_test.go")
	for _, required := range []string{
		"fieldC1cCloseAllowance = time.Second", "fieldC1cRaceExitAllowance = 2 * time.Second",
		"fieldC1cStopBase = fieldC1cCloseAllowance + gatecorchestrator.SessionDrainTimeout + fieldC1cRaceExitAllowance",
		"fieldC1cStopResultLimit = (fieldC1cStopBase*5/4 + time.Second - 1) / time.Second * time.Second",
		"case <-time.After(fieldC1cStopResultLimit):", "waitFieldC1cEndpoint(t, client, configs)",
	} {
		if !strings.Contains(harness, required) {
			t.Fatalf("missing field exit contract %s", required)
		}
	}
	if strings.Contains(harness, "client.wait(t)") {
		t.Fatal("field reused single-process C1b wait")
	}
}
